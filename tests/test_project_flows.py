import tempfile
import unittest
from datetime import datetime, timedelta
from pathlib import Path
from unittest.mock import patch

import app as webapp
import database
import detector


class ProjectFlowTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.database_path_patch = patch.object(
            database, "DB_PATH", Path(self.temp_dir.name) / "test.db"
        )
        self.database_path_patch.start()
        database.init_db()

    def tearDown(self):
        self.database_path_patch.stop()
        self.temp_dir.cleanup()

    def test_dashboard_returns_real_seven_day_and_severity_counts(self):
        today = datetime.now().date()
        yesterday = today - timedelta(days=1)
        database.add_domain_activity(
            "", "", "", "today.example", seen_at=f"{today.isoformat()} 12:00:00"
        )
        database.add_domain_activity(
            "", "", "", "yesterday.example", seen_at=f"{yesterday.isoformat()} 12:00:00"
        )
        database.add_alert("Example alert", "critical", "Test")
        database.add_alert("Example alert", "medium", "Test")

        counts = database.dashboard_counts()

        self.assertEqual(len(counts["dns_trend_labels"]), 7)
        self.assertEqual(counts["dns_trend_values"][-2:], [1, 1])
        self.assertEqual(counts["alert_severity_labels"], ["Info", "Low", "Medium", "High", "Critical"])
        self.assertEqual(counts["alert_severity_values"], [0, 0, 1, 0, 1])

    def test_dashboard_renders_zero_values_when_count_loading_fails(self):
        client = webapp.app.test_client()
        with patch.object(webapp, "dashboard_counts", side_effect=RuntimeError("test failure")):
            response = client.get("/")

        self.assertEqual(response.status_code, 200)
        self.assertIn(b'id="total-alerts">0', response.data)
        self.assertIn(b"data: [0, 0, 0, 0, 0]", response.data)

    def test_empty_device_history_does_not_create_demo_records(self):
        mac_address = "10:20:30:40:50:60"
        database.upsert_device("192.0.2.10", mac_address, "test-device")

        client = webapp.app.test_client()
        history_response = client.get(f"/device/{mac_address}/domain-history")
        export_response = client.get(f"/device/{mac_address}/domain-history/export.csv")

        self.assertEqual(history_response.status_code, 200)
        self.assertIn(b"No domain activity matches these filters.", history_response.data)
        self.assertEqual(export_response.status_code, 200)
        self.assertTrue(export_response.mimetype.startswith("text/csv"))
        self.assertEqual(database.get_domain_stats()["total_requests"], 0)

    def test_new_arp_mapping_is_checked_before_it_is_saved(self):
        ip_address = "192.0.2.20"
        database.upsert_device(ip_address, "10:20:30:40:50:60", "test-device")
        packet_arp = type(
            "ARP", (), {"psrc": ip_address, "hwsrc": "aa:bb:cc:dd:ee:ff"}
        )()

        class FakePacket:
            def haslayer(self, layer):
                return layer is FakeARP

            def __getitem__(self, layer):
                return packet_arp

        class FakeARP:
            pass

        with (
            patch.object(detector, "SCAPY_AVAILABLE", True),
            patch.object(detector, "ARP", FakeARP),
            patch.object(detector, "reverse_dns", return_value=""),
        ):
            detector.process_arp_packet(FakePacket())

        alerts = database.list_alerts()
        self.assertTrue(any(alert["alert_type"] == "Duplicate IP mapping" for alert in alerts))

    def test_live_arp_monitor_can_start_and_stop(self):
        calls = []

        def fake_sniff(**kwargs):
            calls.append(kwargs)
            detector.stop_sniffer()

        with (
            patch.object(detector, "SCAPY_AVAILABLE", True),
            patch.object(detector, "sniff", side_effect=fake_sniff),
        ):
            started, _ = detector.start_sniffer("test-interface")

        self.assertTrue(started)
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0]["filter"], "arp")
        self.assertEqual(calls[0]["iface"], "test-interface")
        self.assertEqual(calls[0]["timeout"], 1)
        self.assertFalse(detector.monitor_state["running"])

    def test_primary_pages_render_successfully(self):
        client = webapp.app.test_client()
        for path in (
            "/",
            "/devices",
            "/alerts",
            "/domain-activity",
            "/settings",
            "/awareness",
            "/scan",
            "/dns-log-import",
            "/api/status",
        ):
            with self.subTest(path=path):
                self.assertEqual(client.get(path).status_code, 200)

    def test_alert_lifecycle_and_filters(self):
        database.add_alert("Critical event", "critical", "Needs review")
        database.add_alert("Low event", "low", "Routine")
        alerts = database.list_alerts()
        critical_alert = next(alert for alert in alerts if alert["alert_type"] == "Critical event")
        client = webapp.app.test_client()

        filtered = client.get("/alerts?status=new&severity=critical")
        self.assertEqual(filtered.status_code, 200)
        self.assertIn(b"Critical event", filtered.data)
        self.assertNotIn(b"Low event", filtered.data)

        response = client.post(
            f"/alerts/{critical_alert['id']}/status",
            data={"status": "acknowledged", "filter_status": "new", "filter_severity": "critical"},
            follow_redirects=True,
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(database.list_alerts(status="acknowledged", severity="critical")), 1)

        response = client.post(
            f"/alerts/{critical_alert['id']}/status",
            data={"status": "resolved"},
            follow_redirects=True,
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(database.list_alerts(status="resolved")), 1)

        invalid_update = client.post(
            f"/alerts/{critical_alert['id']}/status", data={"status": "deleted"}
        )
        self.assertEqual(invalid_update.status_code, 400)

    def test_scanner_requires_discovered_ipv4_and_shows_results(self):
        client = webapp.app.test_client()
        with patch("detector.port_scan_target") as scan:
            response = client.post("/scan", data={"target_ip": "8.8.8.8"})

        self.assertEqual(response.status_code, 200)
        self.assertIn(b"discovered by this monitor", response.data)
        scan.assert_not_called()

        target_ip = "192.168.2.30"
        database.upsert_device(target_ip, "10:20:30:40:50:60", "test-device")
        with patch("detector.port_scan_target", return_value=[80, 443]) as scan:
            response = client.post("/scan", data={"target_ip": target_ip})

        self.assertEqual(response.status_code, 200)
        self.assertIn(b"80, 443", response.data)
        scan.assert_called_once_with(target_ip)

        multicast_ip = "239.255.255.250"
        database.upsert_device(multicast_ip, "01:00:5e:7f:ff:fa", "multicast")
        with patch("detector.port_scan_target") as scan:
            response = client.post("/scan", data={"target_ip": multicast_ip})

        self.assertEqual(response.status_code, 200)
        self.assertIn(b"discovered by this monitor", response.data)
        scan.assert_not_called()


if __name__ == "__main__":
    unittest.main()
