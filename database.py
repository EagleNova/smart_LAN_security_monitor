import sqlite3
from pathlib import Path
from datetime import datetime, timedelta
import sys
import subprocess

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "lan_monitor.db"
ALERT_STATUSES = {"new", "acknowledged", "resolved"}
ALERT_SEVERITIES = {"info", "low", "medium", "high", "critical"}


def now_text() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def get_real_network_name() -> str:
    try:
        if sys.platform.startswith("win"):
            output = subprocess.check_output(
                ["powershell", "-NoProfile", "-Command", "(Get-NetConnectionProfile).Name"],
                text=True,
                stderr=subprocess.DEVNULL,
                errors="ignore"
            )
            names = [line.strip() for line in output.splitlines() if line.strip()]
            if names:
                return names[0]
    except Exception:
        pass
    return ""


def get_connection():
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_connection()
    cur = conn.cursor()

    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS devices (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip TEXT NOT NULL,
            mac TEXT NOT NULL,
            hostname TEXT DEFAULT '',
            first_seen TEXT NOT NULL,
            last_seen TEXT NOT NULL,
            UNIQUE(ip, mac)
        )
        """
    )

    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            alert_type TEXT NOT NULL,
            severity TEXT NOT NULL,
            ip TEXT DEFAULT '',
            mac TEXT DEFAULT '',
            details TEXT NOT NULL,
            status TEXT DEFAULT 'new',
            created_at TEXT NOT NULL
        )
        """
    )

    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS arp_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip TEXT NOT NULL,
            mac TEXT NOT NULL,
            seen_at TEXT NOT NULL
        )
        """
    )

    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS dns_queries (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            device_ip TEXT,
            device_mac TEXT DEFAULT '',
            hostname TEXT DEFAULT '',
            domain TEXT,
            query_type TEXT DEFAULT '',
            protocol TEXT DEFAULT 'DNS',
            seen_at TEXT
        )
        """
    )

    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS domain_activity (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            device_ip TEXT,
            device_mac TEXT DEFAULT '',
            hostname TEXT DEFAULT '',
            domain TEXT NOT NULL,
            query_type TEXT DEFAULT '',
            source TEXT DEFAULT 'Live DNS Server',
            seen_at TEXT,
            network_name TEXT DEFAULT '',
            gateway_ip TEXT DEFAULT '',
            gateway_mac TEXT DEFAULT ''
        )
        """
    )
    existing_columns = {
        row["name"] for row in cur.execute("PRAGMA table_info(domain_activity)").fetchall()
    }
    columns_to_ensure = {
        "device_mac": "TEXT DEFAULT ''",
        "hostname": "TEXT DEFAULT ''",
        "query_type": "TEXT DEFAULT ''",
        "source": "TEXT DEFAULT 'Live DNS Server'",
        "seen_at": "TEXT",
        "network_name": "TEXT DEFAULT ''",
        "gateway_ip": "TEXT DEFAULT ''",
        "gateway_mac": "TEXT DEFAULT ''",
    }
    for col_name, col_def in columns_to_ensure.items():
        if col_name not in existing_columns:
            cur.execute(f"ALTER TABLE domain_activity ADD COLUMN {col_name} {col_def}")

    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS device_ip_aliases (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            device_id INTEGER,
            ip_address TEXT,
            source TEXT DEFAULT 'manual',
            created_at TEXT
        )
        """
    )

    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS settings (
            key TEXT PRIMARY KEY,
            value TEXT DEFAULT ''
        )
        """
    )

    for key in ["gateway_ip", "gateway_mac", "monitor_interface"]:
        cur.execute("INSERT OR IGNORE INTO settings(key, value) VALUES (?, '')", (key,))

    conn.commit()
    conn.close()


def get_setting(key: str, default: str = "") -> str:
    conn = get_connection()
    row = conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
    conn.close()
    return row["value"] if row else default


def set_setting(key: str, value: str):
    conn = get_connection()
    conn.execute(
        "INSERT INTO settings(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        (key, value.strip()),
    )
    conn.commit()
    conn.close()


def upsert_device(ip: str, mac: str, hostname: str = ""):
    if not ip or not mac:
        return
    conn = get_connection()
    current_time = now_text()
    cur = conn.cursor()
    row = cur.execute("SELECT id FROM devices WHERE ip = ? AND mac = ?", (ip, mac)).fetchone()
    if row:
        cur.execute("UPDATE devices SET last_seen = ?, hostname = ? WHERE id = ?", (current_time, hostname, row["id"]))
    else:
        cur.execute(
            "INSERT INTO devices(ip, mac, hostname, first_seen, last_seen) VALUES (?, ?, ?, ?, ?)",
            (ip, mac, hostname, current_time, current_time),
        )
    cur.execute("INSERT INTO arp_history(ip, mac, seen_at) VALUES (?, ?, ?)", (ip, mac, current_time))
    conn.commit()
    conn.close()


def add_alert(alert_type: str, severity: str, details: str, ip: str = "", mac: str = ""):
    conn = get_connection()
    conn.execute(
        "INSERT INTO alerts(alert_type, severity, ip, mac, details, created_at) VALUES (?, ?, ?, ?, ?, ?)",
        (alert_type, severity, ip, mac, details, now_text()),
    )
    conn.commit()
    conn.close()


def add_dns_query(device_ip: str, device_mac: str, hostname: str, domain: str, query_type: str = ""):
    domain = (domain or "").strip().rstrip(".").lower()
    if not device_ip or not domain:
        return

    conn = get_connection()
    conn.execute(
        """
        INSERT INTO dns_queries(device_ip, device_mac, hostname, domain, query_type, seen_at)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (
            device_ip.strip(),
            (device_mac or "").strip(),
            (hostname or "").strip(),
            domain,
            (query_type or "").strip(),
            now_text(),
        ),
    )
    conn.commit()
    conn.close()

    network_name = get_real_network_name()
    gateway_ip = get_setting("gateway_ip")
    gateway_mac = get_setting("gateway_mac")

    add_domain_activity(
        device_ip=device_ip,
        device_mac=device_mac,
        hostname=hostname,
        domain=domain,
        query_type=query_type,
        source="DNS Log",
        network_name=network_name,
        gateway_ip=gateway_ip,
        gateway_mac=gateway_mac
    )


def add_domain_activity(
    device_ip: str,
    device_mac: str,
    hostname: str,
    domain: str,
    query_type: str = "",
    source: str = "DNS Log",
    network_name: str = "",
    seen_at: str = "",
    gateway_ip: str = "",
    gateway_mac: str = "",
):
    domain = (domain or "").strip().rstrip(".").lower()
    if not domain:
        return

    conn = get_connection()
    conn.execute(
        """
        INSERT INTO domain_activity(device_ip, device_mac, hostname, domain, query_type, source, seen_at, network_name, gateway_ip, gateway_mac)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            (device_ip or "").strip(),
            (device_mac or "").strip(),
            (hostname or "").strip(),
            domain,
            (query_type or "").strip().upper(),
            (source or "DNS Log").strip(),
            (seen_at or now_text()).strip(),
            (network_name or "").strip(),
            (gateway_ip or "").strip(),
            (gateway_mac or "").strip(),
        ),
    )
    conn.commit()
    conn.close()


def get_domain_activity(limit: int = 200):
    conn = get_connection()
    rows = conn.execute(
        "SELECT * FROM domain_activity ORDER BY datetime(seen_at) DESC LIMIT ?",
        (limit,),
    ).fetchall()
    conn.close()
    return rows


def get_domain_activity_by_device(device_ip=None, mac_address=None):
    clauses = []
    params = []

    if device_ip:
        clauses.append("device_ip = ?")
        params.append(device_ip.strip())
    if mac_address:
        clauses.append("lower(replace(device_mac, '-', ':')) = lower(replace(?, '-', ':'))")
        params.append(mac_address.strip())

    where_sql = " OR ".join(clauses) if clauses else "1 = 0"
    conn = get_connection()
    rows = conn.execute(
        f"""
        SELECT * FROM domain_activity
        WHERE {where_sql}
        ORDER BY datetime(seen_at) DESC
        """,
        params,
    ).fetchall()
    conn.close()
    return rows


def add_device_ip_alias(device_id: int, ip_address: str, source: str = "manual"):
    ip_address = (ip_address or "").strip()
    if not device_id or not ip_address:
        return

    conn = get_connection()
    existing = conn.execute(
        """
        SELECT id FROM device_ip_aliases
        WHERE device_id = ? AND ip_address = ?
        LIMIT 1
        """,
        (device_id, ip_address),
    ).fetchone()
    if not existing:
        conn.execute(
            """
            INSERT INTO device_ip_aliases(device_id, ip_address, source, created_at)
            VALUES (?, ?, ?, ?)
            """,
            (device_id, ip_address, (source or "manual").strip(), now_text()),
        )
    conn.commit()
    conn.close()


def get_device_ip_aliases(device_id: int):
    conn = get_connection()
    rows = conn.execute(
        """
        SELECT *
        FROM device_ip_aliases
        WHERE device_id = ?
        ORDER BY datetime(created_at) DESC
        """,
        (device_id,),
    ).fetchall()
    conn.close()
    return rows


def get_dns_queries(limit: int = 200):
    conn = get_connection()
    rows = conn.execute(
        "SELECT * FROM dns_queries ORDER BY datetime(seen_at) DESC LIMIT ?",
        (limit,),
    ).fetchall()
    conn.close()
    return rows


def get_dns_queries_by_device_ip(device_ip: str):
    conn = get_connection()
    rows = conn.execute(
        """
        SELECT * FROM dns_queries
        WHERE device_ip = ?
        ORDER BY datetime(seen_at) DESC
        """,
        ((device_ip or "").strip(),),
    ).fetchall()
    conn.close()
    return rows


def get_dns_queries_by_mac(mac_address: str):
    conn = get_connection()
    rows = conn.execute(
        """
        SELECT * FROM dns_queries
        WHERE lower(device_mac) = lower(?)
        ORDER BY datetime(seen_at) DESC
        """,
        ((mac_address or "").strip(),),
    ).fetchall()
    conn.close()
    return rows


def get_top_domains(limit: int = 10):
    conn = get_connection()
    rows = conn.execute(
        """
        SELECT domain, COUNT(*) AS count
        FROM domain_activity
        WHERE domain != ''
        GROUP BY domain
        ORDER BY count DESC, domain ASC
        LIMIT ?
        """,
        (limit,),
    ).fetchall()
    conn.close()
    return rows


def get_domain_summary_by_device():
    conn = get_connection()
    rows = conn.execute(
        """
        SELECT
            device_ip,
            device_mac,
            hostname,
            COUNT(*) AS total_requests,
            COUNT(DISTINCT domain) AS unique_domains,
            MAX(seen_at) AS latest_seen_at
        FROM domain_activity
        GROUP BY device_ip, device_mac, hostname
        ORDER BY datetime(latest_seen_at) DESC
        """
    ).fetchall()
    conn.close()
    return rows


def get_recent_dns_queries(limit: int = 20):
    return get_dns_queries(limit)


def recent_alert_exists(alert_type: str, ip: str, mac: str, seconds: int = 45) -> bool:
    conn = get_connection()
    row = conn.execute(
        """
        SELECT id FROM alerts
        WHERE alert_type = ? AND ip = ? AND mac = ?
        AND datetime(created_at) >= datetime('now', ?)
        LIMIT 1
        """,
        (alert_type, ip, mac, f"-{seconds} seconds"),
    ).fetchone()
    conn.close()
    return row is not None


def list_devices(limit: int = 100):
    conn = get_connection()
    rows = conn.execute("SELECT * FROM devices ORDER BY datetime(last_seen) DESC LIMIT ?", (limit,)).fetchall()
    conn.close()
    return rows


def list_alerts(limit: int = 100, status: str = "", severity: str = ""):
    status = (status or "").strip().lower()
    severity = (severity or "").strip().lower()
    if status and status not in ALERT_STATUSES:
        raise ValueError(f"Unknown alert status: {status}")
    if severity and severity not in ALERT_SEVERITIES:
        raise ValueError(f"Unknown alert severity: {severity}")

    filters = []
    params = []
    if status:
        filters.append("status = ?")
        params.append(status)
    if severity:
        filters.append("lower(severity) = ?")
        params.append(severity)
    where_clause = f"WHERE {' AND '.join(filters)}" if filters else ""
    params.append(limit)

    conn = get_connection()
    rows = conn.execute(
        f"SELECT * FROM alerts {where_clause} ORDER BY datetime(created_at) DESC LIMIT ?",
        params,
    ).fetchall()
    conn.close()
    return rows


def update_alert_status(alert_id: int, status: str) -> bool:
    status = (status or "").strip().lower()
    if status not in ALERT_STATUSES:
        raise ValueError(f"Unknown alert status: {status}")

    conn = get_connection()
    try:
        cursor = conn.execute(
            "UPDATE alerts SET status = ? WHERE id = ?",
            (status, alert_id),
        )
        conn.commit()
        return cursor.rowcount > 0
    finally:
        conn.close()


def dashboard_counts():
    today = datetime.now().date()
    first_trend_day = today - timedelta(days=6)
    conn = get_connection()
    try:
        total_devices = conn.execute("SELECT COUNT(*) AS c FROM devices").fetchone()["c"]
        total_alerts = conn.execute("SELECT COUNT(*) AS c FROM alerts").fetchone()["c"]
        high_alerts = conn.execute("SELECT COUNT(*) AS c FROM alerts WHERE severity IN ('high', 'critical')").fetchone()["c"]
        new_alerts = conn.execute("SELECT COUNT(*) AS c FROM alerts WHERE status = 'new'").fetchone()["c"]
        total_dns_queries = conn.execute("SELECT COUNT(*) AS c FROM domain_activity").fetchone()["c"]
        total_dns_queries_today = conn.execute(
            """
            SELECT COUNT(*) AS c FROM domain_activity
            WHERE substr(seen_at, 1, 10) = date('now', 'localtime')
            """
        ).fetchone()["c"]
        top_domain_today_row = conn.execute(
            """
            SELECT domain, COUNT(*) AS c FROM domain_activity
            WHERE substr(seen_at, 1, 10) = date('now', 'localtime') AND domain != ''
            GROUP BY domain
            ORDER BY c DESC, domain ASC
            LIMIT 1
            """
        ).fetchone()
        dns_counts_by_day = conn.execute(
            """
            SELECT substr(seen_at, 1, 10) AS activity_date, COUNT(*) AS c
            FROM domain_activity
            WHERE substr(seen_at, 1, 10) BETWEEN ? AND ?
            GROUP BY activity_date
            """,
            (first_trend_day.isoformat(), today.isoformat()),
        ).fetchall()
        alert_counts_by_severity = conn.execute(
            "SELECT lower(severity) AS severity, COUNT(*) AS c FROM alerts GROUP BY lower(severity)"
        ).fetchall()
    finally:
        conn.close()
    dns_counts = {row["activity_date"]: row["c"] for row in dns_counts_by_day}
    severity_counts = {severity: 0 for severity in ("info", "low", "medium", "high", "critical")}
    severity_counts.update({row["severity"]: row["c"] for row in alert_counts_by_severity})
    return {
        "total_devices": total_devices,
        "total_alerts": total_alerts,
        "high_alerts": high_alerts,
        "new_alerts": new_alerts,
        "total_dns_queries": total_dns_queries,
        "total_dns_queries_today": total_dns_queries_today,
        "top_domain_today": top_domain_today_row["domain"] if top_domain_today_row else "",
        "dns_trend_labels": [
            (first_trend_day + timedelta(days=offset)).strftime("%b %d")
            for offset in range(7)
        ],
        "dns_trend_values": [
            dns_counts.get((first_trend_day + timedelta(days=offset)).isoformat(), 0)
            for offset in range(7)
        ],
        "alert_severity_labels": ["Info", "Low", "Medium", "High", "Critical"],
        "alert_severity_values": [
            severity_counts[severity]
            for severity in ("info", "low", "medium", "high", "critical")
        ],
    }


def clear_devices():
    conn = get_connection()
    conn.execute("DELETE FROM devices")
    conn.commit()
    conn.close()


def clear_alerts():
    conn = get_connection()
    conn.execute("DELETE FROM alerts")
    conn.commit()
    conn.close()


def clear_history():
    conn = get_connection()
    conn.execute("DELETE FROM arp_history")
    conn.commit()
    conn.close()


def clear_dns_queries():
    conn = get_connection()
    conn.execute("DELETE FROM dns_queries")
    conn.commit()
    conn.close()


def clear_domain_activity():
    conn = get_connection()
    conn.execute("DELETE FROM domain_activity")
    conn.commit()
    conn.close()


def clear_all_monitoring_data():
    clear_alerts()
    clear_devices()
    clear_history()
    clear_dns_queries()
    clear_domain_activity()
    conn = get_connection()
    conn.execute("DELETE FROM device_ip_aliases")
    conn.commit()
    conn.close()


def reset_demo_data():
    clear_all_monitoring_data()


def get_domain_stats():
    conn = get_connection()
    try:
        total_requests = conn.execute("SELECT COUNT(*) AS c FROM domain_activity").fetchone()["c"]
        unique_domains = conn.execute("SELECT COUNT(DISTINCT domain) AS c FROM domain_activity WHERE domain != ''").fetchone()["c"]
        unique_devices = conn.execute("SELECT COUNT(DISTINCT device_mac) AS c FROM domain_activity WHERE device_mac != ''").fetchone()["c"]
        if unique_devices == 0:
            unique_devices = conn.execute("SELECT COUNT(DISTINCT device_ip) AS c FROM domain_activity WHERE device_ip != ''").fetchone()["c"]
        return {
            "total_requests": total_requests,
            "unique_domains": unique_domains,
            "unique_devices": unique_devices
        }
    except Exception as e:
        print("[Database Error] get_domain_stats failed:", e)
        return {
            "total_requests": 0,
            "unique_domains": 0,
            "unique_devices": 0
        }
    finally:
        conn.close()


def get_recent_domain_activity(limit=200):
    conn = get_connection()
    try:
        rows = conn.execute(
            "SELECT * FROM domain_activity ORDER BY datetime(seen_at) DESC LIMIT ?",
            (limit,)
        ).fetchall()
        return rows
    except Exception as e:
        print("[Database Error] get_recent_domain_activity failed:", e)
        return []
    finally:
        conn.close()


def get_domain_activity_grouped_by_device():
    return get_domain_summary_by_device()


def get_domain_activity_for_device(mac_address, limit=200):
    conn = get_connection()
    try:
        normalized_mac = (mac_address or "").strip().replace("-", ":").lower()
        rows = conn.execute(
            """
            SELECT * FROM domain_activity
            WHERE lower(replace(device_mac, '-', ':')) = ? OR device_ip IN (
                SELECT ip FROM devices WHERE lower(replace(mac, '-', ':')) = ?
            )
            ORDER BY datetime(seen_at) DESC
            LIMIT ?
            """,
            (normalized_mac, normalized_mac, limit)
        ).fetchall()
        return rows
    except Exception as e:
        print("[Database Error] get_domain_activity_for_device failed:", e)
        return []
    finally:
        conn.close()


def get_domain_summary_for_device(mac_address):
    conn = get_connection()
    try:
        normalized_mac = (mac_address or "").strip().replace("-", ":").lower()
        row = conn.execute(
            """
            SELECT
                COUNT(*) AS total_requests,
                COUNT(DISTINCT domain) AS unique_domains,
                MIN(seen_at) AS first_seen,
                MAX(seen_at) AS last_seen
            FROM domain_activity
            WHERE lower(replace(device_mac, '-', ':')) = ? OR device_ip IN (
                SELECT ip FROM devices WHERE lower(replace(mac, '-', ':')) = ?
            )
            """,
            (normalized_mac, normalized_mac)
        ).fetchone()
        return dict(row) if row else {"total_requests": 0, "unique_domains": 0, "first_seen": None, "last_seen": None}
    except Exception as e:
        print("[Database Error] get_domain_summary_for_device failed:", e)
        return {"total_requests": 0, "unique_domains": 0, "first_seen": None, "last_seen": None}
    finally:
        conn.close()


def get_top_domains_for_device(mac_address, limit=10):
    conn = get_connection()
    try:
        normalized_mac = (mac_address or "").strip().replace("-", ":").lower()
        rows = conn.execute(
            """
            SELECT domain, COUNT(*) AS count
            FROM domain_activity
            WHERE lower(replace(device_mac, '-', ':')) = ? OR device_ip IN (
                SELECT ip FROM devices WHERE lower(replace(mac, '-', ':')) = ?
            )
            GROUP BY domain
            ORDER BY count DESC, domain ASC
            LIMIT ?
            """,
            (normalized_mac, normalized_mac, limit)
        ).fetchall()
        return rows
    except Exception as e:
        print("[Database Error] get_top_domains_for_device failed:", e)
        return []
    finally:
        conn.close()


def get_activity_by_date_for_device(mac_address, limit=30):
    conn = get_connection()
    try:
        normalized_mac = (mac_address or "").strip().replace("-", ":").lower()
        rows = conn.execute(
            """
            SELECT substr(seen_at, 1, 10) AS activity_date, COUNT(*) AS count
            FROM domain_activity
            WHERE lower(replace(device_mac, '-', ':')) = ? OR device_ip IN (
                SELECT ip FROM devices WHERE lower(replace(mac, '-', ':')) = ?
            )
            GROUP BY activity_date
            ORDER BY activity_date DESC
            LIMIT ?
            """,
            (normalized_mac, normalized_mac, limit)
        ).fetchall()
        return rows
    except Exception as e:
        print("[Database Error] get_activity_by_date_for_device failed:", e)
        return []
    finally:
        conn.close()
