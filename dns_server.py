import threading
import socket
from database import add_domain_activity, get_setting, get_connection, get_real_network_name

try:
    from dnslib.server import DNSServer, BaseResolver
    from dnslib import DNSRecord
    DNSLIB_AVAILABLE = True
except ImportError:
    DNSServer = None
    BaseResolver = object
    DNSRecord = None
    DNSLIB_AVAILABLE = False

_dns_server = None
_dns_thread = None
_dns_status = "Stopped"
_last_error = None


def lookup_device_by_ip_local(device_ip: str):
    """Lookup device mac and hostname from database."""
    if not device_ip:
        return None
    try:
        conn = get_connection()
        row = conn.execute(
            """
            SELECT ip, mac, hostname
            FROM devices
            WHERE ip = ?
            ORDER BY datetime(last_seen) DESC
            LIMIT 1
            """,
            (device_ip,),
        ).fetchone()
        conn.close()
        return row
    except Exception:
        return None


class UpstreamResolver(BaseResolver):
    def resolve(self, request, handler):
        client_ip = ""
        try:
            client_ip = handler.client_address[0]
        except Exception:
            pass

        domain = ""
        qtype = ""
        try:
            d = request.get_q()
            domain = str(d.get_qname()).rstrip(".")
            qtype = str(d.qtype)
            # Convert numeric qtype to name if possible
            from dnslib import QTYPE
            qtype = QTYPE.get(int(qtype)) or str(qtype)
        except Exception:
            pass

        # Try to resolve by forwarding to upstream DNS (8.8.8.8)
        reply = None
        try:
            if request:
                reply_bytes = request.send("8.8.8.8", 53, timeout=2.0)
                reply = DNSRecord.parse(reply_bytes)
        except Exception:
            pass

        if not reply:
            try:
                reply = request.reply()
            except Exception:
                pass

        # Log query to SQLite
        if domain and client_ip:
            try:
                device = lookup_device_by_ip_local(client_ip)
                device_mac = device["mac"] if device else ""
                hostname = device["hostname"] if device else ""

                gateway_ip = get_setting("gateway_ip")
                gateway_mac = get_setting("gateway_mac")
                network_name = get_real_network_name() or get_setting("monitor_interface") or "Default Network"

                add_domain_activity(
                    device_ip=client_ip,
                    device_mac=device_mac,
                    hostname=hostname,
                    domain=domain,
                    query_type=qtype,
                    source="Live DNS Server",
                    network_name=network_name,
                    seen_at="",  # empty seen_at defaults to now_text() in database.py
                    gateway_ip=gateway_ip,
                    gateway_mac=gateway_mac,
                )
            except Exception as e:
                print("[App Error] Failed to log DNS server query:", e)

        return reply


def start_dns_server(port=53, ip="0.0.0.0"):
    global _dns_server, _dns_thread, _dns_status, _last_error
    if not DNSLIB_AVAILABLE:
        _dns_status = "Stopped"
        _last_error = "dnslib is not installed."
        return False, _last_error

    if _dns_status == "Running":
        return True, "DNS Server is already running."

    try:
        resolver = UpstreamResolver()
        # Bind to the specified port and IP
        _dns_server = DNSServer(resolver, port=port, address=ip)
        
        # Start server in a background daemon thread
        _dns_thread = threading.Thread(target=_dns_server.start, daemon=True)
        _dns_thread.start()
        
        _dns_status = "Running"
        _last_error = None
        return True, "DNS Server started successfully."
    except Exception as e:
        _dns_status = "Stopped"
        _last_error = str(e)
        return False, _last_error


def stop_dns_server():
    global _dns_server, _dns_status, _last_error
    if _dns_server:
        try:
            _dns_server.stop()
        except Exception:
            pass
        _dns_server = None
    _dns_status = "Stopped"
    return True, "DNS Server stopped."


def get_dns_server_status():
    global _dns_status, _last_error
    return {
        "status": _dns_status,
        "last_error": _last_error
    }
