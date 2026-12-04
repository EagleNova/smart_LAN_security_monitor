from collections import defaultdict, deque
from datetime import datetime, timedelta
import subprocess
import socket
import re
import threading
import os
from pathlib import Path

SCAPY_DATA_DIR = Path(__file__).resolve().parent / "scapy_data"
SCAPY_DATA_DIR.mkdir(exist_ok=True)
(SCAPY_DATA_DIR / "config").mkdir(exist_ok=True)
(SCAPY_DATA_DIR / "cache" / "scapy").mkdir(parents=True, exist_ok=True)
os.environ.setdefault("XDG_CONFIG_HOME", str(SCAPY_DATA_DIR / "config"))
os.environ.setdefault("XDG_CACHE_HOME", str(SCAPY_DATA_DIR / "cache"))

from database import (
    add_dns_query,
    add_alert,
    get_connection,
    get_setting,
    recent_alert_exists,
    upsert_device,
)

try:
    from scapy.all import ARP, DNS, DNSQR, Ether, IP, IPv6, conf, get_if_list, sniff  # type: ignore
    from scapy.layers.dns import dnsqtypes  
    SCAPY_AVAILABLE = True
except Exception:
    ARP = None
    DNS = None
    DNSQR = None
    Ether = None
    IP = None
    IPv6 = None
    conf = None
    dnsqtypes = {}
    get_if_list = lambda: []
    sniff = None
    SCAPY_AVAILABLE = False

# In-memory ARP activity counters. This helps detect ARP storm-like behavior.
ARP_WINDOW_SECONDS = 60
ARP_HIGH_TRAFFIC_THRESHOLD = 40
arp_activity_by_mac = defaultdict(deque)

monitor_state = {
    "running": False,
    "last_error": "",
    "packets_seen": 0,
    "started_at": "",
    "stop_requested": False,
}
monitor_lock = threading.Lock()

dns_monitor_state = {
    "running": False,
    "last_error": "",
    "packets_seen": 0,
    "queries_saved": 0,
    "started_at": "",
    "stop_requested": False,
}

DNS_DUPLICATE_WINDOW_SECONDS = 10
recent_dns_queries = {}
recent_dns_lock = threading.Lock()


def normalize_mac(mac: str) -> str:
    return (mac or "").replace("-", ":").lower().strip()


def reverse_dns(ip: str) -> str:
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return ""


def get_interfaces():
    if not SCAPY_AVAILABLE:
        return []
    try:
        return get_if_list()
    except Exception:
        return []


def get_gateway_guess():
    """Best-effort gateway IP guess using Scapy route table."""
    if not SCAPY_AVAILABLE:
        return ""
    try:
        route = conf.route.route("0.0.0.0")
        if len(route) >= 3:
            return route[2] or ""
    except Exception:
        return ""
    return ""


def scan_arp_cache():
    """Read local ARP cache and store discovered IP/MAC pairs.
    Works on Windows/Linux/macOS in a best-effort way.
    """
    try:
        output = subprocess.check_output(["arp", "-a"], text=True, errors="ignore")
    except Exception as exc:
        add_alert("ARP cache scan failed", "low", f"Could not run arp -a: {exc}")
        return []

    discovered = []
    pattern = re.compile(r"(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F:-]{11,17})")
    for ip, mac in pattern.findall(output):
        mac = normalize_mac(mac)
        if mac == "ff:ff:ff:ff:ff:ff":
            continue
        discovered.append((ip, mac))
        analyze_mapping(ip, mac)
        upsert_device(ip, mac, reverse_dns(ip))
    return discovered


def analyze_mapping(ip: str, mac: str):
    """Defensive detection logic for sniffing-related anomalies."""
    ip = ip.strip()
    mac = normalize_mac(mac)
    if not ip or not mac:
        return

    gateway_ip = get_setting("gateway_ip").strip()
    gateway_mac = normalize_mac(get_setting("gateway_mac"))

    # Rule 1: gateway IP has changed MAC address.
    if gateway_ip and gateway_mac and ip == gateway_ip and mac != gateway_mac:
        if not recent_alert_exists("Gateway MAC changed", ip, mac):
            add_alert(
                "Gateway MAC changed",
                "critical",
                f"Gateway IP {ip} was seen with MAC {mac}, but expected MAC is {gateway_mac}. This can indicate ARP spoofing/man-in-the-middle sniffing.",
                ip,
                mac,
            )

    conn = get_connection()

    # Rule 2: same IP appears with multiple MAC addresses.
    rows = conn.execute("SELECT DISTINCT mac FROM devices WHERE ip = ?", (ip,)).fetchall()
    known_macs = {normalize_mac(row["mac"]) for row in rows}
    if known_macs and mac not in known_macs:
        if not recent_alert_exists("Duplicate IP mapping", ip, mac):
            add_alert(
                "Duplicate IP mapping",
                "high",
                f"IP address {ip} has appeared with multiple MAC addresses: {', '.join(sorted(known_macs | {mac}))}. Possible spoofing or duplicate IP conflict.",
                ip,
                mac,
            )

    # Rule 3: same MAC appears with many IP addresses.
    rows = conn.execute("SELECT DISTINCT ip FROM devices WHERE mac = ?", (mac,)).fetchall()
    known_ips = {row["ip"] for row in rows}
    if len(known_ips | {ip}) >= 4:
        if not recent_alert_exists("MAC used by many IPs", ip, mac, seconds=120):
            add_alert(
                "MAC used by many IPs",
                "medium",
                f"MAC {mac} is associated with many IP addresses: {', '.join(sorted(known_ips | {ip}))}. Review this device.",
                ip,
                mac,
            )

    conn.close()


def track_arp_volume(mac: str, ip: str):
    mac = normalize_mac(mac)
    now = datetime.now()
    q = arp_activity_by_mac[mac]
    q.append(now)
    while q and q[0] < now - timedelta(seconds=ARP_WINDOW_SECONDS):
        q.popleft()

    if len(q) >= ARP_HIGH_TRAFFIC_THRESHOLD:
        if not recent_alert_exists("High ARP traffic", ip, mac, seconds=120):
            add_alert(
                "High ARP traffic",
                "medium",
                f"Device {mac} generated {len(q)} ARP packets within {ARP_WINDOW_SECONDS} seconds. High ARP activity may happen during scanning or spoofing attempts.",
                ip,
                mac,
            )


def process_arp_packet(packet):
    if not SCAPY_AVAILABLE or ARP is None:
        return
    try:
        if not packet.haslayer(ARP):
            return
        arp = packet[ARP]
        src_ip = arp.psrc
        src_mac = normalize_mac(arp.hwsrc)
        if not src_ip or not src_mac:
            return
        monitor_state["packets_seen"] += 1
        analyze_mapping(src_ip, src_mac)
        upsert_device(src_ip, src_mac, reverse_dns(src_ip))
        track_arp_volume(src_mac, src_ip)
    except Exception as exc:
        monitor_state["last_error"] = str(exc)


def get_device_by_ip(ip: str):
    conn = get_connection()
    row = conn.execute(
        """
        SELECT ip, mac, hostname
        FROM devices
        WHERE ip = ?
        ORDER BY datetime(last_seen) DESC
        LIMIT 1
        """,
        ((ip or "").strip(),),
    ).fetchone()
    conn.close()
    return row


def normalize_domain(domain) -> str:
    if isinstance(domain, bytes):
        domain = domain.decode("utf-8", errors="ignore")
    return (domain or "").strip().rstrip(".").lower()


def dns_query_type_name(qtype) -> str:
    try:
        return str(dnsqtypes.get(int(qtype), qtype))
    except Exception:
        return str(qtype or "")


def should_skip_dns_duplicate(device_ip: str, domain: str) -> bool:
    now = datetime.now()
    key = (device_ip, domain)
    cutoff = now - timedelta(seconds=DNS_DUPLICATE_WINDOW_SECONDS)

    with recent_dns_lock:
        for cached_key, seen_at in list(recent_dns_queries.items()):
            if seen_at < cutoff:
                recent_dns_queries.pop(cached_key, None)

        last_seen = recent_dns_queries.get(key)
        if last_seen and last_seen >= cutoff:
            return True

        recent_dns_queries[key] = now
        return False


def process_dns_packet(packet):
    if not SCAPY_AVAILABLE or DNS is None or DNSQR is None:
        return

    try:
        if not packet.haslayer(DNS) or not packet.haslayer(DNSQR):
            return

        dns_layer = packet[DNS]
        if getattr(dns_layer, "qr", 1) != 0:
            return

        src_ip = ""
        if IP is not None and packet.haslayer(IP):
            src_ip = packet[IP].src
        elif IPv6 is not None and packet.haslayer(IPv6):
            src_ip = packet[IPv6].src

        query = packet[DNSQR]
        domain = normalize_domain(getattr(query, "qname", ""))
        if not src_ip or not domain:
            return

        dns_monitor_state["packets_seen"] += 1
        if should_skip_dns_duplicate(src_ip, domain):
            return

        query_type = dns_query_type_name(getattr(query, "qtype", ""))
        device = get_device_by_ip(src_ip)
        device_mac = normalize_mac(device["mac"]) if device else ""
        hostname = device["hostname"] if device else reverse_dns(src_ip)

        if not device_mac and Ether is not None and packet.haslayer(Ether):
            device_mac = normalize_mac(packet[Ether].src)

        add_dns_query(src_ip, device_mac, hostname, domain, query_type)
        dns_monitor_state["queries_saved"] += 1
    except Exception as exc:
        dns_monitor_state["last_error"] = str(exc)


def start_sniffer(interface: str = ""):
    with monitor_lock:
        if monitor_state["running"]:
            return False, "Monitor is already running."
        if not SCAPY_AVAILABLE:
            monitor_state["last_error"] = "Scapy is not installed or cannot access packet capture."
            return False, "Scapy is not installed. Run: pip install -r requirements.txt"

        monitor_state["running"] = True
        monitor_state["stop_requested"] = False
        monitor_state["last_error"] = ""
        monitor_state["started_at"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    try:
        while not monitor_state["stop_requested"]:
            sniff(
                filter="arp",
                prn=process_arp_packet,
                store=False,
                iface=interface if interface else None,
                timeout=1,
            )
    except Exception as exc:
        monitor_state["last_error"] = str(exc)
        add_alert("Monitor stopped", "low", f"Packet monitor stopped: {exc}")
    finally:
        with monitor_lock:
            monitor_state["running"] = False
            monitor_state["stop_requested"] = False

    return True, "Monitor stopped."


def stop_sniffer():
    with monitor_lock:
        if not monitor_state["running"]:
            return False, "Monitor is not running."
        monitor_state["stop_requested"] = True
    return True, "Monitor stop requested."


def start_dns_monitor(interface: str = ""):
    if dns_monitor_state["running"]:
        return False, "DNS monitor is already running."
    if not SCAPY_AVAILABLE:
        dns_monitor_state["last_error"] = "Scapy is not installed or cannot access packet capture."
        return False, "Scapy is not installed. Run: pip install -r requirements.txt"

    dns_monitor_state["running"] = True
    dns_monitor_state["stop_requested"] = False
    dns_monitor_state["last_error"] = ""
    dns_monitor_state["started_at"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    try:
        while dns_monitor_state["running"] and not dns_monitor_state["stop_requested"]:
            sniff(
                filter="udp port 53 or tcp port 53",
                prn=process_dns_packet,
                store=False,
                iface=interface if interface else None,
                timeout=1,
            )
    except Exception as exc:
        dns_monitor_state["last_error"] = str(exc)
        add_alert("DNS monitor stopped", "low", f"Passive DNS monitor stopped: {exc}")
    finally:
        dns_monitor_state["running"] = False
        dns_monitor_state["stop_requested"] = False

    return True, "DNS monitor stopped."


def stop_dns_monitor():
    if not dns_monitor_state["running"]:
        return False, "DNS monitor is not running."
    dns_monitor_state["stop_requested"] = True
    return True, "DNS monitor stop requested."


def port_scan_target(target_ip: str, ports=[80, 443, 445, 23, 22, 21, 25, 3306, 3389, 8080]):
    if not SCAPY_AVAILABLE:
        raise RuntimeError("Scapy is not installed. Run: pip install -r requirements.txt")
    from scapy.all import sr1, IP, TCP
    open_ports = []
    for port in ports:
        pkt = IP(dst=target_ip)/TCP(dport=port, flags="S")
        resp = sr1(pkt, timeout=1, verbose=0)
        if resp and resp.haslayer(TCP) and resp[TCP].flags == 0x12:  # SYN-ACK
            open_ports.append(port)
            sr1(IP(dst=target_ip)/TCP(dport=port, flags="R"), timeout=1, verbose=0)  # Reset
    return open_ports


