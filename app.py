import csv
import io
import ipaddress
import re
from datetime import datetime, timedelta
from threading import Thread
from urllib.parse import urlencode, urlsplit

from flask import Flask, Response, abort, jsonify, redirect, render_template, request, url_for

from database import (
    add_device_ip_alias,
    add_domain_activity,
    add_alert,
    ALERT_SEVERITIES,
    ALERT_STATUSES,
    clear_alerts,
    clear_all_monitoring_data,
    clear_devices,
    clear_domain_activity,
    dashboard_counts,
    get_connection,
    get_domain_activity,
    get_domain_activity_by_device,
    get_domain_summary_by_device,
    get_setting,
    get_top_domains,
    init_db,
    list_alerts,
    list_devices,
    now_text,
    reset_demo_data,
    set_setting,
    upsert_device,
    update_alert_status as update_alert_status_db,
    get_domain_stats,
    get_recent_domain_activity,
    get_domain_activity_grouped_by_device,
    get_domain_activity_for_device,
    get_domain_summary_for_device,
    get_top_domains_for_device,
    get_activity_by_date_for_device,
    get_real_network_name,
)
from detector import (
    dns_monitor_state,
    get_gateway_guess,
    get_interfaces,
    monitor_state,
    scan_arp_cache,
    start_dns_monitor,
    start_sniffer,
    stop_dns_monitor,
    stop_sniffer,
)

try:
    from dns_server import get_dns_server_status, start_dns_server, stop_dns_server
except Exception as err:
    print("[App Error]", err)
    def get_dns_server_status():
        return {"status": "Stopped", "last_error": str(err)}
    def start_dns_server():
        return False, str(err)
    def stop_dns_server():
        return False, str(err)

app = Flask(__name__)
app.secret_key = "change-this-secret-key-before-deployment"
init_db()

DOMAIN_PATTERN = re.compile(
    r"^(?=.{1,253}$)(?!-)[a-z0-9*][a-z0-9.*-]*(?<!-)\.[a-z]{2,63}$",
    re.IGNORECASE,
)
DNS_QUERY_TYPES = {"A", "AAAA", "HTTPS", "CNAME", "PTR", "TXT", "MX", "SRV"}
PRIVATE_IPV4_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)


def normalize_column_name(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", (name or "").lower())


def row_value(row, aliases):
    normalized = {normalize_column_name(key): (value or "").strip() for key, value in row.items()}
    for alias in aliases:
        value = normalized.get(normalize_column_name(alias), "")
        if value:
            return value
    return ""


def is_ip_address(value: str) -> bool:
    try:
        ipaddress.ip_address((value or "").strip())
        return True
    except ValueError:
        return False


def is_private_ipv4(value: str) -> bool:
    try:
        address = ipaddress.ip_address((value or "").strip())
    except ValueError:
        return False
    return address.version == 4 and any(
        address in network for network in PRIVATE_IPV4_NETWORKS
    )


def is_known_ipv4_device(device_ip: str) -> bool:
    if not is_private_ipv4(device_ip):
        return False
    conn = get_connection()
    try:
        return conn.execute(
            "SELECT 1 FROM devices WHERE ip = ? LIMIT 1",
            (device_ip.strip(),),
        ).fetchone() is not None
    finally:
        conn.close()


def extract_domain(value: str) -> str:
    value = (value or "").strip().strip("\"'").lower()
    if not value:
        return ""

    if "://" in value:
        value = urlsplit(value).hostname or ""
    elif "/" in value:
        parsed = urlsplit("//" + value)
        value = parsed.hostname or value.split("/", 1)[0]

    value = value.strip().strip("[]").strip(".")
    for token in ["a ", "aaaa ", "cname ", "ptr ", "mx ", "txt "]:
        if value.startswith(token):
            value = value[len(token):].strip()
    for token in [" a", " aaaa", " cname", " ptr", " mx", " txt"]:
        if value.endswith(token):
            value = value[: -len(token)].strip()

    if value.startswith("*."):
        value = value[2:]
    if not DOMAIN_PATTERN.match(value):
        return ""
    return value


def normalize_import_timestamp(value: str, relative_base=None) -> str:
    value = (value or "").strip()
    if not value:
        return now_text()
    try:
        relative_seconds = float(value)
        base_time = relative_base or datetime.now()
        return (base_time + timedelta(seconds=relative_seconds)).strftime("%Y-%m-%d %H:%M:%S.%f")
    except ValueError:
        return value


def clean_info_token(value: str) -> str:
    return (value or "").strip().strip(",;()[]{}<>\"'")


def parse_wireshark_info(info: str):
    info = (info or "").strip()
    if "standard query" not in info.lower():
        return "", "", False

    tokens = [clean_info_token(token) for token in info.split()]
    is_response = any(token.lower() == "response" for token in tokens)

    for index, token in enumerate(tokens):
        query_type = token.upper()
        if query_type not in DNS_QUERY_TYPES:
            continue

        for candidate in tokens[index + 1 :]:
            candidate = clean_info_token(candidate)
            if not candidate or candidate.lower().startswith("0x"):
                continue
            domain = extract_domain(candidate)
            if domain:
                return domain, query_type, is_response

    return "", "", is_response


def domain_activity_duplicate_exists(device_ip: str, device_mac: str, domain: str, seen_at: str) -> bool:
    conn = get_connection()
    row = conn.execute(
        """
        SELECT id FROM domain_activity
        WHERE domain = ?
        AND seen_at = ?
        AND (
            (? != '' AND device_ip = ?)
            OR (? != '' AND lower(device_mac) = lower(?))
        )
        LIMIT 1
        """,
        (domain, seen_at, device_ip, device_ip, device_mac, device_mac),
    ).fetchone()
    conn.close()
    return row is not None


def lookup_device_by_ip(device_ip: str):
    if not device_ip:
        return None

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


def parse_dns_log_csv(file_storage, network_name: str = ""):
    summary = {
        "total_rows": 0,
        "dns_rows_found": 0,
        "records_imported": 0,
        "skipped_rows": 0,
        "unique_devices": 0,
        "unique_domains": 0,
        "error": "",
        "preview_records": [],
        "skipped_reason_counts": {
            "no_info_column": 0,
            "not_dns": 0,
            "no_domain_found": 0,
            "duplicate": 0,
        },
        "sample_skipped_rows": [],
        "sample_imported_domains": [],
    }
    unique_devices = set()
    unique_domains = set()

    try:
        raw_text = file_storage.read().decode("utf-8-sig", errors="replace")
        reader = csv.DictReader(io.StringIO(raw_text))
    except Exception as exc:
        summary["error"] = f"Could not read CSV file: {exc}"
        return summary

    if not reader.fieldnames:
        summary["error"] = "The CSV file does not contain a header row."
        return summary

    relative_base = datetime.now()
    normalized_headers = {normalize_column_name(name) for name in reader.fieldnames}
    has_info_column = "info" in normalized_headers
    has_protocol_column = "protocol" in normalized_headers

    for row in reader:
        summary["total_rows"] += 1
        timestamp = normalize_import_timestamp(row_value(row, ["Time", "Timestamp", "Date"]), relative_base)
        protocol = row_value(row, ["Protocol"])
        info = row_value(row, ["Info"])
        source_ip = row_value(row, ["Source", "Source IP"])
        destination_ip = row_value(row, ["Destination", "Destination IP"])
        device_ip = row_value(row, ["Device IP", "Client IP", "Source IP", "Client", "Source"])
        device_mac = row_value(row, ["MAC", "Mac Address", "Client MAC"])
        hostname = row_value(row, ["Hostname", "Host Name", "Client Hostname", "Client Name"])
        query_type = row_value(row, ["Query Type", "Type", "Record Type"]).upper()
        domain = ""
        source_label = "Imported DNS Log"

        is_dns_row = protocol.upper() == "DNS" or "standard query" in info.lower()
        if has_protocol_column or info:
            if not is_dns_row:
                summary["skipped_rows"] += 1
                summary["skipped_reason_counts"]["not_dns"] += 1
                if len(summary["sample_skipped_rows"]) < 5:
                    summary["sample_skipped_rows"].append(
                        {"row": summary["total_rows"], "reason": "not DNS", "info": info or protocol}
                )
                continue

            summary["dns_rows_found"] += 1
            domain, parsed_query_type, is_response = parse_wireshark_info(info)
            query_type = parsed_query_type or query_type
            device_ip = destination_ip if is_response else source_ip
            source_label = "Wireshark CSV"
        if not domain:
            domain = extract_domain(row_value(row, ["Domain", "Query", "Requested Domain"]))
            if domain and source_label != "Wireshark CSV":
                summary["dns_rows_found"] += 1

        if device_ip and not is_ip_address(device_ip):
            if not hostname:
                hostname = device_ip
            device_ip = ""

        if query_type and query_type not in DNS_QUERY_TYPES:
            query_type = ""

        if not domain:
            summary["skipped_rows"] += 1
            if not has_info_column:
                summary["skipped_reason_counts"]["no_info_column"] += 1
            summary["skipped_reason_counts"]["no_domain_found"] += 1
            if len(summary["sample_skipped_rows"]) < 5:
                reason = "no Info column" if not has_info_column else "no domain found"
                summary["sample_skipped_rows"].append(
                    {"row": summary["total_rows"], "reason": reason, "info": info or row_value(row, ["Domain", "Query", "Requested Domain"])}
                )
            continue

        known_device = lookup_device_by_ip(device_ip)
        if known_device:
            device_mac = device_mac or known_device["mac"]
            hostname = hostname or known_device["hostname"]

        is_duplicate = domain_activity_duplicate_exists(device_ip, device_mac, domain, timestamp)
        if len(summary["preview_records"]) < 10:
            summary["preview_records"].append(
                {
                    "seen_at": timestamp,
                    "device_ip": device_ip,
                    "domain": domain,
                    "query_type": query_type,
                    "source": source_label,
                    "network_name": network_name,
                    "status": "duplicate" if is_duplicate else "imported",
                }
            )

        if is_duplicate:
            summary["skipped_rows"] += 1
            summary["skipped_reason_counts"]["duplicate"] += 1
            if len(summary["sample_skipped_rows"]) < 5:
                summary["sample_skipped_rows"].append(
                    {"row": summary["total_rows"], "reason": "duplicate", "info": info or domain}
                )
            continue

        add_domain_activity(
            device_ip,
            device_mac,
            hostname,
            domain,
            query_type=query_type,
            source=source_label,
            network_name=network_name,
            seen_at=timestamp,
        )
        summary["records_imported"] += 1
        unique_domains.add(domain)
        unique_devices.add(device_mac.lower() or device_ip)
        if len(summary["sample_imported_domains"]) < 10:
            summary["sample_imported_domains"].append(domain)

    summary["unique_devices"] = len({device for device in unique_devices if device})
    summary["unique_domains"] = len(unique_domains)
    return summary


def device_domain_filters(args):
    return {
        "search_domain": (args.get("search_domain") or "").strip(),
        "date_from": (args.get("date_from") or "").strip(),
        "date_to": (args.get("date_to") or "").strip(),
        "network_profile": (args.get("network_profile") or "").strip(),
    }


def normalize_mac_for_match(mac_address: str) -> str:
    return (mac_address or "").strip().replace("-", ":").lower()


def device_match_context(conn, mac_address: str):
    normalized_mac = normalize_mac_for_match(mac_address)
    device_rows = conn.execute(
        """
        SELECT *
        FROM devices
        WHERE lower(replace(mac, '-', ':')) = ?
        ORDER BY datetime(last_seen) DESC
        """,
        (normalized_mac,),
    ).fetchall()
    primary_device = device_rows[0] if device_rows else None
    device_ids = [row["id"] for row in device_rows]
    known_ips = sorted({row["ip"] for row in device_rows if row["ip"]})
    known_hostnames = sorted({row["hostname"] for row in device_rows if row["hostname"]})
    aliases = []
    if device_ids:
        placeholders = ",".join("?" for _ in device_ids)
        aliases = conn.execute(
            f"""
            SELECT *
            FROM device_ip_aliases
            WHERE device_id IN ({placeholders})
            ORDER BY datetime(created_at) DESC
            """,
            device_ids,
        ).fetchall()
    alias_ips = sorted({row["ip_address"] for row in aliases if row["ip_address"]})

    return {
        "mac_address": mac_address,
        "normalized_mac": normalized_mac,
        "primary_device": primary_device,
        "known_ips": known_ips,
        "alias_ips": alias_ips,
        "aliases": aliases,
        "known_hostnames": known_hostnames,
    }


def device_domain_where_sql(match_context, filters):
    match_clauses = []
    params = []

    if match_context["normalized_mac"]:
        match_clauses.append("lower(replace(device_mac, '-', ':')) = ?")
        params.append(match_context["normalized_mac"])

    if match_context["known_ips"]:
        placeholders = ",".join("?" for _ in match_context["known_ips"])
        match_clauses.append(f"device_ip IN ({placeholders})")
        params.extend(match_context["known_ips"])

    if match_context["alias_ips"]:
        placeholders = ",".join("?" for _ in match_context["alias_ips"])
        match_clauses.append(f"device_ip IN ({placeholders})")
        params.extend(match_context["alias_ips"])

    if match_context["known_hostnames"]:
        placeholders = ",".join("?" for _ in match_context["known_hostnames"])
        match_clauses.append(f"lower(hostname) IN ({placeholders})")
        params.extend([hostname.lower() for hostname in match_context["known_hostnames"]])

    if not match_clauses:
        match_clauses.append("1 = 0")

    clauses = [f"({' OR '.join(match_clauses)})"]

    if filters["search_domain"]:
        clauses.append("domain LIKE ?")
        params.append(f"%{filters['search_domain']}%")
    if filters["date_from"]:
        clauses.append("substr(seen_at, 1, 10) >= ?")
        params.append(filters["date_from"])
    if filters["date_to"]:
        clauses.append("substr(seen_at, 1, 10) <= ?")
        params.append(filters["date_to"])
    if filters["network_profile"]:
        clauses.append("network_name = ?")
        params.append(filters["network_profile"])

    return " AND ".join(clauses), params


def count_domain_matches(conn, match_context, match_kind: str) -> int:
    if match_kind == "mac" and match_context["normalized_mac"]:
        return conn.execute(
            """
            SELECT COUNT(*) AS c
            FROM domain_activity
            WHERE lower(replace(device_mac, '-', ':')) = ?
            """,
            (match_context["normalized_mac"],),
        ).fetchone()["c"]
    if match_kind == "ip" and match_context["known_ips"]:
        placeholders = ",".join("?" for _ in match_context["known_ips"])
        return conn.execute(
            f"SELECT COUNT(*) AS c FROM domain_activity WHERE device_ip IN ({placeholders})",
            match_context["known_ips"],
        ).fetchone()["c"]
    if match_kind == "alias" and match_context["alias_ips"]:
        placeholders = ",".join("?" for _ in match_context["alias_ips"])
        return conn.execute(
            f"SELECT COUNT(*) AS c FROM domain_activity WHERE device_ip IN ({placeholders})",
            match_context["alias_ips"],
        ).fetchone()["c"]
    if match_kind == "hostname" and match_context["known_hostnames"]:
        placeholders = ",".join("?" for _ in match_context["known_hostnames"])
        return conn.execute(
            f"SELECT COUNT(*) AS c FROM domain_activity WHERE lower(hostname) IN ({placeholders})",
            [hostname.lower() for hostname in match_context["known_hostnames"]],
        ).fetchone()["c"]
    return 0


def get_unlinked_dns_client_ips(conn, where_before_filters, params_before_filters, limit: int = 20):
    return conn.execute(
        f"""
        SELECT
            device_ip,
            COUNT(*) AS request_count,
            GROUP_CONCAT(DISTINCT domain) AS sample_domains
        FROM domain_activity
        WHERE device_ip != ''
        AND NOT ({where_before_filters})
        GROUP BY device_ip
        ORDER BY request_count DESC, device_ip ASC
        LIMIT ?
        """,
        [*params_before_filters, limit],
    ).fetchall()


def get_device_domain_history_data(mac_address: str, filters):
    conn = get_connection()
    match_context = device_match_context(conn, mac_address)
    where_before_filters, params_before_filters = device_domain_where_sql(
        match_context,
        {"search_domain": "", "date_from": "", "date_to": "", "network_profile": ""},
    )
    
    where_sql, params = device_domain_where_sql(match_context, filters)

    activities = conn.execute(
        f"""
        SELECT * FROM domain_activity
        WHERE {where_sql}
        ORDER BY datetime(seen_at) DESC, id DESC
        """,
        params,
    ).fetchall()

    top_domains = conn.execute(
        f"""
        SELECT domain, COUNT(*) AS count
        FROM domain_activity
        WHERE {where_sql}
        GROUP BY domain
        ORDER BY count DESC, domain ASC
        LIMIT 10
        """,
        params,
    ).fetchall()

    activity_by_date = conn.execute(
        f"""
        SELECT substr(seen_at, 1, 10) AS activity_date, COUNT(*) AS count
        FROM domain_activity
        WHERE {where_sql}
        GROUP BY activity_date
        ORDER BY activity_date DESC
        LIMIT 30
        """,
        params,
    ).fetchall()

    first_activity = conn.execute(
        f"""
        SELECT * FROM domain_activity
        WHERE {where_sql}
        ORDER BY datetime(seen_at) ASC, id ASC
        LIMIT 1
        """,
        params,
    ).fetchone()

    last_activity = conn.execute(
        f"""
        SELECT * FROM domain_activity
        WHERE {where_sql}
        ORDER BY datetime(seen_at) DESC, id DESC
        LIMIT 1
        """,
        params,
    ).fetchone()

    network_profiles = conn.execute(
        f"""
        SELECT DISTINCT network_name
        FROM domain_activity
        WHERE {where_before_filters} AND network_name != ''
        ORDER BY network_name ASC
        """,
        params_before_filters,
    ).fetchall()

    total_dns_logs = conn.execute("SELECT COUNT(*) AS c FROM domain_activity").fetchone()["c"]
    matched_by_ip = count_domain_matches(conn, match_context, "ip")
    matched_by_mac = count_domain_matches(conn, match_context, "mac")
    matched_by_hostname = count_domain_matches(conn, match_context, "hostname")
    matched_by_alias = count_domain_matches(conn, match_context, "alias")
    matched_before_filters = conn.execute(
        f"SELECT COUNT(*) AS c FROM domain_activity WHERE {where_before_filters}",
        params_before_filters,
    ).fetchone()["c"]
    matched_after_filters = len(activities)
    unlinked_dns_client_ips = get_unlinked_dns_client_ips(conn, where_before_filters, params_before_filters)
    conn.close()

    device = match_context["primary_device"]
    latest_ip = device["ip"] if device else (last_activity["device_ip"] if last_activity else "")
    hostname = last_activity["hostname"] if last_activity else (device["hostname"] if device else "")
    unique_domains = len({activity["domain"] for activity in activities if activity["domain"]})
    debug_info = {
        "selected_device_id": device["id"] if device and "id" in device.keys() else "",
        "selected_device_ip": device["ip"] if device else "",
        "selected_device_mac": mac_address,
        "selected_hostname": device["hostname"] if device else "",
        "known_ips": match_context["known_ips"],
        "alias_ips": match_context["alias_ips"],
        "total_dns_records": total_dns_logs,
        "matched_by_ip": matched_by_ip,
        "matched_by_mac": matched_by_mac,
        "matched_by_hostname": matched_by_hostname,
        "matched_by_alias": matched_by_alias,
        "matched_before_filters": matched_before_filters,
        "matched_after_filters": matched_after_filters,
        "final_matched_records": len(activities),
        "unlinked_dns_client_ips": len(unlinked_dns_client_ips),
    }

    app.logger.info(
        "Loading Device Domain History | selected_device_id=%s selected_ip=%s selected_mac=%s selected_hostname=%s "
        "total_dns_records=%s matched_by_ip=%s matched_by_mac=%s matched_by_hostname=%s matched_by_alias=%s "
        "matched_before_filters=%s matched_after_filters=%s returned=%s filters=%s",
        debug_info["selected_device_id"],
        debug_info["selected_device_ip"],
        mac_address,
        debug_info["selected_hostname"],
        total_dns_logs,
        matched_by_ip,
        matched_by_mac,
        matched_by_hostname,
        matched_by_alias,
        matched_before_filters,
        matched_after_filters,
        len(activities),
        filters,
    )

    return {
        "activities": activities,
        "activity_by_date": activity_by_date,
        "device": device,
        "first_activity": first_activity,
        "hostname": hostname,
        "last_activity": last_activity,
        "latest_ip": latest_ip,
        "network_profiles": [row["network_name"] for row in network_profiles],
        "top_domains": top_domains,
        "total_requests": len(activities),
        "unique_domains": unique_domains,
        "match_context": match_context,
        "debug_info": debug_info,
        "unlinked_dns_client_ips": unlinked_dns_client_ips,
    }


@app.route("/")
@app.route("/dashboard")
def dashboard():
    dns_server_status = "Stopped"
    dns_server_last_error = None
    total_domain_requests = 0
    unique_domains = 0
    top_domain = "-"
    recent_domain_activity = []

    try:
        status_info = get_dns_server_status()
        dns_server_status = status_info.get("status", "Stopped")
        dns_server_last_error = status_info.get("last_error")

        stats = get_domain_stats()
        total_domain_requests = stats.get("total_requests", 0)
        unique_domains = stats.get("unique_domains", 0)

        td = get_top_domains(1)
        if td:
            top_domain = td[0]["domain"]

        recent_domain_activity = get_recent_domain_activity(10)
    except Exception as e:
        print("[Dashboard Error]", e)

    counts = {
        "total_devices": 0,
        "total_alerts": 0,
        "high_alerts": 0,
        "new_alerts": 0,
        "total_dns_queries_today": 0,
        "top_domain_today": "",
        "dns_trend_labels": [],
        "dns_trend_values": [],
        "alert_severity_labels": ["Info", "Low", "Medium", "High", "Critical"],
        "alert_severity_values": [0, 0, 0, 0, 0],
    }
    alerts = []
    devices = []
    try:
        counts = dashboard_counts()
        alerts = list_alerts(8)
        devices = list_devices(8)
    except Exception as e:
        print("[Dashboard Error] loading counts/alerts/devices failed:", e)

    return render_template(
        "dashboard.html",
        counts=counts,
        alerts=alerts,
        devices=devices,
        state=monitor_state,
        dns_state=dns_monitor_state,
        dns_server_status=dns_server_status,
        dns_server_last_error=dns_server_last_error,
        total_domain_requests=total_domain_requests,
        unique_domains=unique_domains,
        top_domain=top_domain,
        recent_domain_activity=recent_domain_activity,
    )


@app.route("/devices")
def devices():
    return render_template("devices.html", devices=list_devices(200))


@app.route("/alerts")
def alerts():
    status_filter = (request.args.get("status") or "all").strip().lower()
    severity_filter = (request.args.get("severity") or "all").strip().lower()
    if status_filter != "all" and status_filter not in ALERT_STATUSES:
        abort(400, description="Invalid alert status filter.")
    if severity_filter != "all" and severity_filter not in ALERT_SEVERITIES:
        abort(400, description="Invalid alert severity filter.")

    return render_template(
        "alerts.html",
        alerts=list_alerts(
            200,
            status=status_filter if status_filter != "all" else "",
            severity=severity_filter if severity_filter != "all" else "",
        ),
        filters={"status": status_filter, "severity": severity_filter},
    )


@app.route("/alerts/<int:alert_id>/status", methods=["POST"])
def update_alert_status_route(alert_id):
    try:
        updated = update_alert_status_db(alert_id, request.form.get("status", ""))
    except ValueError as exc:
        abort(400, description=str(exc))
    if not updated:
        abort(404)

    status_filter = (request.form.get("filter_status") or "all").strip().lower()
    severity_filter = (request.form.get("filter_severity") or "all").strip().lower()
    if status_filter != "all" and status_filter not in ALERT_STATUSES:
        status_filter = "all"
    if severity_filter != "all" and severity_filter not in ALERT_SEVERITIES:
        severity_filter = "all"
    return redirect(url_for("alerts", status=status_filter, severity=severity_filter))


@app.route("/domain-activity")
def domain_activity():
    dns_status = "Stopped"
    last_error = None
    total_requests = 0
    unique_domains = 0
    unique_devices = 0
    top_domains = []
    devices_with_activity = []
    recent_activity = []

    try:
        status_info = get_dns_server_status()
        dns_status = status_info.get("status", "Stopped")
        last_error = status_info.get("last_error")

        stats = get_domain_stats()
        total_requests = stats.get("total_requests", 0)
        unique_domains = stats.get("unique_domains", 0)
        unique_devices = stats.get("unique_devices", 0)

        top_domains = get_top_domains(10)
        devices_with_activity = get_domain_activity_grouped_by_device()
        recent_activity = get_recent_domain_activity(200)
    except Exception as e:
        print("[Domain Activity Error]", e)

    counts = {}
    try:
        counts = dashboard_counts()
    except Exception as e:
        print("[Domain Activity Error] dashboard_counts failed:", e)

    return render_template(
        "domain_activity.html",
        counts=counts,
        unique_domains=unique_domains,
        top_domains=top_domains,
        activities=recent_activity,
        device_summary=devices_with_activity,
        dns_state=dns_monitor_state,
        dns_status=dns_status,
        total_requests=total_requests,
        unique_devices=unique_devices,
        devices_with_activity=devices_with_activity,
        recent_activity=recent_activity,
        last_error=last_error,
        dns_server_status=dns_status,
        dns_server_last_error=last_error,
    )


@app.route("/device/<mac_address>/domain-history")
def device_domain_history(mac_address):
    filters = device_domain_filters(request.args)
    history = get_device_domain_history_data(mac_address, filters)
    export_query = urlencode({key: value for key, value in filters.items() if value})

    return render_template(
        "device_domain_history.html",
        mac_address=mac_address,
        export_url=url_for("export_device_domain_history", mac_address=mac_address)
        + (f"?{export_query}" if export_query else ""),
        filters=filters,
        **history,
    )


@app.route("/device-ip/<path:device_ip>/domain-history")
def device_domain_history_by_ip(device_ip):
    conn = get_connection()
    device = conn.execute(
        """
        SELECT *
        FROM devices
        WHERE ip = ?
        ORDER BY datetime(last_seen) DESC
        LIMIT 1
        """,
        (device_ip,),
    ).fetchone()
    conn.close()

    if device:
        return redirect(url_for("device_domain_history", mac_address=device["mac"]))
    return redirect(url_for("devices"))


@app.route("/device/<mac_address>/domain-history/export.csv")
def export_device_domain_history(mac_address):
    filters = device_domain_filters(request.args)
    history = get_device_domain_history_data(mac_address, filters)

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["Timestamp", "Domain", "Device IP", "MAC Address", "Hostname", "Query Type", "Network Name", "Source"])
    for activity in history["activities"]:
        writer.writerow(
            [
                activity["seen_at"],
                activity["domain"],
                activity["device_ip"],
                activity["device_mac"],
                activity["hostname"],
                activity["query_type"],
                activity["network_name"],
                activity["source"],
            ]
        )

    safe_mac = re.sub(r"[^a-zA-Z0-9_-]", "-", mac_address).strip("-") or "device"
    response = Response(output.getvalue(), mimetype="text/csv")
    response.headers["Content-Disposition"] = f"attachment; filename={safe_mac}-domain-history.csv"
    return response


@app.route("/device/<mac_address>/domains")
def device_domains(mac_address):
    return redirect(url_for("device_domain_history", mac_address=mac_address))


@app.route("/device/<int:device_id>/link-dns-ip", methods=["POST"])
def link_dns_ip_to_device(device_id):
    dns_ip = (request.form.get("dns_ip") or "").strip()
    conn = get_connection()
    device = conn.execute("SELECT * FROM devices WHERE id = ?", (device_id,)).fetchone()
    conn.close()

    if device and dns_ip and is_ip_address(dns_ip):
        add_device_ip_alias(device_id, dns_ip, source="manual")
        return redirect(url_for("device_domain_history", mac_address=device["mac"]))

    return redirect(request.referrer or url_for("devices"))


@app.route("/domain-activity/add-demo", methods=["POST"])
def add_demo_domain_activity():
    demo_network = get_real_network_name() or "Demo Authorized LAN"
    demo_devices = [
        ("192.168.1.5", "10:20:30:40:50:60", "Student-PC"),
        ("192.168.1.8", "22:33:44:55:66:77", "Mobile"),
    ]
    demo_domains = ["google.com", "youtube.com", "wikipedia.org", "chatgpt.com", "github.com", "microsoft.com"]

    for ip, mac, hostname in demo_devices:
        upsert_device(ip, mac, hostname)

    existing_devices = []
    try:
        existing_devices = list_devices(100)
    except Exception:
        pass

    devices_to_populate = []
    for ip, mac, hostname in demo_devices:
        devices_to_populate.append((ip, mac, hostname))
    for d in existing_devices:
        if d["mac"] not in [dev[1] for dev in devices_to_populate]:
            devices_to_populate.append((d["ip"], d["mac"], d["hostname"]))

    for index, domain in enumerate(demo_domains):
        for ip, mac, hostname in devices_to_populate:
            seen_time = (datetime.now() - timedelta(minutes=index * 12)).strftime("%Y-%m-%d %H:%M:%S")
            add_domain_activity(
                device_ip=ip,
                device_mac=mac,
                hostname=hostname,
                domain=domain,
                query_type="A" if index % 2 == 0 else "AAAA",
                source="DNS Log",
                network_name=demo_network,
                seen_at=seen_time
            )

    return redirect(url_for("domain_activity"))


@app.route("/domain-activity/clear", methods=["POST"])
def clear_domain_activity_route():
    clear_domain_activity()
    return redirect(url_for("domain_activity"))


@app.route("/dns-log-import", methods=["GET", "POST"])
def dns_log_import():
    summary = None
    error = ""

    if request.method == "POST":
        uploaded_file = request.files.get("dns_log")
        network_name = request.form.get("network_name", "")

        if not uploaded_file or not uploaded_file.filename:
            error = "Choose a CSV file to import."
        elif not uploaded_file.filename.lower().endswith(".csv"):
            error = "Only .csv files are accepted."
        else:
            summary = parse_dns_log_csv(uploaded_file, network_name=network_name)
            error = summary.get("error", "")

    return render_template("dns_log_import.html", summary=summary, error=error)


@app.route("/clear-devices", methods=["POST"])
def clear_devices_route():
    clear_devices()
    return redirect(url_for("devices"))


@app.route("/clear-alerts", methods=["POST"])
def clear_alerts_route():
    clear_alerts()
    return redirect(url_for("alerts"))


@app.route("/clear-all", methods=["POST"])
def clear_all_route():
    clear_all_monitoring_data()
    return redirect(url_for("dashboard"))


@app.route("/awareness")
def awareness():
    return render_template("awareness.html")


@app.route("/settings", methods=["GET", "POST"])
def settings():
    message = ""
    if request.method == "POST":
        set_setting("gateway_ip", request.form.get("gateway_ip", ""))
        set_setting("gateway_mac", request.form.get("gateway_mac", ""))
        set_setting("monitor_interface", request.form.get("monitor_interface", ""))
        message = "Settings saved successfully."

    return render_template(
        "settings.html",
        gateway_ip=get_setting("gateway_ip") or get_gateway_guess(),
        gateway_mac=get_setting("gateway_mac"),
        monitor_interface=get_setting("monitor_interface"),
        interfaces=get_interfaces(),
        message=message,
    )

@app.route("/scan-port/<target_ip>", methods=["POST"])
def scan_port(target_ip):
    if not is_known_ipv4_device(target_ip):
        return redirect(
            url_for("scan_page", error="Only IPv4 devices discovered by this monitor can be scanned.")
        )

    from detector import port_scan_target
    try:
        open_ports = port_scan_target(target_ip)
    except (OSError, RuntimeError) as exc:
        return redirect(url_for("scan_page", error=f"Scan failed: {exc}"))
    if open_ports:
        add_alert("Port Scan Completed", "low", f"Open ports on {target_ip}: {open_ports}")
    else:
        add_alert("Port Scan", "low", f"No common open ports found on {target_ip}")
    return redirect(url_for("devices"))


@app.route("/scan-cache", methods=["POST"])
def scan_cache():
    found = scan_arp_cache()
    add_alert("ARP cache scan", "low", f"Manual ARP cache scan completed. Devices discovered: {len(found)}")
    return redirect(url_for("devices"))

@app.route("/scan", methods=["GET", "POST"])
def scan_page():
    devices = [
        device
        for device in list_devices(100)
        if is_private_ipv4(device["ip"])
    ]
    scan_results = {}
    scan_error = request.args.get("error", "")
    if request.method == "POST":
        target_ip = (request.form.get("target_ip") or "").strip()
        if not is_known_ipv4_device(target_ip):
            scan_error = "Select an IPv4 device discovered by this monitor before scanning."
        else:
            from detector import port_scan_target
            try:
                open_ports = port_scan_target(target_ip)
                scan_results[target_ip] = open_ports
                add_alert("Port Scan", "info", f"Scanned {target_ip} → Open ports: {open_ports}")
            except (OSError, RuntimeError) as exc:
                scan_error = f"Scan failed: {exc}"
    return render_template(
        "scan.html",
        devices=devices,
        scan_results=scan_results,
        scan_error=scan_error,
    )


@app.route("/start-monitor", methods=["POST"])
def start_monitor():
    interface = get_setting("monitor_interface")
    Thread(target=start_sniffer, args=(interface,), daemon=True).start()
    return redirect(url_for("dashboard"))


@app.route("/stop-monitor", methods=["POST"])
def stop_monitor_route():
    stop_sniffer()
    return redirect(url_for("dashboard"))


@app.route("/start-dns-monitor", methods=["POST"])
def start_dns_monitor_route():
    interface = get_setting("monitor_interface")
    if not dns_monitor_state["running"]:
        Thread(target=start_dns_monitor, args=(interface,), daemon=True).start()
    return redirect(request.referrer or url_for("domain_activity"))


@app.route("/stop-dns-monitor", methods=["POST"])
def stop_dns_monitor_route():
    stop_dns_monitor()
    return redirect(request.referrer or url_for("domain_activity"))


@app.route("/start-dns-server", methods=["POST"])
def start_dns_server_route():
    try:
        start_dns_server()
    except Exception as e:
        print("[App Error]", e)
    return redirect(request.referrer or url_for("domain_activity"))


@app.route("/stop-dns-server", methods=["POST"])
def stop_dns_server_route():
    try:
        stop_dns_server()
    except Exception as e:
        print("[App Error]", e)
    return redirect(request.referrer or url_for("domain_activity"))


@app.route("/demo-data", methods=["POST"])
def demo_data():
    reset_demo_data()

    demo_devices = [
        ("192.168.1.1", "aa:bb:cc:11:22:33", "Router"),
        ("192.168.1.5", "10:20:30:40:50:60", "Student-PC"),
        ("192.168.1.8", "22:33:44:55:66:77", "Mobile"),
        ("192.168.1.1", "66:66:66:66:66:66", "Suspicious-Device"),
        ("192.168.1.21", "66:66:66:66:66:66", "Suspicious-Device"),
        ("192.168.1.22", "66:66:66:66:66:66", "Suspicious-Device"),
        ("192.168.1.23", "66:66:66:66:66:66", "Suspicious-Device"),
    ]

    for ip, mac, hostname in demo_devices:
        upsert_device(ip, mac, hostname)

    # Insert demo domain activity records for these devices
    demo_network = get_real_network_name() or "Demo Authorized LAN"
    demo_domains = ["google.com", "youtube.com", "wikipedia.org", "chatgpt.com", "github.com", "microsoft.com"]
    for index, domain in enumerate(demo_domains):
        for ip, mac, hostname in demo_devices:
            seen_time = (datetime.now() - timedelta(minutes=index * 12)).strftime("%Y-%m-%d %H:%M:%S")
            add_domain_activity(
                device_ip=ip,
                device_mac=mac,
                hostname=hostname,
                domain=domain,
                query_type="A" if index % 2 == 0 else "AAAA",
                source="DNS Log",
                network_name=demo_network,
                seen_at=seen_time
            )

    add_alert(
        "Gateway MAC changed",
        "critical",
        "Gateway IP 192.168.1.1 was seen with a different MAC. This is a demo alert for possible ARP spoofing/man-in-the-middle sniffing.",
        "192.168.1.1",
        "66:66:66:66:66:66",
    )
    add_alert(
        "High ARP traffic",
        "medium",
        "A device generated many ARP packets in a short time. This is a demo alert for suspicious ARP activity.",
        "192.168.1.21",
        "66:66:66:66:66:66",
    )
    add_alert(
        "Duplicate IP mapping",
        "high",
        "One IP address appeared with multiple MAC addresses. This can indicate spoofing or IP conflict.",
        "192.168.1.1",
        "66:66:66:66:66:66",
    )
    return redirect(url_for("dashboard"))


@app.route("/api/status")
def api_status():
    return jsonify({
        "counts": dashboard_counts(),
        "state": monitor_state,
        "dns_state": dns_monitor_state,
        "dns_server_state": get_dns_server_status()
    })


if __name__ == "__main__":
    app.run(debug=True, host="127.0.0.1", port=8000)
