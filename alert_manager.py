import ipaddress
import json
from datetime import datetime

SEVERITY_LEVELS = ("LOW", "MEDIUM", "HIGH", "CRITICAL")
REQUIRED_FIELDS = ("sid", "timestamp", "src_ip", "dst_ip")
OPTIONAL_FIELDS = ("msg", "priority", "protocol", "flow_id")


def load_alert_config(path):
    with open(path, encoding="utf-8") as f:
        config = json.load(f)
    validate_config(config)
    return config


def validate_config(config):
    # Bao loi som neu config sai, tranh chay voi mapping hong
    levels = list(config.get("severity_map", {}).values())
    levels += [config.get("default_severity", "LOW"),
               config.get("filter", {}).get("min_severity", "LOW")]
    for level in levels:
        if level not in SEVERITY_LEVELS:
            raise ValueError(f"severity khong hop le trong config: {level}")
    if config.get("aggregation", {}).get("window_seconds", 0) < 0:
        raise ValueError("aggregation.window_seconds phai >= 0")
    top_n = config.get("report", {}).get("top_n", 5)
    if not isinstance(top_n, int) or top_n <= 0:
        raise ValueError("report.top_n phai la so nguyen > 0")
    if config.get("storage", {}).get("type", "sqlite") != "sqlite":
        raise ValueError("storage.type chi ho tro 'sqlite'")


def parse_time(value):
    # Nhan ISO string, epoch hoac datetime; tra ve datetime hoac None
    if isinstance(value, datetime):
        return value
    if isinstance(value, bool):
        return None
    try:
        if isinstance(value, (int, float)):
            return datetime.fromtimestamp(value)
        if isinstance(value, str) and value.strip():
            return datetime.fromisoformat(value.strip())
    except (ValueError, OSError, OverflowError):
        return None
    return None


def to_epoch(value):
    dt = parse_time(value)
    return dt.timestamp() if dt else None


def severity_rank(level):
    return SEVERITY_LEVELS.index(level)


def map_severity(priority, config):
    # Muc 2.1: anh xa priority -> severity chi nam o config["severity_map"]
    default = config.get("default_severity", "LOW")
    try:
        key = str(int(priority))
    except (TypeError, ValueError):
        return default
    return config.get("severity_map", {}).get(key, default)


def normalize_ip(value):
    try:
        return str(ipaddress.ip_address(str(value).strip()))
    except ValueError:
        return None


def _normalize_port(value):
    try:
        port = int(value)
    except (TypeError, ValueError):
        return None
    return port if 0 <= port <= 65535 else None


def validate_detection(de):
    # Tra ve (status, reasons): valid / partial / rejected
    if not isinstance(de, dict):
        return "rejected", ["detection event khong phai dict"]

    reasons = [f"thieu truong bat buoc '{f}'" for f in REQUIRED_FIELDS
               if de.get(f) in (None, "")]
    if de.get("sid") not in (None, ""):
        try:
            int(de["sid"])
        except (TypeError, ValueError):
            reasons.append(f"sid khong phai so: {de['sid']!r}")
    if de.get("timestamp") not in (None, "") and parse_time(de["timestamp"]) is None:
        reasons.append(f"timestamp khong hop le: {de['timestamp']!r}")
    for field in ("src_ip", "dst_ip"):
        if de.get(field) not in (None, "") and normalize_ip(de[field]) is None:
            reasons.append(f"{field} khong hop le: {de[field]!r}")
    if reasons:
        return "rejected", reasons

    missing = [f"thieu truong '{f}'" for f in OPTIONAL_FIELDS if de.get(f) in (None, "")]
    return ("partial", missing) if missing else ("valid", [])


def format_alert_id(seq):
    return f"A{seq:06d}"


def _upper_or_none(value):
    text = str(value).strip().upper() if value is not None else ""
    return text or None


def build_alert(de, alert_id, config, status="valid", reasons=()):
    # Chi goi sau khi validate_detection khong tra ve "rejected"
    seen = parse_time(de["timestamp"]).isoformat(timespec="milliseconds")
    msg = str(de.get("msg") or "").strip()
    return {
        "alert_id": alert_id,
        "sid": int(de["sid"]),
        "rev": de.get("rev"),
        "msg": msg or None,
        "classtype": de.get("classtype"),
        "priority": de.get("priority"),
        "severity": map_severity(de.get("priority"), config),
        "protocol": _upper_or_none(de.get("protocol")),
        "application_protocol": _upper_or_none(de.get("application_protocol")),
        "src_ip": normalize_ip(de["src_ip"]),
        "src_port": _normalize_port(de.get("src_port")),
        "dst_ip": normalize_ip(de["dst_ip"]),
        "dst_port": _normalize_port(de.get("dst_port")),
        "flow_id": de.get("flow_id"),
        "first_seen": seen,
        "last_seen": seen,
        "count": 1,
        "status": status,
        "reasons": list(reasons),
        "match_info": list(de.get("match_info") or []),
    }


def format_alert(alert):
    src = f"{alert['src_ip']}:{alert['src_port']}" if alert["src_port"] is not None else alert["src_ip"]
    dst = f"{alert['dst_ip']}:{alert['dst_port']}" if alert["dst_port"] is not None else alert["dst_ip"]
    proto = alert["protocol"] or "-"
    if alert["application_protocol"]:
        proto += f"/{alert['application_protocol']}"
    return (f"[{alert['alert_id']}] {alert['severity']:<8} sid={alert['sid']} "
            f"{alert['msg'] or '-'} | {proto} {src} -> {dst} | count={alert['count']}")
