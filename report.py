import argparse
import json
import os
import sys
from collections import defaultdict
from datetime import datetime

from alert_manager import SEVERITY_LEVELS, load_alert_config, parse_time
from alert_repository import AlertRepository
from alert_service import BASE_DIR, resolve_path


def _bucket(alerts, key_fn):
    # Gom alert theo khoa -> {"alerts": so nhom, "events": tong count}
    groups = defaultdict(lambda: {"alerts": 0, "events": 0})
    for a in alerts:
        g = groups[key_fn(a)]
        g["alerts"] += 1
        g["events"] += a["count"]
    return groups


def _top(groups, n, name):
    # Xep theo events giam dan, hoa thi theo khoa tang dan de on dinh
    items = sorted(groups.items(), key=lambda kv: (-kv[1]["events"], str(kv[0])))
    return [dict({name: k}, **v) for k, v in items[:n]]


def _sid_label(alerts):
    return {a["sid"]: a.get("msg") for a in alerts}


def _fmt_time(value):
    dt = parse_time(value)
    return dt.strftime("%Y-%m-%d %H:%M:%S") if dt else None


class ReportGenerator:
    # Report Module: chi doc Alert Repository, khong doc lai packet

    def __init__(self, repository, top_n=5):
        self.repository = repository
        self.top_n = top_n

    def build(self, start=None, end=None):
        alerts = self.repository.query(start=start, end=end)
        severity = {level: 0 for level in reversed(SEVERITY_LEVELS)}
        for a in alerts:
            severity[a["severity"]] = severity.get(a["severity"], 0) + 1

        labels = _sid_label(alerts)
        top_sid = _top(_bucket(alerts, lambda a: a["sid"]), self.top_n, "sid")
        for row in top_sid:
            row["msg"] = labels.get(row["sid"])

        hourly = _bucket(alerts, lambda a: parse_time(a["first_seen"]).strftime("%Y-%m-%d %H:00"))
        return {
            "title": "IDS SECURITY REPORT",
            "generated_at": datetime.now().isoformat(timespec="seconds"),
            "period": {"from": _fmt_time(start), "to": _fmt_time(end)},
            "summary": {
                "total_alerts": len(alerts),
                "total_events": sum(a["count"] for a in alerts),
                "severity": severity,
            },
            "top_sid": top_sid,
            "by_classtype": _top(_bucket(alerts, lambda a: a.get("classtype") or "unknown"),
                                 self.top_n, "classtype"),
            "top_src_ip": _top(_bucket(alerts, lambda a: a["src_ip"]), self.top_n, "ip"),
            "top_dst_ip": _top(_bucket(alerts, lambda a: a["dst_ip"]), self.top_n, "ip"),
            "by_protocol": dict(sorted(_bucket(alerts, lambda a: a["protocol"] or "UNKNOWN").items())),
            "by_application_protocol": dict(sorted(
                _bucket(alerts, lambda a: a["application_protocol"] or "NONE").items())),
            "alerts_per_hour": dict(sorted(hourly.items())),
        }


def _rows(title, rows, key):
    lines = [f"\n-- {title} --"]
    if not rows:
        return lines + ["  (khong co du lieu)"]
    for r in rows:
        extra = f"  {r['msg']}" if r.get("msg") else ""
        lines.append(f"  {str(r[key]):<22} alerts={r['alerts']:<5} events={r['events']}{extra}")
    return lines


def _table(title, groups):
    rows = [dict({"name": k}, **v) for k, v in groups.items()]
    return _rows(title, rows, "name")


def render_text(report):
    s = report["summary"]
    period = report["period"]
    sev = " | ".join(f"{k.title()}: {v}" for k, v in s["severity"].items())
    top_sid = report["top_sid"][0] if report["top_sid"] else None
    top_src = report["top_src_ip"][0] if report["top_src_ip"] else None

    lines = [
        report["title"],
        f"Period: {period['from'] or 'dau'} -> {period['to'] or 'cuoi'}",
        f"Total alerts: {s['total_alerts']} | Total events: {s['total_events']} | {sev}",
        f"Top SID: {top_sid['sid']} ({top_sid['events']})" if top_sid else "Top SID: -",
        f"Top source: {top_src['ip']} ({top_src['events']})" if top_src else "Top source: -",
    ]
    lines += _rows("Top SID", report["top_sid"], "sid")
    lines += _rows("Classtype", report["by_classtype"], "classtype")
    lines += _rows("Top source IP", report["top_src_ip"], "ip")
    lines += _rows("Top destination IP", report["top_dst_ip"], "ip")
    lines += _table("Transport protocol", report["by_protocol"])
    lines += _table("Application protocol", report["by_application_protocol"])
    lines += _table("Alerts per hour", report["alerts_per_hour"])
    return "\n".join(lines) + "\n"


def write_report(report, out_dir, name="report"):
    os.makedirs(out_dir, exist_ok=True)
    txt_path = os.path.join(out_dir, f"{name}.txt")
    json_path = os.path.join(out_dir, f"{name}.json")
    with open(txt_path, "w", encoding="utf-8") as f:
        f.write(render_text(report))
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)
    return txt_path, json_path


def _time_arg(value):
    if parse_time(value) is None:
        raise argparse.ArgumentTypeError(f"thoi gian khong hop le: {value} (dung YYYY-MM-DD HH:MM)")
    return value


def _positive_int(value):
    try:
        n = int(value)
    except ValueError:
        n = 0
    if n <= 0:
        raise argparse.ArgumentTypeError(f"top-n phai la so nguyen > 0: {value}")
    return n


def main(argv=None):
    p = argparse.ArgumentParser(description="Sinh bao cao IDS tu Alert Repository")
    p.add_argument("--from", dest="start", type=_time_arg, help="vd: '2026-11-15 00:00'")
    p.add_argument("--to", dest="end", type=_time_arg, help="vd: '2026-11-16 23:59'")
    p.add_argument("--config", default=os.path.join(BASE_DIR, "config", "alert.json"))
    p.add_argument("--top-n", type=_positive_int)
    p.add_argument("--out", help="thu muc xuat bao cao")
    args = p.parse_args(argv)

    config = load_alert_config(args.config)
    db_path = resolve_path(config["storage"]["path"])
    if not os.path.isfile(db_path):
        print(f"[!] Chua co du lieu alert: {db_path}", file=sys.stderr)
    repo = AlertRepository(db_path)
    try:
        top_n = args.top_n or config.get("report", {}).get("top_n", 5)
        report = ReportGenerator(repo, top_n).build(args.start, args.end)
    finally:
        repo.close()

    out_dir = args.out or resolve_path(config.get("report", {}).get("output_dir", "logs/reports"))
    print(render_text(report))
    txt_path, json_path = write_report(report, out_dir)
    print(f"Da ghi: {txt_path}\n        {json_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
