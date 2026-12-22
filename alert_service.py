import os

from alert_manager import (load_alert_config, validate_detection, build_alert,
                           format_alert_id, format_alert)
from alert_filter import AlertFilter
from alert_aggregator import AlertAggregator
from alert_repository import AlertRepository

BASE_DIR = os.path.dirname(os.path.abspath(__file__))


class AlertService:
    # Alert Module: Detection Event -> validate -> Alert Object -> filter
    # -> aggregate -> repository -> output. Doc lap voi Core Engine.

    def __init__(self, config, repository, output=None):
        agg = config.get("aggregation", {})
        self.config = config
        self.repository = repository
        self.filter = AlertFilter(config)
        self.aggregator = AlertAggregator(agg.get("window_seconds", 60), agg.get("enabled", True))
        self.output = output
        self.next_seq = repository.next_seq()
        self.stats = {"received": 0, "created": 0, "aggregated": 0, "partial": 0,
                      "filtered": 0, "suppressed": 0, "rejected": 0}
        self.rejected = []

    def handle(self, detection):
        # Tra ve {"action", "reasons", "alert"}; khong bao gio raise vi event loi
        self.stats["received"] += 1
        status, reasons = validate_detection(detection)
        if status == "rejected":
            self.stats["rejected"] += 1
            self.rejected.append({"event": detection, "reasons": reasons})
            return {"action": "rejected", "reasons": reasons, "alert": None}

        alert = build_alert(detection, format_alert_id(self.next_seq), self.config,
                            status, reasons)
        kind, reason = self.filter.check(alert)
        if kind:
            self.stats[kind] += 1
            return {"action": kind, "reasons": [reason], "alert": None}

        stored, is_new = self.aggregator.add(alert)
        if is_new:
            self.next_seq += 1
            self.stats["created"] += 1
        else:
            self.stats["aggregated"] += 1
        if status == "partial":
            self.stats["partial"] += 1

        self.repository.save(stored)
        if is_new and self.output:
            self.output(format_alert(stored))
        return {"action": "created" if is_new else "aggregated",
                "reasons": reasons, "alert": stored}

    def close(self):
        self.repository.close()


def resolve_path(path, base_dir=BASE_DIR):
    return path if os.path.isabs(path) else os.path.join(base_dir, path)


def make_output(config, base_dir=BASE_DIR):
    # Xuat alert dang ngan gon ra console va/hoac file theo config
    out = config.get("output", {})
    console = out.get("console", True)
    file_path = resolve_path(out["file"], base_dir) if out.get("file") else None
    if file_path:
        os.makedirs(os.path.dirname(file_path), exist_ok=True)

    def emit(line):
        if console:
            print(line)
        if file_path:
            with open(file_path, "a", encoding="utf-8") as f:
                f.write(line + "\n")

    return emit if (console or file_path) else None


def build_alert_service(config_path=None, base_dir=BASE_DIR):
    config = load_alert_config(config_path or os.path.join(base_dir, "config", "alert.json"))
    repository = AlertRepository(resolve_path(config["storage"]["path"], base_dir))
    return AlertService(config, repository, make_output(config, base_dir))
