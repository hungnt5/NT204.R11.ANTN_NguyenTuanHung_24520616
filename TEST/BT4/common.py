import copy
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
SAMPLE = os.path.join(HERE, "data", "sample_detections.jsonl")
sys.path.insert(0, ROOT)

from alert_manager import load_alert_config  # noqa: E402
from alert_repository import AlertRepository  # noqa: E402
from alert_service import AlertService  # noqa: E402

_failed = []
BASE_CONFIG = load_alert_config(os.path.join(ROOT, "config", "alert.json"))


def config(**overrides):
    # Config mac dinh cua du an, ghi de tung nhom: filter=..., aggregation=...
    cfg = copy.deepcopy(BASE_CONFIG)
    for key, value in overrides.items():
        if isinstance(value, dict) and isinstance(cfg.get(key), dict):
            cfg[key] = dict(cfg[key], **value)
        else:
            cfg[key] = value
    return cfg


def service(cfg=None, db=":memory:"):
    # Khong in ra console de log test gon
    return AlertService(cfg or config(), AlertRepository(db), output=None)


def detection(**kw):
    # Detection Event mau dung format cua Core Engine (bai 3)
    de = {
        "timestamp": "2026-11-15T10:00:00", "sid": 100001, "rev": 1,
        "msg": "Directory traversal detected", "classtype": "web-application-attack",
        "priority": 1, "protocol": "tcp", "application_protocol": "HTTP",
        "src_ip": "10.0.0.5", "src_port": 52133, "dst_ip": "192.168.1.20", "dst_port": 80,
        "flow_id": "F123", "flow_state": "ESTABLISHED",
        "match_info": [{"content": "../", "offset": 5}],
    }
    de.update(kw)
    return de


def load_sample():
    with open(SAMPLE, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def sample_service():
    svc = service()
    for de in load_sample():
        svc.handle(de)
    return svc


def check(condition, label):
    status = "PASS" if condition else "FAIL"
    print(f"  [{status}] {label}")
    if not condition:
        _failed.append(label)


def finish(test_name):
    print()
    if _failed:
        print(f"=== {test_name} FAILED ({len(_failed)} loi) ===")
        sys.exit(1)
    print(f"=== {test_name} PASSED ===")
