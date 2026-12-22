from common import config, service, detection, check, finish
from alert_manager import map_severity, validate_config

print("TC02 - Anh xa priority -> severity theo cau hinh")

cfg = config()
print(f"\n  severity_map (config/alert.json): {cfg['severity_map']}, default={cfg['default_severity']}")
expected = {1: "CRITICAL", 2: "HIGH", 3: "MEDIUM", 4: "LOW"}
svc = service(cfg)
for prio, level in expected.items():
    a = svc.handle(detection(sid=2000 + prio, priority=prio))["alert"]
    print(f"    priority={prio} -> {a['severity']}")
    check(a["severity"] == level, f"priority {prio} -> {level}")

check(map_severity(None, cfg) == "LOW", "khong co priority -> default_severity")
check(map_severity(9, cfg) == "LOW", "priority ngoai bang -> default_severity")
check(map_severity("2", cfg) == "HIGH", "priority dang chuoi '2' van map dung")
check(map_severity("abc", cfg) == "LOW", "priority rac -> default, khong crash")

# Doi mapping trong config -> ket qua doi theo, khong sua code
custom = config(severity_map={"1": "HIGH", "2": "MEDIUM", "3": "LOW"}, default_severity="MEDIUM")
print(f"\n  config tuy bien: {custom['severity_map']}, default={custom['default_severity']}")
check(map_severity(1, custom) == "HIGH", "config tuy bien: priority 1 -> HIGH")
check(map_severity(3, custom) == "LOW", "config tuy bien: priority 3 -> LOW")
check(map_severity(None, custom) == "MEDIUM", "config tuy bien: default -> MEDIUM")

try:
    validate_config(config(severity_map={"1": "SUPER"}))
    bad = False
except ValueError as e:
    print(f"  config sai -> ValueError: {e}")
    bad = True
check(bad, "severity khong hop le trong config bi bao loi")

try:
    validate_config(config(report={"top_n": 0}))
    bad_top = False
except ValueError as e:
    print(f"  top_n sai -> ValueError: {e}")
    bad_top = True
check(bad_top, "report.top_n <= 0 bi bao loi")

finish("TC02")
