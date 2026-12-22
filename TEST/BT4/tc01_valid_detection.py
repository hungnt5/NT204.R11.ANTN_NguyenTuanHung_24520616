import re
from common import service, detection, check, finish

print("TC01 - Detection Event hop le -> Alert Object du truong, alert_id duy nhat")

svc = service()
r = svc.handle(detection(protocol="tcp", application_protocol="http"))
a = r["alert"]
print(f"\n  action={r['action']}")
for k in ("alert_id", "sid", "rev", "msg", "severity", "protocol", "application_protocol",
          "src_ip", "src_port", "dst_ip", "dst_port", "flow_id", "first_seen", "last_seen",
          "count", "status"):
    print(f"    {k:<21}= {a[k]}")

check(r["action"] == "created", "event hop le tao alert moi")
check(re.fullmatch(r"A\d{6}", a["alert_id"]) is not None, "alert_id dang A000001")
check(a["sid"] == 100001 and a["rev"] == 1, "giu sid/rev")
check(a["msg"] == "Directory traversal detected", "giu msg")
check(a["src_ip"] == "10.0.0.5" and a["dst_ip"] == "192.168.1.20", "dung src/dst IP")
check(a["src_port"] == 52133 and a["dst_port"] == 80, "dung src/dst port")
check(a["protocol"] == "TCP", "protocol chuan hoa thanh chu hoa")
check(a["application_protocol"] == "HTTP", "application_protocol chuan hoa")
check(a["flow_id"] == "F123", "giu flow_id")
check(a["first_seen"] == "2026-11-15T10:00:00.000", "timestamp chuan hoa ISO")
check(a["first_seen"] == a["last_seen"] and a["count"] == 1, "alert moi: count=1, first=last")
check(a["status"] == "valid" and a["reasons"] == [], "status valid, khong co ly do")
check(a["match_info"] == [{"content": "../", "offset": 5}], "giu thong tin match")

# Event dang epoch (cach detection_event cu co the truyen) cung duoc chuan hoa
r_epoch = svc.handle(detection(sid=100002, timestamp=1763175600.0))
check(r_epoch["action"] == "created" and "T" in r_epoch["alert"]["first_seen"],
      "timestamp epoch duoc doi sang ISO")

ids = [a["alert_id"], r_epoch["alert"]["alert_id"]]
for i in range(3, 8):
    ids.append(svc.handle(detection(sid=100000 + i))["alert"]["alert_id"])
print(f"\n  alert_id da cap: {ids}")
check(len(set(ids)) == len(ids), "7 alert -> 7 alert_id khac nhau")
check(ids == sorted(ids), "alert_id tang dan")

finish("TC01")
