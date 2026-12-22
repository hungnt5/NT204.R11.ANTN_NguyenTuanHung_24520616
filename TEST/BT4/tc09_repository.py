import os
import tempfile
from common import config, service, detection, check, finish
from alert_repository import AlertRepository

print("TC09 - Repository: luu va doc lai alert khong mat truong bat buoc")

tmp = tempfile.mkdtemp(prefix="bt4_tc09_")
db = os.path.join(tmp, "alerts.db")

svc = service(config(), db=db)
r1 = svc.handle(detection(sid=9001))
svc.handle(detection(sid=9001, timestamp="2026-11-15T10:00:20"))
r2 = svc.handle(detection(sid=9002, protocol="udp", application_protocol="DNS",
                          dst_port=53, match_info=[{"content": "evil", "offset": 13}]))
saved = [svc.repository.get(r1["alert"]["alert_id"]), svc.repository.get(r2["alert"]["alert_id"])]
svc.close()
print(f"\n  db: {db} ({os.path.getsize(db)} bytes)")

# Mo lai file nhu mot lan chay moi
repo = AlertRepository(db)
loaded = repo.query()
print(f"  doc lai {len(loaded)} alert:")
for a in loaded:
    print(f"    {a}")

required = ("alert_id", "sid", "rev", "msg", "severity", "priority", "classtype", "protocol",
            "application_protocol", "src_ip", "src_port", "dst_ip", "dst_port", "flow_id",
            "first_seen", "last_seen", "count", "status", "match_info")
check(len(loaded) == 2, "doc lai dung 2 alert sau khi dong/mo lai")
for a in loaded:
    missing = [f for f in required if f not in a]
    check(not missing, f"{a['alert_id']} du truong bat buoc {missing or ''}")
check(loaded == saved, "du lieu doc lai giong het luc luu")
check(loaded[0]["count"] == 2, "count sau aggregate duoc luu ben vung")
check(repo.get("A999999") is None, "get alert_id khong ton tai -> None")

# Lan chay sau tiep tuc danh so, khong trung alert_id cu
svc2 = service(config(), db=db)
r3 = svc2.handle(detection(sid=9003))
print(f"\n  lan chay moi cap alert_id: {r3['alert']['alert_id']}")
check(r3["alert"]["alert_id"] == "A000003", "alert_id tiep tuc tu A000003")
svc2.close()
repo.close()

finish("TC09")
