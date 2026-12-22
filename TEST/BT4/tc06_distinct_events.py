from common import service, detection, check, finish

print("TC06 - Hai event khac nhau -> hai alert/nhom doc lap")

svc = service()
pairs = [
    ("khac SID", detection(sid=6001), detection(sid=6002, timestamp="2026-11-15T10:00:05")),
    ("khac src_ip", detection(sid=6003, src_ip="10.0.0.5"),
     detection(sid=6003, src_ip="10.0.0.6", timestamp="2026-11-15T10:00:05")),
    ("khac dst_ip", detection(sid=6004, dst_ip="192.168.1.20"),
     detection(sid=6004, dst_ip="192.168.1.30", timestamp="2026-11-15T10:00:05")),
]
print()
for label, a, b in pairs:
    ra, rb = svc.handle(a), svc.handle(b)
    ida, idb = ra["alert"]["alert_id"], rb["alert"]["alert_id"]
    print(f"    {label:<12} -> {ida} ({ra['action']}), {idb} ({rb['action']})")
    check(ra["action"] == rb["action"] == "created", f"{label}: ca hai deu tao alert moi")
    check(ida != idb, f"{label}: alert_id khac nhau")
    check(ra["alert"]["count"] == rb["alert"]["count"] == 1, f"{label}: moi nhom count=1")

check(svc.repository.count() == 6, "repository co 6 alert doc lap")
check(svc.stats["aggregated"] == 0, "khong co event nao bi gom nham")

finish("TC06")
