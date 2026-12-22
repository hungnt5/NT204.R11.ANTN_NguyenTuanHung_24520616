from common import config, service, detection, check, finish

print("TC07 - Event lap trong cua so -> gom nhom; count, first_seen, last_seen chinh xac")

svc = service(config(aggregation={"enabled": True, "window_seconds": 60}))
times = ["10:00:00", "10:00:15", "10:00:40", "10:01:00"]
print("\n  window = 60s, khoa = SID + src_ip + dst_ip")
results = []
for t in times:
    r = svc.handle(detection(sid=7001, timestamp=f"2026-11-15T{t}", src_port=50000 + len(results)))
    results.append(r)
    a = r["alert"]
    print(f"    {t} -> {r['action']:<10} {a['alert_id']} count={a['count']} "
          f"first={a['first_seen']} last={a['last_seen']}")

final = results[-1]["alert"]
check(results[0]["action"] == "created", "event dau tien tao nhom")
check(all(r["action"] == "aggregated" for r in results[1:]), "3 event sau duoc aggregate")
check(len({r["alert"]["alert_id"] for r in results}) == 1, "cung 1 alert_id")
check(final["count"] == 4, "count = 4")
check(final["first_seen"] == "2026-11-15T10:00:00.000", "first_seen = event dau")
check(final["last_seen"] == "2026-11-15T10:01:00.000", "last_seen = event cuoi (bien cua so, inclusive)")

stored = svc.repository.get(final["alert_id"])
check(svc.repository.count() == 1, "repository chi co 1 alert")
check(stored["count"] == 4 and stored["last_seen"] == final["last_seen"],
      "repository duoc cap nhat count/last_seen")
check(svc.stats["created"] == 1 and svc.stats["aggregated"] == 3, "stats: 1 created, 3 aggregated")

# Event lap lai den lech thu tu (som hon last_seen) khong lam lui last_seen
r = svc.handle(detection(sid=7001, timestamp="2026-11-15T10:00:30"))
check(r["alert"]["last_seen"] == "2026-11-15T10:01:00.000" and r["alert"]["count"] == 5,
      "event den tre trong cua so: count tang, last_seen giu nguyen")

finish("TC07")
