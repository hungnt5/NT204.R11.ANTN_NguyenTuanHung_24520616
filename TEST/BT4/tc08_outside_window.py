from common import config, service, detection, check, finish

print("TC08 - Event ngoai cua so -> tao alert/nhom moi")

svc = service(config(aggregation={"enabled": True, "window_seconds": 60}))
print("\n  window = 60s")
plan = ["10:00:00", "10:00:30", "10:01:01", "10:01:30", "10:05:00"]
rows = []
for t in plan:
    r = svc.handle(detection(sid=8001, timestamp=f"2026-11-15T{t}"))
    rows.append(r)
    print(f"    {t} -> {r['action']:<10} {r['alert']['alert_id']} count={r['alert']['count']}")

ids = [r["alert"]["alert_id"] for r in rows]
check(rows[2]["action"] == "created", "10:01:01 (61s sau first_seen) tao nhom moi")
check(ids[0] == ids[1] and ids[2] != ids[0], "nhom 1 va nhom 2 khac alert_id")
check(rows[3]["action"] == "aggregated" and ids[3] == ids[2], "10:01:30 gom vao nhom 2")
check(rows[4]["action"] == "created", "10:05:00 tao nhom 3")

groups = svc.repository.query(sid=8001)
summary = [(g["alert_id"], g["count"], g["first_seen"][11:19], g["last_seen"][11:19]) for g in groups]
print(f"\n  repository: {summary}")
check([g["count"] for g in groups] == [2, 2, 1], "count tung nhom = [2, 2, 1]")
check(groups[0]["last_seen"].startswith("2026-11-15T10:00:30"), "nhom 1 dong o 10:00:30")

# Tat aggregation trong config -> moi event la 1 alert
svc_off = service(config(aggregation={"enabled": False}))
for t in plan[:3]:
    svc_off.handle(detection(sid=8002, timestamp=f"2026-11-15T{t}"))
check(svc_off.repository.count() == 3, "aggregation.enabled=false -> 3 event = 3 alert")

# Nhom het cua so duoc don khoi bo nho khi co nhom moi
svc_exp = service(config(aggregation={"enabled": True, "window_seconds": 60}))
svc_exp.handle(detection(sid=8101, timestamp="2026-11-15T10:00:00"))
svc_exp.handle(detection(sid=8102, timestamp="2026-11-15T10:10:00"))
keys = sorted(k[0] for k in svc_exp.aggregator.groups)
print(f"  nhom con trong bo nho sau 10 phut: {keys}")
check(keys == [8102], "nhom het han bi loai khoi bang aggregate")

finish("TC08")
