from common import config, service, detection, check, finish

print("TC05 - Suppress theo SID: khong luu nhu alert thong thuong")

svc = service(config(filter={"suppressed_sids": [5001, 5002]}))
print("\n  suppressed_sids = [5001, 5002]")
events = [detection(sid=5001), detection(sid=5001, timestamp="2026-11-15T10:00:05"),
          detection(sid=5002, priority=1), detection(sid=5003)]
for de in events:
    r = svc.handle(de)
    print(f"    sid={de['sid']} -> {r['action']:<10} {r['reasons']}")

stored = [a["sid"] for a in svc.repository.query()]
print(f"\n  repository: {stored} | stats: {svc.stats}")
check(5001 not in stored and 5002 not in stored, "SID bi suppress khong co trong repository")
check(stored == [5003], "SID khac van luu binh thuong")
check(svc.stats["suppressed"] == 3, "dem dung 3 event bi suppress")
check(svc.repository.query(sid=5001) == [], "query theo SID suppress tra rong")
check(svc.stats["created"] == 1, "chi 1 alert duoc tao")

# Suppress co uu tien hon severity: SID priority 1 van bi chan
check(svc.stats["filtered"] == 0, "suppress duoc tinh rieng, khong lan voi filter severity")

finish("TC05")
