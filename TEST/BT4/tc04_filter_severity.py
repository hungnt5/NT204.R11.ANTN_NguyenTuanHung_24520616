from common import config, service, detection, check, finish

print("TC04 - Loc theo severity: alert duoi nguong bi loai")

svc = service(config(filter={"min_severity": "HIGH"}))
print("\n  min_severity = HIGH")
results = {}
for prio in (1, 2, 3, 4):
    r = svc.handle(detection(sid=4000 + prio, priority=prio))
    results[prio] = r
    sev = r["alert"]["severity"] if r["alert"] else "-"
    print(f"    priority={prio} -> action={r['action']:<9} severity={sev} {r['reasons']}")

check(results[1]["action"] == "created", "CRITICAL (>= HIGH) duoc giu")
check(results[2]["action"] == "created", "HIGH (= nguong) duoc giu")
check(results[3]["action"] == "filtered", "MEDIUM bi loai")
check(results[4]["action"] == "filtered", "LOW bi loai")
check("duoi nguong" in results[3]["reasons"][0], "co ly do loc")
stored = sorted(a["sid"] for a in svc.repository.query())
check(stored == [4001, 4002], f"repository chi co alert dat nguong ({stored})")
check(svc.stats["filtered"] == 2, "dem dung 2 alert bi loc")

# Mo rong: loc them theo IP va protocol
svc2 = service(config(filter={"ignore_src_ips": ["10.0.0.99"], "protocols": ["TCP"]}))
r_ip = svc2.handle(detection(src_ip="10.0.0.99"))
r_udp = svc2.handle(detection(sid=4010, protocol="udp"))
r_ok = svc2.handle(detection(sid=4011))
print(f"\n  ignore_src_ips=[10.0.0.99], protocols=[TCP]: "
      f"{r_ip['action']}, {r_udp['action']}, {r_ok['action']}")
check(r_ip["action"] == "filtered", "src_ip trong ignore list bi loai")
check(r_udp["action"] == "filtered", "protocol UDP khong theo doi bi loai")
check(r_ok["action"] == "created", "alert TCP binh thuong van duoc giu")

# IP trong config viet khac dinh dang van khop sau khi chuan hoa
svc3 = service(config(filter={"ignore_src_ips": ["0:0:0:0:0:0:0:1"]}))
r_v6 = svc3.handle(detection(src_ip="::1"))
check(r_v6["action"] == "filtered", "ignore_src_ips chuan hoa IPv6 (0:0:..:1 == ::1)")

finish("TC04")
