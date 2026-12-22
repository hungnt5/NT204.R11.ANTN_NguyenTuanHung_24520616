from common import service, detection, check, finish

print("TC03 - Event thieu truong / khong hop le: khong crash, co trang thai + ly do")

svc = service()
cases = [
    ("thieu sid", {k: v for k, v in detection().items() if k != "sid"}),
    ("thieu src_ip", detection(src_ip=None)),
    ("dst_ip rong", detection(dst_ip="")),
    ("thieu timestamp", {k: v for k, v in detection().items() if k != "timestamp"}),
    ("timestamp sai", detection(timestamp="hom qua")),
    ("sid khong phai so", detection(sid="abc")),
    ("IP sai dinh dang", detection(src_ip="999.1.1.1")),
    ("khong phai dict", "day la chuoi"),
    ("None", None),
]
print()
for label, de in cases:
    r = svc.handle(de)
    print(f"    {label:<20} -> {r['action']:<9} {r['reasons']}")
    check(r["action"] == "rejected" and r["reasons"], f"{label}: rejected co ly do")

partial = svc.handle(detection(sid=3001, msg=None, flow_id=None, priority=None))
print(f"    {'thieu msg/flow/prio':<20} -> {partial['action']:<9} {partial['reasons']}")
a = partial["alert"]
check(partial["action"] == "created" and a["status"] == "partial", "thieu truong phu -> partial")
check(any("msg" in r for r in a["reasons"]) and any("flow_id" in r for r in a["reasons"]),
      "ly do partial neu ro truong thieu")
check(a["msg"] is None and a["flow_id"] is None, "truong thieu = None nhat quan")
check(a["severity"] == "LOW", "thieu priority -> default severity")

ok = svc.handle(detection(sid=3002))
check(ok["action"] == "created", "sau cac event loi van xu ly event hop le binh thuong")
print(f"\n  stats: {svc.stats}")
check(svc.stats["rejected"] == len(cases), f"dem dung {len(cases)} event bi reject")
check(svc.stats["partial"] == 1, "dem dung 1 alert partial")
check(svc.repository.count() == 2, "chi 2 alert duoc luu (partial + hop le)")

finish("TC03")
