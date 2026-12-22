from common import sample_service, check, finish
from report import ReportGenerator

print("TC12 - Xep hang Top-N SID, classtype, source/destination IP")

svc = sample_service()
r = ReportGenerator(svc.repository, top_n=5).build()


def show(title, rows, key):
    print(f"\n  {title}:")
    for row in rows:
        print(f"    {str(row[key]):<24} alerts={row['alerts']} events={row['events']}")
    return [(row[key], row["events"]) for row in rows]


sid = show("Top SID", r["top_sid"], "sid")
cls = show("Classtype", r["by_classtype"], "classtype")
src = show("Top source IP", r["top_src_ip"], "ip")
dst = show("Top destination IP", r["top_dst_ip"], "ip")

check(sid == [(1001, 5), (1005, 3), (1002, 2), (1003, 2), (1004, 1)], "thu tu Top SID theo so event")
check(r["top_sid"][0]["alerts"] == 3 and r["top_sid"][0]["msg"] == "Directory traversal detected",
      "Top SID co so nhom va msg")
check(cls[0] == ("web-application-attack", 5) and cls[2] == ("attempted-admin", 2),
      "classtype xep dung, hoa thi theo ten")
check(src == [("10.0.0.5", 8), ("10.0.0.7", 3), ("10.0.0.8", 1), ("10.0.0.9", 1)],
      "Top source IP dung")
check(dst == [("192.168.1.20", 7), ("192.168.1.25", 3), ("8.8.8.8", 2), ("192.168.1.21", 1)],
      "Top destination IP dung")

top2 = ReportGenerator(svc.repository, top_n=2).build()
check(len(top2["top_sid"]) == 2 and len(top2["top_src_ip"]) == 2, "top_n=2 chi tra 2 dong")
check([x["sid"] for x in top2["top_sid"]] == [1001, 1005], "top_n=2 giu dung thu tu")

finish("TC12")
