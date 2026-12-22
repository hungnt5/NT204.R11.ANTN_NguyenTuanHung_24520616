from common import sample_service, check, finish

print("TC10 - Truy van theo thoi gian ket hop severity/SID/IP/protocol")

svc = sample_service()
repo = svc.repository
print(f"\n  Nap {svc.stats['received']} detection mau -> {repo.count()} alert")


def show(label, rows):
    print(f"    {label:<48} -> {[(a['alert_id'], a['sid']) for a in rows]}")
    return rows


q1 = show("10:00 -> 10:59:59", repo.query("2026-11-15 10:00", "2026-11-15 10:59:59"))
q2 = show("10:00 -> 10:59:59 + severity=CRITICAL",
          repo.query("2026-11-15 10:00", "2026-11-15 10:59:59", severity="CRITICAL"))
q3 = show("11:00 -> 12:59 + src_ip=10.0.0.5",
          repo.query("2026-11-15 11:00", "2026-11-15 12:59", src_ip="10.0.0.5"))
q4 = show("ca ngay + sid=1001", repo.query("2026-11-15 00:00", "2026-11-15 23:59", sid=1001))
q5 = show("ca ngay + dst_ip=192.168.1.20 + protocol=TCP",
          repo.query("2026-11-15 00:00", "2026-11-15 23:59", dst_ip="192.168.1.20", protocol="TCP"))
q6 = show("10:00:30 -> 10:00:40 (giua nhom 1001)", repo.query("2026-11-15 10:00:30", "2026-11-15 10:00:40"))
q7 = show("2025 (khong co du lieu)", repo.query("2025-01-01 00:00", "2025-01-02 00:00"))

check([a["sid"] for a in q1] == [1001, 1001, 1002, 1003], "khung 10h co 4 alert")
check(len(q2) == 2 and all(a["severity"] == "CRITICAL" for a in q2), "10h + CRITICAL -> 2 alert")
check([a["sid"] for a in q3] == [1005], "11h-12h + src 10.0.0.5 -> chi sid 1005")
check(len(q4) == 3 and sum(a["count"] for a in q4) == 5, "sid 1001 -> 3 nhom, 5 event")
check(len(q5) == 5, "dst 192.168.1.20 + TCP -> 5 alert")
check([a["sid"] for a in q6] == [1001], "khoang nam trong [first_seen,last_seen] van tim thay nhom")
check(q7 == [], "khoang khong co du lieu -> rong")

try:
    repo.query(color="red")
    bad = False
except ValueError as e:
    print(f"\n  tieu chi la -> ValueError: {e}")
    bad = True
check(bad, "tieu chi khong ho tro bi bao loi ro rang")

finish("TC10")
