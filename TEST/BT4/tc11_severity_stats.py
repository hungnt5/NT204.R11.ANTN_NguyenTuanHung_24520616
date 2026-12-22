from common import sample_service, load_sample, check, finish
from report import ReportGenerator

print("TC11 - Thong ke tong va phan bo severity dung du lieu mau")

svc = sample_service()
report = ReportGenerator(svc.repository, top_n=5).build("2026-11-15 00:00", "2026-11-15 23:59")
s = report["summary"]
print(f"\n  detection mau: {len(load_sample())}")
print(f"  summary: {s}")

check(s["total_alerts"] == 8, "8 alert sau aggregation")
check(s["total_events"] == 13, "tong count = 13 = so detection mau")
check(s["severity"] == {"CRITICAL": 3, "HIGH": 3, "MEDIUM": 1, "LOW": 1},
      "phan bo severity CRITICAL 3 / HIGH 3 / MEDIUM 1 / LOW 1")
check(sum(s["severity"].values()) == s["total_alerts"], "tong phan bo = total_alerts")
check(list(s["severity"]) == ["CRITICAL", "HIGH", "MEDIUM", "LOW"], "thu tu tu nang -> nhe")

half = ReportGenerator(svc.repository).build("2026-11-15 11:00", "2026-11-15 23:59")["summary"]
print(f"  tu 11:00: {half}")
check(half["total_alerts"] == 4 and half["total_events"] == 6, "tu 11:00 -> 4 alert, 6 event")
check(half["severity"] == {"CRITICAL": 1, "HIGH": 2, "MEDIUM": 0, "LOW": 1},
      "phan bo severity tu 11:00 dung")

empty = ReportGenerator(svc.repository).build("2030-01-01 00:00", "2030-01-02 00:00")
print(f"  khoang trong: {empty['summary']}")
check(empty["summary"]["total_alerts"] == 0 and empty["top_sid"] == [],
      "khoang khong co du lieu -> bao cao rong hop le")

finish("TC11")
