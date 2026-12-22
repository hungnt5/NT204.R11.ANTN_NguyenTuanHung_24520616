from common import sample_service, check, finish
from report import ReportGenerator

print("TC13 - Thong ke theo transport/application protocol va theo thoi gian")

svc = sample_service()
r = ReportGenerator(svc.repository).build("2026-11-15 00:00", "2026-11-15 23:59")
print(f"\n  by_protocol            : {r['by_protocol']}")
print(f"  by_application_protocol: {r['by_application_protocol']}")
print(f"  alerts_per_hour        : {r['alerts_per_hour']}")

check(r["by_protocol"] == {"TCP": {"alerts": 7, "events": 11}, "UDP": {"alerts": 1, "events": 2}},
      "transport: TCP 7/11, UDP 1/2")
check(r["by_application_protocol"] == {
    "DNS": {"alerts": 1, "events": 2}, "HTTP": {"alerts": 5, "events": 7},
    "NONE": {"alerts": 1, "events": 1}, "SMTP": {"alerts": 1, "events": 3}},
    "application: HTTP 5/7, DNS 1/2, SMTP 1/3, khong co app 1/1")
check(r["alerts_per_hour"] == {
    "2026-11-15 10:00": {"alerts": 4, "events": 7},
    "2026-11-15 11:00": {"alerts": 3, "events": 3},
    "2026-11-15 12:00": {"alerts": 1, "events": 3}},
    "theo gio: 10h 4/7, 11h 3/3, 12h 1/3")
total = sum(v["alerts"] for v in r["alerts_per_hour"].values())
check(total == r["summary"]["total_alerts"], "tong theo gio = total_alerts")
check(sum(v["events"] for v in r["by_protocol"].values()) == r["summary"]["total_events"],
      "tong event theo protocol = total_events")

finish("TC13")
