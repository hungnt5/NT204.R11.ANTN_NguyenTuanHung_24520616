import json
import os
import subprocess
import sys
import tempfile
from common import ROOT, config, service, load_sample, sample_service, check, finish
from report import ReportGenerator, render_text, write_report

print("TC14 - Sinh bao cao human-readable + JSON, so lieu nhat quan")

svc = sample_service()
start, end = "2026-11-15 00:00", "2026-11-15 23:59"
report = ReportGenerator(svc.repository, top_n=3).build(start, end)
out = tempfile.mkdtemp(prefix="bt4_tc14_")
txt_path, json_path = write_report(report, out)
text = open(txt_path, encoding="utf-8").read()
data = json.load(open(json_path, encoding="utf-8"))
print("\n" + text)

check(os.path.isfile(txt_path) and os.path.isfile(json_path), "tao ca file .txt va .json")
check(text.startswith("IDS SECURITY REPORT"), "text co tieu de")
check("Period: 2026-11-15 00:00:00 -> 2026-11-15 23:59:00" in text, "text ghi ro khoang thoi gian")
check("Total alerts: 8 | Total events: 13 | Critical: 3 | High: 3 | Medium: 1 | Low: 1" in text,
      "text co so lieu tong quan")
check("Top SID: 1001 (5)" in text and "Top source: 10.0.0.5 (8)" in text, "text co Top SID/source")
for section in ("Top SID", "Classtype", "Top source IP", "Top destination IP",
                "Transport protocol", "Application protocol", "Alerts per hour"):
    check(f"-- {section} --" in text, f"text co muc '{section}'")

check(data == json.loads(json.dumps(report)), "JSON giong het report da build")
alerts = svc.repository.query(start=start, end=end)
check(data["summary"]["total_alerts"] == len(alerts), "JSON total_alerts khop repository")
check(data["summary"]["total_events"] == sum(a["count"] for a in alerts), "JSON total_events khop repository")
check(len(data["top_sid"]) == 3, "JSON ton trong top_n=3")

# Chay report.py bang dong lenh voi config tro toi DB tam
db = os.path.join(out, "alerts.db")
file_svc = service(config(), db=db)
for de in load_sample():
    file_svc.handle(de)
file_svc.close()
cfg_path = os.path.join(out, "alert.json")
with open(cfg_path, "w", encoding="utf-8") as f:
    json.dump(config(storage={"path": db}), f)
cli_out = os.path.join(out, "cli")
r = subprocess.run([sys.executable, os.path.join(ROOT, "report.py"), "--config", cfg_path,
                    "--from", start, "--to", end, "--out", cli_out],
                   capture_output=True, text=True, timeout=60)
print(f"  report.py exit={r.returncode}")
cli_json = json.load(open(os.path.join(cli_out, "report.json"), encoding="utf-8"))
check(r.returncode == 0 and "Total alerts: 8" in r.stdout, "report.py CLI chay va in bao cao")
check(cli_json["summary"] == data["summary"], "CLI va API cho cung so lieu")

bad = subprocess.run([sys.executable, os.path.join(ROOT, "report.py"), "--config", cfg_path,
                      "--from", "hom qua"], capture_output=True, text=True, timeout=60)
check(bad.returncode != 0 and "Traceback" not in bad.stderr, "--from sai dinh dang -> bao loi gon")

empty_text = render_text(ReportGenerator(svc.repository).build("2030-01-01", "2030-01-02"))
check("Total alerts: 0" in empty_text and "(khong co du lieu)" in empty_text,
      "bao cao rong van render hop le")

finish("TC14")
