import json
import os
import tempfile
from common import ROOT, config, check, finish
from alert_service import build_alert_service
from pipeline import IDSPipeline
from report import ReportGenerator

print("TC15 (mo rong) - End-to-end: pcap -> Core Engine -> Alert -> Report")

# Dung dung ham khoi tao nhu main.py, nhung DB/log dat trong thu muc tam
tmp = tempfile.mkdtemp(prefix="bt4_tc15_")
cfg_path = os.path.join(tmp, "alert.json")
with open(cfg_path, "w", encoding="utf-8") as f:
    json.dump(config(storage={"path": "alerts.db"},
                     output={"console": False, "file": "alerts_short.log"}), f)
svc = build_alert_service(cfg_path, base_dir=tmp)

pipeline = IDSPipeline()
pcap = os.path.join(ROOT, "TEST", "BT3", "e2e.pcap")
detections = pipeline.process_pcap(pcap)
for de in detections:
    svc.handle(de)

report = ReportGenerator(svc.repository).build()
s = report["summary"]
print(f"\n  pcap: {os.path.basename(pcap)} | packets={pipeline.packet_count} | detection={len(detections)}")
print(f"  alert stats: {svc.stats}")
print(f"  summary    : {s}")
for row in report["top_sid"]:
    print(f"    sid={row['sid']:<7} alerts={row['alerts']} events={row['events']} {row['msg']}")

check(len(detections) > 0, "Core Engine sinh duoc Detection Event")
check(svc.stats["rejected"] == 0, "moi Detection Event cua Core Engine deu hop le voi Alert Module")
check(s["total_events"] == len(detections), "tong count trong report = so Detection Event")
check(s["total_alerts"] == svc.stats["created"], "so alert trong report = so alert da tao")
check(s["total_alerts"] < len(detections), "aggregation giam so alert so voi detection")
sids = {row["sid"] for row in ReportGenerator(svc.repository, top_n=50).build()["top_sid"]}
check({100001, 100002, 100007} <= sids, "report co traversal, SQLi va DNS")

short_log = os.path.join(tmp, "alerts_short.log")
lines = open(short_log, encoding="utf-8").read().splitlines()
print(f"\n  alerts_short.log ({len(lines)} dong), vi du: {lines[0] if lines else '-'}")
check(len(lines) == svc.stats["created"], "file output ngan gon co 1 dong / alert moi")
check(os.path.isfile(os.path.join(tmp, "alerts.db")), "storage.path tuong doi duoc dat theo base_dir")
svc.close()

finish("TC15")
