import contextlib
import io
import json
import os
import runpy
import sys
import tempfile
from datetime import datetime
from common import ROOT, config, service, detection, load_sample, check, finish
from alert_manager import validate_config, parse_time, build_alert
from alert_service import make_output
import report

print("TC16 (mo rong) - Cac nhanh loi, cau hinh sai va CLI report.py")


def raises(fn, label):
    try:
        fn()
    except ValueError as e:
        print(f"    {label:<28} -> ValueError: {e}")
        return True
    return False


# --- 1. Config sai bi bao loi som ---
print("\n  [1] validate_config")
check(raises(lambda: validate_config(config(aggregation={"window_seconds": -1})), "window_seconds = -1"),
      "window_seconds am bi tu choi")
check(raises(lambda: validate_config(config(storage={"type": "mysql"})), "storage.type = mysql"),
      "storage.type khac sqlite bi tu choi")
check(raises(lambda: validate_config(config(report={"top_n": "5"})), "top_n = '5' (chuoi)"),
      "top_n khong phai so nguyen bi tu choi")

# --- 2. parse_time / chuan hoa port ---
print("\n  [2] parse_time va port")
now = datetime(2026, 11, 15, 10, 0, 0)
check(parse_time(now) is now, "parse_time nhan datetime tra ve nguyen")
check(parse_time(True) is None, "parse_time(True) khong bi hieu nham la epoch 1")
check(parse_time([2026]) is None, "parse_time kieu la -> None")
check(parse_time(1e20) is None, "epoch qua lon -> None, khong crash")
a = build_alert(detection(src_port="abc", dst_port=70000), "A000001", config())
print(f"    src_port='abc' -> {a['src_port']}, dst_port=70000 -> {a['dst_port']}")
check(a["src_port"] is None and a["dst_port"] is None, "port rac / ngoai 0-65535 -> None")

# --- 3. Loc theo dst_ip ---
print("\n  [3] ignore_dst_ips")
svc = service(config(filter={"ignore_dst_ips": ["192.168.1.20"]}))
r = svc.handle(detection())
print(f"    dst=192.168.1.20 -> {r['action']} {r['reasons']}")
check(r["action"] == "filtered" and "dst_ip" in r["reasons"][0], "dst_ip trong ignore list bi loai")

# --- 4. Output console / tat het ---
print("\n  [4] make_output")
buf = io.StringIO()
with contextlib.redirect_stdout(buf):
    svc_console = service(config())
    svc_console.output = make_output(config(output={"console": True, "file": None}))
    svc_console.handle(detection())
check(buf.getvalue().startswith("[A000001] CRITICAL sid=100001"), "console in alert dang ngan gon")
check(make_output(config(output={"console": False, "file": None})) is None,
      "tat console va file -> khong co output")

# --- 5. report.py CLI chay trong tien trinh ---
print("\n  [5] report.py main()")
tmp = tempfile.mkdtemp(prefix="bt4_tc16_")
db = os.path.join(tmp, "alerts.db")
svc_db = service(config(), db=db)
for de in load_sample():
    svc_db.handle(de)
svc_db.close()
cfg_path = os.path.join(tmp, "alert.json")
with open(cfg_path, "w", encoding="utf-8") as f:
    json.dump(config(storage={"path": db}, report={"top_n": 2, "output_dir": "reports"}), f)


def run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    code = 0
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = report.main(argv)
        except SystemExit as e:
            code = e.code
    return code, out.getvalue(), err.getvalue()


out_dir = os.path.join(tmp, "out")
code, out, _ = run_cli(["--config", cfg_path, "--from", "2026-11-15 10:00",
                        "--to", "2026-11-15 10:59", "--top-n", "3", "--out", out_dir])
print(f"    --from 10:00 --to 10:59 --top-n 3 -> exit={code}")
data = json.load(open(os.path.join(out_dir, "report.json"), encoding="utf-8"))
check(code == 0 and "Total alerts: 4" in out, "CLI in bao cao khung 10h (4 alert)")
check(len(data["top_sid"]) == 3, "--top-n 3 ghi de top_n=2 trong config")

code, out, _ = run_cli(["--config", cfg_path, "--out", out_dir])
data = json.load(open(os.path.join(out_dir, "report.json"), encoding="utf-8"))
check(code == 0 and len(data["top_sid"]) == 2, "khong truyen --top-n -> dung top_n trong config")

for argv, label in [(["--from", "hom qua"], "--from sai"), (["--top-n", "0"], "--top-n 0"),
                    (["--top-n", "abc"], "--top-n abc")]:
    code, _, err = run_cli(["--config", cfg_path] + argv)
    print(f"    {label:<12} -> exit={code} | {err.strip().splitlines()[-1]}")
    check(code == 2 and "Traceback" not in err, f"{label}: argparse bao loi gon")

empty_db = os.path.join(tmp, "chua_co", "alerts.db")
empty_cfg = os.path.join(tmp, "empty.json")
with open(empty_cfg, "w", encoding="utf-8") as f:
    json.dump(config(storage={"path": empty_db}), f)
code, out, err = run_cli(["--config", empty_cfg, "--out", out_dir])
print(f"    DB chua ton tai -> exit={code} | {err.strip()}")
check(code == 0 and "Chua co du lieu alert" in err and "Total alerts: 0" in out,
      "chua co DB: canh bao + bao cao rong hop le")

# Chay nhu 'python3 report.py' (nhanh __main__)
old_argv = sys.argv
sys.argv = ["report.py", "--config", cfg_path, "--out", out_dir]
buf = io.StringIO()
try:
    with contextlib.redirect_stdout(buf):
        runpy.run_path(os.path.join(ROOT, "report.py"), run_name="__main__")
    code = None
except SystemExit as e:
    code = e.code
finally:
    sys.argv = old_argv
check(code == 0 and "IDS SECURITY REPORT" in buf.getvalue(), "chay report.py nhu script, exit 0")

finish("TC16")
