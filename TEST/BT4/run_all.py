import glob
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
RESULTS = os.path.join(HERE, "results")
scripts = sorted(glob.glob(os.path.join(HERE, "tc[0-9][0-9]_*.py")))
os.makedirs(RESULTS, exist_ok=True)

passed, failed = [], []
for script in scripts:
    name = os.path.basename(script)
    tag = name.split("_")[0].upper()
    result = subprocess.run([sys.executable, script], cwd=HERE,
                            capture_output=True, text=True)
    # Luu output tung test case vao TEST/BT4/results/TCxx.log
    with open(os.path.join(RESULTS, f"{tag}.log"), "w", encoding="utf-8") as f:
        f.write(result.stdout + result.stderr)
    if result.returncode == 0:
        passed.append(tag)
        print(f"[OK]   {tag} {name}")
    else:
        failed.append(tag)
        print(f"[FAIL] {tag} {name}")
        print((result.stdout + result.stderr)[-800:])

print(f"\n{len(passed)}/{len(scripts)} test case PASSED: {' '.join(passed)}")
if failed:
    print(f"FAILED: {' '.join(failed)}")
    sys.exit(1)
