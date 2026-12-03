"""Score VulnScanner results against SecuriBench Micro answer key.

  python -m vulnscanner.cli scan <securibench-micro>/src -o securibench_results.json
  python score_securibench.py securibench_results.json

Environment:
  SECURIBENCH_ROOT  directory containing the answer key index.html (default: securibench-micro)
"""
import json
import os
import re
import sys
from collections import defaultdict

# --- Parse answer key from index.html ---
with open(os.path.join(os.environ.get("SECURIBENCH_ROOT", "securibench-micro"), "index.html"),
          encoding="utf-8") as f:
    html = f.read()

pattern = r"Class:.*?securibench\.micro\.(\w+)\.(\w+).*?Expected bug count:\s*<b>(\d+)</b>"
matches = re.findall(pattern, html, re.DOTALL)
expected = {}  # (pkg, cls) -> expected_bug_count
for pkg, cls, cnt in matches:
    expected[(pkg.lower(), cls)] = int(cnt)

# --- Load scan results ---
if len(sys.argv) < 2:
    sys.exit("usage: python score_securibench.py <results_file.json>")
results_path = sys.argv[1]
with open(results_path, encoding="utf-8") as f:
    results = json.load(f)

findings = results.get("findings", [])

# --- Map findings to (pkg, cls) ---
# Path format: .../securibench/micro/<pkg>/<Cls>.java
detected = defaultdict(list)  # (pkg, cls) -> [findings]
path_re = re.compile(r"(?:securibench[/\\]micro[/\\])?(\w+)[/\\](\w+)\.java", re.IGNORECASE)

for f in findings:
    path = f.get("file_path", "") or f.get("file", "")
    m = path_re.search(path)
    if m:
        pkg = m.group(1).lower()
        cls = m.group(2)
        detected[(pkg, cls)].append(f)

# --- Compute TP/FP/FN/TN per test class ---
all_keys = set(expected.keys()) | set(detected.keys())

TP = FP = FN = TN = 0
details = {"tp": [], "fp": [], "fn": [], "tn": []}

for key in sorted(all_keys):
    exp = expected.get(key, 0)
    det = len(detected.get(key, []))
    pkg, cls = key

    if exp > 0 and det > 0:
        TP += 1
        details["tp"].append((pkg, cls, exp, det))
    elif exp == 0 and det > 0:
        FP += 1
        details["fp"].append((pkg, cls, exp, det))
    elif exp > 0 and det == 0:
        FN += 1
        details["fn"].append((pkg, cls, exp, det))
    else:
        TN += 1
        details["tn"].append((pkg, cls, exp, det))

total = TP + FP + FN + TN
precision = TP / (TP + FP) if (TP + FP) > 0 else 0
recall = TP / (TP + FN) if (TP + FN) > 0 else 0
f1 = 2 * precision * recall / (precision + recall) if (precision + recall) > 0 else 0
fpr = FP / (FP + TN) if (FP + TN) > 0 else 0

print(f"=== SecuriBench Micro Score ===")
print(f"Total test classes in benchmark: {len(expected)}")
print(f"  Expected bugs (TP cases):  {sum(1 for v in expected.values() if v > 0)}")
print(f"  Expected clean (TN cases): {sum(1 for v in expected.values() if v == 0)}")
print()
print(f"TP: {TP}  |  FP: {FP}  |  FN: {FN}  |  TN: {TN}")
print(f"Precision : {precision:.3f}")
print(f"Recall    : {recall:.3f}")
print(f"F1        : {f1:.3f}")
print(f"FPR       : {fpr:.3f}")
print()

# Per-category breakdown
cats = defaultdict(lambda: {"TP": 0, "FP": 0, "FN": 0, "TN": 0})
for key in sorted(all_keys):
    exp = expected.get(key, 0)
    det = len(detected.get(key, []))
    pkg = key[0]
    if exp > 0 and det > 0:
        cats[pkg]["TP"] += 1
    elif exp == 0 and det > 0:
        cats[pkg]["FP"] += 1
    elif exp > 0 and det == 0:
        cats[pkg]["FN"] += 1
    else:
        cats[pkg]["TN"] += 1

print("=== Per-category breakdown ===")
print(f"{'Category':<20} {'TP':>4} {'FP':>4} {'FN':>4} {'TN':>4}  Recall")
for cat in sorted(cats):
    c = cats[cat]
    r = c["TP"] / (c["TP"] + c["FN"]) if (c["TP"] + c["FN"]) > 0 else 0
    print(f"{cat:<20} {c['TP']:>4} {c['FP']:>4} {c['FN']:>4} {c['TN']:>4}  {r:.2f}")

print()
print("=== False Positives (we fired on clean cases) ===")
for pkg, cls, exp, det in details["fp"]:
    print(f"  {pkg}/{cls}: detected {det}, expected {exp}")

print()
print("=== False Negatives (we missed) ===")
for pkg, cls, exp, det in details["fn"]:
    print(f"  {pkg}/{cls}: detected {det}, expected {exp}")

print()
print("=== True Positives ===")
for pkg, cls, exp, det in details["tp"]:
    print(f"  {pkg}/{cls}: detected {det}, expected {exp}")
