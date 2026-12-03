"""Score VulnScanner results against Juliet Test Suite Java (CWE89/80/23).

Scan one CWE directory at a time, then score each result file (sum the counts to combine):
  python -m vulnscanner.cli scan <juliet>/Java/src/testcases/CWE89_SQL_Injection -o juliet_cwe89.json
  python score_juliet.py juliet_cwe89.json

Environment:
  JULIET_JAVA_TESTCASES  path to .../Java/src/testcases (default: juliet-java/Java/src/testcases)
  JULIET_DETAILS_PKL     optional path; when set, per-case TP/FP/FN/TN lists are pickled there
"""
import json, os, re, sys
from collections import defaultdict
from pathlib import Path

JULIET_SRC = Path(os.environ.get("JULIET_JAVA_TESTCASES", "juliet-java/Java/src/testcases"))
if len(sys.argv) < 2:
    sys.exit("usage: python score_juliet.py <results_file.json>")
RESULTS_FILE = Path(sys.argv[1])
TARGET_CWE_DIRS = ("CWE89_SQL_Injection", "CWE80_XSS", "CWE23_Relative_Path_Traversal")
BAD_METHOD_RE  = re.compile(r"\b(bad|badSink|badSource)\b")
GOOD_METHOD_RE = re.compile(r"\b(good|goodG2B|goodB2G|goodSink|goodSource)\b")
METHOD_DECL_RE = re.compile(
    r"^\s*(?:(?:public|private|protected|static|final|synchronized|void|\w+)\s+)+(\w+)\s*\("
)

def parse_method_ranges(src):
    lines = src.splitlines()
    methods = []
    i = 0
    while i < len(lines):
        m = METHOD_DECL_RE.match(lines[i])
        if m:
            name = m.group(1)
            depth = 0
            found = False
            j = i
            while j < len(lines):
                for ch in lines[j]:
                    if ch == "{": depth += 1; found = True
                    elif ch == "}":
                        depth -= 1
                        if found and depth == 0:
                            methods.append((name, i+1, j+1)); i = j; break
                else:
                    j += 1; continue
                break
        i += 1
    return methods

with open(RESULTS_FILE, encoding="utf-8") as f:
    data = json.load(f)

findings_by_stem = defaultdict(set)
for fi in data.get("findings", []):
    # Skip suppression sentinels (locally-clean markers e.g. JAST-SQL-SAFE)
    if (fi.get("rule_id") or "").endswith("-SAFE"):
        continue
    fp = (fi.get("file_path") or "").replace("\\", "/")
    ln = fi.get("line_number", 0)
    if ln > 0:
        stem = fp.split("/")[-1].replace(".java", "")
        findings_by_stem[stem].add(ln)

TP = FP = FN = TN = 0
details = {"tp": [], "fp": [], "fn": [], "tn": []}
java_files = []
for d in TARGET_CWE_DIRS:
    java_files.extend((JULIET_SRC / d).rglob("*.java"))
print(f"Scoring {len(java_files)} Java files...")

SOURCE_ONLY_RE = re.compile(r"_(22|61)b$")
for jf in sorted(java_files):
    if SOURCE_ONLY_RE.search(jf.stem):
        continue
    try:
        src = jf.read_text(encoding="utf-8", errors="replace")
    except Exception:
        continue
    ranges = parse_method_ranges(src)
    if not ranges:
        continue
    bad_lines = set()
    good_lines = set()
    for name, s, e in ranges:
        if BAD_METHOD_RE.search(name):
            bad_lines.update(range(s, e+1))
        elif GOOD_METHOD_RE.search(name):
            good_lines.update(range(s, e+1))
    if not bad_lines and not good_lines:
        continue
    detected = findings_by_stem.get(jf.stem, set())
    has_bad = bool(detected & bad_lines)
    has_good = bool(detected & good_lines)
    cwe = next((d.split("_")[0] for d in TARGET_CWE_DIRS if d in str(jf)), "?")
    if bad_lines:
        if has_bad: TP += 1; details["tp"].append((cwe, jf.stem))
        else:       FN += 1; details["fn"].append((cwe, jf.stem))
    if good_lines:
        if has_good: FP += 1; details["fp"].append((cwe, jf.stem))
        else:        TN += 1; details["tn"].append((cwe, jf.stem))

if os.environ.get("JULIET_DETAILS_PKL"):
    import pickle
    with open(os.environ["JULIET_DETAILS_PKL"], "wb") as _fh:
        pickle.dump(details, _fh)
P = TP/(TP+FP) if (TP+FP) > 0 else 0
R = TP/(TP+FN) if (TP+FN) > 0 else 0
F1 = 2*P*R/(P+R) if (P+R) > 0 else 0
print(f"\n=== Juliet Score ({RESULTS_FILE.name}) ===")
print(f"TP={TP} FP={FP} FN={FN} TN={TN}")
print(f"Precision={P:.3f}  Recall={R:.3f}  F1={F1:.3f}")

cwe_stats = {}
for label, lst in details.items():
    for cwe, _ in lst:
        if cwe not in cwe_stats:
            cwe_stats[cwe] = {"TP":0,"FP":0,"FN":0,"TN":0}
        cwe_stats[cwe][label.upper()] += 1
print(f"\n{'CWE':<12}{'TP':>5}{'FP':>5}{'FN':>5}{'TN':>5}  Recall  Prec")
for cwe in sorted(cwe_stats):
    c = cwe_stats[cwe]
    r = c["TP"]/(c["TP"]+c["FN"]) if (c["TP"]+c["FN"])>0 else 0
    p = c["TP"]/(c["TP"]+c["FP"]) if (c["TP"]+c["FP"])>0 else 0
    print(f"{cwe:<12}{c['TP']:>5}{c['FP']:>5}{c['FN']:>5}{c['TN']:>5}  {r:.2f}    {p:.2f}")

print(f"\nSample FPs (first 15):")
for cwe, cls in sorted(details["fp"])[:15]:
    print(f"  {cwe}/{cls}")
if len(details["fp"]) > 15:
    print(f"  ... ({len(details['fp'])} total)")
