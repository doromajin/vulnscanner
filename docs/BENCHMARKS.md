# Benchmarks

How VulnScanner's detection accuracy is measured, how to reproduce each number, and
what is not yet reproducible from this repository.

Third-party benchmark corpora are **not bundled** (licensing/size); download them
yourself into the paths below. Result JSON files are git-ignored (`*.json`).

**Read this first.** The figures are recorded snapshots, each with the date it was
measured. They are not re-measured on every commit. Benchmarks are also tuned against
during development, so they overstate real-world accuracy. For real-world precision see
"Real-OSS precision" at the end.

Score definitions: OWASP Benchmark Score = TPR - FPR. Juliet/SecuriBench use
method-level scoring (finding inside `bad()` = TP, inside `good()` = FP).

## OWASP Benchmark (Java)

- Corpus: OWASP Benchmark v1.2, placed at `owasp_benchmark/` (expects `expectedresults-1.2.csv`)
- Run: `python owasp_score.py`
- Last recorded: **+0.943** (TPR 94.3%, FPR 0%), 2026-07-09. Stale: needs re-measurement.

## OWASP Benchmark for Python

- Corpus: placed at `benchmark_python/` (expects `expectedresults-0.1.csv`)
- Run: `python benchmark_python_score.py [--verbose]`
- Last recorded value: not documented with a date in this repo. Re-measure before quoting any number.

## Juliet Test Suite, Java (CWE23 / CWE80 / CWE89)

- Last recorded 2026-10-29: TP=4646, FP=20, FN=304, TN=3310, Precision 0.996, Recall 0.939, F1 0.966
- The 20 remaining FPs are all `Environment_*_31/_42` variants (`System.getenv` is deliberately not a taint source).
- Scan one CWE directory at a time (CWE89 takes ~17-20 min, CWE23/80 ~9 min):
  `python -m vulnscanner.cli scan <juliet>/Java/src/testcases/<CWE dir> -o out.json`
- **Gap:** the Java scoring script (`score_juliet_v2.py`) currently lives outside this repository and must be added before this number is independently reproducible.

## Juliet Test Suite, C/C++

- Run: `python juliet_c_score.py <juliet_root> --workers 4 [--cwe CWE121] [--shard i/N]`
- Last recorded: recall 12.1% (4721/39137) with CWE78/121/122/134 covered. Low recall is expected: most CWEs have no rules yet. The measurement is memory-heavy; use fewer workers on small machines.

## SecuriBench Micro (Java)

- Last recorded 2026-10-29: TP=95, FP=4, FN=13, TN=11, Precision 0.960, Recall 0.880, F1 0.918
- The remaining FPs are cases that need predicate/path analysis (correlated booleans) or threading analysis; remaining FNs need alias analysis, reflection, or deeper interprocedural analysis.
- **Gap:** the scoring script (`score_securibench.py`) is outside this repository, as above.

## Internal regression set

- `python recall_check.py`: 60 hand-written cases (40 vulnerable, 20 safe), checks both recall and precision.
- Last recorded: TP=40, FP=0, FN=0, TN=20. Because the cases are authored by the same developer as the rules, this guards against regressions and does not measure generalization.

## Real-OSS precision

Benchmarks do not predict real-world false-positive rates. A manual-label measurement on
real OSS repositories (2026-11-17) gave a strict precision of about 27.7% (18-37% across
CI), with an upper bound near 55%. The main FP sources are dynamic import/exec patterns
and C/C++ rules. Treat benchmark numbers above as an upper bound on real-world quality.

## Known open items

1. Re-measure OWASP Java and Python, and record dated results.
2. Move the Juliet and SecuriBench scoring scripts into the repository.
3. Add a one-command runner that regenerates this table.
