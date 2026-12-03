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
- Re-measured 2026-12-03 (929 s, 2740 cases, `trustbound` excluded): TP=1332, FP=0, TN=1282, FN=0 -> **+1.000** (TPR 100%, FPR 0%). Earlier record: +0.943 (2026-07-09).
- Overfitting audit (2026-12-03): no OWASP-specific class/method names are hard-coded in `vulnscanner/`. The one benchmark-specific source, `getTheParameter` (SeparateClassRequest wrapper), is externalized in `custom_taint_sources.json` as required. The `readLine`/`getString` any-qualifier sources are broad and apply to every Java project, so they may raise real-world FPs; real-OSS impact is not yet measured.
- **Caution:** a perfect score on a synthetic benchmark that the rules were developed against is not evidence of real-world accuracy, and it may indicate overfitting to the benchmark's structure. See "Real-OSS precision" below, and do not quote this number without that context.

## OWASP Benchmark for Python

- Corpus: placed at `benchmark_python/` (expects `expectedresults-0.1.csv`)
- Run: `python benchmark_python_score.py [--verbose]`
- History: +0.992 on 2026-07-16 (commit ec2883e); regressed to +0.873 by af56ab1 (2026-07-22), whose "clean receiver stays clean" rule ignored tainted arguments (TP 379, FN 55).
- Fixed 2026-12-03 (1230 cases, `trustbound` excluded): TP=434, FP=0, TN=759, FN=0 -> **+1.000**. The fix is general: a clean receiver stays clean only when every argument is clean, ConfigParser keys written with `set()` are resolved, and `StringIO.write()` taint survives `getvalue()`. Tests cover TP and FP cases. Real-OSS rescan of 3 Python repositories (219 findings) was identical before and after.
- CI regression gate: `.github/workflows/ci.yml` clones BenchmarkPython at a pinned commit and runs `python benchmark_python_score.py --min-score 0.95` (Python 3.12 job), so a drop like the 07-22 one fails the build.
- The same caution as the Java score applies: a perfect score on a benchmark the rules were developed against is not evidence of real-world accuracy.

## Juliet Test Suite, Java (CWE23 / CWE80 / CWE89)

- Last recorded 2026-10-29: TP=4646, FP=20, FN=304, TN=3310, Precision 0.996, Recall 0.939, F1 0.966
- Re-measured 2026-12-03 with the in-repo `score_juliet.py`: CWE23 TP=556 FP=0 FN=104 TN=444 and CWE80 TP=990 FP=0 FN=0 TN=666, both identical to the record above. CWE89 (scanned as s01..s04 separately, 4 workers each, results merged): TP=3100 FP=20 FN=200 TN=2200, identical to the record. Run CWE89 per subdirectory: one scan of the whole directory (32 MiB of Java) needs about 1.8 GB per worker and exhausted a 15.5 GB machine; split into s01..s04 the per-worker peak stayed at 350-535 MB and the four scans took 221+183+284+197 s (about 15 min in total).
- The 20 remaining FPs are all `Environment_*_31/_42` variants (`System.getenv` is deliberately not a taint source).
- Scan one CWE directory at a time (CWE89 takes ~17-20 min, CWE23/80 ~9 min):
  `python -m vulnscanner.cli scan <juliet>/Java/src/testcases/<CWE dir> -o out.json`
- Scoring: `python score_juliet.py <results.json>` (scores one CWE per result file; sum the counts to combine). Set `JULIET_JAVA_TESTCASES` to the `Java/src/testcases` directory of your Juliet copy.

## Juliet Test Suite, C/C++

- Run: `python juliet_c_score.py <juliet_root> --workers 4 [--cwe CWE121] [--shard i/N]`
- Last recorded: recall 12.1% (4721/39137) with CWE78/121/122/134 covered. Low recall is expected: most CWEs have no rules yet. The measurement is memory-heavy; use fewer workers on small machines.

## SecuriBench Micro (Java)

- Last recorded 2026-10-29: TP=95, FP=4, FN=13, TN=11, Precision 0.960, Recall 0.880, F1 0.918
- Re-measured 2026-12-03 with the in-repo `score_securibench.py` after the Python taint and Java deserialization fixes: identical result (TP=95, FP=4, FN=13, TN=11, F1 0.918).
- The remaining FPs are cases that need predicate/path analysis (correlated booleans) or threading analysis; remaining FNs need alias analysis, reflection, or deeper interprocedural analysis.
- Scoring: `python score_securibench.py <results.json>`. Set `SECURIBENCH_ROOT` to the directory that holds the answer key `index.html`.

## Internal regression set

- `python recall_check.py`: 60 hand-written cases (40 vulnerable, 20 safe), checks both recall and precision.
- Last recorded: TP=40, FP=0, FN=0, TN=20. Because the cases are authored by the same developer as the rules, this guards against regressions and does not measure generalization.

## Real-OSS precision

Benchmarks do not predict real-world false-positive rates. A manual-label measurement on
real OSS repositories (2026-11-17) gave a strict precision of about 27.7% (18-37% across
CI), with an upper bound near 55%. The main FP sources are dynamic import/exec patterns
and C/C++ rules. Treat benchmark numbers above as an upper bound on real-world quality.

## Benchmark dependence of any-qualifier taint sources

`readLine` and `getString` are registered in `custom_taint_sources.json`
(`any_qualifier_taint_methods`), so they are taint sources on any receiver. A/B on
2026-12-03 (same code, only those two entries removed, Juliet CWE89 subdirectory s01,
4 workers):

| Variant | TP | FP |
|---|---|---|
| registered (current) | 860 | 2 |
| removed | 560 | 48 |

On 7 real or intentionally vulnerable Java repositories the two entries changed one
finding (a MEDIUM log-injection line in java-sec-code). So the Juliet recall depends
on them (socket `readLine`, JDBC `getString`), while the real-world effect is unmeasured:
no JDBC-heavy real application was available locally. The risk is false positives from
`readLine` on files/config and `getString` on constants. Narrowing them to receivers
known to be sockets/stdin/`ResultSet` is listed below.

## Known open items

1. Investigate the OWASP Java 100% result for benchmark-specific rules (see the overfitting checks in CLAUDE.md), and re-run `recall_check.py` and a real-OSS rescan alongside it.
2. Narrow `readLine` / `getString` to receivers of known provenance (see above).
3. Add a one-command runner that regenerates this table.
