# Ablation Preregistration

Written 2026-12-06, before any ablation was run.

## Purpose
Identify branches in VulnScanner that contribute to OWASP Benchmark scores
but not to real-world OSS detection.

## Target branches
| # | Tag | Branch | Location | Disable in 1 line |
|---|-----|--------|----------|-------------------|
| 1 | A | Python 4 source names | custom_taint_sources.json | Delete 4 entries |
| 2 | A | getTheParameter | custom_taint_sources.json | Delete 1 entry |
| 3 | C | readLine (stream receiver) | custom_taint_sources.json | Delete 1 entry |
| 4 | C | getString (resultset receiver) | custom_taint_sources.json | Delete 1 entry |
| 5 | C | Properties.getProperty() source | ast_java.py:2038 | `if q and q != "System":` -> `if False:` |
| 6 | B | mreq, hreq as request | ast_java.py:55 | Delete 2 names |

## Excluded (not 1-line disable)
- Pass 3 (_compute_method_local_clean)
- JAST-SQL-SAFE suppression
- trustbound / securecookie (already excluded from measurement)
- getenv SAFE suppression

## Judgement rules

### Source branches (#2-#6)
Disable -> a benchmark TP count drops by 5% or more AND Java 5-repo findings change by less than 0.5% (4 or fewer)
-> "benchmark-dependent branch"

### Python branch (#1)
Disable -> OWASP Python TP drops (any amount) AND Python-repo findings change by about 0
-> "benchmark-dependent branch"

### Suppression branches (if tested)
Disable -> OWASP Java FP increases AND Java 5-repo findings change by less than 0.5%
-> "benchmark-biased suppression"

## Baseline
- OWASP Java: TP=1332 FP=0 TN=1282 FN=0 (trustbound excluded), recorded 2026-12-03; re-measured on the ablation branch before the first run
- OWASP Python: TP=434 FP=0 TN=759 FN=0
- Java 5 repos (conductor, openmrs-core, shopizer, halo, jpetstore-6), whole-repo findings, measured 2026-12-06 at a2d278a: 921 (444 + 195 + 248 + 22 + 12). 0.5% = 4 findings.
- Python repos (CTFd 261, healthchecks 52, netbox 113, OctoPrint 463, LLaMA-Factory 109), measured the same way: 998. 0.5% = 4 findings.
- All 19 development repos: 2251 findings (CRITICAL 19, HIGH 229, MEDIUM 772, LOW 1027, INFO 204).

## Procedure
1. Create local branch `ablation-test` (never pushed)
2. For each branch: disable -> run the benchmarks -> record TP/FP
3. For branches passing the benchmark criterion: run the Java 5 repos -> record findings delta as a set of (rule_id, path, line, severity), with both `added` and `removed`
4. For #1: run OWASP Python -> record TP/FP
5. Restore, report results, delete the branch

Only the 19 development repositories are run. The evaluation repositories are not touched.

## Amendments made before any measurement

1. **#5 direction.** `if False:` removes the `Properties.getProperty()` source; it narrows, it does not widen. `System.getProperty()` is excluded separately by `_is_excluded_jvm_source` and is not affected.
2. **Which benchmark to read.** #3, #4 and #5 were added to fix Juliet cases (commits 8bd4f07, b3d6f0a) and #6 to fix a SecuriBench case (3ddb36b). OWASP Java may not move even when a branch is benchmark-driven. For every source branch, record OWASP Java, Juliet Java (CWE23, CWE80, CWE89; corpus at /c/tmp/juliet-java) and SecuriBench, and apply the 5% rule to each; report which benchmark moved. #2 is read on OWASP Java, #1 on OWASP Python.
3. **Denominators.** Java 5 repos = 921, Python repos = 998 (above). Counts are whole-repo, so they include non-Java or non-Python files in those repositories.

## Predictions (written before measurement)
| # | Prediction |
|---|---|
| 3 readLine | OWASP Java TP change under 1%. Juliet TP drops clearly (the 2026-12-04 narrowing alone cost 156 CWE23/80 variants). Java 5 repos change 4 or fewer. |
| 4 getString | OWASP Java no change. Juliet CWE89 TP drops. Java 5 repos change 4 or fewer. |
| 5 getProperty | OWASP Java TP drops a little or not at all. Juliet CWE80 may drop. Java 5 repos change 4 or fewer. |
| 2 getTheParameter | OWASP Java TP drops clearly (the SeparateClassRequest cases). Java 5 repos change 0. |
| 6 mreq/hreq | SecuriBench TP drops by one case; OWASP Java unchanged. Java 5 repos change 0. |
| 1 Python 4 names | OWASP Python TP drops clearly. Python repos change 0 (the names occur in no cloned repository). |

## Order
#3, #4, #5, #2, #6, #1.
