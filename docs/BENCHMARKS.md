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

## OWASP Benchmark (Java), regression suite

**Use:** a synthetic regression suite (run by hand, about 15 minutes; there is no Java gate in CI yet, only the Python one below). **Not** accuracy evidence and not a KPI: the rules were tuned on it, the corpus is generated (its 1332 positives come from a small number of templates, so they are not independent samples and the "0 missed of 1332" bound is not an honest interval), and `trustbound` is excluded, so the population was cut by us.

- Corpus: OWASP Benchmark v1.2, placed at `owasp_benchmark/` (expects `expectedresults-1.2.csv`)
- Run: `python owasp_score.py`
- Re-measured 2026-12-03 (929 s, 2740 cases, `trustbound` excluded): TP=1332, FP=0, TN=1282, FN=0 -> **+1.000** (TPR 100%, FPR 0%). Earlier record: +0.943 (2026-07-09).
- Overfitting audit (2026-12-03): no OWASP-specific class/method names are hard-coded in `vulnscanner/`. The one benchmark-specific source, `getTheParameter` (SeparateClassRequest wrapper), is externalized in `custom_taint_sources.json` as required. The `readLine`/`getString` any-qualifier sources are broad and apply to every Java project, so they may raise real-world FPs; real-OSS impact is not yet measured.
- **Caution:** a perfect score on a synthetic benchmark that the rules were developed against is not evidence of real-world accuracy, and it may indicate overfitting to the benchmark's structure. See "Real-OSS precision" below, and do not quote this number without that context.

## OWASP Benchmark for Python, regression suite

Same use as the Java suite above: a regression gate, not accuracy evidence.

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
- After narrowing `readLine`/`getString` to receivers of known provenance (2026-12-03, see below), CWE89 is TP=3000 FP=30 FN=300 TN=2190 (s02: 800 to 700 TP, 8 to 18 FP; s01, s03, s04 unchanged). Re-run 2026-12-04: CWE23 is TP=504 FP=0 FN=156 TN=444 (was 556/0/104/444) and CWE80 is TP=886 FP=0 FN=104 TN=666 (was 990/0/0/666). The same drop appears at HEAD before the 2026-12-04 cross-file change, so it comes from the readLine/getString narrowing: 52 + 104 Juliet variants that read through a copy of a reader or a result set are no longer tainted. Summed with CWE89, the Java Juliet total is TP=4390 FP=30 FN=560 TN=3300 (recall 0.887).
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

Benchmarks do not predict real-world false-positive rates. The only committed ground truth
is `recall/real_world/oss_labels.json`: every non-INFO finding on four OSS repositories at
pinned commits (bludit, Lychee, kimai, healthchecks), each with a verdict. One script,
`python recall/real_world/precision.py`, computes precision from it; quote numbers from
there and nowhere else.

Definition: precision = TP / (TP + FP + HARDENING), with DEP_ADVISORY (a different kind of
finding) and UNTRIAGED (not yet looked at) left out of the denominator. Labelled
2026-12-03 (three Lychee findings added 2026-12-04), all 83 findings triaged:

| Repo | TP | FP | HARDENING | DEP_ADVISORY |
|---|---|---|---|---|
| bludit | 5 | 3 | 2 | 0 |
| Lychee | 0 | 2 | 3 | 1 |
| kimai | 0 | 2 | 12 | 1 |
| healthchecks | 0 | 44 | 8 | 0 |
| total | 5 | 51 | 25 | 2 |

Precision is 5/81 = 6.2% (95% Wilson CI 2.7-13.6%); the looser TP/(TP+FP) is 5/56 = 8.9%.
Most findings are CSRF-exempt endpoints that use API keys or signed links, `assert` used
for typing, and SHA-1 used as a lookup key. Four repositories and five TPs is a small
sample; read the interval, not the point value.

The earlier figure of "about 27.7% strict, upper bound near 55%" (a manual-label run on
2026-11-17) cannot be reproduced from the committed labels: its raw data was never
committed and its denominator was not defined. It is withdrawn. The same five TPs give
anywhere from 6% to 56% depending on the denominator, which is why the definition is now
fixed in one script. The 35 other repositories listed in `docs/repos_manifest.md` have
no per-finding labels, so they say nothing about precision.

### Unseen repositories (2026-12-03 scan, fixes 2026-12-04)

Four repositories that are not in any test or label file were scanned once (CTFd, FreshRSS,
jpetstore-6, openmrs-core; 784 findings). All 25 CRITICAL findings were checked: none is a
real weakness. Three false-positive types were fixed, and the same repositories re-scanned:

| Fix | Change in findings |
|---|---|
| `JAST-SQL-002` no longer fires on a typed JPA Criteria query object (checked per method) | openmrs-core 413 to 210 (203 fewer) |
| `CSRF-002` accepts a `form.nonce()` field and a project-wide session-token check hook | CTFd 58 fewer |
| `AUTH-001` recognises `*_only` decorators such as `authed_only` / `admins_only` | CTFd 9 fewer |

No finding appeared that was not there before, and seven earlier Java repositories are
unchanged (one new advisory line on halo's `package.json`). Only HIGH and CRITICAL samples
were reviewed, not every finding; these repositories are now development data, so a further
unseen set is needed to measure the next round. Still open from that scan: Java interface
methods named `eval` reported as `CMD-004` (16 CRITICAL), and vendored `lib/` directories
not treated as third-party code.

## Benchmark dependence of any-qualifier taint sources

`readLine` and `getString` are registered in `custom_taint_sources.json`
(`any_qualifier_taint_methods`). A/B on 2026-12-03 (same code, only those two entries
removed, Juliet CWE89 subdirectory s01, 4 workers):

| Variant | TP | FP |
|---|---|---|
| registered on any receiver | 860 | 2 |
| removed | 560 | 48 |

On 7 real or intentionally vulnerable Java repositories the two entries changed one
finding (a MEDIUM log-injection line in java-sec-code), so Juliet recall depended on
them while the real-world effect was unmeasured (no JDBC-heavy real application was
available locally).

They are now tainted only when the receiver is traced to external input
(`"receiver"` key in the JSON; `_mark_receiver_sources` in `ast_java.py`): a reader built
from `Socket`/`URLConnection.getInputStream()` or `System.in`, and a `ResultSet`
(declared as one, or from `executeQuery()`/`getResultSet()`). File readers, resource
bundles and JSON objects are no longer sources. Effect: Juliet CWE89 TP 3100 to 3000
(all of the loss is the `File_*` variants, which read the tainted value from a file) and FP
20 to 30; 7 real Java repositories unchanged; `recall_check.py` 81/81.

The 10 new FPs are `File_*_31/_42`, the same weakness as the existing `Environment_*_31/_42`
FPs: the value is copied through a local (`dataCopy`) and the AST analyzer cannot decide
the good-flow line is clean, so the regex rule SQL-001 reports it. Previously the file value
was tainted and the AST verdict hid that regex finding; with the file source dropped, the
regex fallback shows through.

## Known open items

1. Investigate the OWASP Java 100% result for benchmark-specific rules (see the overfitting checks in CLAUDE.md), and re-run `recall_check.py` and a real-OSS rescan alongside it.
2. Make the `_31/_42` (copy-through-local) good flows decide CLEAN in the AST analyzer, which would remove the 30 remaining Juliet FPs.
3. Add a one-command runner that regenerates this table.

## Development and evaluation repositories

`recall/real_world/splits.json` lists which real repositories were used to change rules (19 so far) and which are held back for a final measurement (18). The earlier "unseen" scans became development data as soon as a rule was changed because of them, so the 6.2% precision above is a development-set number, not an evaluation-set number. The next fresh clones go into `evaluation` and are scanned once.

## Known-CVE repositories (2026-12-06)

Four repositories checked out just before the fix of a published advisory (`recall/real_world/cve_ground_truth.json`): whoogle-search, OctoPrint, OHDSI WebAPI, OpenRefine. A finding counts when it lies in or within 6 lines of a changed hunk of the fix commit. Result: 2 detected (whoogle: unsafe deserialization; OpenRefine: JDBC URL built from input), 1 partial (OctoPrint: shell=True in events.py found, util/files.py not), 1 missed (WebAPI SQL injection). Extended the same day with dtale, jeecg-boot, motioneye and dataease (same rule, no rule changes): dtale missed, jeecg-boot CVE-2022-45206 missed and CVE-2022-45207 detected (MyBatis XML mapper), motioneye and dataease have no fix commit in their advisories so they could not be judged. Totals over the 7 judgeable cases: 3 detected, 1 partial, 3 missed (Python 1 detected + 1 partial + 1 missed; Java 2 detected + 2 missed). That is n=7 and says little about recall; it shows only that Python and Java real-world detections are not zero. These four are the first evaluation entries in `splits.json`. No rule was changed because of them: the misses are recorded here and fixed only after the whole set is measured.

## Same checkouts, other tools (2026-12-06)

Semgrep 1.188.0 (`--config p/security-audit`, metrics off) and Bandit 1.9.4 (Python only) on the six repositories that have a fix commit, with the same hit rule. Per case, hit or miss: whoogle (VulnScanner hit, Semgrep hit, Bandit hit), OctoPrint (hit, hit, hit; VulnScanner only in events.py), WebAPI (miss, miss), OpenRefine (hit, miss), dtale (miss, miss, miss), jeecg-boot (hit for one of two CVEs, miss). VulnScanner hits 4 of 6 repositories, Semgrep 2 of 6, Bandit 2 of 3 Python ones. The number of findings is very different: VulnScanner reports 87 / 508 / 37 / 114 / 79 / 435, Semgrep 36 / 35 / 5 / 25 / 23 / 79, Bandit 98 / 194 / 1179 on the Python ones. So VulnScanner finds somewhat more of these seven cases and reports several times as many findings; nothing here shows it is more precise, because the findings outside the fix hunks are not labelled for any tool. n is 6, the CVEs were chosen from the advisory list by hand, and only the registry rule pack of Semgrep was tried.

### Update with three more repositories (2026-12-06)

LLaMA-Factory v0.9.0, conductor v3.21.12 and openhab-webui 4.2.0 were added, same rule, no rule changes. VulnScanner missed LLaMA-Factory and conductor and hit openhab-webui (JAST-PATH-001); Semgrep hit all three; Bandit hit LLaMA-Factory. Over the 9 repositories with a fix commit, VulnScanner hits 5 and Semgrep hits 5, so the earlier 4-versus-2 reading above does not hold with more cases: it is a tie, and the sets differ (VulnScanner alone: OpenRefine, jeecg-boot; Semgrep alone: LLaMA-Factory, conductor). VulnScanner reports 3 to 10 times as many findings as Semgrep on every repository. Python only: VulnScanner 2 of 4 (whoogle, OctoPrint partial), Bandit 3 of 4.

### Blind precision sample, VulnScanner versus Semgrep (2026-12-06)

20 findings per tool were drawn at random (seed 20261206) from the nine known-CVE checkouts: VulnScanner HIGH/CRITICAL (428 findings) and Semgrep ERROR/WARNING (253 findings). The 40 were shuffled and labelled from five lines of code context before the tool and the rule were looked at (`recall/real_world/cve_sample_labels.json`). Result, TP / (TP + FP + HARDENING) with cannot-tell cases left out: VulnScanner 1/15 = 7% (95% CI 1.2-30%, 5 cannot-tell), Semgrep 2/19 = 11% (95% CI 2.9-31%, 1 cannot-tell). The intervals overlap almost completely, so this does not separate the tools. It does say that neither is precise on these repositories: roughly nine in ten findings of either tool are not a real weakness. Limits: five lines of context is little, one person labelled, the three real weaknesses found (two for Semgrep, one for VulnScanner) are all of the same kind, a trust-all certificate manager or a hard-coded default password, and VulnScanner reports 428 HIGH/CRITICAL findings against 253 for Semgrep, so the absolute number of false findings is higher for VulnScanner.

### Fixes driven by the blind sample (2026-12-06)

Three false-positive types seen in the sample were fixed: an unqualified `execute()` helper and bound arguments (a lambda that binds values, `stmt.bind(x)`) were treated as SQL text (JAST-SQL-001); a method name that merely contains the letters of `jsonp`, such as `addJsonParameter`, was treated as a JSONP sink (JAST-JSONP-001); Flask-Principal `@perm.require(...)` decorators were not recognised as authorisation (AUTH-001). Effect: conductor 494 to 439 findings (JAST-SQL-001 -31, JAST-JSONP-001 -24), OctoPrint 508 to 463 (AUTH-001 -45), the other seven known-CVE repositories unchanged, nothing new anywhere, Juliet CWE89 unchanged at TP=3000 FP=30. The known-CVE hit or miss status of every repository is unchanged. Because the fixes came from conductor and OctoPrint, those two moved from `evaluation` to `development` in `splits.json` (9 evaluation entries left). The remaining JAST-SQL-001 findings in conductor (44 of the 75) are not explained yet.

### Re-measurement on repositories the fixes were not based on (2026-12-06)

After commit 468a4a4 the seven known-CVE repositories that none of the fixes came from (whoogle-search, WebAPI, OpenRefine, dtale, jeecg-boot, LLaMA-Factory, openhab-webui) were scanned again. Result: identical to the first scan, the same number of findings in every repository and the same hit or miss in every one. So the three fixes, which removed 55 findings in conductor and 45 in OctoPrint, did nothing on the other seven: they did not generalise there, and they did not lose any detection or add any finding. The fixes are specific to code shapes found in those two repositories (a binding lambda in a DAO helper, a `jsonp` substring, a `perm.require()` decorator), which is what a handful of repositories can be expected to give. The real-world false-positive rate of the tool is therefore not shown to have moved.

### Second batch of known-CVE repositories (2026-12-06)

Ten more repositories (five Python: changedetection.io, cookiecutter, nbgitpuller, binderhub, apkleaks; five Java: shiro, docker-commons-plugin, pf4j, git-server-plugin, ff4j), each checked out at the parent of its fix commit, scanned once by VulnScanner, Semgrep (p/security-audit) and, for Python, Bandit. No rule was changed. Hit rule as before. VulnScanner hit 2 of 10 (apkleaks, ff4j), Semgrep 0 of 10, Bandit 3 of 5 Python (nbgitpuller, binderhub, apkleaks). Two repositories produced no finding at all from any tool (pf4j, git-server-plugin). A hit only means a finding sits in or near a changed hunk: several of the hits are generic subprocess warnings (Bandit B603/B607, B605), not a description of the actual flaw, so these counts overstate detection for every tool. Together with the first batch (9 repositories with a fix commit), over 19 repositories VulnScanner hit 7, Semgrep 5 and Bandit 6 of 9 Python ones. Details: `recall/real_world/cve_ground_truth.json`.

### Strict reading of the hits (2026-12-06)

Every hit of the 19 known-CVE repositories was read again against what the fix changed. Strict means a rule of the matching weakness class sits on the flawed line. Result: VulnScanner 7 of 19 (unchanged), Semgrep 5 of 19 (unchanged), Bandit 4 strict plus 2 generic of 9 Python repositories (the generic ones are B603/B607 on every subprocess call, which fits any command-injection fix and was dropped to a separate class). So the stricter reading changes only Bandit's number; the VulnScanner and Semgrep hits were all on the flawed line. VulnScanner misses 12 repositories; of them Semgrep hits LLaMA-Factory and conductor, and VulnScanner alone hits OpenRefine, jeecg-boot, apkleaks and ff4j. Ten repositories are missed by all three tools (WebAPI, dtale, changedetection.io, cookiecutter, nbgitpuller, binderhub, shiro, docker-commons-plugin, pf4j, git-server-plugin). Limits: one reader, the weakness class was taken from the advisory, and a hit on the right line does not show the tool found the whole attack path.

### Fixes for the two repositories only Semgrep hit (2026-12-06)

Measurement was complete and written down before any rule was touched. The two causes:

- **LLaMA-Factory (CVE-2024-52803):** `from subprocess import Popen` was not resolved to `subprocess.Popen`, so the `shell=True` check never ran on `Popen(..., shell=True)`. Imported names (and `as` aliases) are now resolved; `AST-CMD-002` fires at `runner.py:316`.
- **conductor (CVE-2025-26074):** the script-engine rule required request-tainted text. In the flawed code the script arrives as a method parameter from stored workflow definitions. A new `JAST-SCRIPT-002` (MEDIUM) reports a script engine evaluating non-literal text, without claiming reachability. It fires at `ScriptEvaluator.java:54`, within the six-line window of the fix hunk.

Over every cloned repository the two changes add 12 findings: 5 `JAST-SCRIPT-002` in conductor, 1 in LLaMA-Factory, and 6 `AST-CMD-002` in datasette (5) and healthchecks (1), where the shell command is operator- or admin-defined (hardening class, not vulnerability). LLaMA-Factory moves from the evaluation set to development (conductor already was); 18 evaluation repositories remain. Tests: 2349 passed, recall_check 81/81, self-scan clean. The hit counts after this fix are not comparable with the earlier tool comparison, because rules were changed after seeing those two repositories.

### Second blind sample, after the fixes (2026-12-06)

A new draw (seed 20261207, 20 findings per tool) from the same nine known-CVE checkouts, using the code after 85b8cc8: VulnScanner HIGH/CRITICAL (365 findings, 428 before the fixes) and Semgrep ERROR/WARNING (253). Labelled from five lines of context before the tool and rule were looked at (`recall/real_world/cve_sample2_labels.json`). TP / (TP + FP + HARDENING), cannot-tell left out: VulnScanner 2/13 = 15% (95% CI 4-42%, 7 cannot-tell), Semgrep 2/18 = 11% (95% CI 3-33%, 2 cannot-tell). The first sample gave 7% and 11%. The intervals overlap each other and the first sample, so no improvement and no difference between the tools can be claimed. The real weaknesses found were a pickle load of request data (whoogle), a trust-all certificate manager (conductor) and two JDBC connections built from a user-supplied URL (OpenRefine) for VulnScanner.

What the VulnScanner part shows: 5 of the 20 findings are `AUTH-002` on jeecg controllers (all cannot-tell from five lines, the framework filter that may guard them is not in view), and 3 are `JAST-SQL-001` in conductor on `execute(connection, CONSTANT, ...)` calls, which are false. These two rule types are the largest identifiable sources of unreliable findings, the same ones that were already listed as open. Nothing was changed after this sample. Limits as before: one reader, five lines of context, nine repositories of which three (conductor, OctoPrint, LLaMA-Factory) were influenced by earlier fixes.

### Evaluation set only (2026-12-06)

Counted over the 16 evaluation repositories that have a fix commit (18 entries, minus motioneye and dataease, whose advisories list no fix commit): VulnScanner has a strict hit in 6 (whoogle, OpenRefine, jeecg-boot, openhab-webui, apkleaks, ff4j), 6/16 = 37.5% (95% Wilson CI 18.5-61.4%). Over all 19 repositories with a fix commit it is 7/19 = 36.8% (19.1-59.0%); the seventh hit, OctoPrint, is development data. This is a share of known weaknesses found (recall-like), not a precision, and it was measured before the LLaMA-Factory and conductor fixes. Semgrep was run on nine of the repositories only, so no Semgrep figure is given for this set. For comparison the OWASP Java suite reports 0 missed of 1332; the two numbers describe the same detector on different populations, which is why the OWASP figure is kept out of the accuracy claims.

