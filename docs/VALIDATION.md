# Snort detection lab validation record

The working demo processes saved synthetic packet captures and creates a standalone HTML dashboard. The optional ELK pipeline still needs an end-to-end run.

## Full demo verification

On 30 December 2026, the complete demo ran from a clean copy on macOS with Python 3.15.2 and Snort 3.13.3.0. The rebuilt captures, labels, logged alerts, evaluation, incident reports and HTML dashboard matched the saved files byte for byte. All 31 tests passed without skips. The optional ELK services were outside this check.

The evaluator checks each alert against the scenarios in its capture. It rejects an alert if the source and time window match zero or multiple scenarios. The client address may appear on either side of a connection. A regression test covers an unmatched alert paired with a duplicate match, a case that checking only totals would miss.

To repeat this check in a fresh clone, run the [demo and tests](../README.md#run-the-demo), then run `git diff --exit-code -- captures/ evidence/ dashboard/`. Review any changes with the installed Snort version recorded.

## Offline replay

In a separate replay on 30 December 2026, a fresh run of Snort 3.13.3.0 processed all three committed packet captures under both rule sets. All six alert files, the evaluation and both incident reports matched the saved files byte for byte. Each of the 79 alerts matched exactly one labeled scenario. All 17 Python correlator tests passed.

| Measure | Baseline | Tuned |
| --- | ---: | ---: |
| Attack scenarios detected | 11/25 (44%) | 20/25 (80%) |
| Benign scenarios with at least one alert | 6/10 | 0/10 |
| Alerts | 59 | 20 |

The 39 fewer alerts represent a 66.1% reduction in alert volume. The correlator grouped the 20 tuned alerts into incidents of 10, 9 and 1 alerts. No analyst timing study was performed. Replaying the tuning set checks reproducibility. Performance on unfamiliar attacks remains unmeasured.

The dashboard is a standalone HTML report. Earlier descriptions of a running ELK pipeline, Kibana filtering speed and endpoint log integration were unverified. No ELK services were used in this replay.

To repeat the comparison in a fresh checkout, run the following from the repository root. The evaluator reads the existing captures and replaces the generated evidence files. An empty final diff means the tracked evidence is unchanged.

```bash
python3 -B scripts/evaluate.py
python3 -B scripts/snort_correlator.py --log evidence/attack.alerts.json --log evidence/benign.alerts.json --log evidence/evasion.alerts.json --out-json evidence/incidents.json --out-md evidence/incidents.md
python3 -B -m unittest discover -s tests -p 'test_correlator.py'
git diff --exit-code -- evidence/
```

## Evidence review · 29 December 2026

Codex checked revision `07f7631f` of the original private repository. For each saved alert, the review matched the capture, whole-second time window and client address in either direction against the [answer key](../captures/ground_truth.json). Each of 79 alerts matched exactly one scenario. All scenario counts and verdicts agreed with the [evaluation](../evidence/evaluation.json).

| Saved result | Baseline | Tuned |
| --- | ---: | ---: |
| Alerts | 59 | 20 |
| Malicious scenarios detected | 11/25 | 20/25 |
| Benign scenarios flagged | 6/10 | 0/10 |

Of the 25 malicious scenarios, eight stayed detected, 12 gained coverage, three lost coverage and two stayed undetected. The [tuning notes](TUNING.md) explain the trade-offs. The same captures informed tuning and evaluation. These results describe only this fixture.

## Original Python check

Codex ran the command below under Python 3.12.16 using the committed test, correlator and dashboard builder in a temporary directory. All 14 tests passed. Run it from the repository root to repeat the check.

```bash
git rev-parse HEAD
python3 --version
python3 -m unittest discover -s tests -p 'test_correlator.py' -v
```

This original suite covered Python logic only. The parser maintenance below addresses the earlier malformed-port finding.

## Port validation and regression results

Codex updated the [parser](../scripts/snort_correlator.py) and [test suite](../tests/test_correlator.py) in a working copy using Python 3.15.2. The command above now runs 17 tests. All 17 passed. The updated source and tests on GitHub were compared with the tested copies.

| Check | Observed result |
| --- | --- |
| Invalid port values in both fields | Rejected 14 malformed records and retained the next valid alert |
| Port boundaries | Accepted null, 0 and 65535. The existing missing-port test also passed |
| Incident window | A 60-second gap stayed in one incident. A 61-second gap started another |
| Saved alerts | Loaded all 79 baseline and tuned alerts with zero rejections |
| Incident output | The 20 tuned alerts produced three incidents equal to the saved JSON report |

This is a regression check against existing evidence. It does not establish detection performance on unseen traffic.

## Open checks and acceptance criteria

- **Independent evaluation.** Freeze the rules at a named commit. Have a separate reviewer prepare labeled, authorized offline captures that were never used in tuning. Report the raw counts, misses and false alarms separately. Require exactly one assignment per alert before scoring.
- **ELK integration.** Follow the [ELK setup](../elk/README.md) in an isolated local environment. For this snapshot, verify 20 tuned events in a clean index, compare timestamps and rule IDs to saved alerts, then check whether a restart duplicates data. Save a redacted Kibana view and counts. The HTML dashboard alone cannot validate ingestion.

## Additional Python verification

Codex reran all 14 correlator tests on the local checkout at `adb7162` with Python 3.15.2. All passed. A separate 60-second window check grouped three events into two incidents with counts of 2 and 1. The [reproduction steps](CONTRIBUTIONS.md#incident-grouping-check) include the input times and expected split.

The earlier review environment lacked Snort and Docker. The later local check found Snort 3.13.3 installed but exercised only the Python logic. No new engine run or ELK deployment is claimed.

## Fresh benign HTTP evaluation

Codex ran [check_benign.py](check_benign.py) with Snort 3.13.3.0 against unchanged baseline and tuned rules from the local checkout at `adb7162`. The rule files and generator last changed at `3d2c6f9`. These three captures were created after tuning and were separate from the original 35 scenarios.

| Offline scenario | HTTP requests | Packets | Baseline alerts | Tuned alerts |
| --- | ---: | ---: | ---: | ---: |
| Catalog pagination | 8 | 80 | 0 | 0 |
| Conditional asset requests | 16 | 160 | 0 | 0 |
| Redirect, success and missing icon | 3 | 30 | 0 | 0 |

Run `python3 docs/check_benign.py` from the repository root with Snort 3 installed. The script creates temporary packet captures, uses the existing offline runner and prints counts. It sends no network traffic.

Neither rule set raised an alert in these three scenarios. This checks a narrow set of normal HTTP behavior using the project's capture generator. The original 20/25 detection count remains a tuning-set result. No external dataset or new malicious traffic was evaluated.
