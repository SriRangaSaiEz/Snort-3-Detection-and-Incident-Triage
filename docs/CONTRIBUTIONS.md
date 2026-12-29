# Snort 3 detection lab contributors

## Recorded roles

**Sri Ranga Sai · Project owner and maintainer**

### Original project and Snort 3 rebuild

This repository is a snapshot of the Snort 3 project. The original development history remains private. Revision IDs below refer to that history.

I planned the lab and designed the workflow from packet captures to incident reports. I used Claude for debugging and refinements.

**Project evolution and validation.** The first prototype used an illustrative alert log that the original README incorrectly described as Snort output. The Snort 3 rebuild replaced that sample with alerts from recorded synthetic traffic. The earlier claims of 100% detection and over 80% less triage time had no supporting measurements and are withdrawn. The [offline replay](VALIDATION.md#offline-replay) documents the measured results and their limits.

The Snort 3 rebuild (41d0eda) and tuning changes (3d2c6f9) replaced substantial parts of that implementation. The contemporaneous record (448e3f7) credits AI tools with much of the rules, scripts, tests and documentation in the rebuilt project.

| Area | What I worked on | Evidence |
| --- | --- | --- |
| Detection | I compared the baseline and tuned rules on the same labeled traffic. | [Rules](../rules/) · [Tuning decisions](TUNING.md) |
| Incident triage | I designed the workflow around grouping related alerts by source and time. | [Correlator](../scripts/snort_correlator.py) · [Worked incidents](TRIAGE.md) |
| Testing and documentation | I validated the lab results and documented the trade-off between coverage and false alarms. | [Evaluation](../evidence/evaluation.json) · [Validation record](VALIDATION.md) |

The tuned rules caught 12 new scenarios but lost three earlier detections. The [additional check](VALIDATION.md#fresh-benign-http-evaluation) used fresh benign traffic only. Detection on other networks remains unmeasured. The ELK setup still needs an end-to-end test.

### Subsequent automated review

Codex added the offline benign HTTP check, checked the original 79 alerts against the labels and edited the project documentation. In a later maintenance pass, Codex added port validation and three regression tests. All 17 correlator tests passed locally. The 20 tuned alerts produced the same three incidents as the saved report.

## Incident grouping check

On 29 December 2026, Codex checked the local checkout at `adb7162` with Python 3.15.2. All 14 tests in that original checkout passed before the maintenance changes. An additional check used three alerts from one address and a 60-second window.

| Time in seconds | Gap since previous alert | Incident |
| --- | --- | --- |
| 0 | First alert | 1 |
| 60 | 60 seconds | 1 |
| 121 | 61 seconds | 2 |

The observed counts were **2 and 1**. The correlator starts a new incident only when the gap exceeds the window. Splitting at exactly 60 seconds would have produced three incidents.

Run from the repository root with Python 3.

~~~bash
python3 -B -m unittest discover -s tests -p test_correlator.py
PYTHONPATH=tests python3 -B - <<'PY'
from test_correlator import incidents, line
alerts = [line(t, 1000001) for t in (0, 60, 121)]
counts = [i["alert_count"] for i in incidents(*alerts, window=60)]
print(counts)
assert counts == [2, 1]
PY
~~~

This check covers incident grouping only. It uses synthetic alerts and does not exercise Snort or ELK.
