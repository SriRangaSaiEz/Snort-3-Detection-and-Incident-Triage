# Snort 3 Network Detection and Incident Triage

This offline lab compares two Snort 3 rule sets on the same 35 synthetic scenarios. A Python correlator groups related alerts into incidents and generates a standalone HTML dashboard.

The tuned rules caught 12 attack scenarios the baseline missed and lost three earlier detections. Coverage rose from 11 to 20 of 25 attack scenarios, while the number of benign scenarios flagged fell from six to zero. The five remaining misses are documented in the [tuning notes](docs/TUNING.md).

[Inspect the incidents](evidence/incidents.md) · [Read the triage analysis](docs/TRIAGE.md) · [Verify the measurements](docs/VALIDATION.md)

## Detection results

The baseline is the initial lab rule set ported to Snort 3. Both runs used Snort 3.13.3.0. A detection requires an expected rule to fire on the matching scenario. A benign scenario counts as flagged if it triggers any alert.

| Measure | Baseline | Tuned |
| --- | ---: | ---: |
| Attack scenarios detected | 11/25 (44%) | 20/25 (80%) |
| Benign scenarios flagged | 6/10 | 0/10 |
| Total alerts | 59 | 20 |

Alert volume fell by **66.1%**. Python grouped the 20 tuned alerts into three incidents containing 10, 9 and 1 alerts. The lab did not measure analyst time.

The same captures informed tuning and evaluation. Two baseline misses may reflect the Snort 2 to 3 conversion. A separate [benign HTTP check](docs/VALIDATION.md#fresh-benign-http-evaluation) covers 27 additional requests. Detection on unfamiliar attack traffic remains unmeasured.

## Explore the results

Open `dashboard/index.html` locally after downloading the repository. The saved dashboard works without Snort, Docker or a web server. Select an incident to inspect the timeline and score, or filter the alert table by address, rule or message.

![Sample incident timeline with score and investigation steps](docs/dashboard.jpg)

## Run the demo

Use Git, Bash, Python 3 and **Snort 3**. The Python scripts use the standard library. On macOS with Homebrew, install Snort with `brew install snort`. Check the major version with `snort -V` because Snort 2 cannot load this configuration. If your installation keeps `snort_defaults.lua` outside the default location, set `SNORT_ETC` to its directory.

The demo overwrites the generated captures, alerts, evaluation, reports and dashboard. Run it in a fresh checkout. All traffic stays in local capture files.

```bash
git clone https://github.com/SriRangaSaiEz/Snort-3-Detection-and-Incident-Triage.git
cd Snort-3-Detection-and-Incident-Triage
./run_demo.sh
python3 -B -m unittest discover -s tests -v
```

All **31 tests passed** in the recorded run. The suite includes [17 correlator tests](tests/test_correlator.py) and [14 tests for capture generation, scoring and Snort integration](tests/test_detection.py). Engine tests skip if Snort is missing. See the [validation record](docs/VALIDATION.md) for the tested environment and results.

## How it works

The evaluator compares the alerts against labeled scenarios. The correlator then turns the alerts into incidents for review.

| Path | What it is |
|---|---|
| `rules/local.rules` | The tuned rules, with the reason for each choice |
| `rules/baseline.rules` | The initial rules ported to Snort 3 for comparison |
| `snort/` | Snort configuration, port scan detector and rate limits |
| `scripts/evaluate.py` | Runs both rule sets and scores them against the answer key |
| `scripts/snort_correlator.py` | Groups alerts by source. A gap longer than five minutes begins a new incident |
| `evidence/` | Snort's alerts, the scores and the incident report |
| `docs/TRIAGE.md` | Two incidents and one false alarm, worked through |
| `elk/` | Optional Elasticsearch, Logstash and Kibana setup, **not run yet** |

## Use your own capture

Use only authorized, offline captures. Keep local captures, addresses and alert logs out of commits. The example below writes to the ignored `local/` directory.

```bash
mkdir -p local
# Place your authorized capture in local/my.pcap and adjust HOME_NET.
HOME_NET=192.168.1.20/32 scripts/run_snort.sh local/my.pcap local/alerts.json
python3 scripts/snort_correlator.py --log local/alerts.json --out-json local/incidents.json --out-md local/incidents.md
```

`HOME_NET` is the address being protected. Set `AUTOMATION_HOST` to a machine that the
SSH rule should ignore. Use an Ethernet capture. The wrapper stops if Snort cannot decode the link type or reads no packets.

## Limits

- Port fields may be absent or null. When present, ports must be integers from 0 through 65535. The parser counts records with invalid ports as rejected and continues processing valid alerts.
- The observed false alarm count applies only to the tested scenarios.
- SSH is encrypted. The SSH rule counts connections and cannot see failed logins.
- HTTPS is not decrypted, so the web rules only work on plain HTTP.
- Rate limits are per attacker. With several protected hosts, an incident may not list
  every target.
- Alerts show attempts. Whether an attack worked has to come from server logs.

## Project details

**Sri Ranga Sai** · Project owner and maintainer · [Contributions and AI assistance](docs/CONTRIBUTIONS.md) · [MIT license](LICENSE)
