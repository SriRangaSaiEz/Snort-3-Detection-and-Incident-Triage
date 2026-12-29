# Snort 3 detection and Python incident triage

**Sri Ranga Sai** · Project owner and maintainer · [Contributions and AI assistance](docs/CONTRIBUTIONS.md)

On the 35 synthetic scenarios used for tuning, Snort detected **20 of 25 attack scenarios (80%)**, up from 11 of 25 (44%). The tuned rules flagged **0 of 10 benign scenarios**, down from 6 of 10. They missed three cases the baseline caught.

[Inspect an incident](docs/TRIAGE.md) · [Review the tuning decisions](docs/TUNING.md) · [Check the measurements](docs/VALIDATION.md)

Snort 3.13.3 processed synthetic packet captures offline. Python grouped the resulting alerts by source and time, scored each incident and produced a standalone HTML dashboard. The optional [ELK configuration](elk/) has not been tested end to end. The image below shows the HTML dashboard.

![Dashboard showing one incident as a timeline of ten alerts](docs/dashboard.jpg)

## Detection results

| Measure | Baseline | Tuned |
| --- | --- | --- |
| Attack scenarios detected | 11/25 | 20/25 |
| Benign scenarios flagged | 6/10 | 0/10 |
| Total alerts | 59 | 20 |

The tuned rules gained 12 detections, retained eight and lost three. Two scenarios went undetected in both runs. A single scenario can trigger several alerts.

Alert volume fell from 59 to 20 (66.1%). Python grouped the 20 tuned alerts into [three incidents](evidence/incidents.md). The lab did not measure analyst time. [See the offline replay and measurement limits](docs/VALIDATION.md#offline-replay).

**What the comparison tells us.** Both runs used the same captures that informed tuning. A separate set of labeled captures is needed to assess performance on unfamiliar traffic. Two baseline misses may reflect the conversion from Snort 2 to Snort 3.

**Five remaining misses.** The tuned rules missed two slow activities, two examples involving request bodies and a web login case where the server returned HTTP 200 on failure. The [tuning notes](docs/TUNING.md) explain the trade-offs.

## Run it

Open a terminal at the root of this project.

Needs Python 3 and **Snort 3**. On a Mac: `brew install snort`. Many Linux packages are
still Snort 2.9, which cannot load this configuration, so check with `snort -V`.

```bash
./run_demo.sh
```

Then open `dashboard/index.html` in a browser.

The demo regenerates the synthetic captures and overwrites the lab's alerts, evaluation, incident reports and dashboard. It runs offline without elevated privileges. Use a fresh checkout to preserve previous results.

```bash
python3 -m unittest discover -s tests
```

## Regression checks

The [17 correlator tests](tests/test_correlator.py) cover incident grouping, score calculations and input handling. After port validation was added, all 79 saved alerts loaded without rejection. The 20 tuned alerts reproduced the same three incidents. See the [verification record](docs/VALIDATION.md) for the test scope.

## How it works

The evaluator compares the alerts against labeled scenarios. The correlator then turns the alerts into incidents for review.

| Path | What it is |
|---|---|
| `rules/local.rules` | The tuned rules, with the reason for each choice |
| `rules/baseline.rules` | The first version, kept for comparison |
| `snort/` | Snort configuration, port scan detector and rate limits |
| `scripts/evaluate.py` | Runs both rule sets and scores them against the answer key |
| `scripts/snort_correlator.py` | Groups alerts by source. A gap longer than five minutes begins a new incident |
| `evidence/` | Snort's alerts, the scores and the incident report |
| `docs/TRIAGE.md` | Two incidents and one false alarm, worked through |
| `elk/` | Optional Elasticsearch, Logstash and Kibana setup, **not run yet** |

## Use your own capture

Only capture and scan machines you own or have permission to test.

```bash
HOME_NET=192.168.1.20/32 scripts/run_snort.sh my.pcap alerts.json
python3 scripts/snort_correlator.py --log alerts.json --out-json incidents.json --out-md incidents.md
```

`HOME_NET` is the address being protected. Set `AUTOMATION_HOST` to a machine that the
SSH rule should ignore. Capture on one interface such as `eth0`: Snort cannot decode
captures of "any" or loopback, and the script stops with an error if you try.

## Limits

- Port fields may be absent or null. When present, ports must be integers from 0 through 65535. The parser counts records with invalid ports as rejected and continues processing valid alerts.
- Synthetic traffic is cleaner than a real network, so expect more false alarms there.
- SSH is encrypted. The SSH rule counts connections and cannot see failed logins.
- HTTPS is not decrypted, so the web rules only work on plain HTTP.
- Rate limits are per attacker. With several protected hosts, an incident may not list
  every target.
- Alerts show attempts. Whether an attack worked has to come from server logs.

## Validation and contributions

[Evidence, checks and limitations](docs/VALIDATION.md) · [Contributors and incident grouping check](docs/CONTRIBUTIONS.md)
