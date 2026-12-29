# Tuning notes

Both rule sets were run on the same captures. Full results are in
`evidence/evaluation.json`.

## What changed and why

**Port scans: use Snort's detector.** My first rule counted SYN packets. It flagged a
browser opening 24 connections and a monitoring host, and an exact flag match let a scan
with the ECN bits set go past. Snort's `port_scan` counts different ports per source,
which is what a scan is. It also caught a slower scan that my rule missed.

**Path traversal: use Snort's detector for paths.** Snort resolves `../` before it fills
`http_uri`, so my first rule never saw it. Rule 119:18 fires when a path climbs above the
site root, after decoding double encoding and extra slashes. It does not look at
parameters, so I kept my own rule for `?file=../../`.

**Log4Shell and Shellshock: name every place to look.** On ports handled by its HTTP
inspector, Snort 3 gives a plain `content` match only the request body. The tuned rules
search headers, URI and cookies separately, because `http_header` leaves cookies out.
Snort 2 may have matched headers, so I do not count this as proof that the first rules
were bad.

**A wiki page set off three rules.** A user saved an article that quoted attack strings.
Leaving bodies out fixed it, at a cost listed below.

**An office looked like an attacker.** Twelve users behind one address logged in
normally, and a rule counting login requests fired. It now counts 401 replies.

**An automation host looked like an attacker.** It opens 12 SSH sessions in a few
seconds, as deployment tools do. The SSH rule now excludes that one address. If the host
is taken over, SSH guessing from it raises no alert here.

**Bursts created too many alerts.** Burst rules now alert once per attacker per minute.

## Problems found while testing

**Results changed between runs.** I first excluded the automation host with Snort's
`suppress`, alongside an `event_filter` on the same rule. Repeated runs gave inconsistent results. Moving the exclusion into the rule made the observed results consistent. The original cause remains unconfirmed.

**"No alerts" could mean "nothing was read".** Snort returned success for a text file, for
an empty capture and for a link type it cannot decode. `run_snort.sh` now fails in all
three cases.

**Unfinished checksums hid traffic.** A capture taken on the sending machine often has
incomplete checksums, and Snort skips those packets silently. Checksum validation is now
off, which is reasonable for saved files.

**Regression coverage.** The tests compare expected rule IDs and check boundary cases. An alert count alone can hide a change in which rule fired.

## What is still missed

| Attack | Why | Where I would catch it | First rules |
|---|---|---|---|
| Scan at 1 port every 2 minutes | The detector looks at 90 seconds | A SIEM query counting ports per source over hours | Missed |
| 1 SSH login every 12 seconds | Under 5 connections in 30 seconds | Failed logins in `auth.log` | Missed |
| Log4Shell in a request body | Bodies are not searched | A rule limited to the exposed application | Caught |
| Shell command in a request body | Bodies are not searched | The same, or process logs on the server | Caught |
| Login guessing on a site that answers 200 | The rule counts 401 replies | The application's login log | Caught |

The last three are the price of removing false alarms. On a real network I would check
which applications exist before accepting it.
