# Incident report

Built from Snort alerts by `scripts/snort_correlator.py`. The traffic is synthetic lab traffic.
Alerts show attempts, not proof of compromise. The score is a sorting aid, not a probability.
An address that stays quiet for more than 300 seconds starts a new incident.

## INC-001: 192.168.56.105 (critical, score 100)

Exploit strings were sent to the server. The alerts do not show whether any worked.

- Seen: 2026-12-01T09:00:00Z to 2026-12-01T09:01:22Z (82 s)
- Targets: 192.168.56.10
- Score: 10 reconnaissance + 30 credential access + 50 exploit attempt + 10 probing came before a later stage

| First seen (UTC) | Rule | What fired | Target | Technique | Alerts |
|---|---|---|---|---|---|
| 09:00:00 | 122:1 | RECON TCP port scan | 192.168.56.10 port 465 | T1046 | 1 |
| 09:00:07 | 1:1000002 | RECON NULL probe | 192.168.56.10 port 81 | T1046 | 1 |
| 09:00:09 | 1:1000003 | RECON XMAS probe | 192.168.56.10 port 81 | T1046 | 1 |
| 09:00:23 | 1:1000010 | CREDENTIAL SSH connection burst | 192.168.56.10 port 22 | T1110 | 1 |
| 09:00:39 | 1:1000011 | CREDENTIAL FTP login failures | 192.168.56.10 port 21 | T1110 | 1 |
| 09:00:53 | 1:1000012 | CREDENTIAL web login failures | 192.168.56.10 port 80 | T1110 | 1 |
| 09:01:07 | 119:18 | EXPLOIT path climbs above web root | 192.168.56.10 port 80 | T1190 | 1 |
| 09:01:12 | 1:1000021 | EXPLOIT Log4Shell lookup in header | 192.168.56.10 port 80 | T1190 | 1 |
| 09:01:17 | 1:1000022 | EXPLOIT Shellshock string in header | 192.168.56.10 port 80 | T1190 | 1 |
| 09:01:22 | 1:1000023 | EXPLOIT shell path in URI | 192.168.56.10 port 80 | T1190 | 1 |

Check next:

1. Compare the ports probed with the ports the server really exposes.
2. Search the SSH, FTP and web login logs for a successful login from this address during or after the burst.
3. Check the web server's status codes and response sizes for these requests, and look for new processes or outbound connections from the server.

## INC-002: 192.168.56.106 (high, score 70)

Exploit strings were sent to the server. The alerts do not show whether any worked.

- Seen: 2026-12-01T11:00:42Z to 2026-12-01T11:15:50Z (908 s)
- Targets: 192.168.56.10
- Score: 10 reconnaissance + 50 exploit attempt + 10 probing came before a later stage

| First seen (UTC) | Rule | What fired | Target | Technique | Alerts |
|---|---|---|---|---|---|
| 11:00:42 | 122:1 | RECON TCP port scan | 192.168.56.10 port 1014 | T1046 | 1 |
| 11:05:20 | 1:1000021 | EXPLOIT Log4Shell lookup in header | 192.168.56.10 port 80 | T1190 | 1 |
| 11:07:40 | 119:18 | EXPLOIT path climbs above web root | 192.168.56.10 port 80 | T1190 | 2 |
| 11:08:50 | 1:1000024 | EXPLOIT Log4Shell lookup in URI | 192.168.56.10 port 80 | T1190 | 1 |
| 11:10:00 | 1:1000025 | EXPLOIT Log4Shell lookup in cookie | 192.168.56.10 port 80 | T1190 | 1 |
| 11:11:10 | 1:1000026 | EXPLOIT Shellshock string in cookie | 192.168.56.10 port 80 | T1190 | 1 |
| 11:12:20 | 1:1000020 | EXPLOIT traversal in parameter | 192.168.56.10 port 80 | T1190 | 1 |
| 11:15:50 | 1:1000023 | EXPLOIT shell path in URI | 192.168.56.10 port 8000 | T1190 | 1 |

Check next:

1. Compare the ports probed with the ports the server really exposes.
2. Check the web server's status codes and response sizes for these requests, and look for new processes or outbound connections from the server.

## INC-003: 192.168.56.107 (low, score 10)

Probing only. Common on any exposed network.

- Seen: 2026-12-01T11:18:49Z to 2026-12-01T11:18:49Z (0 s)
- Targets: 192.168.56.10
- Score: 10 reconnaissance

| First seen (UTC) | Rule | What fired | Target | Technique | Alerts |
|---|---|---|---|---|---|
| 11:18:49 | 122:1 | RECON TCP port scan | 192.168.56.10 port 1014 | T1046 | 1 |

Check next:

1. Compare the ports probed with the ports the server really exposes.
