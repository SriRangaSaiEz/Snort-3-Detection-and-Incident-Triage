# Three worked examples

All traffic is synthetic. The server's replies below are in the captures, and Snort's
alerts are in [evidence/incidents.md](../evidence/incidents.md).

## INC-001: escalate

Source `192.168.56.105`, 10 alerts in 82 seconds, score 100.

1. **What happened?** A port scan, then repeated logins on SSH, FTP and the web login
   page, then four different web exploits. The order and speed suggest a tool.
2. **Is it allowed?** The source is internal. Check the owner, approved scan schedule and change records before attributing the activity.
3. **Did anything work?**

   | Attempt | Server reply | Reading |
   |---|---|---|
   | FTP logins | 530 every time | Failed |
   | Web logins | 401 every time | Failed |
   | SSH connections | Encrypted | Unknown, check `auth.log` |
   | Traversal, Shellshock, shell command | 404 | Probably failed |
   | Log4Shell | 200 | Unknown |

4. **Log4Shell needs its own check.** An HTTP status alone cannot establish whether a vulnerable component processed the input.
   - Does the server run Java with a vulnerable Log4j? Confirm the application inventory and check any downstream logging services.
   - Did it make new outbound connections or DNS lookups afterwards? A lookup shows the
     string was processed. It does not prove code ran, and the callback can use another
     host, port or protocol than the one in the string.
   - Did Java start an unexpected process? That would be strong evidence.
5. **Decision:** if no approved scan explains it, escalate now and recommend isolating
   `192.168.56.105`. Do not wait to find its owner. Keep its disk and memory for
   investigation, and collect logs from `192.168.56.10`.

## INC-002: repeated activity over a longer window

Source `192.168.56.106`, 9 alerts in 15 minutes, score 70.

1. **What is different?** Requests arrived farther apart and used alternate encodings. The sequence merits investigation even though the score is lower.
2. **Read the replies, not only the codes.** `/download?file=../../../etc/passwd` returned
   200, which looks bad. The reply body is 2 bytes, `ok`, so no password file was sent.
3. **What did the rules not say?** The synthetic scenario labels include SSH and web login attempts for which the tuned rules did not alert. Check authentication logs for outcomes.
4. **Decision:** same as INC-001. The lower score does not make it less urgent.

## Automation host: close and tune

Source `192.168.56.30`, 7 SSH alerts from the first rules.

1. **What happened?** 12 SSH connections in about 15 seconds.
2. **Is it expected?** The lab labels this source as an automation host.
   Confirm the expected activity with the owner or the change record before closing.
3. **Decision:** false alarm. Exclude this one address from this one rule and record the
   blind spot. Raising the limit for everyone would hide real guessing.
