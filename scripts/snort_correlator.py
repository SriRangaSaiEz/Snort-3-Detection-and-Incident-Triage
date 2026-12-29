#!/usr/bin/env python3
"""Group Snort JSON alerts into incidents, one per attacking address and burst of activity.

A new incident starts when an address has been quiet for longer than --window
seconds. The score only helps decide what to look at first: it is a heuristic,
not a probability, and an alert shows an attempt, not a compromise.
"""

import argparse
import ipaddress
import json
import sys
from datetime import datetime, timezone

RECON, CREDENTIAL, EXPLOIT, UNMAPPED = "Reconnaissance", "Credential access", "Exploit attempt", "Unmapped"

# Keyed by "gid:sid", because Snort's built-in detectors reuse SID numbers.
STAGES = {
    "122:1": (RECON, "T1046"), "1:1000001": (RECON, "T1046"), "1:1000002": (RECON, "T1046"), "1:1000003": (RECON, "T1046"),
    "1:1000010": (CREDENTIAL, "T1110"), "1:1000011": (CREDENTIAL, "T1110"), "1:1000012": (CREDENTIAL, "T1110"),
    "119:18": (EXPLOIT, "T1190"), "1:1000020": (EXPLOIT, "T1190"), "1:1000021": (EXPLOIT, "T1190"),
    "1:1000022": (EXPLOIT, "T1190"), "1:1000023": (EXPLOIT, "T1190"), "1:1000024": (EXPLOIT, "T1190"),
    "1:1000025": (EXPLOIT, "T1190"), "1:1000026": (EXPLOIT, "T1190"),
}

# These rules match the server's reply, so the attacker is the alert's destination.
REPLY_RULES = {"1:1000011", "1:1000012"}

# An exploit attempt alone must rank "high", above a scan with nothing after it.
POINTS = {RECON: 10, CREDENTIAL: 30, EXPLOIT: 50}

ASSESSMENT = {
    EXPLOIT: "Exploit strings were sent to the server. The alerts do not show whether any worked.",
    CREDENTIAL: "Repeated logins or connections. The alerts do not show whether any login succeeded.",
    RECON: "Probing only. Common on any exposed network.",
    UNMAPPED: "Alerts from rules this script does not know. Read the rule text before deciding.",
}
CHECKS = {
    RECON: "Compare the ports probed with the ports the server really exposes.",
    CREDENTIAL: "Search the SSH, FTP and web login logs for a successful login from this address during or after the burst.",
    EXPLOIT: "Check the web server's status codes and response sizes for these requests, and look for new processes or outbound connections from the server.",
    UNMAPPED: "Look up the unmapped rule IDs and decide which stage they belong to.",
}


def parse_line(line):
    """Return a cleaned alert, or None when the line is not a usable Snort alert."""
    try:
        a = json.loads(line)
        src, dst = str(ipaddress.ip_address(a["src_addr"])), str(ipaddress.ip_address(a["dst_addr"]))
        seconds, rule = int(a["seconds"]), "%d:%d" % (int(a["gid"]), int(a["sid"]))
        utc(seconds)  # rejects times no calendar can hold
        ports = a.get("src_port"), a.get("dst_port")
        for port in ports:
            if port is not None and (type(port) is not int or not 0 <= port <= 65535):
                return None
        msg = str(a["msg"])
    except (ValueError, KeyError, TypeError, OverflowError, OSError):
        return None
    if rule in REPLY_RULES:
        src, dst, ports = dst, src, ports[::-1]
    stage, technique = STAGES.get(rule, (UNMAPPED, ""))
    return {"seconds": seconds, "rule": rule, "msg": msg, "attacker": src, "target": dst,
            "port": ports[1], "stage": stage, "technique": technique}


def load(paths):
    alerts, rejected = [], 0
    for path in paths:
        with open(path, errors="replace") as f:
            for line in f:
                if line.strip():
                    alert = parse_line(line)
                    if alert:
                        alerts.append(alert)
                    else:
                        rejected += 1
    return alerts, rejected


def utc(seconds):
    return datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def split_bursts(alerts, window):
    """Split each attacker's alerts wherever the gap is longer than the window."""
    bursts, latest = [], {}
    for a in sorted(alerts, key=lambda a: (a["seconds"], a["attacker"], a["rule"], a["target"])):
        burst = latest.get(a["attacker"])
        if burst is None or a["seconds"] - burst[-1]["seconds"] > window:
            burst = latest[a["attacker"]] = []
            bursts.append(burst)
        burst.append(a)
    return bursts


def score(burst):
    first = {}
    for a in burst:
        first.setdefault(a["stage"], a["seconds"])
    parts = [[stage, POINTS[stage]] for stage in POINTS if stage in first]
    later = [first[s] for s in (CREDENTIAL, EXPLOIT) if s in first]
    if RECON in first and later and first[RECON] < max(later):
        parts.append(["Probing came before a later stage", 10])
    return parts, list(first)


def severity(points):
    return "critical" if points >= 80 else "high" if points >= 50 else "medium" if points >= 30 else "low"


def timeline(burst):
    rows = {}
    for a in burst:
        row = rows.setdefault((a["rule"], a["target"], a["port"]), {
            "rule": a["rule"], "msg": a["msg"], "stage": a["stage"], "technique": a["technique"],
            "target": a["target"], "port": a["port"], "count": 0, "first": a["seconds"]})
        row["count"] += 1
        row["last"] = a["seconds"]
    return list(rows.values())


def correlate(alerts, window=300):
    incidents = []
    for number, burst in enumerate(split_bursts(alerts, window), 1):
        parts, stages = score(burst)
        total = sum(points for _, points in parts)
        worst = next(s for s in ASSESSMENT if s in stages)
        start, end = burst[0]["seconds"], burst[-1]["seconds"]
        incidents.append({
            "id": "INC-%03d" % number, "src": burst[0]["attacker"],
            "first_seen": utc(start), "last_seen": utc(end), "duration_s": end - start,
            "alert_count": len(burst), "targets": sorted({a["target"] for a in burst}),
            "stages": stages, "techniques": sorted({a["technique"] for a in burst if a["technique"]}),
            "score": total, "score_parts": parts, "severity": severity(total),
            "assessment": ASSESSMENT[worst],
            "next_steps": [CHECKS[s] for s in stages], "timeline": timeline(burst),
        })
    return incidents


def markdown_cell(text):
    # Alert text can contain characters that would break the table or inject markup.
    return str(text).replace("&", "&amp;").replace("<", "&lt;").replace("|", "\\|").replace("\n", " ")


def to_markdown(incidents, window):
    out = ["# Incident report", "",
           "Built from Snort alerts by `scripts/snort_correlator.py`. The traffic is synthetic lab traffic.",
           "Alerts show attempts, not proof of compromise. The score is a sorting aid, not a probability.",
           "An address that stays quiet for more than %d seconds starts a new incident." % window, ""]
    for i in incidents:
        out += ["## %s: %s (%s, score %d)" % (i["id"], i["src"], i["severity"], i["score"]), "",
                i["assessment"], "",
                "- Seen: %s to %s (%d s)" % (i["first_seen"], i["last_seen"], i["duration_s"]),
                "- Targets: " + ", ".join(i["targets"]),
                "- Score: " + (" + ".join("%d %s" % (p, n.lower()) for n, p in i["score_parts"]) or "0"), "",
                "| First seen (UTC) | Rule | What fired | Target | Technique | Alerts |", "|---|---|---|---|---|---|"]
        for t in i["timeline"]:
            port = "" if t["port"] is None else " port %s" % t["port"]
            out.append("| %s | %s | %s | %s%s | %s | %d |" % (
                utc(t["first"])[11:19], t["rule"], markdown_cell(t["msg"]), t["target"], port, t["technique"] or "-", t["count"]))
        out += ["", "Check next:", ""] + ["%d. %s" % (n, s) for n, s in enumerate(i["next_steps"], 1)] + [""]
    return "\n".join(out)


def main():
    p = argparse.ArgumentParser(description="Group Snort JSON alerts into incidents")
    p.add_argument("--log", action="append", required=True, help="Snort alert file, JSON lines (repeatable)")
    p.add_argument("--window", type=int, default=300, help="quiet seconds that end an incident (default 300)")
    p.add_argument("--out-json", required=True)
    p.add_argument("--out-md", required=True)
    args = p.parse_args()

    alerts, rejected = load(args.log)
    incidents = correlate(alerts, args.window)
    with open(args.out_json, "w") as f:
        json.dump(incidents, f, indent=2)
        f.write("\n")
    with open(args.out_md, "w") as f:
        f.write(to_markdown(incidents, args.window))
    print("%d alerts grouped into %d incidents" % (len(alerts), len(incidents)))
    if rejected:
        print("WARNING: %d lines could not be read as alerts and were skipped" % rejected, file=sys.stderr)


if __name__ == "__main__":
    main()
