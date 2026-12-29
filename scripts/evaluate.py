#!/usr/bin/env python3
"""Run both rule sets over the lab captures and score them against the answer key.

A malicious scenario counts as detected when one of its expected rules fires on
its traffic. Any alert on a benign scenario is a false positive.
"""

import json
import os
import re
import subprocess
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
CAPTURES = os.path.join(ROOT, "captures")
EVIDENCE = os.path.join(ROOT, "evidence")

# Why the tuned rules miss these. Shown in the report next to the measured result.
MISS_REASONS = {
    "patient_scan": "Snort's detector looks at 90 seconds at a time. Catching this needs a count of ports per source "
                    "over hours, which suits a SIEM better.",
    "slow_ssh": "The rule needs more than 5 connections in 30 seconds. Failed logins in auth.log would show this; "
                "connection counts do not.",
    "log4shell_body": "Request bodies are not searched. The first rules did catch this, but they also flagged a "
                      "harmless wiki page that quoted the string. This is a deliberate trade-off.",
    "shell_in_body": "Same trade-off as above: bodies are not searched.",
    "guessing_200": "The rule counts 401 replies. A site that answers 200 to a failed login needs a rule written for "
                    "its error page, or its own login log.",
}


def alert_path(capture, ruleset):
    prefix = "baseline_" if ruleset == "baseline" else ""
    return os.path.join(EVIDENCE, "%s%s.alerts.json" % (prefix, capture))


def run_snort(capture, ruleset):
    out = alert_path(capture, ruleset)
    subprocess.run([os.path.join(ROOT, "scripts", "run_snort.sh"),
                    os.path.join(CAPTURES, capture + ".pcap"), out, ruleset], check=True)
    with open(out) as f:
        return [json.loads(line) for line in f if line.strip()]


def belongs(alert, scenario):
    # Whole seconds only, so allow the boundary second. FTP alerts have the client as destination.
    hosts = scenario["src"].split(",")
    in_time = int(scenario["start"]) <= alert["seconds"] <= int(scenario["end"])
    return in_time and (alert["src_addr"] in hosts or alert["dst_addr"] in hosts)


def validate_assignments(scenarios, alerts):
    """An unassigned alert and a duplicate assignment can cancel out in totals."""
    for capture, records in alerts.items():
        candidates = [s for s in scenarios if s["pcap"] == capture]
        for index, alert in enumerate(records, start=1):
            matches = sum(belongs(alert, s) for s in candidates)
            if matches != 1:
                raise ValueError(f"{capture} alert {index} matched {matches} scenarios, expected one")


def judge(scenario, alerts, ruleset):
    mine = [a for a in alerts if belongs(a, scenario)]
    fired = sorted({"%d:%d" % (a["gid"], a["sid"]) for a in mine})
    if scenario["malicious"]:
        result = "detected" if set(fired) & set(scenario["expected_rules"]) else "missed"
    else:
        result = "false_positive" if fired else "clean"
    note = MISS_REASONS.get(scenario["id"], "") if result == "missed" and ruleset == "tuned" else ""
    return {
        "id": scenario["id"], "name": scenario["name"], "pcap": scenario["pcap"],
        "malicious": scenario["malicious"], "expected_rules": scenario["expected_rules"],
        "fired_rules": fired, "alert_count": len(mine), "result": result, "note": note,
    }


def main():
    os.makedirs(EVIDENCE, exist_ok=True)
    with open(os.path.join(CAPTURES, "ground_truth.json")) as f:
        scenarios = json.load(f)["scenarios"]
    version = re.search(r"Version (\S+)", subprocess.run(["snort", "-V"], capture_output=True, text=True).stdout).group(1)

    report = {"snort_version": version, "rulesets": {}}
    for ruleset in ("baseline", "tuned"):
        alerts = {c: run_snort(c, ruleset) for c in ("attack", "benign", "evasion")}
        try:
            validate_assignments(scenarios, alerts)
        except ValueError as error:
            sys.exit(f"{ruleset}: {error}")
        rows = [judge(s, alerts[s["pcap"]], ruleset) for s in scenarios]
        count = lambda result: sum(r["result"] == result for r in rows)
        report["rulesets"][ruleset] = {"scenarios": rows, "summary": {
            "malicious_total": sum(r["malicious"] for r in rows),
            "detected": count("detected"), "missed": count("missed"),
            "benign_total": sum(not r["malicious"] for r in rows),
            "false_positives": count("false_positive"),
            "alerts": sum(r["alert_count"] for r in rows),
        }}

    with open(os.path.join(EVIDENCE, "evaluation.json"), "w") as f:
        json.dump(report, f, indent=2)
        f.write("\n")

    base, tuned = (report["rulesets"][r] for r in ("baseline", "tuned"))
    print("%-20s %-10s %-22s %s" % ("scenario", "type", "baseline (alerts)", "tuned (alerts)"))
    for b, t in zip(base["scenarios"], tuned["scenarios"]):
        cells = ["%s (%d)" % (r["result"].replace("_", " "), r["alert_count"]) for r in (b, t)]
        print("%-20s %-10s %-22s %s" % (b["id"], "attack" if b["malicious"] else "normal", *cells))
    for name in ("baseline", "tuned"):
        s = report["rulesets"][name]["summary"]
        print("%-8s caught %d of %d attack scenarios, false alarms on %d of %d normal scenarios, %d alerts" % (
            name, s["detected"], s["malicious_total"], s["false_positives"], s["benign_total"], s["alerts"]))


if __name__ == "__main__":
    main()
