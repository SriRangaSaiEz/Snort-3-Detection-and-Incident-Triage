#!/usr/bin/env python3
"""Put the measured results into one self-contained HTML page (dashboard/index.html)."""

import json
import os

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))


def read(*parts):
    with open(os.path.join(ROOT, *parts)) as f:
        return f.read()


def embed(data):
    # "<" is escaped so alert text such as </script> cannot end the data block.
    return json.dumps(data, sort_keys=True).replace("<", "\\u003c")


def collect():
    evaluation = json.loads(read("evidence", "evaluation.json"))
    incidents = json.loads(read("evidence", "incidents.json"))
    scenarios = json.loads(read("captures", "ground_truth.json"))["scenarios"]
    alerts = []
    for capture in ("attack", "benign", "evasion"):
        for line in read("evidence", capture + ".alerts.json").splitlines():
            alert = json.loads(line)
            alerts.append(dict(alert, capture=capture, rule="%d:%d" % (alert["gid"], alert["sid"])))
    rules = sum(line.startswith("alert ") for line in read("rules", "local.rules").splitlines())
    attacks = sum(s["malicious"] for s in scenarios)
    steps = [
        {"title": "Capture", "fact": "%d attack, %d normal scenarios" % (attacks, len(scenarios) - attacks),
         "text": "A script writes network traffic to capture files with complete TCP connections. It also writes an answer key saying which traffic is an attack."},
        {"title": "Snort rules", "fact": "%d rules, %d alerts" % (rules, len(alerts)),
         "text": "Snort reads each capture and compares the traffic with the rules. Each emitted alert becomes one JSON line with the time, addresses and rule number."},
        {"title": "Correlator", "fact": "%d alerts into %d incidents" % (len(alerts), len(incidents)),
         "text": "A Python script groups alerts by attacking address and starts a new incident when the gap exceeds 5 minutes. It adds a score with its reasons, so an analyst can choose what to open first."},
        {"title": "Report", "fact": "%d attacks missed, listed below" % evaluation["rulesets"]["tuned"]["summary"]["missed"],
         "text": "The alerts are compared with the answer key to count catches, misses and false alarms. This page shows all three, including the scenarios that triggered no expected alert."},
    ]
    return {"version": evaluation["snort_version"], "steps": steps, "incidents": incidents, "alerts": alerts,
            "baseline": evaluation["rulesets"]["baseline"], "tuned": evaluation["rulesets"]["tuned"]}


def main():
    page = read("dashboard", "template.html").replace("__DATA__", embed(collect()))
    out = os.path.join(ROOT, "dashboard", "index.html")
    with open(out, "w") as f:
        f.write(page)
    print("Dashboard: " + out)


if __name__ == "__main__":
    main()
