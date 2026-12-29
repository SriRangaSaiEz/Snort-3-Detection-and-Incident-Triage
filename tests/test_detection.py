"""Runs the real Snort binary over the captures. Skipped when Snort is missing."""
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
CAPTURES = ("attack", "benign", "evasion")
sys.path.insert(0, ROOT + "/scripts")
import evaluate
import generate_pcap as g

HAS_SNORT = shutil.which("snort") is not None


def packets(path):
    with open(path, "rb") as f:
        data = f.read()
    at = 24
    while at < len(data):
        size = struct.unpack("!I", data[at + 8:at + 12])[0]
        yield data[at + 16:at + 16 + size]
        at += 16 + size


def folded_sum(data):
    data += b"\x00" * (len(data) % 2)
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return total


class Detection(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.dir = cls.tmp.name
        subprocess.run([sys.executable, ROOT + "/scripts/generate_pcap.py", cls.dir], check=True, stdout=subprocess.DEVNULL)
        with open(cls.dir + "/ground_truth.json") as f:
            cls.scenarios = json.load(f)["scenarios"]

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def snort(self, capture, ruleset="tuned", **env):
        out = self.dir + "/out.json"
        subprocess.run([ROOT + "/scripts/run_snort.sh", "%s/%s.pcap" % (self.dir, capture), out, ruleset],
                       check=True, env=dict(os.environ, **env))
        with open(out) as f:
            return [json.loads(x) for x in f]

    def rules(self, capture, **env):
        return ["%d:%d" % (a["gid"], a["sid"]) for a in self.snort(capture, **env)]

    def test_committed_captures_match_the_generator(self):
        for name in [c + ".pcap" for c in CAPTURES] + ["ground_truth.json"]:
            with open(ROOT + "/captures/" + name, "rb") as a, open(self.dir + "/" + name, "rb") as b:
                self.assertEqual(a.read(), b.read(), name)

    def test_packets_are_valid_and_payload_follows_a_handshake(self):
        for capture in CAPTURES:
            answered = set()
            for frame in packets("%s/%s.pcap" % (self.dir, capture)):
                ip, tcp = frame[14:34], frame[34:]
                self.assertEqual(folded_sum(ip), 0xFFFF)
                self.assertEqual(folded_sum(ip[12:20] + struct.pack("!BBH", 0, 6, len(tcp)) + tcp), 0xFFFF)
                src, dst, flags = (ip[12:16], tcp[:2]), (ip[16:20], tcp[2:4]), tcp[13]
                if flags == 0x12:
                    answered.add(frozenset((src, dst)))
                if len(tcp) > 20:
                    self.assertIn(frozenset((src, dst)), answered)

    def test_rule_ids_are_unique(self):
        for name in ("local.rules", "baseline.rules"):
            with open(ROOT + "/rules/" + name) as f:
                sids = re.findall(r"sid:(\d+)", f.read())
            self.assertEqual(len(sids), len(set(sids)), name)

    @unittest.skipUnless(HAS_SNORT, "snort is not installed")
    def test_attack_alerts_are_exact(self):
        # Exact list: catches a rule that stops firing, fires twice, or fires on the wrong traffic.
        self.assertEqual(self.rules("attack"), [
            "122:1", "1:1000002", "1:1000003", "1:1000010", "1:1000011", "1:1000012",
            "119:18", "1:1000021", "1:1000022", "1:1000023"])

    @unittest.skipUnless(HAS_SNORT, "snort is not installed")
    def test_evasion_alerts_are_exact(self):
        # If this changes, coverage changed: update docs/TUNING.md too.
        self.assertEqual(self.rules("evasion"), [
            "122:1", "1:1000021", "119:18", "1:1000024", "1:1000025", "1:1000026",
            "1:1000020", "119:18", "1:1000023", "122:1"])

    @unittest.skipUnless(HAS_SNORT, "snort is not installed")
    def test_normal_traffic_is_quiet(self):
        self.assertEqual(self.rules("benign"), [])

    @unittest.skipUnless(HAS_SNORT, "snort is not installed")
    def test_near_misses(self):
        """Pairs that sit just either side of a rule's limit."""
        def one(uri, **kw):
            return lambda c: g.web(c, g.EVADER, g.request("GET", uri, **kw))

        def logins(n, uri="/login", code=401):
            return lambda c: g.repeat(c, n, 0.5, lambda i: g.web(c, g.EVADER, g.request("POST", uri, body=b"x"), code, "x"))

        def ftp(n):
            return lambda c: c.conversation(g.EVADER, 21, [("s", b"530 no\r\n")] * n)
        cases = [
            (logins(8), []), (logins(9), ["1:1000012"]), (logins(9, "/Login/"), ["1:1000012"]),
            (logins(12, "/login-help"), []), (logins(12, code=302), []),
            (lambda c: g.repeat(c, 5, 1, lambda i: g.ssh(c, g.EVADER)), []),
            (lambda c: g.repeat(c, 6, 1, lambda i: g.ssh(c, g.EVADER)), ["1:1000010"]),
            (ftp(5), []), (ftp(6), ["1:1000011"]),
            (one("/x?c=/BIN/BASH"), []), (one("/x?c=/bin/sh"), ["1:1000023"]), (one("/bin/shop"), []),
            (one("/f?p=../one"), []), (one("/f?p=.././../two"), ["1:1000020"]),
            (one("/", headers=["X-A: ${JNDI:ldap://x}"]), ["1:1000021"]),
            (one("/", headers=["X-A: ${a} and ${b}"]), []),
            (one("/f?v=${user}"), []),
        ]
        for number, (action, expected) in enumerate(cases):
            cap = g.Capture("case", g.START)
            action(cap)
            cap.write(self.dir)
            self.assertEqual(self.rules("case"), expected, "case %d" % number)

    @unittest.skipUnless(HAS_SNORT, "snort is not installed")
    def test_home_net_controls_what_is_protected(self):
        # Port scan detection has no HOME_NET, so only that alert remains.
        self.assertEqual(self.rules("attack", HOME_NET="10.0.0.0/8"), ["122:1", "119:18"])

    def wrapper(self, capture, out):
        return subprocess.run([ROOT + "/scripts/run_snort.sh", capture, out], capture_output=True, text=True)

    @unittest.skipUnless(HAS_SNORT, "snort is not installed")
    def test_unreadable_captures_fail_and_leave_no_old_results(self):
        with open(self.dir + "/attack.pcap", "rb") as f:
            good = f.read()
        bad = {"text": b"not a capture", "header only": good[:24], "garbage": good[:24] + b"\xff" * 40,
               "undecodable link type": good[:20] + struct.pack("!I", 113) + good[24:]}
        for name, content in bad.items():
            path, out = self.dir + "/bad.pcap", self.dir + "/old.json"
            with open(path, "wb") as f:
                f.write(content)
            with open(out, "w") as f:
                f.write("old alerts")
            self.assertNotEqual(self.wrapper(path, out).returncode, 0, name)
            self.assertEqual(os.path.getsize(out), 0, name)

    @unittest.skipUnless(HAS_SNORT, "snort is not installed")
    def test_own_capture_with_spaces_and_unfinished_checksums(self):
        with open(self.dir + "/attack.pcap", "rb") as f:
            data = bytearray(f.read())
        at = 24
        while at < len(data):
            data[at + 16 + 14 + 20 + 16] ^= 0xFF  # TCP checksum
            at += 16 + struct.unpack("!I", data[at + 8:at + 12])[0]
        path = self.dir + "/my own capture.pcap"
        with open(path, "wb") as f:
            f.write(data)
        self.assertEqual(self.wrapper(path, self.dir + "/my out.json").returncode, 0)
        with open(self.dir + "/my out.json") as f:
            self.assertEqual(len(f.readlines()), 10)


class Scoring(unittest.TestCase):
    ATTACK = {"id": "a", "name": "a", "pcap": "p", "src": "1.1.1.1", "malicious": True,
              "expected_rules": ["1:5"], "start": 10.4, "end": 20.2}
    NORMAL = dict(ATTACK, malicious=False, expected_rules=[])

    def result(self, scenario, *alerts):
        rows = [{"seconds": t, "gid": 1, "sid": sid, "src_addr": src, "dst_addr": "9.9.9.9"} for t, sid, src in alerts]
        row = evaluate.judge(scenario, rows, "tuned")
        return row["result"], row["alert_count"]

    def test_results(self):
        self.assertEqual(self.result(self.ATTACK, (10, 5, "1.1.1.1"), (20, 5, "1.1.1.1")), ("detected", 2))
        self.assertEqual(self.result(self.ATTACK), ("missed", 0))
        self.assertEqual(self.result(self.ATTACK, (12, 6, "1.1.1.1")), ("missed", 1))
        self.assertEqual(self.result(self.NORMAL, (12, 5, "1.1.1.1")), ("false_positive", 1))
        self.assertEqual(self.result(self.NORMAL), ("clean", 0))

    def test_alerts_outside_the_scenario_do_not_count(self):
        self.assertEqual(self.result(self.ATTACK, (9, 5, "1.1.1.1"), (21, 5, "1.1.1.1"), (15, 5, "2.2.2.2")), ("missed", 0))

    def test_each_alert_must_match_exactly_one_scenario(self):
        match = {"seconds": 12, "src_addr": "1.1.1.1", "dst_addr": "9.9.9.9"}
        outside = dict(match, seconds=30)
        evaluate.validate_assignments([self.ATTACK], {"p": [match]})
        with self.assertRaisesRegex(ValueError, "matched 0 scenarios"):
            evaluate.validate_assignments([self.ATTACK], {"p": [outside]})
        with self.assertRaisesRegex(ValueError, "matched 2 scenarios"):
            evaluate.validate_assignments([self.ATTACK, self.NORMAL], {"p": [match, outside]})

    def test_committed_summary_matches_its_rows(self):
        with open(ROOT + "/evidence/evaluation.json") as f:
            for name, r in json.load(f)["rulesets"].items():
                count = lambda word: sum(s["result"] == word for s in r["scenarios"])
                self.assertEqual((r["summary"]["detected"], r["summary"]["missed"], r["summary"]["false_positives"]),
                                 (count("detected"), count("missed"), count("false_positive")), name)
                self.assertTrue(name == "baseline" or all(s["note"] for s in r["scenarios"] if s["result"] == "missed"))


if __name__ == "__main__":
    unittest.main()
