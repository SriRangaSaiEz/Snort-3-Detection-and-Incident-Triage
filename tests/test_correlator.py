import json
import os
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "scripts"))
from build_dashboard import embed
from snort_correlator import correlate, load, parse_line, to_markdown


def line(seconds, sid, src="192.168.56.105", dst="192.168.56.10", gid=1, **extra):
    return json.dumps(dict({"seconds": seconds, "sid": sid, "gid": gid, "msg": "m", "src_addr": src,
                            "src_port": 4000, "dst_addr": dst, "dst_port": 80}, **extra))


def incidents(*lines, **kw):
    return correlate([parse_line(x) for x in lines], **kw)


class Correlator(unittest.TestCase):
    def test_alerts_hours_apart_are_separate_incidents(self):
        # The first version merged these into one "full kill chain".
        result = incidents(line(0, 1000001), line(39600, 1000010), line(79200, 1000021))
        self.assertEqual([i["score"] for i in result], [10, 30, 50])

    def test_window_edge(self):
        self.assertEqual(len(incidents(line(0, 1000001), line(300, 1000010))), 1)
        self.assertEqual(len(incidents(line(0, 1000001), line(301, 1000010))), 2)

    def test_unsorted_input(self):
        i, = incidents(line(20, 1000021), line(0, 1000001))
        self.assertEqual((i["duration_s"], i["stages"]), (20, ["Reconnaissance", "Exploit attempt"]))

    def test_order_bonus_only_when_probing_came_first(self):
        first, = incidents(line(0, 1000001), line(9, 1000021))
        last, = incidents(line(0, 1000021), line(9, 1000001))
        self.assertEqual((first["score"], last["score"]), (70, 60))

    def test_score_is_the_sum_of_its_parts(self):
        i, = incidents(line(0, 1000001), line(5, 1000010), line(9, 1000021))
        self.assertEqual(i["score"], sum(p for _, p in i["score_parts"]))
        self.assertEqual((i["score"], i["severity"]), (100, "critical"))

    def test_reply_rule_names_the_client_as_attacker(self):
        i, = incidents(line(0, 1000011, src="192.168.56.10", dst="192.168.56.105", src_port=21))
        self.assertEqual((i["src"], i["targets"], i["timeline"][0]["port"]), ("192.168.56.105", ["192.168.56.10"], 21))

    def test_unknown_rule_is_not_called_reconnaissance(self):
        i, = incidents(line(0, 384))
        self.assertEqual((i["stages"], i["score"]), (["Unmapped"], 0))
        i, = incidents(line(0, 1000001, gid=116))
        self.assertEqual(i["stages"], ["Unmapped"])

    def test_exploit_alone_outranks_a_scan_alone(self):
        exploit, = incidents(line(0, 1000024))
        scan, = incidents(line(0, 1, gid=122))
        self.assertEqual((exploit["severity"], scan["severity"]), ("high", "low"))

    def test_analyst_checks_follow_the_stages(self):
        i, = incidents(line(0, 1, gid=122), line(5, 18, gid=119))
        self.assertEqual(len(i["next_steps"]), 2)
        self.assertIn("status codes", i["next_steps"][1])

    def test_repeats_are_counted_on_one_row(self):
        i, = incidents(line(0, 1000021), line(7, 1000021))
        self.assertEqual((len(i["timeline"]), i["timeline"][0]["count"], i["timeline"][0]["last"]), (1, 2, 7))

    def test_ipv6_and_missing_ports(self):
        a = json.loads(line(0, 1000001, src="fe80::1", dst="fe80::2"))
        del a["src_port"], a["dst_port"]
        i, = incidents(json.dumps(a))
        self.assertEqual((i["src"], i["timeline"][0]["port"]), ("fe80::1", None))

    def test_port_boundaries(self):
        for port in (None, 0, 65535):
            with self.subTest(port=port):
                alert = parse_line(line(0, 1000001, dst_port=port))
                self.assertEqual(alert["port"], port)

    def test_invalid_ports_are_counted_and_valid_alerts_survive(self):
        invalid = ([], {}, True, -1, 65536, 80.5, "80")
        with tempfile.NamedTemporaryFile("w") as f:
            for field in ("src_port", "dst_port"):
                for value in invalid:
                    print(line(0, 1000001, **{field: value}), file=f)
            print(line(1, 1000001), file=f)
            f.flush()
            alerts, rejected = load([f.name])
        self.assertEqual(rejected, 2 * len(invalid))
        self.assertEqual(correlate(alerts)[0]["alert_count"], 1)

    def test_custom_window_boundary(self):
        result = incidents(*(line(t, 1000001) for t in (0, 60, 121)), window=60)
        self.assertEqual([i["alert_count"] for i in result], [2, 1])

    def test_bad_lines_are_counted(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json") as f:
            f.write(line(0, 1000001) + "\nnot json\n[]\n" + line(1, 1, src="nonsense") + "\n"
                    + line(10**15, 1) + "\n" + line(1, 1).replace("1,", "Infinity,", 1) + "\n\n")
            f.flush()
            alerts, rejected = load([f.name])
        self.assertEqual((len(alerts), rejected), (1, 5))

    def test_input_order_does_not_change_output(self):
        lines = [line(0, 1000001), line(0, 1000002), line(0, 1000001, src="192.168.56.9")]
        self.assertEqual(incidents(*lines), incidents(*lines[::-1]))

    def test_hostile_message_cannot_inject_markup(self):
        hostile = "</script><script>x</script>|"
        result = incidents(line(0, 1000021, msg=hostile))
        self.assertNotIn("<", embed(result))
        self.assertEqual(json.loads(embed(result)), result)
        self.assertNotIn("<script>", to_markdown(result, 300))


if __name__ == "__main__":
    unittest.main()
