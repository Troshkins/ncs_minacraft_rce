import contextlib
import io
import json
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import correlate_alerts as ca  # noqa: E402

RULES = Path(__file__).resolve().parents[1] / "suricata" / "rules" / "ncs-minecraft.rules"
RCON_LOGIN, RCON_COMMAND, PUSH, FETCH, TRANSFER, TRANSFER_FONTS, ACTIONBAR = (1000201, 1000202, 1000203, 1000204,
                                                                             1000205, 1000206, 1000207)
CLIENT, OPERATOR = "192.168.56.20", "192.168.56.1"
T0 = datetime(2026, 12, 16, 19, 30, 0)


def alert(seconds, sid, src, dest):
    return {"timestamp": (T0 + timedelta(seconds=seconds)).isoformat(), "event_type": "alert", "src_ip": src,
            "dest_ip": dest, "alert": {"signature_id": sid, "signature": f"rule {sid}", "category": "trojan-activity"}}


def chain():
    """A complete run: operator commands, pack push, download, trigger burst."""
    return [alert(1, RCON_LOGIN, OPERATOR, CLIENT), alert(2, RCON_COMMAND, OPERATOR, CLIENT),
            alert(3, PUSH, OPERATOR, CLIENT), alert(4, FETCH, CLIENT, OPERATOR),
            alert(5, TRANSFER, OPERATOR, CLIENT), alert(5, TRANSFER_FONTS, OPERATOR, CLIENT),
            alert(6, ACTIONBAR, OPERATOR, CLIENT), alert(20, ACTIONBAR, OPERATOR, CLIENT)]


class LoadRulesTest(unittest.TestCase):
    def test_every_rule_declares_its_stage_and_client_role(self):
        rules = ca.load_rules(RULES)
        self.assertEqual(sorted(rules), [RCON_LOGIN, RCON_COMMAND, PUSH, FETCH, TRANSFER, TRANSFER_FONTS, ACTIONBAR])
        self.assertEqual(rules[PUSH]["stage"], "pack_push")
        self.assertEqual(rules[FETCH]["client_role"], "src")
        self.assertEqual(rules[ACTIONBAR]["client_role"], "dest")
        self.assertTrue(all(rule["msg"].startswith("NCS-MC stage") for rule in rules.values()))
        self.assertEqual({rule["stage"] for rule in rules.values()}, set(ca.STAGES))

    def test_comments_are_ignored(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "x.rules"
            path.write_text('# alert tcp any any -> any any (msg:"x"; sid:1;)\n\n'
                            'alert tcp any any -> any any (msg:"y"; metadata:chain_stage pack_push, client_role dest; sid:2; rev:1;)\n')
            self.assertEqual(ca.load_rules(path), {2: {"stage": "pack_push", "client_role": "dest", "msg": "y"}})


class CorrelateTest(unittest.TestCase):
    def classify(self, events):
        rules = ca.load_rules(RULES)
        return [hit for event in events if (hit := ca.classify(event, rules))]

    def test_complete_chain_is_one_incident_per_client(self):
        incidents = ca.correlate(self.classify(chain()), min_stages=3)
        by_victim = {item["victim"]: item for item in incidents}
        self.assertEqual(sorted(by_victim), [OPERATOR, CLIENT])
        incident = by_victim[CLIENT]
        self.assertTrue(incident["incident"])
        self.assertEqual(incident["stages"], ["pack_push", "pack_fetch", "pack_transfer", "actionbar_font"])
        self.assertEqual(incident["window_alerts"], {"pack_push": 1, "pack_fetch": 1, "pack_transfer": 2, "actionbar_font": 2})
        self.assertEqual(incident["sids"], [PUSH, FETCH, TRANSFER, TRANSFER_FONTS, ACTIONBAR])
        self.assertEqual(incident["first_at"], (T0 + timedelta(seconds=3)).isoformat(timespec="seconds"))
        operator = by_victim[OPERATOR]
        self.assertFalse(operator["incident"])
        self.assertEqual(operator["stages"], ["rcon_control"])

    def test_stages_far_apart_do_not_add_up(self):
        events = [alert(0, PUSH, OPERATOR, CLIENT), alert(301, FETCH, CLIENT, OPERATOR), alert(602, ACTIONBAR, OPERATOR, CLIENT)]
        incident = ca.correlate(self.classify(events))[0]
        self.assertFalse(incident["incident"])
        self.assertEqual(len(incident["stages"]), 1)
        incident = ca.correlate(self.classify(events), window=1000)[0]
        self.assertTrue(incident["incident"])

    def test_minimum_stage_count(self):
        self.assertFalse(ca.correlate(self.classify(chain()), min_stages=5)[1]["incident"])
        events = [alert(0, PUSH, OPERATOR, CLIENT), alert(1, ACTIONBAR, OPERATOR, CLIENT)]
        self.assertFalse(ca.correlate(self.classify(events))[0]["incident"])

    def test_finds_the_densest_window(self):
        events = [alert(0, PUSH, OPERATOR, CLIENT)] + [alert(600 + i, ACTIONBAR, OPERATOR, CLIENT) for i in range(5)] \
            + [alert(1000, FETCH, CLIENT, OPERATOR), alert(1001, TRANSFER, OPERATOR, CLIENT)]
        incidents = ca.correlate(self.classify(events), min_stages=2)
        self.assertEqual(len(incidents), 1)
        self.assertTrue(incidents[0]["incident"])
        self.assertEqual(incidents[0]["stages"], ["pack_fetch", "pack_transfer"])

    def test_unrelated_alerts_are_ignored(self):
        events = [{"timestamp": T0.isoformat(), "event_type": "alert", "src_ip": CLIENT, "dest_ip": OPERATOR,
                   "alert": {"signature_id": 2000001, "signature": "ET policy"}}]
        events.append({"timestamp": T0.isoformat(), "event_type": "flow"})
        self.assertEqual(self.classify(events), [])

    def test_metadata_in_the_alert_is_used_when_the_rules_file_is_missing(self):
        event = alert(0, 999, OPERATOR, CLIENT)
        event["alert"]["metadata"] = {"chain_stage": "pack_push", "client_role": "dest"}
        hit = ca.classify(event, {})
        self.assertEqual((hit["victim"], hit["stage"]), (CLIENT, "pack_push"))

    def test_metadata_values_as_suricata_logs_them(self):
        event = alert(0, 999, OPERATOR, CLIENT)
        event["alert"]["metadata"] = {"chain_stage": ["pack_push"], "client_role": ["dest"]}
        hit = ca.classify(event, {})
        self.assertEqual((hit["victim"], hit["stage"]), (CLIENT, "pack_push"))

    def test_timestamps_as_suricata_writes_them(self):
        event = alert(0, PUSH, OPERATOR, CLIENT)
        event["timestamp"] = "2026-12-16T19:30:01.123456+0000"
        self.assertEqual(ca.timestamp(event), T0.replace(second=1, microsecond=123456, tzinfo=timezone.utc))


class MainTest(unittest.TestCase):
    def run_main(self, events, *options):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "eve.json"
            path.write_text("\n".join(json.dumps(event) for event in events + [{"event_type": "flow"}]) + "\nnot json\n")
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                code = ca.main([str(path), *options])
            return code, output.getvalue()

    def test_incident_exit_code_and_report(self):
        code, text = self.run_main(chain())
        self.assertEqual(code, 1)
        self.assertIn(f"INCIDENT client {CLIENT}: stages pack_push -> pack_fetch -> pack_transfer -> actionbar_font", text)
        self.assertIn("6 of 6 alerts within 300 s", text)
        self.assertIn("2 x rule 1000207", text)

    def test_quiet_log(self):
        code, text = self.run_main([alert(0, PUSH, OPERATOR, CLIENT)])
        self.assertEqual(code, 0)
        self.assertIn("partial  client", text)

    def test_json_output(self):
        code, text = self.run_main(chain(), "--json")
        incidents = json.loads(text)
        self.assertEqual(code, 1)
        self.assertEqual(len(incidents), 2)

    def test_missing_file(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            ca.main(["/nonexistent/eve.json"])


if __name__ == "__main__":
    unittest.main()
