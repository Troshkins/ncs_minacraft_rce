"""Checks on suricata/rules/ncs-minecraft.rules that need no Suricata binary.

They catch malformed rules and verify the meaning of the patterns against the
simulated capture. Whether Suricata accepts the syntax is checked by
"make ids-test", which replays the simulated capture through the real engine.
"""
import re
import socket
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import analyze_pcap as ap  # noqa: E402
import correlate_alerts as ca  # noqa: E402
import simulate_delivery as sim  # noqa: E402

RULES = Path(__file__).resolve().parents[1] / "suricata" / "rules" / "ncs-minecraft.rules"
HEADER = re.compile(r"^(alert|drop|pass|reject)\s+(\S+)\s+(\S+)\s+(\S+)\s+(->|<>|<-)\s+(\S+)\s+(\S+)\s*\((.*)\)\s*$")
KEYWORDS = {"msg", "flow", "content", "pcre", "offset", "depth", "distance", "within", "endswith", "startswith",
            "filestore", "classtype", "sid", "rev", "metadata", "detection_filter", "app-layer-protocol", "pkt_data",
            "http.method", "http.uri", "http.user_agent", "file.data"}
CLASSTYPES = {"trojan-activity", "policy-violation"}


def rule_lines():
    return [line.strip() for line in RULES.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.strip().startswith("#")]


def parse(line):
    match = HEADER.match(line)
    if not match:
        return None
    options, current, quoted = [], "", False
    for char in match.group(8):
        if char == '"':
            quoted = not quoted
        if char == ";" and not quoted:
            options.append(current.strip())
            current = ""
        else:
            current += char
    if current.strip():
        options.append(current.strip())
    parsed = []
    for option in options:
        name, colon, value = option.partition(":")
        parsed.append((name.strip(), value.strip().replace('"', "")))
    return {"action": match.group(1), "protocol": match.group(2), "direction": match.group(5), "options": parsed}


def option(rule, name):
    return next((value for key, value in rule["options"] if key == name), None)


def pcap_packets(path):
    """(source ip, source port, destination ip, destination port, payload) of every TCP segment with data."""
    out = []
    for packet in ap.read_capture(path):
        network = ap.network_layer(packet)
        if network is None or network[0] != 6:
            continue
        tcp = ap.tcp_layer(network[3])
        if tcp and tcp[5]:
            source = socket.inet_ntop(socket.AF_INET, network[1])
            destination = socket.inet_ntop(socket.AF_INET, network[2])
            out.append((source, tcp[0], destination, tcp[1], tcp[5]))
    return out


def by_sid():
    return {int(option(rule, "sid")): rule for rule in map(parse, rule_lines())}


def push_pattern():
    """The pcre of rule 1000203 compiled for bytes, as Suricata applies it to the packet payload."""
    return re.compile(option(by_sid()[1000203], "pcre")[1:-1].replace("\\/", "/").encode())


class RuleSyntaxTest(unittest.TestCase):
    def test_every_rule_parses(self):
        for line in rule_lines():
            rule = parse(line)
            self.assertIsNotNone(rule, line)
            self.assertEqual(rule["action"], "alert", line)
            names = [name for name, _ in rule["options"]]
            self.assertTrue({"msg", "sid", "rev"} <= set(names), line)
            self.assertEqual(names.count("sid"), 1, line)
            self.assertEqual(names.count("rev"), 1, line)
            self.assertTrue(set(names) <= KEYWORDS, (set(names) - KEYWORDS, line))
            sticky = ("filestore", "endswith", "startswith", "pkt_data", "http.method", "http.uri", "http.user_agent",
                      "file.data")
            self.assertTrue(all(value for name, value in rule["options"] if name not in sticky), line)
            self.assertEqual(line.count('"') % 2, 0, line)

    def test_identifiers_are_unique_and_in_range(self):
        sids = [int(option(rule, "sid")) for rule in by_sid().values()]
        self.assertEqual(len(sids), len(set(sids)))
        self.assertTrue(all(1000000 <= sid < 2000000 for sid in sids), "local range 1000000-1999999")
        self.assertTrue(all(int(option(rule, "rev")) >= 1 for rule in by_sid().values()))

    def test_metadata_drives_the_correlation(self):
        stages = {ca.load_rules(RULES)[sid]["stage"] for sid in by_sid()}
        self.assertEqual(stages, set(ca.STAGES))
        for rule in by_sid().values():
            self.assertIn(option(rule, "classtype"), CLASSTYPES)
            self.assertIn(option(rule, "flow"), ("established,to_server", "established,to_client"))

    def test_pcre_patterns_compile(self):
        for sid, rule in by_sid().items():
            pattern = option(rule, "pcre")
            if pattern:
                self.assertRegex(pattern, r"^/.*/$", sid)
                re.compile(pattern[1:-1].replace("\\/", "/").encode())


class RuleSemanticsTest(unittest.TestCase):
    """Do the patterns mean what the rule messages claim, on the simulated wire format?"""

    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        offline = Path(cls._tmp.name) / "offline.pcap"
        online = Path(cls._tmp.name) / "online.pcap"
        cls.faces = 8
        sim.build(offline, faces=cls.faces)
        sim.build(online, faces=cls.faces, online_mode=True)
        cls.offline, cls.online = pcap_packets(offline), pcap_packets(online)
        packets = ap.read_capture(offline)
        cls.offline_report = ap.analyze(packets)
        conversations, _stats = ap.build_conversations(packets)
        download = next(c for c in conversations if c.server.sender[1] == 8080)
        cls.http_body = ap.parse_response(download.server.data)["body"]

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def test_stage2_push_matches_exactly_the_resource_pack_packet(self):
        pattern = push_pattern()
        server_to_client = [p[4] for p in self.offline if p[1] == 25565]      # sent by the game server
        hits = [payload for payload in server_to_client if pattern.search(payload)]
        self.assertEqual(len(hits), 1)
        pack = self.offline_report["minecraft"][0]["resource_packs"][0]
        self.assertIn(pack["url"].encode(), hits[0])
        self.assertIn(pack["sha1"].encode(), hits[0])

    def test_stage4_font_tag_counts_the_actionbars(self):
        tag = b"\x08\x00\x04font\x00"
        hits = 0
        for _source, sport, _destination, _dport, payload in self.offline:
            if sport != 25565:
                continue
            at = payload.find(tag)
            while at >= 0:
                font = payload[at + len(tag) + 1:at + len(tag) + 11]
                if not font.startswith(b"minecraft:"):
                    hits += 1
                at = payload.find(tag, at + 1)
        self.assertEqual(hits, 2 * self.faces)

    def test_stage0_rcon_login_and_commands(self):
        to_console = [p[4] for p in self.offline if p[3] == 25575]
        logins = [p for p in to_console if p[8:12] == b"\x03\x00\x00\x00" and p.endswith(b"\x00\x00")]
        commands = [p for p in to_console if p[8:18] == b"\x02\x00\x00\x00title " and b"actionbar {" in p
                    and b'"font":' in p and not p.split(b'"font":', 1)[1].startswith(b"minecraft:")]
        self.assertEqual(len(logins), 1)
        self.assertEqual(len(commands), 2 * self.faces)

    def test_stage3_http_request_and_response(self):
        requests = [p[4] for p in self.offline if p[3] == 8080]
        request = ap.parse_request(requests[0])
        self.assertEqual((request["method"], request["user_agent"]), ("GET", "Minecraft Java/26.3"))
        self.assertTrue(request["target"].endswith(".zip"))
        # Rule 1000206 chains four matches on the file: the ZIP magic, then three strings in order.
        body, position = self.http_body, 0
        for needle in (b"PK\x03\x04", b"pack.mcmeta", b"/font/", b".ttf"):
            position = body.find(needle, position)
            self.assertGreaterEqual(position, 0, needle)
            position += len(needle)
        self.assertEqual(self.offline_report["http"][0]["zip"]["font_files"], self.faces)

    def test_nothing_matches_when_the_stream_is_encrypted(self):
        pattern = push_pattern()
        server_to_client = [p[4] for p in self.online if p[1] == 25565]
        self.assertFalse(any(pattern.search(payload) for payload in server_to_client))
        self.assertFalse(any(b"\x00\x04font\x00" in payload for payload in server_to_client))


if __name__ == "__main__":
    unittest.main()
