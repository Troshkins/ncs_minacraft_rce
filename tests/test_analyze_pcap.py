import json
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import analyze_pcap as ap  # noqa: E402
import simulate_delivery as sim  # noqa: E402

START = 1_700_000_000.0


class ListWriter:
    """Collects (timestamp, frame) instead of writing a file."""

    def __init__(self):
        self.frames = []

    def write(self, ts, frame):
        self.frames.append((ts, frame))


def pcapng(frames, endian="<", nanoseconds=False):
    """Minimal pcapng: one section, one Ethernet interface, enhanced packet blocks."""
    out = bytearray()
    out += struct.pack(endian + "II", 0x0A0D0D0A, 28) + struct.pack(endian + "IHHq", 0x1A2B3C4D, 1, 0, -1)
    out += struct.pack(endian + "I", 28)
    options = struct.pack(endian + "HHB", 9, 1, 9) + b"\0\0\0" if nanoseconds else b""
    body = struct.pack(endian + "HHI", 1, 0, 262144)
    out += struct.pack(endian + "II", 1, 12 + len(body) + len(options)) + body + options
    out += struct.pack(endian + "I", 12 + len(body) + len(options))
    for ts, frame in frames:
        units = int(round(ts * (1e9 if nanoseconds else 1e6)))
        body = struct.pack(endian + "IIIII", 0, units >> 32, units & 0xFFFFFFFF, len(frame), len(frame))
        body += frame + b"\0" * (-len(frame) % 4)
        out += struct.pack(endian + "II", 6, 12 + len(body)) + body + struct.pack(endian + "I", 12 + len(body))
    return bytes(out)


def client_hello(sni):
    name = sni.encode()
    entry = b"\x00" + struct.pack(">H", len(name)) + name
    server_names = struct.pack(">H", len(entry)) + entry
    extensions = struct.pack(">HH", 0, len(server_names)) + server_names
    body = (b"\x03\x03" + bytes(range(32)) + b"\x00" + b"\x00\x02\x13\x01" + b"\x01\x00"
            + struct.pack(">H", len(extensions)) + extensions)
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack(">H", len(handshake)) + handshake


def http_exchange(writer, response):
    clock = sim.Clock(START)
    client = sim.Peer("192.168.56.20", 51000, "020000000001")
    host = sim.Peer("192.168.56.1", 8080, "020000000002")
    dialogue = sim.TcpDialogue(clock, writer, client, host)
    dialogue.from_client(b"GET /resource-pack.zip HTTP/1.1\r\nHost: 192.168.56.1:8080\r\nUser-Agent: Java/25.0.1\r\n\r\n")
    dialogue.from_server(response)
    dialogue.finish()
    return dialogue


class SimulatedOfflineCaptureTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        cls.path = Path(cls._tmp.name) / "sim.pcap"
        cls.summary = sim.build(cls.path, faces=20, timing=(0.01, 0.2))
        cls.report = ap.analyze(ap.read_capture(cls.path))
        cls.session = cls.report["minecraft"][0]

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def test_capture_summary(self):
        capture = self.report["capture"]
        self.assertEqual((capture["packets"] > 100, capture["conversations"]), (True, 3))
        self.assertEqual(capture["truncated"], 0)
        self.assertEqual(capture["linktypes"], [1])

    def test_login_and_compression(self):
        self.assertEqual((self.session["protocol_version"], self.session["version"]), (777, "26.3"))
        self.assertEqual((self.session["player"], self.session["intent"]), ("LabTester", "login"))
        self.assertEqual(self.session["server_address"], "192.168.56.1:25565")
        self.assertFalse(self.session["online_mode"])
        self.assertEqual(self.session["compression_threshold"], 256)
        self.assertEqual(self.session["undecodable"], {})
        self.assertEqual(self.session["trailing_bytes"], {})

    def test_resource_pack_push_and_client_answers(self):
        pack = self.session["resource_packs"][0]
        self.assertEqual((pack["packet"], pack["state"]), ("Add Resource Pack", "configuration"))
        self.assertEqual((pack["url"], pack["sha1"], pack["forced"]), (self.summary["url"], self.summary["pack_sha1"], True))
        self.assertIn("resource pack", pack["prompt"])
        self.assertEqual([r["result"] for r in self.session["resource_pack_responses"]], ["accepted", "downloaded", "loaded"])

    def test_actionbar_trigger(self):
        self.assertEqual(self.session["actionbars"], {"F": 20, "A": 20})
        self.assertEqual(self.session["actionbar_fonts"], {f"ctf:deferred-{face:03d}": 2 for face in range(20)})
        self.assertLess(self.summary["marks"]["push"] - START, self.session["actionbar_span"][0])
        self.assertAlmostEqual(self.session["actionbar_span"][1], self.summary["marks"]["last_actionbar"] - START, places=3)

    def test_http_download(self):
        exchange = self.report["http"][0]
        self.assertEqual((exchange["method"], exchange["target"]), ("GET", "/resource-pack.zip"))
        self.assertEqual((exchange["host"], exchange["user_agent"]), ("192.168.56.1:8080", "Minecraft Java/26.3"))
        self.assertEqual((exchange["status"], exchange["content_type"], exchange["complete"]), (200, "application/zip", True))
        self.assertEqual((exchange["sha1"], exchange["sha256"]), (self.summary["pack_sha1"], self.summary["pack_sha256"]))
        archive = exchange["zip"]
        self.assertEqual((archive["entries"], archive["font_definitions"], archive["font_files"]), (41, 20, 20))
        self.assertEqual((archive["font_namespaces"], archive["complete"]), (["ctf"], True))
        self.assertEqual(archive["mcmeta"]["min_format"], 97)
        self.assertTrue(any("minecraft2shell" in indicator for indicator in archive["indicators"]))

    def test_correlates_the_announced_pack_with_the_download(self):
        link = self.report["correlation"][0]
        self.assertEqual(link["client"], "192.168.56.20")
        self.assertTrue(link["sha1_match"])
        self.assertEqual((link["announced_sha1"], link["downloaded_sha1"]), (self.summary["pack_sha1"],) * 2)
        self.assertLessEqual(link["delay"], 0.01)

    def test_rcon_control_channel_without_the_password(self):
        control = self.report["rcon"][0]
        self.assertEqual(control["server"], "172.18.0.3:25575")            # the console, reached from the operator host
        self.assertEqual(control["client"], "172.18.0.1:51002")
        self.assertEqual((control["commands"], control["actionbar_commands"]), (40, 40))
        self.assertTrue(control["password_sent_in_clear"])
        self.assertNotIn("labpass", json.dumps(self.report))
        self.assertNotIn("labpass", ap.format_report(self.report))

    def test_visibility_note(self):
        self.assertTrue(any("Offline mode" in note for note in self.report["visibility"]))
        text = ap.format_report(self.report)
        self.assertIn("SHA-1 MATCH", text)
        self.assertIn("40 Set Action Bar Text packets", text)


class SimulatedOnlineModeTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        path = Path(cls._tmp.name) / "online.pcap"
        sim.build(path, faces=2, online_mode=True)
        cls.report = ap.analyze(ap.read_capture(path))
        cls.session = cls.report["minecraft"][0]

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def test_encrypted_stream_is_reported_as_unreadable(self):
        self.assertTrue(self.session["online_mode"])
        self.assertEqual(self.session["encryption"]["public_key_bytes"], 294)
        self.assertEqual(self.session["encryption"]["verify_token_bytes"], 4)
        self.assertGreater(self.session["unreadable"]["server"], 1000)
        self.assertGreater(self.session["unreadable"]["client"], 100)
        self.assertEqual(self.session["resource_packs"], [])
        self.assertEqual(self.session["actionbars"], {})
        self.assertTrue(any("AES encrypted" in note for note in self.report["visibility"]))


class ReassemblyTest(unittest.TestCase):
    def direction(self, *segments):
        direction = ap.Direction(("a", 1), ("b", 2))
        for seq, payload in segments:
            direction.add(START, seq, "PA", payload)
        return direction

    def test_order_retransmission_and_longer_retransmission(self):
        direction = self.direction((500, b"HEAD"), (504, b"TAIL"), (500, b"HEAD"), (504, b"TAIL!"))
        self.assertEqual(direction.data, b"HEADTAIL!")
        self.assertEqual(direction.gaps, [])

    def test_stops_at_a_gap(self):
        direction = self.direction((500, b"HEAD"), (520, b"LATER"))
        self.assertEqual(direction.data, b"HEAD")
        self.assertEqual(direction.gaps, [(4, 16)])

    def test_partial_overlap_keeps_the_new_tail(self):
        direction = self.direction((500, b"HEAD"), (502, b"ADTAIL"))
        self.assertEqual(direction.data, b"HEADTAIL")

    def test_time_of_a_byte(self):
        direction = ap.Direction(("a", 1), ("b", 2))
        direction.add(1.0, 500, "PA", b"HEAD")
        direction.add(2.0, 504, "PA", b"TAIL")
        self.assertEqual((direction.time_at(0), direction.time_at(4)), (1.0, 2.0))


class HttpEdgeCasesTest(unittest.TestCase):
    def report(self, response, cut=None):
        writer = ListWriter()
        http_exchange(writer, response)
        path = Path(tempfile.mkdtemp()) / "cap.pcap"
        pcap = sim.PcapWriter(path)
        for ts, frame in writer.frames:
            pcap.write(ts, frame, snaplen=cut)
        pcap.close()
        return ap.analyze(ap.read_capture(path))

    def test_chunked_body(self):
        body = sim.tiny_pack(1)
        chunks = b"".join(b"%x\r\n" % len(body[i:i + 700]) + body[i:i + 700] + b"\r\n" for i in range(0, len(body), 700))
        response = (b"HTTP/1.1 200 OK\r\nContent-Type: application/zip\r\nTransfer-Encoding: chunked\r\n\r\n"
                    + chunks + b"0\r\n\r\n")
        exchange = self.report(response)["http"][0]
        self.assertEqual((exchange["complete"], exchange["body_bytes"]), (True, len(body)))
        self.assertEqual(exchange["sha1"], sim.hashlib.sha1(body).hexdigest())

    def test_truncated_body_lists_what_arrived(self):
        body = sim.tiny_pack(2)
        response = b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(body) + body[:-40]   # no central directory
        report = self.report(response)
        exchange = report["http"][0]
        self.assertFalse(exchange["complete"])
        self.assertFalse(exchange["zip"]["complete"])
        self.assertEqual(exchange["zip"]["font_files"], 2)
        self.assertTrue(any("only part of the ZIP" in note for note in report["visibility"]))

    def test_cut_packets_are_counted(self):
        body = sim.tiny_pack(1)
        report = self.report(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(body) + body, cut=140)
        self.assertGreater(report["capture"]["truncated"], 0)
        self.assertFalse(report["http"][0]["complete"])
        self.assertTrue(any("snaplen" in note for note in report["visibility"]))

    def test_missing_response(self):
        writer = ListWriter()
        clock = sim.Clock(START)
        dialogue = sim.TcpDialogue(clock, writer, sim.Peer("192.168.56.20", 51000, "020000000001"),
                                   sim.Peer("192.168.56.1", 8080, "020000000002"))
        dialogue.from_client(b"GET /resource-pack.zip HTTP/1.1\r\nHost: x\r\n\r\n")
        dialogue.finish()
        path = Path(tempfile.mkdtemp()) / "cap.pcap"
        pcap = sim.PcapWriter(path)
        for ts, frame in writer.frames:
            pcap.write(ts, frame)
        pcap.close()
        report = ap.analyze(ap.read_capture(path))
        self.assertIsNone(report["http"][0]["status"])
        self.assertIn("no HTTP response", " ".join(report["visibility"]))


class CaptureFormatTest(unittest.TestCase):
    def frames(self):
        writer = ListWriter()
        http_exchange(writer, b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc")
        return writer.frames

    def analyse_bytes(self, raw):
        path = Path(tempfile.mkdtemp()) / "capture"
        path.write_bytes(raw)
        return ap.analyze(ap.read_capture(path))

    def test_pcapng_in_both_byte_orders_and_resolutions(self):
        for endian in ("<", ">"):
            for nanoseconds in (False, True):
                with self.subTest(endian=endian, nanoseconds=nanoseconds):
                    report = self.analyse_bytes(pcapng(self.frames(), endian, nanoseconds))
                    self.assertEqual(report["capture"]["linktypes"], [1])
                    self.assertEqual(report["http"][0]["sha1"], ap.hashlib.sha1(b"abc").hexdigest())
                    self.assertGreater(report["capture"]["duration"], 0)

    def test_rejects_other_files(self):
        with self.assertRaises(ValueError):
            ap.read_capture(Path(__file__))


class OtherProtocolsTest(unittest.TestCase):
    def report(self, *streams):
        writer = ListWriter()
        clock = sim.Clock(START)
        for index, (port, from_client, from_server) in enumerate(streams):
            dialogue = sim.TcpDialogue(clock, writer, sim.Peer("192.168.56.20", 51000 + index, "020000000001"),
                                       sim.Peer("192.168.56.1", port, "020000000002"))
            if from_client:
                dialogue.from_client(from_client)
            if from_server:
                dialogue.from_server(from_server)
            dialogue.finish()
        path = Path(tempfile.mkdtemp()) / "cap.pcap"
        pcap = sim.PcapWriter(path)
        for ts, frame in writer.frames:
            pcap.write(ts, frame)
        pcap.close()
        return ap.analyze(ap.read_capture(path))

    def test_tls_server_name(self):
        report = self.report((443, client_hello("packs.example.test") + bytes(200), bytes(5000)))
        self.assertEqual(report["tls"][0]["sni"], "packs.example.test")
        self.assertEqual((report["http"], report["minecraft"]), ([], []))

    def test_status_ping_is_not_a_game_session(self):
        ping = sim.frame(0x00, sim.varint(777) + sim.string("192.168.56.1") + struct.pack(">H", 25565) + sim.varint(1))
        report = self.report((25565, ping, sim.frame(0x00, sim.string("{}"))))
        self.assertEqual(report["minecraft"], [])
        self.assertEqual(report["other"][0]["kind"], "minecraft status ping")

    def test_unrelated_traffic(self):
        report = self.report((22, b"SSH-2.0-OpenSSH_9.6\r\n", b"SSH-2.0-OpenSSH_9.7\r\n"))
        self.assertEqual(report["other"][0]["kind"], "other tcp")
        self.assertGreater(report["other"][0]["bytes"], 0)


class PacketParsersTest(unittest.TestCase):
    def pack(self, url="http://192.168.56.1:8080/resource-pack.zip", sha1="ab" * 20, tail=b"\x01\x00"):
        return bytes(range(16)) + sim.string(url) + sim.string(sha1) + tail

    def test_resource_pack_by_structure(self):
        parsed = ap.parse_resource_pack(self.pack())
        self.assertEqual((parsed["url"], parsed["sha1"], parsed["forced"], parsed["prompt"]),
                         ("http://192.168.56.1:8080/resource-pack.zip", "ab" * 20, True, None))
        prompt = sim.text_component({"text": "accept me"})
        parsed = ap.parse_resource_pack(self.pack(sha1="", tail=b"\x00\x01" + prompt))
        self.assertEqual((parsed["sha1"], parsed["forced"], parsed["prompt"]), ("", False, "accept me"))

    def test_rejects_other_packets(self):
        self.assertIsNone(ap.parse_resource_pack(b"\x00" * 40))
        self.assertIsNone(ap.parse_resource_pack(bytes(range(16)) + sim.string("ftp://x/y") + sim.string("")))
        self.assertIsNone(ap.parse_resource_pack(bytes(range(16)) + sim.string("http://x/y") + sim.string("not a hash")))

    def test_text_component_strings(self):
        component = sim.text_component({"text": "F", "font": "ctf:deferred-007"})
        self.assertEqual(ap.text_component_strings(component, "text", "font"), {"text": "F", "font": "ctf:deferred-007"})
        self.assertEqual(ap.text_component_strings(b"\x0a\x00", "font"), {})

    def test_varint(self):
        self.assertEqual(ap.read_varint(b"\xac\x05", 0), (684, 2))
        with self.assertRaises(ValueError):
            ap.read_varint(b"\x80\x80", 0)


if __name__ == "__main__":
    unittest.main()
