#!/usr/bin/env python3
"""Generate a synthetic capture of the resource pack delivery chain.

No Minecraft software takes part: the script writes a pcap that contains the
trigger talking RCON to the server, a client joining the server (Minecraft 26.3
protocol 777, with compression), the server pushing a resource pack, the HTTP
download of the pack and the actionbar packets that make the client render the
pack's fonts. The frames follow the documented wire format, but the capture is
simulated. Use it to test the analyzer and the Suricata rules, never as
evidence.

    python3 tools/simulate_delivery.py --out captures/sim-delivery.pcap
"""
import argparse
import hashlib
import io
import json
import random
import socket
import struct
import sys
import uuid
import zipfile
import zlib
from pathlib import Path

try:
    from trigger import packet as rcon_packet
except ImportError:  # when imported from another directory
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from trigger import packet as rcon_packet

FIN, SYN, RST, PSH, ACK = 0x01, 0x02, 0x04, 0x08, 0x10
MSS = 1460
PROTOCOL = 777                      # Minecraft 26.3
THRESHOLD = 256                     # vanilla default of network-compression-threshold
PACK_ID = uuid.UUID("11111111-2222-3333-4444-555555555555").bytes
PLAYER = "LabTester"
PLAYER_UUID = uuid.UUID("00000000-0000-0000-0000-000000000001").bytes
SESSION_UUID = uuid.UUID("00000000-0000-0000-0000-000000000002").bytes

# --- wire format of Minecraft Java Edition -------------------------------------------------

def varint(value):
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def string(text):
    data = text.encode("utf-8")
    return varint(len(data)) + data


def text_component(strings):
    """Text component as sent on the wire: a nameless NBT compound of string tags."""
    out = bytearray(b"\x0a")
    for name, value in strings.items():
        encoded = value.encode("utf-8")
        out += b"\x08" + struct.pack(">H", len(name)) + name.encode("utf-8")
        out += struct.pack(">H", len(encoded)) + encoded
    return bytes(out) + b"\x00"


def frame(packet_id, body=b""):
    data = varint(packet_id) + body
    return varint(len(data)) + data


def compressed_frame(packet_id, body=b"", threshold=THRESHOLD):
    """Frame after Set Compression: below the threshold it travels as it is, above it is zlib-compressed."""
    data = varint(packet_id) + body
    if len(data) < threshold:
        return varint(len(data) + 1) + b"\x00" + data
    packed = zlib.compress(data)
    return varint(len(packed) + len(varint(len(data)))) + varint(len(data)) + packed


# --- pcap writing ---------------------------------------------------------------------------

def checksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(">%dH" % (len(data) // 2), data))
    total = (total & 0xFFFF) + (total >> 16)
    return ~((total & 0xFFFF) + (total >> 16)) & 0xFFFF


def tcp_segment(source, target, seq, ack, flags, payload=b""):
    header = struct.pack(">HHIIHHHH", source[1], target[1], seq, ack, (5 << 12) | flags, 5840, 0, 0)
    pseudo = source[0] + target[0] + struct.pack(">BBH", 0, 6, len(header) + len(payload))
    header = header[:16] + struct.pack(">H", checksum(pseudo + header + payload)) + header[18:]
    return header + payload


def ip_packet(source, target, protocol, payload, identity):
    header = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), identity & 0xFFFF, 0x4000, 64, protocol, 0,
                         source, target)
    header = header[:10] + struct.pack(">H", checksum(header)) + header[12:]
    return header + payload


def ethernet(source, target, payload, identity):
    frame = target[2] + source[2] + b"\x08\x00" + ip_packet(source[0], target[0], 6, payload, identity)
    return frame + b"\0" * max(0, 60 - len(frame))


class PcapWriter:
    """Classic little-endian pcap file with Ethernet frames."""

    def __init__(self, path):
        self._file = open(path, "wb")
        self._file.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 1))

    def write(self, ts, frame, snaplen=None):
        seconds = int(ts)
        micros = int(round((ts - seconds) * 1_000_000))
        if micros >= 1_000_000:
            seconds, micros = seconds + 1, 0
        if snaplen is not None and len(frame) > snaplen:   # optional snaplen: frames are cut, origlen kept
            self._file.write(struct.pack("<IIII", seconds, micros, snaplen, len(frame)))
            self._file.write(frame[:snaplen])
            return
        self._file.write(struct.pack("<IIII", seconds, micros, len(frame), len(frame)))
        self._file.write(frame)

    def close(self):
        self._file.close()


class Peer:
    def __init__(self, ip, port, mac):
        self.ip = socket.inet_aton(ip) if isinstance(ip, str) else ip
        self.port = port
        self.mac = bytes.fromhex(mac)


class Clock:
    def __init__(self, start):
        self.now = start


class TcpDialogue:
    """Emulates one TCP connection: handshake, data in both directions, teardown. Shares a clock."""

    def __init__(self, clock, writer, client, server):
        self.clock, self.writer = clock, writer
        self.client, self.server = client, server
        self.sequence = {True: 1_000_000, False: 5_000_000}    # next sequence number to send; True = client side
        self.identity = 0
        self._exchange(True, SYN, b"")
        self._exchange(False, SYN | ACK, b"")
        self._exchange(True, ACK, b"")

    def _exchange(self, from_client, flags, payload):
        sender, receiver = (self.client, self.server) if from_client else (self.server, self.client)
        wire_sender, wire_receiver = (sender.ip, sender.port, sender.mac), (receiver.ip, receiver.port, receiver.mac)
        # The acknowledgement is the peer's next sequence number; a bare SYN has none.
        acknowledgement = 0 if flags == SYN else self.sequence[not from_client]
        self.identity += 1
        self.writer.write(self.clock.now, ethernet(wire_sender, wire_receiver,
                                                    tcp_segment(wire_sender, wire_receiver, self.sequence[from_client],
                                                                acknowledgement, flags, payload),
                                                    self.identity))
        self.sequence[from_client] += len(payload) + (1 if flags & SYN else 0)

    def _send(self, from_client, payload, gap):
        for offset in range(0, len(payload), MSS):
            self.clock.now += gap
            self._exchange(from_client, PSH | ACK, payload[offset:offset + MSS])
            self._exchange(not from_client, ACK, b"")

    def from_client(self, payload, gap=0.0005):
        self._send(True, payload, gap)

    def from_server(self, payload, gap=0.0005):
        self._send(False, payload, gap)

    def finish(self, by_client=True):
        self.clock.now += 0.001
        self._exchange(by_client, FIN | ACK, b"")
        self._exchange(not by_client, FIN | ACK, b"")
        self._exchange(by_client, ACK, b"")
        return self.clock.now


# --- scenario -------------------------------------------------------------------------------

def tiny_pack(faces=144):
    """A ZIP with the file layout of the minecraft2shell pack but placeholder font bytes."""
    buffer = io.BytesIO()
    meta = {"pack": {"description": "simulated pack", "min_format": 97, "max_format": 97}}
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("pack.mcmeta", json.dumps(meta))
        for face in range(faces):
            name = f"deferred-{face:03d}"
            archive.writestr(f"assets/ctf/font/{name}.json", json.dumps(
                {"providers": [{"type": "ttf", "file": f"ctf:{name}.ttf"}]}))
            archive.writestr(f"assets/ctf/font/{name}.ttf", b"\0\1\0\0simulated font " * 64)
    return buffer.getvalue()


def http_response(body, content_type="application/zip"):
    head = (f"HTTP/1.1 200 OK\r\nServer: nginx\r\nContent-Type: {content_type}\r\n"
            f"Content-Length: {len(body)}\r\nConnection: keep-alive\r\n\r\n").encode()
    return head + body


class Scenario:
    def __init__(self, out, faces=144, online_mode=False, start=1_700_000_000.0, timing=None):
        self.writer = PcapWriter(out)
        self.clock = Clock(start)
        self.faces = faces
        self.online_mode = online_mode
        self.gap, self.quiet = timing or (0.05, 1.5)
        self.client_ip, self.host_ip = "192.168.56.20", "192.168.56.1"
        self.server = Peer(self.host_ip, 25565, "020000000002")
        # The trigger does not run on the victim's machine: it talks to the console of the server.
        self.operator_ip, self.console = "172.18.0.1", Peer("172.18.0.3", 25575, "020000000002")
        self.host = Peer(self.host_ip, 8080, "020000000002")
        self.pack = tiny_pack(faces)
        self.pack_sha1 = hashlib.sha1(self.pack).hexdigest()
        self.url = f"http://{self.host_ip}:8080/resource-pack.zip"
        self.compressed = False
        self.marks = {}
        self.ports = iter(range(51000, 52000))

    def dialogue(self, peer, source_ip=None):
        client = Peer(source_ip or self.client_ip, next(self.ports), "020000000001")
        return TcpDialogue(self.clock, self.writer, client, peer)

    def send(self, dialogue, to_server, packet_id, body):
        if self.compressed:
            data = compressed_frame(packet_id, body)
        else:
            data = frame(packet_id, body)
        (dialogue.from_client if to_server else dialogue.from_server)(data)
        return self.clock.now

    def rcon_open(self):
        """The trigger authenticates to the server console; RCON is the control channel of stage 0."""
        dialogue = self.dialogue(self.console, self.operator_ip)
        dialogue.from_client(rcon_packet(1, 3, "labpass"))
        dialogue.from_server(rcon_packet(1, 0, ""))
        self.dialogues.append(dialogue)
        return dialogue

    @staticmethod
    def rcon_command(dialogue, request_id, text):
        dialogue.from_client(rcon_packet(request_id, 2, text))
        dialogue.from_server(rcon_packet(request_id, 0, "Showing new actionbar"))

    def join(self):
        dialogue = self.dialogue(self.server)
        handshake = varint(PROTOCOL) + string(self.host_ip) + struct.pack(">H", 25565) + varint(2)
        self.send(dialogue, True, 0x00, handshake)                                            # Handshake, intent login
        self.send(dialogue, True, 0x00, string(PLAYER) + PLAYER_UUID)                        # Login Start
        if self.online_mode:
            key = bytes(random.Random(1).randrange(256) for _ in range(294))
            token = bytes(random.Random(2).randrange(256) for _ in range(4))
            self.send(dialogue, False, 0x01, string("") + varint(len(key)) + key + varint(len(token)) + token + b"\x01")
            self.send(dialogue, True, 0x01, varint(128) + bytes(128) + varint(len(token)) + token)
            # From here both directions carry AES-CFB8 ciphertext, which looks like random bytes.
            rng = random.Random(777)
            self.clock.now += 0.01
            for _ in range(12):
                dialogue.from_server(rng.randbytes(rng.randrange(120, 900)), gap=0.02)
                dialogue.from_client(rng.randbytes(rng.randrange(60, 300)), gap=0.02)
            dialogue.finish()
            self.marks["joined"] = self.clock.now
            return dialogue
        self.send(dialogue, False, 0x03, varint(THRESHOLD))                                   # Set Compression
        self.compressed = True
        profile = PLAYER_UUID + string(PLAYER) + varint(0)
        self.send(dialogue, False, 0x02, profile + SESSION_UUID)                              # Login Success
        self.send(dialogue, False, 0x0F, varint(1) + string("minecraft") + string("core") + string("26.3"))
        info = string("en_US") + bytes([2]) + varint(0) + b"\x01" + bytes([0x7F]) + varint(1) + b"\x00\x01" + varint(0)
        self.send(dialogue, True, 0x00, info)                                                 # Client Information
        self.send(dialogue, True, 0x07, varint(0))                                            # Known Packs response
        self.dialogues = [dialogue]
        self.marks["joined"] = self.clock.now
        return dialogue

    def push(self):
        prompt = text_component({"text": "[ncs_minacraft_rce lab] This server ships the test resource pack."})
        body = PACK_ID + string(self.url) + string(self.pack_sha1) + b"\x01\x01" + prompt   # Add Resource Pack, forced
        self.marks["push"] = self.send(self.dialogues[0], False, 0x09, body)
        self.send(self.dialogues[0], True, 0x06, PACK_ID + varint(3))                        # response: accepted

    def download(self):
        dialogue = self.dialogue(self.host)
        request = (f"GET /resource-pack.zip HTTP/1.1\r\nHost: {self.host_ip}:8080\r\n"
                   f"User-Agent: Minecraft Java/26.3\r\n\r\n").encode()      # as the real 26.3 client sends it
        dialogue.from_client(request)
        self.marks["download"] = self.clock.now
        dialogue.from_server(http_response(self.pack))
        dialogue.finish()
        self.dialogues.append(dialogue)

    def settle(self):
        dialogue = self.dialogues[0]
        self.send(dialogue, True, 0x06, PACK_ID + varint(4))                                  # response: downloaded
        self.send(dialogue, True, 0x06, PACK_ID + varint(0))                                  # response: loaded
        self.send(dialogue, False, 0x03, b"")                                                 # Finish Configuration
        self.send(dialogue, True, 0x03, b"")                                                  # Acknowledge Finish Configuration

    def actionbars(self):
        dialogue = self.dialogues[0]
        console = self.rcon_open()
        self.marks["first_actionbar"] = None
        for index, phase in enumerate(("F", "A")):
            if index:
                self.clock.now += self.quiet
            for face in range(self.faces):
                font = f"ctf:deferred-{face:03d}"
                command = f'title @a actionbar {json.dumps({"text": phase, "font": font}, separators=(",", ":"))}'
                self.rcon_command(console, face + 2, command)
                at = self.send(dialogue, False, 0x59, text_component({"text": phase, "font": font}))
                if self.marks["first_actionbar"] is None:
                    self.marks["first_actionbar"] = at
        self.marks["last_actionbar"] = self.clock.now
        console.finish()
        dialogue.finish()

    def run(self):
        """Write the whole scenario; return a summary dict with the times of the stages."""
        try:
            self.join()
            if not self.online_mode:
                self.push()
                self.download()
                self.settle()
                self.actionbars()
        finally:
            self.writer.close()
        return {"protocol": PROTOCOL, "online_mode": self.online_mode, "faces": self.faces,
                "pack_sha1": self.pack_sha1, "pack_sha256": hashlib.sha256(self.pack).hexdigest(),
                "url": self.url, "marks": dict(self.marks), "start": 1_700_000_000.0}


def build(out, faces=144, online_mode=False, timing=None, start=1_700_000_000.0):
    return Scenario(out, faces=faces, online_mode=online_mode, start=start, timing=timing).run()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--out", type=Path, default=Path("captures/sim-delivery.pcap"))
    parser.add_argument("--faces", type=int, default=144, help="font faces in the simulated pack (default: 144, as upstream)")
    parser.add_argument("--online-mode", action="store_true", help="encrypt the stream after login like a public server")
    parser.add_argument("--fast", action="store_true", help="compress the actionbar timing (0.02 s instead of 0.05 s)")
    args = parser.parse_args(argv)
    if args.faces < 1:
        sys.exit("--faces must be at least 1")
    args.out.parent.mkdir(parents=True, exist_ok=True)
    timing = (0.02, 0.5) if args.fast else None
    summary = build(args.out, faces=args.faces, online_mode=args.online_mode, timing=timing)
    print(f"wrote {args.out} ({args.out.stat().st_size} bytes, simulated)")
    print(f"protocol {summary['protocol']}, faces {summary['faces']}, online mode {summary['online_mode']}")
    print(f"simulated pack sha1 {summary['pack_sha1']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
