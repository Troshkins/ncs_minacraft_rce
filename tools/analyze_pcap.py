#!/usr/bin/env python3
"""Extract the evidence of a resource pack delivery from a packet capture.

Reads a pcap or pcapng file, reassembles the TCP conversations and reports the
stages of the minecraft2shell attack chain that are visible on the wire: the
Minecraft login and the resource pack push, the HTTP download of the pack with
the files inside the ZIP, and the actionbar packets that make the client render
the pack's fonts. It also states what could not be read and why: encrypted
stream, capture gaps, cut packets.

Packet identifiers follow the tables for protocol 777 (Minecraft 26.3) of
minecraft.wiki (CC BY-SA 3.0). For other protocol versions the resource pack
packet is recognised by its structure and actionbars are not attributed.

    python3 tools/analyze_pcap.py captures/lab.pcap
    python3 tools/analyze_pcap.py captures/lab.pcap --json > captures/lab.json
"""
import argparse
import hashlib
import heapq
import io
import json
import re
import socket
import struct
import sys
import urllib.parse
import zipfile
import zlib
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

# --- capture files --------------------------------------------------------------------------

@dataclass
class Packet:
    ts: float
    data: bytes
    linktype: int
    caplen: int
    origlen: int


def read_capture(path):
    """Return the packets of a pcap or pcapng file."""
    raw = Path(path).read_bytes()
    if raw[:4] == b"\x0a\x0d\x0d\x0a":
        packets = list(_read_pcapng(raw))
    elif raw[:4] in (b"\xa1\xb2\xc3\xd4", b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\x3c\x4d", b"\x4d\x3c\xb2\xa1"):
        packets = list(_read_pcap(raw))
    else:
        raise ValueError(f"{path} is neither a pcap nor a pcapng file")
    if not packets:
        raise ValueError(f"{path} contains no packets")
    return packets


def _read_pcap(raw):
    endian, resolution = {b"\xa1\xb2\xc3\xd4": (">", 1e6), b"\xd4\xc3\xb2\xa1": ("<", 1e6),
                          b"\xa1\xb2\x3c\x4d": (">", 1e9), b"\x4d\x3c\xb2\xa1": ("<", 1e9)}[raw[:4]]
    linktype = struct.unpack_from(endian + "I", raw, 20)[0]
    position = 24
    while position + 16 <= len(raw):
        seconds, fraction, caplen, origlen = struct.unpack_from(endian + "IIII", raw, position)
        position += 16
        if position + caplen > len(raw):
            break
        yield Packet(seconds + fraction / resolution, raw[position:position + caplen], linktype, caplen, origlen)
        position += caplen


def _timestamp_resolution(endian, options):
    """Resolution of the interface timestamps from the if_tsresol option (default: microseconds)."""
    position = 0
    while position + 4 <= len(options):
        code, length = struct.unpack_from(endian + "HH", options, position)
        if code == 9 and length >= 1:
            exponent = options[position + 4]
            return 2.0 ** -(exponent & 0x7F) if exponent & 0x80 else 10.0 ** -exponent
        if code == 0:
            break
        position += 4 + ((length + 3) & ~3)
    return 1e-6


def _read_pcapng(raw):
    endian, interfaces, position = None, [], 0
    while position + 12 <= len(raw):
        if endian is None:
            if raw[position:position + 4] != b"\x0a\x0d\x0d\x0a":
                raise ValueError("not a pcapng file")
            endian = "<" if raw[position + 8:position + 12] == b"\x4d\x3c\x2b\x1a" else ">"
        block_type, block_length = struct.unpack_from(endian + "II", raw, position)
        if block_length < 12 or position + block_length > len(raw):
            break
        body = raw[position + 8:position + block_length - 4]
        if block_type == 0x00000001:                       # Interface Description Block
            interfaces.append((struct.unpack_from(endian + "H", body, 0)[0], _timestamp_resolution(endian, body[8:])))
        elif block_type == 0x00000006 and interfaces:      # Enhanced Packet Block
            interface, high, low, caplen = struct.unpack_from(endian + "IIII", body, 0)
            linktype, resolution = interfaces[min(interface, len(interfaces) - 1)]
            origlen = struct.unpack_from(endian + "I", body, 16)[0]
            yield Packet(((high << 32) | low) * resolution, body[20:20 + caplen], linktype, caplen, origlen)
        position += block_length


# --- network layer --------------------------------------------------------------------------

IPV6_EXTENSION = {0, 43, 44, 51, 60}


def _link_layer(packet):
    """Return (network layer bytes, ethertype) for the link type of the capture, or (None, None)."""
    data, linktype = packet.data, packet.linktype
    if linktype == 1:                                     # Ethernet
        if len(data) < 14:
            return None, None
        ethertype, offset = int.from_bytes(data[12:14], "big"), 14
        while ethertype in (0x8100, 0x88A8) and len(data) >= offset + 4:   # VLAN tags
            ethertype, offset = int.from_bytes(data[offset + 2:offset + 4], "big"), offset + 4
        return data[offset:], ethertype
    if linktype == 113:                                   # Linux cooked capture (SLL)
        return (data[16:], int.from_bytes(data[14:16], "big")) if len(data) >= 16 else (None, None)
    if linktype == 276:                                   # Linux cooked capture v2 (SLL2)
        return (data[20:], int.from_bytes(data[0:2], "big")) if len(data) >= 20 else (None, None)
    if linktype in (12, 101, 228, 229):                   # raw IP
        return (data, 0x0800 if data[:1] and data[0] >> 4 == 4 else 0x86DD) if data else (None, None)
    if linktype == 0:                                     # NULL/loopback: address family in host byte order
        if len(data) < 4:
            return None, None
        family = int.from_bytes(data[:4], "little")
        if family not in (2, 24, 28, 30):
            family = int.from_bytes(data[:4], "big")
        return data[4:], 0x0800 if family == 2 else 0x86DD
    return None, None


def network_layer(packet):
    """Return (protocol, source address, destination address, transport bytes), or None."""
    data, ethertype = _link_layer(packet)
    if data is None:
        return None
    if ethertype == 0x0800 and len(data) >= 20:           # IPv4
        header = (data[0] & 0x0F) * 4
        if data[0] >> 4 != 4 or header < 20 or int.from_bytes(data[6:8], "big") & 0x1FFF:
            return None                                   # not IPv4, or not the first fragment
        total = int.from_bytes(data[2:4], "big")
        end = min(total, len(data)) if total else len(data)
        return data[9], data[12:16], data[16:20], data[header:end]
    if ethertype == 0x86DD and len(data) >= 40:           # IPv6
        next_header, header = data[6], 40
        while next_header in IPV6_EXTENSION and len(data) >= header + 8:
            if next_header == 44 and int.from_bytes(data[header + 2:header + 4], "big") & 0xFFF:
                return None                               # not the first fragment
            if next_header == 44:
                next_header, header = data[header], header + 8
            elif next_header == 51:
                next_header, header = data[header], header + 4 * (data[header + 1] + 2)
            else:
                next_header, header = data[header], header + 8 * (data[header + 1] + 1)
        return next_header, data[8:24], data[24:40], data[header:]
    return None


def tcp_layer(payload):
    """Return (source port, destination port, seq, ack, flags, payload), or None."""
    if len(payload) < 20:
        return None
    sport, dport, seq, ack = struct.unpack_from(">HHII", payload, 0)
    header = (payload[12] >> 4) * 4
    if header < 20 or len(payload) < header:
        return None
    bits = payload[13]
    flags = "".join(letter for bit, letter in ((0x01, "F"), (0x02, "S"), (0x04, "R"), (0x08, "P"), (0x10, "A"))
                    if bits & bit)
    return sport, dport, seq, ack, flags, payload[header:]


# --- TCP reassembly -------------------------------------------------------------------------

@dataclass
class Direction:
    """One direction of a TCP conversation; data is reassembled from sequence numbers."""
    sender: tuple
    receiver: tuple

    syn: bool = False
    fin: bool = False
    rst: bool = False
    packets: int = 0
    first_ts: float = 0.0
    last_ts: float = 0.0
    base: int = None
    chunks: dict = field(default_factory=dict)
    marks: list = field(default_factory=list)
    gaps: list = field(default_factory=list)
    assembled: bytes = None

    def add(self, ts, seq, flags, payload):
        self.packets += 1
        self.first_ts = self.first_ts or ts
        self.last_ts = ts
        self.syn, self.fin, self.rst = self.syn or "S" in flags, self.fin or "F" in flags, self.rst or "R" in flags
        self.assembled = None
        if not payload:
            return
        if self.base is None:
            self.base = seq
        relative = (seq - self.base) & 0xFFFFFFFF
        if relative >= 0x80000000:                         # older than anything kept: a retransmission of unseen data
            return
        known = self.chunks.get(relative)
        if known is None or (payload.startswith(known) and len(payload) > len(known)):
            self.chunks[relative] = payload
            self.marks.append((relative, ts))

    @property
    def data(self):
        if self.assembled is None:
            out, position = bytearray(), 0
            self.gaps = []
            for start in sorted(self.chunks):
                chunk = self.chunks[start]
                if start + len(chunk) <= position:        # already covered by an earlier chunk
                    continue
                if start < position:                       # partial overlap: keep the new tail
                    chunk, start = chunk[position - start:], position
                if start > position:                       # missing bytes before this chunk
                    self.gaps.append((position, start - position))
                    break
                out += chunk
                position = start + len(chunk)
            self.assembled = bytes(out)
        return self.assembled

    def time_at(self, offset):
        """Timestamp of the segment that carries the byte at offset."""
        found = self.last_ts
        for start, ts in sorted(self.marks):
            if start > offset:
                break
            found = ts
        return found


@dataclass
class Conversation:
    client: Direction
    server: Direction


def build_conversations(packets):
    """Group TCP segments into conversations; the client side is the one that opened the connection."""
    directions, stats = {}, Counter()
    for packet in packets:
        if packet.caplen < packet.origlen:
            stats["truncated"] += 1
        network = network_layer(packet)
        if network is None or network[0] != 6:
            stats["not_tcp"] += 1
            continue
        tcp = tcp_layer(network[3])
        if tcp is None:
            stats["not_tcp"] += 1
            continue
        sport, dport, seq, _ack, flags, body = tcp
        sender, receiver = (network[1], sport), (network[2], dport)
        key = sender + receiver
        if key not in directions:
            directions[key] = Direction(sender, receiver)
        directions[key].add(packet.ts, seq, flags, body)
    conversations, done = [], set()
    for key, direction in directions.items():
        if key in done:
            continue
        reverse = directions.get(direction.receiver + direction.sender)
        done.update((key, direction.receiver + direction.sender))
        if reverse is None:
            conversations.append(Conversation(direction, Direction(direction.receiver, direction.sender)))
        elif direction.syn and not reverse.syn:
            conversations.append(Conversation(direction, reverse))
        elif reverse.syn and not direction.syn:
            conversations.append(Conversation(reverse, direction))
        elif direction.first_ts <= reverse.first_ts:
            conversations.append(Conversation(direction, reverse))
        else:
            conversations.append(Conversation(reverse, direction))
    return conversations, stats


def address(endpoint):
    ip, port = endpoint
    text = socket.inet_ntop(socket.AF_INET if len(ip) == 4 else socket.AF_INET6, ip)
    return f"{text}:{port}"


# --- Minecraft protocol ---------------------------------------------------------------------

PROTOCOL_VERSIONS = {775: "26.1", 776: "26.2", 777: "26.3"}
LOGIN_CLIENTBOUND = {0x00: "Disconnect (login)", 0x01: "Encryption Request", 0x02: "Login Success",
                     0x03: "Set Compression", 0x04: "Login Plugin Request", 0x05: "Cookie Request"}
LOGIN_SERVERBOUND = {0x00: "Login Start", 0x01: "Encryption Response", 0x02: "Login Plugin Response",
                     0x03: "Login Acknowledged", 0x04: "Cookie Response"}
# Protocol 777 (26.3)
CONFIGURATION_CLIENTBOUND = {
    0x00: "Cookie Request", 0x01: "Plugin Message", 0x02: "Disconnect", 0x03: "Finish Configuration",
    0x04: "Keep Alive", 0x05: "Ping", 0x06: "Reset Chat", 0x07: "Registry Data", 0x08: "Remove Resource Pack",
    0x09: "Add Resource Pack", 0x0A: "Post Effects", 0x0B: "Store Cookie", 0x0C: "Transfer", 0x0D: "Feature Flags",
    0x0E: "Update Tags", 0x0F: "Known Packs", 0x10: "Custom Report Details", 0x11: "Server Links",
    0x12: "Clear Dialog", 0x13: "Show Dialog", 0x14: "Code of Conduct",
}
CONFIGURATION_SERVERBOUND = {
    0x00: "Client Information", 0x01: "Cookie Response", 0x02: "Plugin Message",
    0x03: "Acknowledge Finish Configuration", 0x04: "Keep Alive", 0x05: "Pong", 0x06: "Resource Pack Response",
    0x07: "Known Packs", 0x08: "Custom Click Action", 0x09: "Accept Code of Conduct",
}
PLAY_CLIENTBOUND = {
    0x0E: "Clear Titles", 0x20: "Disconnect (play)", 0x51: "Remove Resource Pack", 0x52: "Add Resource Pack",
    0x59: "Set Action Bar Text", 0x74: "Set Title Text", 0x75: "Set Title Animation Times",
    0x7C: "System Chat Message",
}
PACKET_NAMES = {
    777: {"configuration_clientbound": CONFIGURATION_CLIENTBOUND, "configuration_serverbound": CONFIGURATION_SERVERBOUND,
          "play_clientbound": PLAY_CLIENTBOUND, "finish_configuration": 0x03, "resource_pack_response": 0x06},
}
PACK_RESULTS = {0: "loaded", 1: "declined", 2: "download failed", 3: "accepted", 4: "downloaded", 5: "invalid URL",
                6: "reload failed", 7: "discarded"}
INTENTS = {1: "status", 2: "login", 3: "transfer"}


def read_varint(data, position):
    value = shift = 0
    while position < len(data):
        byte = data[position]
        position += 1
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return value, position
        shift += 7
        if shift > 35:
            break
    raise ValueError("VarInt does not end")


def read_string(data, position):
    length, position = read_varint(data, position)
    end = position + length
    if end > len(data):
        raise ValueError("string runs past the packet")
    return data[position:end].decode("utf-8", "replace"), end


def frames(direction):
    """Return ([(timestamp, frame)], bytes_left_over): every complete packet frame of a Minecraft stream."""
    data, position, found = direction.data, 0, []
    while position < len(data):
        try:
            length, body = read_varint(data, position)
        except ValueError:
            break
        end = body + length
        if length <= 0 or end > len(data):
            break
        found.append((direction.time_at(position), data[body:end]))
        position = end
    return found, len(data) - position


def text_component_strings(payload, *names):
    """Values of named string tags inside an NBT text component (lengths below 256)."""
    found = {}
    for name in names:
        pattern = rb"\x08\x00" + bytes([len(name)]) + re.escape(name.encode()) + rb"\x00(.)"
        match = re.search(pattern, payload, re.DOTALL)
        if match:
            length = match.group(1)[0]
            found[name] = payload[match.end():match.end() + length].decode("utf-8", "replace")
    return found


def parse_resource_pack(payload):
    """Recognise an Add Resource Pack packet by its structure: UUID, URL, hash, forced flag, prompt."""
    if len(payload) < 19:
        return None
    try:
        url, position = read_string(payload, 16)
        sha1, position = read_string(payload, position)
    except ValueError:
        return None
    if not re.match(r"https?://", url) or not (sha1 == "" or re.fullmatch(r"[0-9a-fA-F]{40}", sha1)):
        return None
    forced = bool(payload[position]) if position < len(payload) else None
    prompt = text_component_strings(payload[position + 1:], "text").get("text") if position + 1 < len(payload) \
        and payload[position + 1] == 1 else None
    return {"url": url, "sha1": sha1.lower(), "forced": forced, "prompt": prompt}


def parse_encryption_request(payload):
    try:
        server_id, position = read_string(payload, 0)
        key_length, position = read_varint(payload, position)
        public_key = payload[position:position + key_length]
        token_length, position = read_varint(payload, position + key_length)
        token = payload[position:position + token_length]
    except ValueError:
        return {"server_id": None}
    return {"server_id": server_id, "public_key_bytes": len(public_key),
            "public_key_sha256": hashlib.sha256(public_key).hexdigest()[:16], "verify_token_bytes": len(token)}


def sniff_handshake(conversation):
    """Return the handshake fields if the client's first packet is a Minecraft handshake, else None."""
    found, _ = frames(conversation.client)
    if not found:
        return None
    first = found[0][1]
    try:
        packet_id, position = read_varint(first, 0)
        protocol, position = read_varint(first, position)
        server_address, position = read_string(first, position)
        port = int.from_bytes(first[position:position + 2], "big")
        intent, end = read_varint(first, position + 2)
    except ValueError:
        return None
    if packet_id != 0 or not 0 < protocol < 1000 or port > 65535 or intent not in INTENTS or end != len(first) \
            or not server_address.isprintable():
        return None
    return {"protocol_version": protocol, "server_address": server_address, "port": port, "intent": INTENTS[intent]}


def analyse_minecraft(conversation, handshake, origin):
    """Decode the Minecraft traffic of one conversation; times are seconds from the start of the capture."""
    tables = PACKET_NAMES.get(handshake["protocol_version"], {})
    client_frames, client_left = frames(conversation.client)
    server_frames, server_left = frames(conversation.server)
    events = heapq.merge(((ts, 0, "client", f) for ts, f in client_frames),
                         ((ts, 1, "server", f) for ts, f in server_frames), key=lambda item: item[0])
    result = {
        "kind": "minecraft", "client": address(conversation.client.sender), "server": address(conversation.server.sender),
        "protocol_version": handshake["protocol_version"], "version": PROTOCOL_VERSIONS.get(handshake["protocol_version"]),
        "server_address": f'{handshake["server_address"]}:{handshake["port"]}', "intent": handshake["intent"],
        "player": None, "encryption": None, "compression_threshold": None, "resource_packs": [],
        "resource_pack_responses": [], "actionbars": Counter(), "actionbar_fonts": Counter(), "other_font_texts": Counter(),
        "actionbar_span": None, "packet_names": Counter(), "undecodable": Counter(), "unreadable": {},
        "trailing_bytes": {}, "gaps": {},
    }
    threshold, encrypted, state = None, {"client": False, "server": False}, "login"
    for ts, _, side, frame in events:
        if encrypted[side]:
            result["unreadable"][side] = result["unreadable"].get(side, 0) + len(frame)
            continue
        body = frame
        try:
            if threshold is not None:                      # after Set Compression every frame has a data length prefix
                data_length, position = read_varint(frame, 0)
                body = frame[position:]
                if data_length:
                    body = zlib.decompress(body)
            packet_id, position = read_varint(body, 0)
        except (ValueError, zlib.error):
            result["undecodable"][side] += 1
            continue
        payload = body[position:]
        at = round(ts - origin, 3)
        if state == "login":
            table = LOGIN_SERVERBOUND if side == "client" else LOGIN_CLIENTBOUND
        elif state == "configuration":
            table = tables.get("configuration_serverbound" if side == "client" else "configuration_clientbound", {})
        else:
            table = tables.get("play_clientbound", {}) if side == "server" else {}
        name = table.get(packet_id)
        result["packet_names"][name or f"unknown 0x{packet_id:02X} ({state}, {side})"] += 1

        if state == "login":
            if side == "client" and packet_id == 0x00:
                try:
                    result["player"], _ = read_string(payload, 0)
                except ValueError:
                    pass
            elif side == "client" and packet_id == 0x01:  # everything the client sends from now on is ciphertext
                encrypted["client"] = True
            elif side == "server" and packet_id == 0x01:  # the server encrypts everything after this packet
                encrypted["server"] = True
                result["encryption"] = parse_encryption_request(payload)
            elif side == "server" and packet_id == 0x03:
                try:
                    threshold = read_varint(payload, 0)[0]
                except ValueError:
                    pass
                result["compression_threshold"] = threshold
            elif side == "server" and packet_id == 0x02:
                state = "configuration"
        else:
            if side == "server":
                pack = parse_resource_pack(payload)
                if pack:
                    result["resource_packs"].append({"at": at, "packet": name or "Add Resource Pack (by structure)",
                                                     "state": state, **pack})
                component = text_component_strings(payload, "text", "font")
                if "font" in component:
                    if name == "Set Action Bar Text":
                        result["actionbars"][component.get("text", "")] += 1
                        result["actionbar_fonts"][component["font"]] += 1
                        span = result["actionbar_span"] or [at, at]
                        result["actionbar_span"] = [span[0], at]
                    else:
                        result["other_font_texts"][component["font"]] += 1
            if state == "configuration" and side == "server" and packet_id == tables.get("finish_configuration"):
                state = "play"
            elif state == "configuration" and side == "client" and packet_id == tables.get("resource_pack_response"):
                try:
                    pack_result = read_varint(payload, 16)[0]
                    result["resource_pack_responses"].append({"at": at, "result": PACK_RESULTS.get(pack_result, pack_result)})
                except ValueError:
                    pass
    for side, leftover in (("client", client_left), ("server", server_left)):
        if encrypted[side]:
            result["unreadable"][side] = result["unreadable"].get(side, 0) + leftover
        elif leftover:
            result["trailing_bytes"][side] = leftover
    for side, direction in (("client", conversation.client), ("server", conversation.server)):
        if direction.gaps:
            result["gaps"][side] = [{"offset": offset, "bytes": count} for offset, count in direction.gaps]
    result["online_mode"] = result["encryption"] is not None
    for key in ("actionbars", "actionbar_fonts", "other_font_texts", "packet_names", "undecodable"):
        result[key] = dict(result[key])
    return result


# --- HTTP, TLS, RCON ------------------------------------------------------------------------

def _split_headers(data):
    end = data.find(b"\r\n\r\n")
    if end < 0:
        return None
    lines = data[:end].split(b"\r\n")
    headers = {}
    for line in lines[1:]:
        name, colon, value = line.decode("latin-1").partition(":")
        if colon:
            headers.setdefault(name.strip().lower(), []).append(value.strip())
    return lines[0].decode("latin-1"), headers, data[end + 4:]


def dechunk(data):
    """Decode a chunked body; return (body, saw_the_final_chunk)."""
    out, position, complete = bytearray(), 0, False
    while True:
        end = data.find(b"\r\n", position)
        if end < 0:
            break
        size = int(data[position:end].split(b";")[0] or b"0", 16)
        start = end + 2
        if size == 0:
            complete = True
            break
        if start + size + 2 > len(data):
            out += data[start:]
            break
        out += data[start:start + size]
        position = start + size + 2
    return bytes(out), complete


def parse_request(data):
    """Parse the first HTTP request of a stream, or return None."""
    split = _split_headers(data)
    if not split:
        return None
    parts = split[0].split()
    if len(parts) != 3 or not parts[0].isalpha() or not parts[2].startswith("HTTP/"):
        return None
    return {"method": parts[0], "target": parts[1], "version": parts[2], "host": split[1].get("host", [""])[0],
            "user_agent": split[1].get("user-agent", [""])[0]}


def parse_response(data, method="GET", closed=False):
    """Parse the first HTTP response of a stream, or return None."""
    split = _split_headers(data)
    if not split:
        return None
    parts = split[0].split(" ", 2)
    if not parts[0].startswith("HTTP/"):
        return None
    headers, body = split[1], split[2]
    status = int(parts[1]) if parts[1].isdigit() else 0
    if method == "HEAD" or status in (204, 304) or 100 <= status < 200:
        return {"status": status, "reason": parts[2] if len(parts) > 2 else "", "headers": headers, "body": b"", "complete": True}
    if "chunked" in headers.get("transfer-encoding", [""])[0].lower():
        body, complete = dechunk(body)
    elif headers.get("content-length") and headers["content-length"][0].isdigit():
        length = int(headers["content-length"][0])
        complete, body = len(body) >= length, body[:length]
    else:
        complete = closed                      # delimited by the connection close
    return {"status": status, "reason": parts[2] if len(parts) > 2 else "", "headers": headers,
            "content_type": headers.get("content-type", [""])[0], "body": body, "complete": complete}


def analyse_http(conversation, request, origin):
    """Describe one HTTP exchange; times are seconds from the start of the capture."""
    response = parse_response(conversation.server.data, request["method"], conversation.server.fin)
    result = {"kind": "http", "client": address(conversation.client.sender), "server": address(conversation.server.sender),
              "method": request["method"], "target": request["target"], "host": request["host"],
              "user_agent": request["user_agent"], "at": round(conversation.client.time_at(0) - origin, 3)}
    if response is None:
        return {**result, "status": None, "body_bytes": len(conversation.server.data)}
    body = response["body"]
    result.update({"status": response["status"], "content_type": response["content_type"],
                   "body_bytes": len(body), "complete": response["complete"],
                   "sha1": hashlib.sha1(body).hexdigest() if body else None,
                   "sha256": hashlib.sha256(body).hexdigest() if body else None})
    if body[:4] == b"PK\x03\x04":
        result["zip"] = zip_inventory(body)
    return result


def zip_inventory(body):
    """List the files of a ZIP from the capture, even when the capture has only part of it."""
    names, position = [], 0
    while True:
        start = body.find(b"PK\x03\x04", position)
        if start < 0 or start + 30 > len(body):
            break
        name_length = struct.unpack_from("<H", body, start + 26)[0]
        raw = body[start + 30:start + 30 + name_length]
        if 0 < name_length <= 260 and b"\x00" not in raw:
            names.append(raw.decode("utf-8", "replace"))
        position = start + 4
    complete, meta = False, None
    try:
        with zipfile.ZipFile(io.BytesIO(body)) as archive:
            names, complete = archive.namelist(), True
            meta = json.loads(archive.read("pack.mcmeta")).get("pack", {})
    except (zipfile.BadZipFile, KeyError, ValueError):
        pass
    definitions = [n for n in names if n.startswith("assets/") and "/font/" in n and n.endswith(".json")]
    fonts = [n for n in names if n.lower().endswith((".ttf", ".otf"))]
    indicators = []
    if "pack.mcmeta" in names or "pack.mcmeta" in body[:4096]:
        indicators.append("Minecraft resource pack (pack.mcmeta inside the ZIP)")
    if len(fonts) >= 16 and len(definitions) >= 16:
        indicators.append(f"resource pack with {len(fonts)} font files and {len(definitions)} definitions")
    if len(fonts) >= 16 and all(n.startswith("assets/ctf/font/deferred-") for n in fonts):
        indicators.append("file names of the minecraft2shell pack (assets/ctf/font/deferred-NNN)")
    return {"entries": len(names), "font_definitions": len(definitions), "font_files": len(fonts),
            "font_namespaces": sorted({n.split("/")[1] for n in definitions}), "mcmeta": {k: meta[k] for k in
             ("description", "min_format", "max_format", "pack_format") if meta and k in meta} or None,
            "complete": complete, "indicators": indicators}


def tls_sni(data):
    """Server name of a TLS ClientHello, or None when the stream does not start with one."""
    if len(data) < 44 or data[0] != 0x16 or data[1] != 0x03 or data[5] != 0x01:
        return None
    position = 43                                        # record 5 + handshake 4 + version 2 + random 32
    session = data[position]
    position += 1 + session
    ciphers = int.from_bytes(data[position:position + 2], "big")
    position += 2 + ciphers
    compression = data[position]
    position += 1 + compression
    end = min(position + 2 + int.from_bytes(data[position:position + 2], "big"), len(data))
    position += 2
    while position + 4 <= end:
        kind, length = struct.unpack_from(">HH", data, position)
        if kind == 0 and length > 5 and position + 11 <= len(data):
            # extension: type, length, server name list length, name type, name length, name
            name_length = struct.unpack_from(">H", data, position + 7)[0]
            return data[position + 9:position + 9 + name_length].decode("latin-1")
        position += 4 + length
    return None


def analyse_rcon(conversation):
    """Count the RCON packets of a conversation without printing the password."""
    def packets(data):
        found, position = [], 0
        while position + 12 <= len(data):
            length = struct.unpack_from("<i", data, position)[0]
            if not 10 <= length <= 4112:
                break
            found.append((struct.unpack_from("<i", data, position + 8)[0], data[position + 12:position + 4 + length]))
            position += 4 + length
        return found
    sent = packets(conversation.client.data)
    if not sent or sent[0][0] != 3:
        return None
    commands = [body[:-2].decode("utf-8", "replace") for kind, body in sent[1:] if kind == 2]
    return {"kind": "rcon", "client": address(conversation.client.sender), "server": address(conversation.server.sender),
            "authentications": 1, "password_sent_in_clear": True, "commands": len(commands),
            "actionbar_commands": sum(1 for c in commands if " actionbar " in c), "replies": len(packets(conversation.server.data))}


# --- correlation and report -----------------------------------------------------------------

def correlate(report):
    """Link every announced resource pack with its download."""
    links = []
    for session in report["minecraft"]:
        client_ip = session["client"].rsplit(":", 1)[0]
        for pack in session["resource_packs"]:
            url = urllib.parse.urlsplit(pack["url"])
            netloc = url.netloc.lower()
            default_port = 443 if url.scheme == "https" else 80
            host_port = f"{url.hostname}:{url.port or default_port}"
            download, encrypted = None, None
            for exchange in report["http"]:
                if exchange["target"] == url.path and exchange["client"].rsplit(":", 1)[0] == client_ip \
                        and (exchange["host"].lower() == netloc or exchange["server"] == host_port):
                    download = exchange
                    break
            for session_tls in report["tls"]:
                if session_tls["sni"] and session_tls["sni"].lower() == url.hostname \
                        and session_tls["client"].rsplit(":", 1)[0] == client_ip:
                    encrypted = session_tls
            link = {"client": client_ip, "announced_at": pack["at"], "url": pack["url"], "announced_sha1": pack["sha1"]}
            if download:
                link.update({"download_at": download["at"], "downloaded_sha1": download["sha1"],
                             "sha1_match": (download["sha1"] == pack["sha1"]) if pack["sha1"] and download["sha1"] else None,
                             "body_bytes": download["body_bytes"], "complete": download["complete"]})
                link["delay"] = round(download["at"] - pack["at"], 3)
            elif encrypted:
                link["encrypted_download"] = True
            links.append(link)
    return links


def visibility(report):
    """Plain-language list of what the capture does and does not show."""
    notes = []
    sessions = report["minecraft"]
    for session in sessions:
        if session["online_mode"]:
            client_bytes = session["unreadable"].get("client", 0)
            server_bytes = session["unreadable"].get("server", 0)
            notes.append(f"{session['client']}: online mode, {client_bytes} bytes to the server and {server_bytes} bytes "
                         f"from the server after the login start are AES encrypted. The resource pack push and the "
                         f"actionbar packets are invisible to a network sensor.")
    if not any(session["online_mode"] for session in sessions) and sessions:
        notes.append("Offline mode: the Minecraft stream is not encrypted; packets below the compression threshold "
                     "are readable as they are, larger ones are zlib frames.")
    for exchange in report["http"]:
        if exchange.get("zip") and not exchange["zip"]["complete"]:
            notes.append(f"{exchange['target']}: only part of the ZIP is in the capture; the file list may be incomplete.")
    for session in sessions:
        if session["gaps"]:
            notes.append(f"{session['client']}: the capture is missing bytes in the Minecraft stream "
                         f"({session['gaps']}); later stages may have been lost.")
    for exchange in report["http"]:
        if exchange.get("status") is None:
            notes.append(f"{exchange['target']}: no HTTP response in the capture.")
    if report["capture"]["truncated"]:
        notes.append(f"{report['capture']['truncated']} packets were cut by the capture snaplen.")
    return notes


def analyze(packets):
    """Build the full report for a capture."""
    conversations, stats = build_conversations(packets)
    origin = min(packet.ts for packet in packets)
    report = {"capture": {"packets": len(packets), "conversations": len(conversations),
                          "duration": round(max(packet.ts for packet in packets) - origin, 3),
                          "truncated": stats["truncated"], "linktypes": sorted({p.linktype for p in packets}),
                          "start": datetime.fromtimestamp(origin, tz=timezone.utc).isoformat(timespec="milliseconds")},
              "minecraft": [], "http": [], "tls": [], "rcon": [], "other": []}
    for conversation in conversations:
        handshake = sniff_handshake(conversation)
        if handshake:
            if handshake["intent"] == "status":
                report["other"].append({"kind": "minecraft status ping", "client": address(conversation.client.sender),
                                        "server": address(conversation.server.sender)})
                continue
            report["minecraft"].append(analyse_minecraft(conversation, handshake, origin))
            continue
        request = parse_request(conversation.client.data)
        if request:
            report["http"].append(analyse_http(conversation, request, origin))
            continue
        sni = tls_sni(conversation.client.data)
        if sni is not None:
            report["tls"].append({"kind": "tls", "client": address(conversation.client.sender),
                                  "server": address(conversation.server.sender), "sni": sni})
            continue
        control = analyse_rcon(conversation)
        if control:
            report["rcon"].append(control)
            continue
        report["other"].append({"kind": "other tcp", "client": address(conversation.client.sender),
                                "server": address(conversation.server.sender),
                                "bytes": len(conversation.client.data) + len(conversation.server.data)})
    report["correlation"] = correlate(report)
    report["visibility"] = visibility(report)
    return report


def format_report(report):
    capture = report["capture"]
    lines = [f"capture    {capture['packets']} packets, {capture['conversations']} TCP conversations, "
             f"{capture['duration']} s, link type {capture['linktypes']}"]
    for control in report["rcon"]:
        lines.append(f"rcon       {control['client']} -> {control['server']}: {control['authentications']} authentication "
                     f"(password in clear), {control['commands']} commands, {control['actionbar_commands']} actionbars")
    for session in report["minecraft"]:
        lines.append(f"minecraft  {session['client']} -> {session['server']}")
        lines.append(f"           protocol {session['protocol_version']} ({session['version'] or 'unknown version'}), "
                     f"intent {session['intent']}, player {session['player']}")
        if session["online_mode"]:
            encryption = session["encryption"] or {}
            lines.append(f"           online mode: Encryption Request seen (public key {encryption.get('public_key_bytes')} bytes)")
        else:
            lines.append("           offline mode: no Encryption Request, the stream stays readable")
        lines.append(f"           compression threshold {session['compression_threshold']}")
        for pack in session["resource_packs"]:
            lines.append(f"           +{pack['at']} s  {pack['packet']} ({pack['state']}): url {pack['url']}, "
                         f"sha1 {pack['sha1'] or '(empty)'}, forced {str(pack['forced']).lower()}")
        for response in session["resource_pack_responses"]:
            lines.append(f"           +{response['at']} s  client answers: {response['result']}")
        count = sum(session["actionbars"].values())
        fonts = sorted(session["actionbar_fonts"])
        if count:
            first, last = session["actionbar_span"]
            lines.append(f"           +{first} s to +{last} s: {count} Set Action Bar Text packets, "
                         f"{len(fonts)} fonts ({fonts[0]} .. {fonts[-1]})")
            lines.append("           glyphs " + ", ".join(f"{text!r} x{times}" for text, times in session["actionbars"].items()))
        if session["other_font_texts"]:
            lines.append(f"           {sum(session['other_font_texts'].values())} other text packets naming a font")
        if session["undecodable"]:
            lines.append(f"           undecodable frames: {session['undecodable']}")
        if session["unreadable"]:
            lines.append(f"           unreadable (encrypted): {session['unreadable']} bytes")
        if session["trailing_bytes"]:
            lines.append(f"           trailing bytes: {session['trailing_bytes']}")
        if session["gaps"]:
            lines.append(f"           capture gaps: {session['gaps']}")
    for exchange in report["http"]:
        lines.append(f"http       {exchange['client']} -> {exchange['server']}: "
                     f"{exchange['method']} {exchange['target']} (Host {exchange['host']}, User-Agent {exchange['user_agent'] or '-'})")
        if exchange.get("status") is None:
            lines.append("           no response in the capture")
            continue
        lines.append(f"           {exchange['status']} {exchange['content_type']}, {exchange['body_bytes']} bytes"
                     f"{'' if exchange['complete'] else ' (incomplete)'}")
        if exchange.get("sha1"):
            lines.append(f"           sha1 {exchange['sha1']}")
        for indicator in (exchange.get("zip") or {}).get("indicators", []):
            lines.append(f"           zip: {indicator}")
    for session_tls in report["tls"]:
        lines.append(f"tls        {session_tls['client']} -> {session_tls['server']}: server name {session_tls['sni'] or '(none)'}")
    if report["other"]:
        lines.append(f"other      {len(report['other'])} conversations without recognisable protocol")
    if report["correlation"]:
        lines.append("correlation")
        for link in report["correlation"]:
            if link.get("encrypted_download"):
                lines.append(f"           +{link['announced_at']} s pack announced, then downloaded over TLS "
                             f"({link['url']}): content not visible")
                continue
            match = {True: "SHA-1 MATCH", False: "SHA-1 MISMATCH", None: "no hash to compare"}[link.get("sha1_match")]
            if "download_at" in link:
                lines.append(f"           +{link['announced_at']} s server announces pack ({link['announced_sha1'] or 'no hash'})  ->  "
                             f"+{link['download_at']} s client downloads {link['body_bytes']} bytes: {match}, {link['delay']} s later")
            else:
                lines.append(f"           +{link['announced_at']} s server announces pack {link['url']}: no download seen in this capture")
    if report["visibility"]:
        lines.append("visibility")
        lines += [f"           {note}" for note in report["visibility"]]
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("capture", type=Path)
    parser.add_argument("--json", action="store_true", help="print the full report as JSON")
    args = parser.parse_args(argv)
    try:
        report = analyze(read_capture(args.capture))
    except (ValueError, OSError, struct.error, IndexError) as error:
        sys.exit(f"cannot analyse {args.capture}: {error}")
    print(json.dumps(report, indent=2) if args.json else format_report(report))
    return 0


if __name__ == "__main__":
    sys.exit(main())
