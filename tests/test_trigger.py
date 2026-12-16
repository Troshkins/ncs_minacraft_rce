import socket
import struct
import sys
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import trigger  # noqa: E402

NO_SLEEP = lambda seconds: None  # noqa: E731


class FakeServer:
    """Answers RCON requests the way the Minecraft server does and records every command."""

    def __init__(self, password, leave_after=None, players=1):
        self.password = password
        self.leave_after = leave_after
        self.players = players
        self.commands = []
        self.lock = threading.Lock()
        self.socket = socket.socket()
        self.socket.bind(("127.0.0.1", 0))
        self.socket.listen(5)
        self.port = self.socket.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            try:
                connection, _ = self.socket.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(connection,), daemon=True).start()

    def _handle(self, connection):
        with connection:
            stream = connection.makefile("rb")
            while True:
                header = stream.read(12)
                if len(header) < 12:
                    return
                length = struct.unpack_from("<i", header, 0)[0]
                request_id, kind = struct.unpack_from("<ii", header, 4)
                text = stream.read(length - 8)[:-2].decode()
                if kind == trigger.AUTH:
                    reply_id, body = (request_id, "") if text == self.password else (-1, "")
                else:
                    with self.lock:
                        self.commands.append(text)
                        if text == "list":
                            body = f"There are {self.players} of a max of 4 players online: (1) Tester"
                        else:
                            body = trigger.ACCEPTED
                            titles = [c for c in self.commands if c.startswith("title ")]
                            if self.leave_after is not None and len(titles) >= self.leave_after:
                                self.players = 0
                    reply_id = request_id
                connection.sendall(trigger.packet(reply_id, 0, body))

    def titles(self):
        with self.lock:
            return [c for c in self.commands if c.startswith("title ")]

    def close(self):
        self.socket.close()


class PacketTest(unittest.TestCase):
    def test_wire_format_round_trip(self):
        raw = trigger.packet(7, trigger.COMMAND, "list")
        self.assertEqual(len(raw), 4 + 4 + 4 + 4 + 2)
        length, request_id, kind = struct.unpack_from("<iii", raw, 0)
        self.assertEqual((length, request_id, kind), (14, 7, trigger.COMMAND))
        self.assertEqual(raw[12:], b"list\0\0")

    def test_actionbar_command(self):
        self.assertEqual(trigger.actionbar("@a", "F", 0), 'title @a actionbar {"text":"F","font":"ctf:deferred-000"}')
        self.assertEqual(trigger.actionbar("ProofClient", "A", 143),
                         'title ProofClient actionbar {"text":"A","font":"ctf:deferred-143"}')


class ClientTest(unittest.TestCase):
    def setUp(self):
        self.server = FakeServer("secret")

    def tearDown(self):
        self.server.close()

    def test_wrong_password_is_rejected(self):
        with self.assertRaises(trigger.RconError):
            trigger.RconClient("127.0.0.1", self.server.port, "wrong")

    def test_command_and_player_count(self):
        with trigger.RconClient("127.0.0.1", self.server.port, "secret") as client:
            self.assertEqual(client.command("list"), "There are 1 of a max of 4 players online: (1) Tester")
            self.assertEqual(client.players_online(), 1)
        self.assertNotIn("secret", " ".join(self.server.commands))


class SequenceTest(unittest.TestCase):
    def setUp(self):
        self.server = FakeServer("secret")
        self.lines = []

    def tearDown(self):
        self.server.close()

    def client(self):
        return trigger.RconClient("127.0.0.1", self.server.port, "secret")

    def test_sends_f_then_a_for_every_face_in_order(self):
        with self.client() as client:
            sent = trigger.run_sequence(client, quiet=0, log=self.lines.append, sleep=NO_SLEEP)
        self.assertEqual(sent, {"F": 144, "A": 144})
        titles = self.server.titles()
        self.assertEqual(len(titles), 288)
        self.assertEqual(titles[0], 'title @a actionbar {"text":"F","font":"ctf:deferred-000"}')
        self.assertEqual(titles[143], 'title @a actionbar {"text":"F","font":"ctf:deferred-143"}')
        self.assertEqual(titles[144], 'title @a actionbar {"text":"A","font":"ctf:deferred-000"}')
        self.assertEqual(titles[-1], 'title @a actionbar {"text":"A","font":"ctf:deferred-143"}')
        self.assertTrue(all(t.count('"font":"ctf:deferred-') == 1 for t in titles))
        self.assertTrue(any("phase A complete" in line for line in self.lines))

    def test_stops_when_the_client_disappears(self):
        self.server.leave_after = 5
        with self.client() as client:
            sent = trigger.run_sequence(client, phases=("A",), quiet=0, log=self.lines.append, sleep=NO_SLEEP)
        self.assertEqual(sent, {"A": 5})
        self.assertEqual(len(self.server.titles()), 5)
        self.assertTrue(any("client left the server in phase A after face 004" in line for line in self.lines))

    def test_requires_a_player_online(self):
        self.server.players = 0
        with self.client() as client, self.assertRaises(trigger.RconError):
            trigger.run_sequence(client, phases=("F",), log=self.lines.append, sleep=NO_SLEEP)
        self.assertEqual(self.server.titles(), [])


if __name__ == "__main__":
    unittest.main()
