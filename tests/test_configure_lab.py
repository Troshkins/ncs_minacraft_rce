import hashlib
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from configure_lab import bool_text, configure, read_env, render  # noqa: E402

TEMPLATE = "\n".join([
    "online-mode=@ONLINE_MODE@",
    "require-resource-pack=@REQUIRE_PACK@",
    "rcon.password=@RCON_PASSWORD@",
    "resource-pack=@PACK_URL@",
    "resource-pack-sha1=@PACK_SHA1@",
    "resource-pack-id=@PACK_ID@",
]) + "\n"
PACK_BYTES = b"PK\x03\x04 not a real zip, only hashed"


class ConfigureLabTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.env = self.tmp / ".env"
        self.env.write_text("HOST_IP=192.168.56.1\nPACK_HTTP_PORT=8080\nONLINE_MODE=false\nREQUIRE_PACK=true\n")
        self.pack = self.tmp / "resource-pack.zip"
        self.pack.write_bytes(PACK_BYTES)
        self.template = self.tmp / "server.properties.tmpl"
        self.template.write_text(TEMPLATE)
        self.target = self.tmp / "server.properties"
        self.state = self.tmp / "build" / "lab.json"

    def tearDown(self):
        self._tmp.cleanup()

    def configure(self):
        return configure(self.env, self.pack, self.template, self.target, self.state)

    def test_renders_properties_from_env_and_pack(self):
        summary = self.configure()
        text = self.target.read_text()
        self.assertIn("resource-pack=http://192.168.56.1:8080/resource-pack.zip\n", text)
        self.assertIn(f"resource-pack-sha1={hashlib.sha1(PACK_BYTES).hexdigest()}\n", text)
        self.assertIn("online-mode=false\n", text)
        self.assertIn("require-resource-pack=true\n", text)
        self.assertNotIn("@", text)
        self.assertEqual(summary["url"], "http://192.168.56.1:8080/resource-pack.zip")

    def test_password_is_generated_once_and_pack_id_stays_stable(self):
        self.configure()
        password = read_env(self.env)["RCON_PASSWORD"]
        self.assertEqual(len(password), 32)
        pack_id = (self.tmp / "server.properties").read_text().split("resource-pack-id=")[1].splitlines()[0]
        self.configure()
        self.assertEqual(read_env(self.env)["RCON_PASSWORD"], password)
        self.assertEqual(self.target.read_text().split("resource-pack-id=")[1].splitlines()[0], pack_id)
        self.assertIn(f"rcon.password={password}\n", self.target.read_text())

    def test_pack_change_updates_hash_but_not_pack_id(self):
        self.configure()
        first_id = self.target.read_text().split("resource-pack-id=")[1].splitlines()[0]
        self.pack.write_bytes(PACK_BYTES + b"changed")
        self.configure()
        text = self.target.read_text()
        self.assertIn(f"resource-pack-sha1={hashlib.sha1(PACK_BYTES + b'changed').hexdigest()}\n", text)
        self.assertEqual(text.split("resource-pack-id=")[1].splitlines()[0], first_id)

    def test_missing_pack_is_refused(self):
        self.pack.unlink()
        with self.assertRaises(SystemExit):
            self.configure()

    def test_missing_host_ip_is_refused(self):
        self.env.write_text("PACK_HTTP_PORT=8080\n")
        with self.assertRaises(SystemExit):
            self.configure()

    def test_password_with_spaces_is_refused(self):
        self.env.write_text(self.env.read_text() + "RCON_PASSWORD=not safe\n")
        with self.assertRaises(SystemExit):
            self.configure()

    def test_render_rejects_unknown_token(self):
        with self.assertRaises(KeyError):
            render("value=@UNKNOWN@", {"KNOWN": "1"})

    def test_boolean_spelling(self):
        self.assertEqual(bool_text("TRUE"), "true")
        self.assertEqual(bool_text("1"), "true")
        self.assertEqual(bool_text("0"), "false")
        self.assertEqual(bool_text(""), "false")


class ReadEnvTest(unittest.TestCase):
    def test_comments_quotes_and_values_with_equals(self):
        path = Path(tempfile.mkdtemp()) / ".env"
        path.write_text('# comment\n\nA=1\nB="two words"\nC=\'x=y\'\nD=\n')
        self.assertEqual(read_env(path), {"A": "1", "B": "two words", "C": "x=y", "D": ""})


if __name__ == "__main__":
    unittest.main()
