import contextlib
import hashlib
import io
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import fetch_poc  # noqa: E402


class StageTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.source = self.tmp / "downloaded.zip"
        self.source.write_bytes(b"pack bytes")
        self.expected = hashlib.sha1(b"pack bytes").hexdigest()
        self.target = self.tmp / "www" / "resource-pack.zip"

    def tearDown(self):
        self._tmp.cleanup()

    def test_stages_a_copy_that_matches_the_checksum(self):
        info = fetch_poc.stage(self.target, source=self.source, expected=self.expected)
        self.assertEqual(self.target.read_bytes(), b"pack bytes")
        self.assertEqual(info["sha1"], self.expected)
        self.assertEqual(info["sha256"], hashlib.sha256(b"pack bytes").hexdigest())
        self.assertFalse(self.target.with_name(self.target.name + ".part").exists())

    def test_refuses_a_copy_with_another_checksum(self):
        with self.assertRaises(SystemExit):
            fetch_poc.stage(self.target, source=self.source, expected="00" * 20)
        self.assertFalse(self.target.exists())
        self.assertFalse(self.target.with_name(self.target.name + ".part").exists())


class MainTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.out = self.tmp / "resource-pack.zip"

    def tearDown(self):
        self._tmp.cleanup()

    def test_download_needs_explicit_confirmation(self):
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(fetch_poc.main(["--out", str(self.out)]), 2)
        self.assertFalse(self.out.exists())

    def test_check_rejects_a_file_that_is_not_the_poc(self):
        self.out.write_bytes(b"something else")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(fetch_poc.main(["--out", str(self.out), "--check"]), 1)

    def test_pinned_source(self):
        self.assertEqual(fetch_poc.PACK_SHA1, "f2e2859318152e32fc331d2291c2ec40ffb3c372")
        self.assertIn(f"/{fetch_poc.COMMIT}/resource-pack.zip", fetch_poc.PACK_URL)


if __name__ == "__main__":
    unittest.main()
