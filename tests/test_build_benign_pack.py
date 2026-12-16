import json
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import build_benign_pack  # noqa: E402

# The layout of the upstream pack, as read from resource-pack.zip at commit f4264aa.
UPSTREAM_DEFINITION = {
    "providers": [
        {"type": "space", "advances": {"A": 64.0, "F": 64.0, "G": 64.0}},
        {"type": "ttf", "file": "ctf:deferred-000.ttf", "shift": [0.0, 0.0], "size": 1.0, "oversample": 1.0},
    ]
}


class BuildTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.font = self.tmp / "font.ttf"
        self.font.write_bytes(b"ordinary font bytes")
        self.out = self.tmp / "www" / "resource-pack.zip"

    def tearDown(self):
        self._tmp.cleanup()

    def entries(self, faces):
        path, _sha1 = build_benign_pack.build(self.out, self.font, faces=faces)
        with zipfile.ZipFile(path) as archive:
            return archive.namelist(), {name: archive.read(name) for name in archive.namelist()}

    def test_layout_matches_the_upstream_pack(self):
        names, contents = self.entries(3)
        self.assertEqual(names, [
            "pack.mcmeta",
            "assets/ctf/font/deferred-000.json", "assets/ctf/font/deferred-000.ttf",
            "assets/ctf/font/deferred-001.json", "assets/ctf/font/deferred-001.ttf",
            "assets/ctf/font/deferred-002.json", "assets/ctf/font/deferred-002.ttf",
        ])
        self.assertEqual(json.loads(contents["assets/ctf/font/deferred-000.json"]), UPSTREAM_DEFINITION)
        self.assertEqual(contents["assets/ctf/font/deferred-002.ttf"], b"ordinary font bytes")
        meta = json.loads(contents["pack.mcmeta"])["pack"]
        self.assertEqual((meta["min_format"], meta["max_format"]), (97, 97))

    def test_output_is_reproducible(self):
        _path, first = build_benign_pack.build(self.out, self.font, faces=4)
        _path, second = build_benign_pack.build(self.out, self.font, faces=4)
        self.assertEqual(first, second)
        _path, other = build_benign_pack.build(self.out, self.font, faces=5)
        self.assertNotEqual(first, other)


class FindFontTest(unittest.TestCase):
    def test_explicit_font(self):
        with tempfile.TemporaryDirectory() as tmp:
            font = Path(tmp) / "x.ttf"
            font.write_bytes(b"x")
            self.assertEqual(build_benign_pack.find_font(font), font)
        with self.assertRaises(SystemExit):
            build_benign_pack.find_font(Path(tmp) / "missing.ttf")


if __name__ == "__main__":
    unittest.main()
