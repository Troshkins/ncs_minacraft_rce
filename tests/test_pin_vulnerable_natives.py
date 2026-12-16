import copy
import hashlib
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import pin_vulnerable_natives as pin_tool  # noqa: E402

MOJANG_LIBRARY = "org.lwjgl:lwjgl-freetype:3.4.3-mojang-2.15.0"


def official_version():
    """The shape of the 26.3 version JSON as Mojang serves it today."""
    def freetype(classifier, extra_rules=None):
        rules = [{"action": "allow", "os": {"name": "windows"}}] + (extra_rules or [])
        return {"name": MOJANG_LIBRARY + classifier, "rules": rules,
                "downloads": {"artifact": {"path": f"org/lwjgl/lwjgl-freetype/3.4.3-mojang-2.15.0/x{classifier}.jar",
                                           "sha1": "ab" * 20, "size": 1, "url": "https://libraries.minecraft.net/x"}}}
    return {
        "id": "26.3", "mainClass": "net.minecraft.client.main.Main", "type": "release",
        "downloads": {"client": {"sha1": "cd" * 20, "size": 1, "url": "https://piston-data.mojang.com/client"}},
        "libraries": [
            {"name": "org.lwjgl:lwjgl:3.4.3", "downloads": {"artifact": {"sha1": "ef" * 20}}},
            freetype(""),
            freetype(":natives-windows"),
            freetype(":natives-windows-arm64", [{"action": "allow", "os": {"name": "windows", "arch": "arm64"}}]),
            {"name": "com.mojang:brigadier:1.0.18", "downloads": {"artifact": {"sha1": "12" * 20}}},
        ],
    }


class PinTest(unittest.TestCase):
    def test_replaces_only_the_freetype_library(self):
        original = official_version()
        before = copy.deepcopy(original)
        pinned = pin_tool.pin(original, "26.3-vulnerable")
        self.assertEqual(original, before, "the input must not be modified")
        names = [lib["name"] for lib in pinned["libraries"]]
        self.assertEqual(names[:2], ["org.lwjgl:lwjgl:3.4.3", "org.lwjgl:lwjgl-freetype:3.4.3"])
        self.assertEqual(names[-1], "com.mojang:brigadier:1.0.18")
        self.assertNotIn(MOJANG_LIBRARY, names)
        self.assertEqual(pinned["id"], "26.3-vulnerable")
        self.assertEqual(pinned["downloads"], original["downloads"])

    def test_stock_artifacts_point_to_maven_central(self):
        pinned = pin_tool.pin(official_version(), "26.3-vulnerable")
        natives = next(lib for lib in pinned["libraries"] if lib["name"].endswith(":natives-windows"))
        artifact = natives["downloads"]["artifact"]
        self.assertEqual(artifact["url"], "https://repo1.maven.org/maven2/org/lwjgl/lwjgl-freetype/3.4.3/"
                                         "lwjgl-freetype-3.4.3-natives-windows.jar")
        self.assertEqual(artifact["sha1"], "0c01f319d5eeebaa143feb143cc746687c88075a")
        self.assertEqual(natives["rules"], [{"action": "allow", "os": {"name": "windows"}}])
        arm64 = next(lib for lib in pinned["libraries"] if lib["name"].endswith(":natives-windows-arm64"))
        self.assertEqual(arm64["rules"][1]["os"], {"name": "windows", "arch": "arm64"})
        self.assertTrue(all("sha1" in lib["downloads"]["artifact"] for lib in pinned["libraries"]
                            if lib["name"].startswith("org.lwjgl:lwjgl-freetype:")))

    def test_refuses_another_version(self):
        version = official_version()
        version["id"] = "26.4"
        with self.assertRaises(SystemExit):
            pin_tool.pin(version, "x")


class VerifyTest(unittest.TestCase):
    def test_classifies_a_dll_by_sha256(self):
        with tempfile.TemporaryDirectory() as tmp:
            dll = Path(tmp) / "freetype.dll"
            dll.write_bytes(b"vulnerable build placeholder")
            digest = hashlib.sha256(dll.read_bytes()).hexdigest()
            original = pin_tool.VULNERABLE_DLL_SHA256
            try:
                pin_tool.VULNERABLE_DLL_SHA256 = digest
                verdict, seen = pin_tool.classify_dll(dll)
                self.assertTrue(verdict.startswith("VULNERABLE"))
                self.assertEqual(seen, digest)
                pin_tool.VULNERABLE_DLL_SHA256 = "00" * 32
                verdict, _ = pin_tool.classify_dll(dll)
                self.assertTrue(verdict.startswith("not the vulnerable build"))
            finally:
                pin_tool.VULNERABLE_DLL_SHA256 = original

    def test_pinned_hash_is_the_upstream_one(self):
        self.assertEqual(pin_tool.VULNERABLE_DLL_SHA256,
                         "fcac5b5a9a8977f1bc76eccea5e71f6c57250ca5ab8605f06906377e91b6e6b7")


if __name__ == "__main__":
    unittest.main()
