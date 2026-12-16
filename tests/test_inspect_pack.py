import json
import struct
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import inspect_pack  # noqa: E402

FDEF, ENDF, IDEF = 0x2C, 0x2D, 0x89


def sfnt(tables, flavor=b"\x00\x01\x00\x00"):
    """Minimal font with a table directory; checksums are left at zero."""
    directory = b""
    body = b""
    offset = 12 + 16 * len(tables)
    for tag, data in tables.items():
        directory += struct.pack(">4sIII", tag, 0, offset + len(body), len(data))
        body += data
    return flavor + struct.pack(">HHHH", len(tables), 0, 0, 0) + directory + body


def font_with_fpgm(fpgm):
    maxp = struct.pack(">I", 0x00010000) + struct.pack(">14H", 9, 100, 1, 66, 3, 2, 0, 16384, 0, 1, 8192, len(fpgm), 2, 3)
    return sfnt({b"fpgm": fpgm, b"maxp": maxp, b"glyf": b"\0\0\0\0"})


SUSPECT_FPGM = bytes([0xB0, 0x36, IDEF]) + b"\x00" * 8 + bytes([ENDF])   # IDEF on SHZ[rp2], as in the PoC
LEGAL_FPGM = bytes([0xB0, 0xA0, IDEF, ENDF, 0xB0, 0x46, FDEF, ENDF])      # IDEF on a reserved opcode, one FDEF


def make_pack(path, fonts):
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("pack.mcmeta", json.dumps({"pack": {"min_format": 97, "max_format": 97,
                                                              "description": "test"}}))
        for index, data in enumerate(fonts):
            name = f"deferred-{index:03d}"
            archive.writestr(f"assets/ctf/font/{name}.json", json.dumps(
                {"providers": [{"type": "ttf", "file": f"ctf:{name}.ttf"}]}))
            archive.writestr(f"assets/ctf/font/{name}.ttf", data)
    return path


class ScanProgramTest(unittest.TestCase):
    def test_push_instructions_keep_their_operands(self):
        self.assertEqual(inspect_pack.scan_program(b"\xb0\x36\x89"), [(0, 0xB0, [0x36]), (2, IDEF, [])])
        # PUSHW[0] takes one 16-bit operand, PUSHW[1] takes two; the trailing 0x2D is an operand byte here.
        self.assertEqual(inspect_pack.scan_program(b"\xb8\x01\x02\xb9\x03\x04\x05\x2d"),
                         [(0, 0xB8, [0x0102]), (3, 0xB9, [0x0304, 0x052d])])

    def test_npush_variants(self):
        self.assertEqual(inspect_pack.scan_program(b"\x40\x03\x2c\x89\x01\x2d"),
                         [(0, 0x40, [0x2C, 0x89, 0x01]), (5, ENDF, [])])
        self.assertEqual(inspect_pack.scan_program(b"\x41\x01\x36\x00\x2d"),
                         [(0, 0x41, [0x3600]), (4, ENDF, [])])

    def test_operand_bytes_are_not_instructions(self):
        # 0x2C and 0x89 are operands of PUSHB[2] here, so no FDEF or IDEF is reported.
        self.assertEqual(inspect_pack.definitions(b"\xb2\x2c\x89\x01\x2d"), [])

    def test_definitions_report_their_target(self):
        self.assertEqual(inspect_pack.definitions(SUSPECT_FPGM), [{"offset": 2, "kind": "IDEF", "target": 0x36}])
        self.assertEqual([d["kind"] for d in inspect_pack.definitions(LEGAL_FPGM)], ["IDEF", "FDEF"])


class InspectFontTest(unittest.TestCase):
    def test_flags_idef_on_a_defined_point_instruction(self):
        result = inspect_pack.inspect_font("suspect.ttf", font_with_fpgm(SUSPECT_FPGM))
        self.assertEqual([a["severity"] for a in result["anomalies"]], ["high"])
        self.assertIn("SHZ[rp2]", result["anomalies"][0]["indicator"])
        self.assertEqual(result["maxp"]["maxStackElements"], 8192)
        self.assertEqual(result["maxp"]["maxInstructionDefs"], 1)
        self.assertEqual(result["tables"], {"fpgm": len(SUSPECT_FPGM), "glyf": 4, "maxp": 32})

    def test_legal_definitions_are_not_flagged(self):
        result = inspect_pack.inspect_font("legal.ttf", font_with_fpgm(LEGAL_FPGM))
        self.assertEqual(result["anomalies"], [])

    def test_idef_on_other_defined_instruction_is_medium(self):
        result = inspect_pack.inspect_font("other.ttf", font_with_fpgm(bytes([0xB0, 0x42, IDEF, ENDF])))  # WS
        self.assertEqual([a["severity"] for a in result["anomalies"]], ["medium"])

    def test_fonts_without_bytecode(self):
        plain = inspect_pack.inspect_font("plain.txt", b"not a font")
        self.assertEqual(plain["note"], "not an sfnt font")
        cff = inspect_pack.inspect_font("cff.otf", sfnt({b"CFF ": b"\0" * 8}, flavor=b"OTTO"))
        self.assertIn("no TrueType font program", cff["note"])


class InspectPackTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def test_pack_with_a_suspect_font(self):
        report = inspect_pack.inspect_pack(make_pack(self.tmp / "mixed.zip",
                                                     [font_with_fpgm(LEGAL_FPGM), font_with_fpgm(SUSPECT_FPGM)]))
        self.assertEqual(report["entries"], 5)
        self.assertEqual((report["font_definitions"], report["font_files"]), (2, 2))
        self.assertEqual(report["referenced_font_files"], 2)
        self.assertEqual(report["missing_font_files"], [])
        self.assertEqual(report["fonts"]["anomaly_high"], 1)
        self.assertEqual(report["suspects"], ["assets/ctf/font/deferred-001.ttf"])
        self.assertIn("SUSPECT", inspect_pack.verdict(report))
        self.assertIn("IDEF redefines a defined point/zone instruction in 1 of 2", inspect_pack.verdict(report))

    def test_pack_with_ordinary_fonts_only(self):
        report = inspect_pack.inspect_pack(make_pack(self.tmp / "clean.zip", [font_with_fpgm(LEGAL_FPGM)]))
        self.assertEqual(report["fonts"]["anomaly_high"], 0)
        self.assertIn("no IDEF anomaly in 1 fonts", inspect_pack.verdict(report))
        self.assertIn("VERDICT   no IDEF anomaly", inspect_pack.format_report(report))


class SystemFontsTest(unittest.TestCase):
    """False-positive check on the ordinary fonts installed on this machine."""

    def test_installed_fonts_are_not_flagged(self):
        fonts = sorted(p for p in Path("/usr/share/fonts").rglob("*") if p.suffix.lower() in (".ttf", ".otf"))
        if not fonts:
            self.skipTest("no system fonts installed")
        flagged = {}
        for path in fonts:
            result = inspect_pack.inspect_font(str(path), path.read_bytes())
            high = [a["indicator"] for a in result["anomalies"] if a["severity"] == "high"]
            if high:
                flagged[str(path)] = high
        self.assertEqual(flagged, {})


if __name__ == "__main__":
    unittest.main()
