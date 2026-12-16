#!/usr/bin/env python3
"""Static inspection of a Minecraft resource pack: fonts and TrueType bytecode.

Lists what a pack ships, which font files its definitions reference, and scans
the TrueType font programs for instruction definitions. An IDEF that redefines
an instruction the TrueType specification already defines is anomalous: the
minecraft2shell pack does exactly that (IDEF on SHZ, opcode 0x36) in all of its
144 fonts, regular fonts never do.

The scan is a heuristic for triage. A clean result means none of the scanned
indicators fired, not that the pack is safe.
"""
import argparse
import hashlib
import io
import json
import struct
import sys
import zipfile
from collections import Counter
from pathlib import Path

FDEF, IDEF = 0x2C, 0x89
# Instructions the TrueType specification leaves undefined; IDEF exists for these.
UNDEFINED = {0x7B, 0x7F, 0x86, 0x87, 0x8F, 0x90} | set(range(0x93, 0xB0))
# Instructions that address points and zones.
POINT_ZONE = set(range(0x10, 0x17)) | set(range(0x2E, 0x40))
NAMES = {
    0x10: "SRP0", 0x11: "SRP1", 0x12: "SRP2", 0x13: "SZP0", 0x14: "SZP1", 0x15: "SZP2", 0x16: "SZPS",
    0x2E: "MDAP[0]", 0x2F: "MDAP[1]", 0x30: "IUP[y]", 0x31: "IUP[x]", 0x32: "SHP[rp2]", 0x33: "SHP[rp1]",
    0x34: "SHC[rp2]", 0x35: "SHC[rp1]", 0x36: "SHZ[rp2]", 0x37: "SHZ[rp1]", 0x38: "SHPIX", 0x39: "IP",
    0x3A: "MSIRP[0]", 0x3B: "MSIRP[1]", 0x3C: "ALIGNRP", 0x3D: "RTDG", 0x3E: "MIAP[0]", 0x3F: "MIAP[1]",
}
MAXP_FIELDS = ["numGlyphs", "maxPoints", "maxContours", "maxCompositePoints", "maxCompositeContours", "maxZones",
               "maxTwilightPoints", "maxStorage", "maxFunctionDefs", "maxInstructionDefs", "maxStackElements",
               "maxSizeOfInstructions", "maxComponentElements", "maxComponentDepth"]


def scan_program(code):
    """Split TrueType bytecode into (offset, opcode, operands) instructions."""
    instructions = []
    position = 0
    end = len(code)
    while position < end:
        start = position
        opcode = code[position]
        if 0xB0 <= opcode <= 0xB7:      # PUSHB[n]
            count = opcode - 0xB0 + 1
            width = 1
        elif 0xB8 <= opcode <= 0xBF:    # PUSHW[n]
            count = opcode - 0xB8 + 1
            width = 2
        elif opcode in (0x40, 0x41):    # NPUSHB / NPUSHW
            count = code[position + 1] if position + 1 < end else 0
            width = 1 if opcode == 0x40 else 2
            position += 1
        else:
            instructions.append((start, opcode, []))
            position += 1
            continue
        operands = [int.from_bytes(code[position + 1 + width * k:position + 1 + width * (k + 1)], "big")
                    for k in range(count)]
        instructions.append((start, opcode, operands))
        position += 1 + width * count
    return instructions


def definitions(code):
    """FDEF and IDEF instructions of a TrueType program with their function id or opcode.

    Both take their argument from the stack, so the target is the last value pushed by the instruction before them.
    """
    found = []
    pushed = []
    for offset, opcode, operands in scan_program(code):
        if opcode in (FDEF, IDEF):
            found.append({"offset": offset, "kind": "IDEF" if opcode == IDEF else "FDEF",
                          "target": pushed[-1] if pushed else None})
        pushed = operands
    return found


def sfnt_tables(data):
    """Table directory of an sfnt font as {tag: (offset, length)}, or None."""
    if len(data) < 12 or data[:4] not in (b"\x00\x01\x00\x00", b"true", b"OTTO"):
        return None
    directory = {}
    for index in range(int.from_bytes(data[4:6], "big")):
        base = 12 + 16 * index
        if base + 16 > len(data):
            break
        tag, _checksum, offset, length = struct.unpack_from(">4sIII", data, base)
        directory[tag] = (offset, length)
    return directory


def maxp_values(data, offset, length):
    version = int.from_bytes(data[offset:offset + 4], "big")
    if version == 0x00010000 and length >= 32:
        return dict(zip(MAXP_FIELDS, struct.unpack_from(">14H", data, offset + 4)))
    if length >= 6:
        return {"numGlyphs": int.from_bytes(data[offset + 4:offset + 6], "big")}
    return {}


def inspect_font(name, data):
    """Describe one font file and collect anomalies of its font program."""
    result = {"name": name, "size": len(data), "sha256": hashlib.sha256(data).hexdigest(), "anomalies": []}
    tables = sfnt_tables(data)
    if tables is None:
        result["note"] = "not an sfnt font"
        return result
    result["tables"] = {tag.decode("latin-1"): length for tag, (_offset, length) in sorted(tables.items())}
    if b"maxp" in tables:
        result["maxp"] = maxp_values(data, *tables[b"maxp"])
    if b"fpgm" not in tables:
        result["note"] = "no TrueType font program (CFF outlines or unhinted font)"
        return result
    offset, length = tables[b"fpgm"]
    code = data[offset:offset + length]
    result["fpgm_bytes"] = len(code)
    result["definitions"] = definitions(code)
    for definition in result["definitions"]:
        target = definition["target"]
        if definition["kind"] != "IDEF":
            continue
        if target is None:
            result["anomalies"].append({"severity": "low", "offset": definition["offset"],
                                        "indicator": "IDEF without an opcode operand (malformed program)"})
        elif target in POINT_ZONE:
            result["anomalies"].append({"severity": "high", "offset": definition["offset"],
                                        "indicator": f"IDEF redefines {NAMES.get(target, hex(target))} "
                                                     f"(0x{target:02X}), a defined point/zone instruction"})
        elif target not in UNDEFINED:
            result["anomalies"].append({"severity": "medium", "offset": definition["offset"],
                                        "indicator": f"IDEF redefines a defined instruction (0x{target:02X})"})
    return result


def inspect_pack(path):
    """Inspect a resource pack zip; return a report dict."""
    raw = Path(path).read_bytes()
    report = {"pack": str(path), "size": len(raw),
              "sha1": hashlib.sha1(raw).hexdigest(), "sha256": hashlib.sha256(raw).hexdigest()}
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        names = archive.namelist()
        definitions_json = [n for n in names if n.startswith("assets/") and "/font/" in n and n.endswith(".json")]
        font_files = sorted(n for n in names if n.lower().endswith((".ttf", ".otf")))
        report["entries"] = len(names)
        report["font_definitions"] = len(definitions_json)
        report["font_files"] = len(font_files)
        report["namespaces"] = sorted({n.split("/")[1] for n in definitions_json})
        if "pack.mcmeta" in names:
            meta = json.loads(archive.read("pack.mcmeta")).get("pack", {})
            report["mcmeta"] = {key: meta[key] for key in ("description", "min_format", "max_format", "pack_format")
                                if key in meta}

        referenced = set()
        for name in definitions_json:
            try:
                providers = json.loads(archive.read(name)).get("providers", [])
            except (ValueError, AttributeError):
                continue
            for provider in providers if isinstance(providers, list) else []:
                if isinstance(provider, dict) and provider.get("file"):
                    namespace, _, relative = str(provider["file"]).partition(":")
                    referenced.add(f"assets/{namespace or name.split('/')[1]}/font/{relative}")
        report["referenced_font_files"] = len(referenced)
        report["missing_font_files"] = sorted(referenced.difference(names))[:10]

        fonts = [inspect_font(name, archive.read(name)) for name in font_files]

    report["fonts"] = {
        "distinct_sizes": len({font["size"] for font in fonts}),
        "distinct_contents": len({font["sha256"] for font in fonts}),
        "with_font_program": sum("fpgm_bytes" in font for font in fonts),
        "with_idef": sum(any(d["kind"] == "IDEF" for d in font.get("definitions", [])) for font in fonts),
        "idef_targets": dict(Counter(f"0x{d['target']:02X} {NAMES.get(d['target'], '')}".strip()
                                     for font in fonts for d in font.get("definitions", [])
                                     if d["kind"] == "IDEF" and d["target"] is not None)),
    }
    for severity in ("high", "medium", "low"):
        flagged = [font["name"] for font in fonts
                   if any(a["severity"] == severity for a in font["anomalies"])]
        report["fonts"][f"anomaly_{severity}"] = len(flagged)
        if severity == "high":
            report["suspects"] = flagged
    report["font_details"] = fonts
    return report


def verdict(report):
    fonts = report["fonts"]
    if fonts["anomaly_high"]:
        targets = ", ".join(fonts["idef_targets"])
        return (f"SUSPECT: IDEF redefines a defined point/zone instruction in "
                f"{fonts['anomaly_high']} of {fonts['with_font_program']} fonts with a font program ({targets})")
    if fonts["anomaly_medium"]:
        return f"REVIEW: IDEF redefines a defined instruction in {fonts['anomaly_medium']} fonts"
    return f"no IDEF anomaly in {fonts['with_font_program']} fonts with a font program"


def format_report(report, verbose=False):
    lines = [f"pack      {report['pack']} ({report['size']} bytes)",
             f"sha1      {report['sha1']}",
             f"sha256    {report['sha256']}"]
    if "mcmeta" in report:
        lines.append("mcmeta    " + json.dumps(report["mcmeta"]))
    lines += [f"entries   {report['entries']} (font definitions {report['font_definitions']}, "
              f"font files {report['font_files']})",
              f"namespaces {', '.join(report['namespaces']) or '-'}",
              f"font files referenced by definitions: {report['referenced_font_files']}, "
              f"missing: {len(report['missing_font_files'])}"]
    fonts = report["fonts"]
    lines += [f"fonts     {fonts['distinct_contents']} distinct contents, {fonts['distinct_sizes']} distinct sizes, "
              f"{fonts['with_font_program']} with a font program, {fonts['with_idef']} with IDEF",
              f"anomalies high {fonts['anomaly_high']}, medium {fonts['anomaly_medium']}, low {fonts['anomaly_low']}"]
    if verbose:
        for font in report["font_details"]:
            for anomaly in font["anomalies"]:
                lines.append(f"  {font['name']} @ {anomaly['offset']}: {anomaly['indicator']}")
    lines.append("VERDICT   " + verdict(report))
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("pack", type=Path, help="resource pack zip to inspect")
    parser.add_argument("--json", action="store_true", help="print the full report as JSON")
    parser.add_argument("--verbose", action="store_true", help="list every anomalous font")
    args = parser.parse_args(argv)
    if not args.pack.is_file():
        sys.exit(f"pack not found: {args.pack}")
    report = inspect_pack(args.pack)
    print(json.dumps(report, indent=2) if args.json else format_report(report, args.verbose))
    return 1 if report["fonts"]["anomaly_high"] else 0


if __name__ == "__main__":
    sys.exit(main())
