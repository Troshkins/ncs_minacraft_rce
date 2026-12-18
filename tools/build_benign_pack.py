#!/usr/bin/env python3
"""Build a benign twin of the minecraft2shell resource pack.

Same layout as the upstream pack: 144 font definitions in the ctf namespace,
each a space provider followed by a ttf provider, plus the matching font files.
The difference is the font itself: every face uses an ordinary system font, so
the delivery chain, the RCON trigger and the detection pipeline can be
exercised without any exploit code. With --font-size the actionbar characters
become visible; the upstream pack renders them at size 1.0.
"""
import argparse
import hashlib
import json
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_OUT = ROOT / "resourcepack" / "www" / "resource-pack.zip"
DEFAULT_DESCRIPTION = "Benign twin of the minecraft2shell pack (lab test only)"
# pack format 97 is the one the upstream pack declares and the 26.3 client accepts
DEFAULT_PACK_FORMAT = 97
FALLBACK_FONTS = [
    "/usr/share/fonts/dejavu/DejaVuSans.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
    "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
    "/usr/share/fonts/liberation/LiberationSans-Regular.ttf",
    "/usr/share/fonts/TTF/DejaVuSans.ttf",
    "C:/Windows/Fonts/arial.ttf",
    "/System/Library/Fonts/Supplemental/Arial.ttf",
]


def find_font(explicit):
    """Return the font to embed: the given path, or the first standard font that exists."""
    if explicit:
        path = Path(explicit)
        if not path.is_file():
            raise SystemExit(f"font not found: {path}")
        return path
    for candidate in FALLBACK_FONTS:
        if Path(candidate).is_file():
            return Path(candidate)
    raise SystemExit("no system font found; pass --font /path/to/font.ttf")


def pack_meta(pack_format, description):
    return {"pack": {"description": description, "min_format": pack_format, "max_format": pack_format}}


def font_definition(namespace, name, size=1.0):
    return {
        "providers": [
            {"type": "space", "advances": {"A": 64.0, "F": 64.0, "G": 64.0}},
            {"type": "ttf", "file": f"{namespace}:{name}.ttf", "shift": [0.0, 0.0], "size": size, "oversample": 1.0},
        ]
    }


def _add(archive, name, data):
    # Fixed timestamps keep the output reproducible: same inputs, same SHA-1.
    info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
    info.compress_type = zipfile.ZIP_DEFLATED
    info.external_attr = 0o644 << 16
    archive.writestr(info, data)


def build(out, font, faces=144, namespace="ctf", prefix="deferred-", pack_format=DEFAULT_PACK_FORMAT,
          description=DEFAULT_DESCRIPTION, font_size=1.0):
    """Write the pack and return (path, sha1)."""
    font_data = Path(font).read_bytes()
    out = Path(out)
    out.parent.mkdir(parents=True, exist_ok=True)
    partial = out.with_name(out.name + ".part")
    with zipfile.ZipFile(partial, "w") as archive:
        _add(archive, "pack.mcmeta", json.dumps(pack_meta(pack_format, description), indent=2).encode())
        for face in range(faces):
            name = f"{prefix}{face:03d}"
            definition = json.dumps(font_definition(namespace, name, font_size), indent=2).encode()
            _add(archive, f"assets/{namespace}/font/{name}.json", definition)
            _add(archive, f"assets/{namespace}/font/{name}.ttf", font_data)
    partial.replace(out)
    return out, hashlib.sha1(out.read_bytes()).hexdigest()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--font", help="TTF file to use for every face (default: first standard system font)")
    parser.add_argument("--faces", type=int, default=144, help="number of font faces (default: 144, as upstream)")
    parser.add_argument("--namespace", default="ctf")
    parser.add_argument("--prefix", default="deferred-")
    parser.add_argument("--pack-format", type=int, default=DEFAULT_PACK_FORMAT)
    parser.add_argument("--description", default=DEFAULT_DESCRIPTION)
    parser.add_argument("--font-size", type=float, default=1.0,
                        help="rendered size of the font; the upstream pack uses 1.0, which is practically invisible")
    args = parser.parse_args(argv)
    if args.faces < 1:
        sys.exit("--faces must be at least 1")

    font = find_font(args.font)
    out, sha1 = build(out=args.out, font=font, faces=args.faces, namespace=args.namespace, prefix=args.prefix,
                      pack_format=args.pack_format, description=args.description, font_size=args.font_size)
    print(f"font      {font}")
    print(f"pack      {out} ({out.stat().st_size} bytes, {args.faces} faces)")
    print(f"sha1      {sha1}")
    print("next      make config")
    return 0


if __name__ == "__main__":
    sys.exit(main())
