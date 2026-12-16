#!/usr/bin/env python3
"""Stage the upstream minecraft2shell resource pack for the isolated lab.

The pack is a working exploit: it launches calc.exe from a vulnerable Minecraft
26.3 client. It is downloaded from the upstream repository at a pinned commit,
checked against the SHA-1 published in the upstream README and written to the
directory the pack host serves. It is never committed to this repository.
"""
import argparse
import hashlib
import shutil
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
UPSTREAM = "https://github.com/bikini/minecraft2shell"
COMMIT = "f4264aa078653cd8281080df836f38ec5d9f873d"
PACK_URL = f"https://raw.githubusercontent.com/bikini/minecraft2shell/{COMMIT}/resource-pack.zip"
PACK_SHA1 = "f2e2859318152e32fc331d2291c2ec40ffb3c372"
DEFAULT_OUT = ROOT / "resourcepack" / "www" / "resource-pack.zip"


def digest(path, name):
    checksum = hashlib.new(name)
    with open(path, "rb") as source:
        for block in iter(lambda: source.read(1 << 20), b""):
            checksum.update(block)
    return checksum.hexdigest()


def describe(path):
    return {"path": Path(path), "size": Path(path).stat().st_size,
            "sha1": digest(path, "sha1"), "sha256": digest(path, "sha256")}


def stage(destination, source=None, url=PACK_URL, expected=PACK_SHA1):
    """Download or copy the pack, verify it, and only then put it at destination."""
    destination = Path(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    partial = destination.with_name(destination.name + ".part")
    try:
        if source:
            shutil.copyfile(source, partial)
        else:
            request = urllib.request.Request(url, headers={"User-Agent": "ncs_minacraft_rce/1.0"})
            with urllib.request.urlopen(request, timeout=120) as response, open(partial, "wb") as output:
                shutil.copyfileobj(response, output, 1 << 20)
        actual = digest(partial, "sha1")
        if actual != expected:
            raise SystemExit(f"checksum mismatch: expected {expected}, got {actual}. Nothing was staged.")
        partial.replace(destination)
    except BaseException:
        partial.unlink(missing_ok=True)
        raise
    return describe(destination)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT, help="where the verified pack is written")
    parser.add_argument("--from", dest="source", type=Path, help="verify an already downloaded copy instead of downloading")
    parser.add_argument("--check", action="store_true", help="only verify the pack already staged at --out")
    parser.add_argument("--yes", action="store_true", help="confirm the pack is used only against the isolated Windows VM client")
    args = parser.parse_args(argv)

    if args.check:
        if not args.out.is_file():
            sys.exit(f"{args.out} is not staged")
        info = describe(args.out)
        state = "verified" if info["sha1"] == PACK_SHA1 else "NOT the upstream PoC pack"
        print(f"{info['path']}: {state} (sha1 {info['sha1']}, {info['size']} bytes)")
        return 0 if state == "verified" else 1

    if not args.yes:
        print("This stages the upstream minecraft2shell pack, a working exploit for Minecraft 26.3.\n"
              "Serve it only to the isolated Windows VM client. Add --yes to continue.", file=sys.stderr)
        return 2

    info = stage(args.out, source=args.source)
    print(f"staged    {info['path']}")
    print(f"size      {info['size']} bytes")
    print(f"sha1      {info['sha1']} (matches upstream {UPSTREAM} at {COMMIT[:12]})")
    print(f"sha256    {info['sha256']}")
    print("next      make config")
    return 0


if __name__ == "__main__":
    sys.exit(main())
