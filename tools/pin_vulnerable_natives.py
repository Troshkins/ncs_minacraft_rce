#!/usr/bin/env python3
"""Create a launcher instance of Minecraft 26.3 with the vulnerable FreeType.

Mojang fixed minecraft2shell through the launcher metadata: version 26.3 now
resolves `lwjgl-freetype` to `3.4.3-mojang-2.15.0`, which carries a patched
FreeType. This script copies the official 26.3 version JSON into a new instance
and swaps that library back to the stock LWJGL 3.4.3 build from Maven Central,
whose FreeType DLL is the vulnerable 2.14.3. Run it on the Windows VM with
64-bit Python 3. The official launcher then installs the instance like any
other version, and the stock 26.3 installation stays as the patched reference.

    python pin_vulnerable_natives.py
    python pin_vulnerable_natives.py --verify "%APPDATA%\\.minecraft\\versions\\26.3-vulnerable\\...\\freetype.dll"
"""
import argparse
import copy
import hashlib
import json
import os
import sys
from pathlib import Path

VERSION = "26.3"
GROUP = "org.lwjgl:lwjgl-freetype"
STOCK_VERSION = "3.4.3"
MAVEN = "https://repo1.maven.org/maven2"
# (classifier, sha1, size) of the stock LWJGL 3.4.3 artifacts, as published on Maven Central.
STOCK = [
    ("", "d2b12961d44f92860fb1ab501f9c69b7a2975236", 468438),
    (":natives-windows", "0c01f319d5eeebaa143feb143cc746687c88075a", 1152710),
    (":natives-windows-arm64", "c611e83aea59f960d621c79c78de06745bc95a9e", 1010096),
    (":natives-windows-x86", "adc2db6b6f03612f908604ea6abd97220e23a2bc", 964093),
]
DEFAULT_RULES = {
    ":natives-windows": [{"action": "allow", "os": {"name": "windows"}}],
    ":natives-windows-arm64": [{"action": "allow", "os": {"name": "windows", "arch": "arm64"}}],
    ":natives-windows-x86": [{"action": "allow", "os": {"name": "windows", "arch": "x86"}}],
}
# freetype.dll inside the stock natives-windows jar above; this is the build the upstream PoC pins.
VULNERABLE_DLL_SHA256 = "fcac5b5a9a8977f1bc76eccea5e71f6c57250ca5ab8605f06906377e91b6e6b7"


def stock_library(classifier, sha1, size, rules):
    filename = f"lwjgl-freetype-{STOCK_VERSION}{classifier.replace(':', '-')}.jar"
    path = f"org/lwjgl/lwjgl-freetype/{STOCK_VERSION}/{filename}"
    library = {"name": f"{GROUP}:{STOCK_VERSION}{classifier}",
               "downloads": {"artifact": {"path": path, "sha1": sha1, "size": size, "url": f"{MAVEN}/{path}"}}}
    if rules:
        library["rules"] = rules
    return library


def pin(version, name):
    """Return a copy of the 26.3 version JSON that uses the stock lwjgl-freetype."""
    if version.get("id") != VERSION:
        raise SystemExit(f"expected the version JSON of {VERSION}, got {version.get('id')!r}")
    rules_for = {}
    for library in version["libraries"]:
        if library["name"].startswith(GROUP + ":"):
            parts = library["name"].split(":")
            if library.get("rules"):
                rules_for[f":{parts[3]}" if len(parts) > 3 else ""] = library["rules"]
    pinned = copy.deepcopy(version)
    libraries = []
    replaced = False
    for library in pinned["libraries"]:
        if library["name"].startswith(GROUP + ":"):
            if not replaced:
                libraries.extend(stock_library(c, s, z, rules_for.get(c, DEFAULT_RULES.get(c))) for c, s, z in STOCK)
                replaced = True
        else:
            libraries.append(library)
    if not replaced:
        raise SystemExit(f"{GROUP} is not listed in the version JSON")
    pinned["libraries"] = libraries
    pinned["id"] = name
    return pinned


def default_paths(name):
    appdata = Path(os.environ.get("APPDATA", Path.home() / "AppData" / "Roaming"))
    versions = appdata / ".minecraft" / "versions"
    return versions / VERSION / f"{VERSION}.json", versions / name / f"{name}.json"


def classify_dll(path):
    digest = hashlib.sha256(Path(path).read_bytes()).hexdigest()
    if digest == VULNERABLE_DLL_SHA256:
        return "VULNERABLE build (stock LWJGL 3.4.3, FreeType 2.14.3)", digest
    return "not the vulnerable build (patched -mojang-2.15.0 natives or unknown)", digest


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--version-json", type=Path, help="official 26.3 version JSON (default: the launcher's copy)")
    parser.add_argument("--name", default=f"{VERSION}-vulnerable", help="id of the new launcher instance")
    parser.add_argument("--out", type=Path, help="where to write the new version JSON")
    parser.add_argument("--verify", type=Path, help="only classify a freetype.dll by its SHA-256")
    args = parser.parse_args(argv)

    if args.verify:
        verdict, digest = classify_dll(args.verify)
        print(f"{args.verify}\n  sha256 {digest}\n  {verdict}")
        return 0 if verdict.startswith("VULNERABLE") else 1

    source = args.version_json or default_paths(args.name)[0]
    target = args.out or default_paths(args.name)[1]
    if not source.is_file():
        sys.exit(f"{source} not found. Install 26.3 with the official launcher first or pass --version-json.")
    if target == source:
        sys.exit("refusing to overwrite the official version JSON")

    pinned = pin(json.loads(source.read_text(encoding="utf-8")), args.name)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(pinned, indent=2), encoding="utf-8")
    freetype = [lib["name"] for lib in pinned["libraries"] if lib["name"].startswith(GROUP + ":")]
    print(f"wrote {target}")
    print("lwjgl-freetype entries now:")
    for name in freetype:
        print(f"  {name}")
    print("\nnext steps on the VM:")
    print(f"  1. Launcher > Installations > New installation > version '{args.name}' > Play.")
    print("     The launcher downloads the stock natives from Maven Central.")
    print("  2. After the first launch, confirm the DLL is the vulnerable build:")
    print(f'     Get-ChildItem "$env:APPDATA\\.minecraft\\versions\\{args.name}" -Recurse -Filter freetype.dll | Get-FileHash -Algorithm SHA256')
    print(f"     expected SHA-256: {VULNERABLE_DLL_SHA256}")
    print("     or: python pin_vulnerable_natives.py --verify <path to freetype.dll>")
    return 0


if __name__ == "__main__":
    sys.exit(main())
