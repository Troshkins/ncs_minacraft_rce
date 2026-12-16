#!/usr/bin/env python3
"""Render the lab configuration from .env and the staged resource pack.

Writes minecraft/server.properties for the Minecraft server container: the
resource pack URL with its SHA-1, a stable pack UUID, the RCON password and the
values from .env. Run it after every change to the pack or to .env.
"""
import argparse
import hashlib
import json
import re
import secrets
import sys
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACK_NAME = "resource-pack.zip"
KNOWN_PACKS = {
    "f2e2859318152e32fc331d2291c2ec40ffb3c372": "upstream minecraft2shell PoC (working exploit)",
}
TOKEN = re.compile(r"@([A-Z0-9_]+)@")
SAFE_PASSWORD = re.compile(r"^[A-Za-z0-9_-]+$")


def read_env(path):
    """Parse KEY=VALUE lines; blank lines and comments are ignored."""
    values = {}
    for raw in Path(path).read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
            value = value[1:-1]
        values[key.strip()] = value
    return values


def bool_text(value):
    return "true" if value.strip().lower() in ("true", "1", "yes") else "false"


def render(template, values):
    def substitute(match):
        name = match.group(1)
        if name not in values:
            raise KeyError(f"no value for template token @{name}@")
        return values[name]

    return TOKEN.sub(substitute, template)


def configure(env_path, pack_path, template_path, target_path, state_path):
    """Write the rendered properties file; return a summary dict."""
    env = read_env(env_path)
    missing = [key for key in ("HOST_IP", "PACK_HTTP_PORT") if not env.get(key, "").strip()]
    if missing:
        raise SystemExit(f"{env_path}: {', '.join(missing)} must be set")
    if not Path(pack_path).is_file():
        raise SystemExit(f"{pack_path} is missing. Stage a pack first: 'make poc' or 'make benign'.")

    sha1 = hashlib.sha1(Path(pack_path).read_bytes()).hexdigest()
    state_path = Path(state_path)
    state = json.loads(state_path.read_text(encoding="utf-8")) if state_path.is_file() else {}
    pack_id = state.setdefault("resource_pack_id", str(uuid.uuid4()))
    state["resource_pack_sha1"] = sha1
    state_path.parent.mkdir(parents=True, exist_ok=True)
    state_path.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")

    if not env.get("RCON_PASSWORD"):
        env["RCON_PASSWORD"] = secrets.token_hex(16)
        with open(env_path, "a", encoding="utf-8") as handle:
            handle.write(f"\n# written by tools/configure_lab.py\nRCON_PASSWORD={env['RCON_PASSWORD']}\n")
    if not SAFE_PASSWORD.match(env["RCON_PASSWORD"]):
        raise SystemExit("RCON_PASSWORD may only contain letters, digits, '_' and '-'")

    values = {
        "ONLINE_MODE": bool_text(env.get("ONLINE_MODE", "false")),
        "REQUIRE_PACK": bool_text(env.get("REQUIRE_PACK", "true")),
        "RCON_PASSWORD": env["RCON_PASSWORD"],
        "PACK_URL": f"http://{env['HOST_IP'].strip()}:{env['PACK_HTTP_PORT'].strip()}/{PACK_NAME}",
        "PACK_SHA1": sha1,
        "PACK_ID": pack_id,
    }
    template = Path(template_path).read_text(encoding="utf-8")
    Path(target_path).write_text(render(template, values), encoding="utf-8")
    return {
        "pack": Path(pack_path),
        "pack_kind": KNOWN_PACKS.get(sha1, "custom pack (benign twin or built locally)"),
        "sha1": sha1,
        "url": values["PACK_URL"],
        "require": values["REQUIRE_PACK"],
        "online_mode": values["ONLINE_MODE"],
        "target": Path(target_path),
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--env", type=Path, default=ROOT / ".env")
    parser.add_argument("--pack", type=Path, default=ROOT / "resourcepack" / "www" / PACK_NAME)
    parser.add_argument("--template", type=Path, default=ROOT / "minecraft" / "server.properties.tmpl")
    parser.add_argument("--out", type=Path, default=ROOT / "minecraft" / "server.properties")
    parser.add_argument("--state", type=Path, default=ROOT / "build" / "lab.json")
    args = parser.parse_args(argv)
    summary = configure(args.env, args.pack, args.template, args.out, args.state)
    print(f"pack      {summary['pack']} ({summary['pack_kind']})")
    print(f"sha1      {summary['sha1']}")
    print(f"url       {summary['url']}")
    print(f"config    {summary['target']} (require-resource-pack={summary['require']}, online-mode={summary['online_mode']})")
    print("next      docker compose up -d --build")


if __name__ == "__main__":
    sys.exit(main())
