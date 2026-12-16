#!/usr/bin/env bash
# Host side of the demo, for screen recording.
#
# Runs the host scenes of demo/demo-script.md one after the other on the Docker
# host: each scene prints its title and the line to say, shows the command, runs
# it and waits for Enter before the next scene. A scene whose prerequisites are
# missing is skipped with a hint, and a command that fails does not stop the
# run, so a dry run before the recording shows what is still to be set up.
#
#   demo/record-host.sh                all scenes in order
#   demo/record-host.sh --list         list the scenes
#   demo/record-host.sh pack analyze   only these scenes, in this order
#
# The scenes in the VM (join, accept the pack, Calculator) are recorded on the
# VM screen and are not part of this script.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

PACK="resourcepack/www/resource-pack.zip"
EVE="suricata/log/eve.json"

bold() { [ -t 1 ] && printf '\033[1m%s\033[0m' "$1" || printf '%s' "$1"; }
italic() { [ -t 1 ] && printf '\033[2m%s\033[0m' "$1" || printf '%s' "$1"; }
command_line() { [ -t 1 ] && printf '\033[36m$ %s\033[0m\n' "$*" || printf '$ %s\n' "$*"; }

caption() {   # title, line to say
    [ -t 1 ] && printf '\033[2J\033[H'
    printf '%s\n' "$(bold "== $1 ==")"
    printf '%s\n\n' "$(italic "Say: $2")"
}

run() {   # print the command line, run it, report a failure without stopping the run
    local status=0
    command_line "$*"
    "$@" || status=$?
    [ "$status" -eq 0 ] || printf '\n%s\n' "$(italic "the command failed (exit $status); continuing with the next scene")"
    return 0
}

pause() {
    if [ -t 0 ]; then
        printf '\n%s' "$(italic "[Enter] next scene")"
        IFS= read -r _
    fi
}

skip() {   # reason, hint
    printf 'skipped: %s\n' "$1"
    printf 'hint: %s\n' "$2"
}

need() {   # command, hint
    command -v "$1" >/dev/null && return 0
    skip "'$1' is not available" "$2"
    return 1
}

inspect() {   # the inspector exits with 1 when it flags the pack: that is the expected result for the PoC
    local status=0
    command_line "python3 tools/inspect_pack.py $1"
    python3 tools/inspect_pack.py "$1" || status=$?
    [ "$status" -eq 0 ] || printf '\n%s\n' "$(italic "exit code $status (1 = SUSPECT)")"
}

capture_running() { [ -f captures/.capture.pid ] && kill -0 "$(cat captures/.capture.pid)" 2>/dev/null; }

scene_lab() {
    caption "The lab" "Three containers on this host: the Minecraft server, the pack host and the Suricata sensor. The client runs in a VM on a host-only network."
    need docker "start the lab with 'make up' on the Docker host" || return 0
    run docker compose ps
}

scene_pack() {
    caption "What the server hands out" "The pack is fetched at a pinned commit and checked against its SHA-1. Every font program of the PoC redefines SHZ with IDEF; the inspector flags 144 of 144 fonts."
    if [ ! -f "$PACK" ]; then
        skip "no pack staged at $PACK" "run 'make poc' (the upstream PoC) or 'make benign'"
        return 0
    fi
    inspect "$PACK"
}

scene_start() {
    caption "Capture" "The sensor and tcpdump record the interface between the VM and the containers."
    run tools/capture.sh status
    if capture_running; then
        printf '\n%s\n' "$(italic "the capture is running; it is stopped in the scene 'analyze'")"
    else
        run tools/capture.sh start
    fi
}

scene_trigger() {
    caption "The trigger" "The operator drives the server console over RCON. The server sends actionbar text that names each font of the pack: first F on 144 faces, a pause, then A."
    if [ ! -f .env ]; then
        skip ".env is missing" "run 'make env' and fill it in"
        return 0
    fi
    if ! console_reachable; then
        skip "the server console is not reachable" "start the lab with 'make up' and check HOST_IP and RCON_PORT in .env"
        return 0
    fi
    run make trigger
}

console_reachable() {
    python3 - .env <<'PY'
import socket, sys
from pathlib import Path
env = dict(line.split("=", 1) for line in Path(sys.argv[1]).read_text().splitlines() if "=" in line)
try:
    socket.create_connection((env["HOST_IP"].strip(), int(env.get("RCON_PORT", "25575"))), timeout=3).close()
except (OSError, KeyError, ValueError):
    sys.exit(1)
PY
}

scene_analyze() {
    caption "What crossed the network" "The analyzer reassembles the capture and lists the stages of the chain on the wire, from the RCON commands to the actionbar packets, and checks the SHA-1 of the downloaded pack."
    if capture_running; then
        run tools/capture.sh stop
    fi
    if ! ls captures/*.pcap >/dev/null 2>&1; then
        skip "no capture in captures/" "run 'tools/capture.sh start' before the client joins"
        return 0
    fi
    run make analyze
}

scene_detect() {
    caption "What the sensor saw" "Suricata alerts on the stages it can read. The correlation groups the alerts by client: three stages or more within the window are an incident."
    need docker "the sensor runs on the Docker host" || return 0
    if [ ! -f "$EVE" ]; then
        skip "$EVE is missing" "the sensor writes it while the lab runs"
        return 0
    fi
    run make correlate
    printf '\n'
    command_line "grep -c '\"event_type\":\"alert\"' $EVE"
    grep -c '"event_type":"alert"' "$EVE" || true
}

scene_stored() {
    caption "The stored pack" "The file rules store the pack that was delivered. The inspector runs on the stored file: same SHA-1 as announced, 144 of 144 fonts flagged."
    need docker "the sensor runs on the Docker host" || return 0
    if [ ! -d suricata/log/filestore ]; then
        skip "suricata/log/filestore is missing" "rules 1000205 and 1000206 store files while the lab runs"
        return 0
    fi
    command_line "sudo find suricata/log/filestore -type f"
    stored="$(sudo find suricata/log/filestore -type f 2>/dev/null | head -n 1 || true)"
    if [ -z "$stored" ]; then
        skip "the file store is empty" "was the pack downloaded over plain HTTP while the sensor ran?"
        return 0
    fi
    inspect "$stored"
}

SCENES=(lab pack start trigger analyze detect stored)

run_scene() {
    case "$1" in
        lab) scene_lab ;;
        pack) scene_pack ;;
        start) scene_start ;;
        trigger) scene_trigger ;;
        analyze) scene_analyze ;;
        detect) scene_detect ;;
        stored) scene_stored ;;
        *) printf 'unknown scene: %s\n' "$1" >&2; exit 2 ;;
    esac
}

if [ "${1:-}" = "--list" ]; then
    printf '%s\n' "${SCENES[@]}"
    exit 0
fi

if [ "$#" -gt 0 ]; then
    selection=("$@")
else
    selection=("${SCENES[@]}")
fi
last=$(( ${#selection[@]} - 1 ))
for index in "${!selection[@]}"; do
    run_scene "${selection[index]}"
    [ "$index" -lt "$last" ] && pause
done
