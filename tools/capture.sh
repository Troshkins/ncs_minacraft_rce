#!/usr/bin/env bash
# Capture the lab interface to a pcap file for tools/analyze_pcap.py.
#
#   tools/capture.sh start [extra tcpdump filter]   capture in the background
#   tools/capture.sh stop                           stop and flush the capture
#   tools/capture.sh status                         show the running capture
#   tools/capture.sh plan                           print the tcpdump command and exit
#
# The interface and the ports come from .env (IDS_IFACE, MC_PORT, RCON_PORT,
# PACK_HTTP_PORT). If sudo asks for a password, run "sudo -v" first: the
# capture itself is started in the background, where it cannot prompt.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CAPTURES="$ROOT/captures"
PID_FILE="$CAPTURES/.capture.pid"
NAME_FILE="$CAPTURES/.capture.name"

env_value() {
    { grep -E "^$1=" "$ROOT/.env" 2>/dev/null || true; } | tail -n 1 | cut -d= -f2- | sed -E "s/^[\"']//; s/[\"']\$//"
}

running_pid() {
    [ -f "$PID_FILE" ] || return 1
    local pid
    pid="$(cat "$PID_FILE")"
    kill -0 "$pid" 2>/dev/null || return 1
    echo "$pid"
}

tcpdump_pid() {
    # The recorded PID is tcpdump itself or the sudo process in front of it.
    local pid="$1" child
    case "$(ps -o comm= -p "$pid" 2>/dev/null)" in
        tcpdump) echo "$pid" ;;
        sudo) child="$(pgrep -P "$pid" tcpdump | head -n 1)"; [ -n "$child" ] && echo "$child" ;;
    esac
    return 0
}

case "${1:-start}" in
    plan|start)
        IFACE="$(env_value IDS_IFACE)"
        [ -n "$IFACE" ] || { echo "IDS_IFACE is not set in $ROOT/.env" >&2; exit 1; }
        FILTER="tcp port $(env_value MC_PORT || echo 25565) or tcp port $(env_value RCON_PORT || echo 25575) or tcp port $(env_value PACK_HTTP_PORT || echo 8080)"
        if [ -n "${2:-}" ]; then
            FILTER="$2 and ($FILTER)"
        fi
        NAME="$(date +%Y%m%d-%H%M%S)"
        FILE="$CAPTURES/$NAME.pcap"
        LOG="$CAPTURES/$NAME.tcpdump.log"
        if [ "$1" = plan ]; then
            echo "sudo tcpdump -i $IFACE -n -s 0 -U -Z $(id -un) -w $FILE $FILTER"
            exit 0
        fi
        command -v tcpdump >/dev/null || { echo "tcpdump is not installed (sudo apt install tcpdump)" >&2; exit 1; }
        if pid="$(running_pid)"; then
            echo "a capture is already running (pid $pid, file captures/$(cat "$NAME_FILE").pcap)" >&2
            exit 1
        fi
        mkdir -p "$CAPTURES"
        # shellcheck disable=SC2086  # the filter must be split into words
        sudo tcpdump -i "$IFACE" -n -s 0 -U -Z "$(id -un)" -w "$FILE" $FILTER > "$LOG" 2>&1 &
        echo $! > "$PID_FILE"
        echo "$NAME" > "$NAME_FILE"
        sleep 1
        if ! pid="$(running_pid)"; then
            echo "tcpdump did not start:" >&2
            cat "$LOG" >&2
            rm -f "$PID_FILE" "$NAME_FILE"
            exit 1
        fi
        echo "capturing on $IFACE: $FILTER"
        echo "file: $FILE (pid $pid)"
        ;;
    stop)
        pid="$(running_pid)" || { echo "no capture is running" >&2; rm -f "$PID_FILE"; exit 1; }
        name="$(cat "$NAME_FILE" 2>/dev/null || echo capture)"
        target="$(tcpdump_pid "$pid")"
        if [ -z "$target" ]; then
            echo "pid $pid is not a tcpdump process, refusing to signal it" >&2
            exit 1
        fi
        sudo kill -INT "$target"
        for _ in $(seq 1 50); do
            kill -0 "$target" 2>/dev/null || break
            sleep 0.1
        done
        rm -f "$PID_FILE" "$NAME_FILE"
        echo "capture stopped: $CAPTURES/$name.pcap"
        tail -n 2 "$CAPTURES/$name.tcpdump.log" 2>/dev/null || true
        ;;
    status)
        if pid="$(running_pid)"; then
            echo "capture running (pid $pid, file captures/$(cat "$NAME_FILE").pcap)"
        else
            echo "no capture is running"
        fi
        ;;
    *)
        echo "usage: $0 start [extra tcpdump filter] | stop | status | plan" >&2
        exit 2
        ;;
esac
