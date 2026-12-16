#!/bin/sh
# Live capture on IDS_IFACE, or a one-off Suricata command such as replaying a pcap:
#   docker compose run --rm suricata -r /captures/lab.pcap
set -eu

CFG=/etc/suricata/suricata.yaml

case "${1:-}" in
    -r|-T|-h|--build-info|--list-keywords|--list-app-layer-protos)
        exec suricata "$@" -c "$CFG" -k none
        ;;
esac

if [ "$#" -gt 0 ]; then
    exec "$@"
fi

exec suricata -c "$CFG" -i "${IDS_IFACE:?set IDS_IFACE in .env}" -k none
