#!/usr/bin/env python3
"""Raise one incident per client from the alerts of the Suricata rule set.

A single packet rarely proves an attack. This script reads eve.json, groups the
alerts by the Minecraft client they concern and reports in which order the
stages of the chain were seen for that client. Stage and client role come from
the metadata of each rule (chain_stage, client_role), so the rules and the
correlation cannot drift apart.

    python3 tools/correlate_alerts.py suricata/log/eve.json
"""
import argparse
import json
import re
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_RULES = ROOT / "suricata" / "rules" / "ncs-minecraft.rules"
DEFAULT_EVE = ROOT / "suricata" / "log" / "eve.json"
# Order in which the stages happen in the attack.
STAGES = ("rcon_control", "pack_push", "pack_fetch", "pack_transfer", "actionbar_font")
RULE_PARTS = re.compile(r'\b({})\s*:\s*("[^"]*"|[^;]+)\s*;'.format("|".join(
    ("sid", "msg", "metadata", "rev"))))


def load_rules(path):
    """Map sid -> {stage, client_role, msg} from the metadata of a Suricata rules file."""
    rules = {}
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        fields = {name.lower(): value.strip().strip('"') for name, value in RULE_PARTS.findall(line)}
        if "sid" not in fields:
            continue
        metadata = {}
        for item in fields.get("metadata", "").split(","):
            key, _, value = item.strip().partition(" ")
            if key and value:
                metadata[key] = value
        if "chain_stage" in metadata:
            rules[int(fields["sid"])] = {"stage": metadata["chain_stage"], "client_role": metadata.get("client_role"),
                                         "msg": fields.get("msg", "")}
    return rules


def read_alerts(path):
    """Yield the alert events of an eve.json file."""
    with open(path, encoding="utf-8") as handle:
        for number, line in enumerate(handle, 1):
            line = line.strip()
            if not line:
                continue
            try:
                event = json.loads(line)
            except ValueError:
                continue
            if event.get("event_type") == "alert":
                yield number, event


def timestamp(event):
    # Suricata writes the zone offset without a colon (+0000); fromisoformat accepts that only from Python 3.11.
    return datetime.fromisoformat(re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", event["timestamp"]))


def classify(event, rules):
    """Return (victim ip, stage, signature id, time) for an alert of the rule set, or None."""
    alert = event.get("alert", {})
    sid = alert.get("signature_id")
    rule = rules.get(sid) or {}
    # Suricata logs each metadata value as a list; with more than one value the rule file decides.
    metadata = {key: value[0] if isinstance(value, list) and value else value
                for key, value in (alert.get("metadata") or {}).items()}
    stage = rule.get("stage") or metadata.get("chain_stage")
    role = rule.get("client_role") or metadata.get("client_role")
    if not stage or role not in ("src", "dest"):
        return None
    victim = event.get("src_ip") if role == "src" else event.get("dest_ip")
    return {"victim": victim, "stage": stage, "sid": sid, "signature": alert.get("signature", ""),
            "at": timestamp(event)}


def correlate(alerts, window=300, min_stages=3):
    """Group alerts by victim; an incident needs min_stages distinct stages within window seconds."""
    by_victim = {}
    for alert in alerts:
        by_victim.setdefault(alert["victim"], []).append(alert)
    incidents = []
    for victim, items in sorted(by_victim.items()):
        items.sort(key=lambda item: item["at"])
        best, best_key, start = [], (0, 0), 0
        for index, item in enumerate(items):            # sliding window over the sorted alerts
            while (item["at"] - items[start]["at"]).total_seconds() > window:
                start += 1
            current = items[start:index + 1]
            key = (len({other["stage"] for other in current}), len(current))
            if key > best_key:                          # the most stages, then the most alerts
                best, best_key = current, key
        seen = {item["stage"] for item in best}
        incidents.append({
            "victim": victim, "incident": len(seen) >= min_stages, "stages": [stage for stage in STAGES if stage in seen],
            "stages_outside_order": sorted(seen - set(STAGES)), "alerts": len(items),
            "alerts_in_window": len(best), "window_alerts": dict(Counter(item["stage"] for item in best)),
            "signatures": dict(Counter(item["signature"] for item in best)),
            "first_at": best[0]["at"].isoformat(timespec="seconds") if best else None,
            "last_at": best[-1]["at"].isoformat(timespec="seconds") if best else None,
            "sids": sorted({item["sid"] for item in best}),
        })
    return incidents


def format_incidents(incidents, window):
    if not incidents:
        return "no alerts from the rule set in this file"
    lines = []
    for item in incidents:
        verdict = "INCIDENT" if item["incident"] else "partial"
        lines.append(f"{verdict:8} client {item['victim']}: stages {' -> '.join(item['stages']) or '-'}")
        lines.append(f"         {item['alerts_in_window']} of {item['alerts']} alerts within {window} s, "
                     f"{item['first_at']} .. {item['last_at']}")
        for signature, count in sorted(item["signatures"].items()):
            lines.append(f"         {count:4} x {signature}")
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("eve", nargs="?", type=Path, default=DEFAULT_EVE, help="eve.json of the sensor (default: suricata/log/eve.json)")
    parser.add_argument("--rules", type=Path, default=DEFAULT_RULES, help="rules file with the chain_stage metadata")
    parser.add_argument("--window", type=int, default=300, help="seconds in which the stages must be seen (default: 300)")
    parser.add_argument("--min-stages", type=int, default=3, help="distinct stages needed for an incident (default: 3)")
    parser.add_argument("--json", action="store_true", help="print the incidents as JSON")
    args = parser.parse_args(argv)
    if not args.eve.is_file():
        sys.exit(f"{args.eve} not found")
    rules = load_rules(args.rules) if args.rules.is_file() else {}
    if not rules:
        print(f"warning: no rule metadata read from {args.rules}; relying on alert metadata only", file=sys.stderr)
    alerts = [hit for _, event in read_alerts(args.eve) if (hit := classify(event, rules))]
    incidents = correlate(alerts, window=args.window, min_stages=args.min_stages)
    print(json.dumps(incidents, indent=2) if args.json else format_incidents(incidents, args.window))
    return 1 if any(item["incident"] for item in incidents) else 0


if __name__ == "__main__":
    sys.exit(main())
