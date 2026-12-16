# ncs_minacraft_rce

Application Security group project (Network and Cyber Security, F26): the
Minecraft client RCE published as **minecraft2shell**. The repository analyses
the underlying FreeType vulnerability, provides an isolated lab that reproduces
the delivery chain, detects it on the network with Suricata, and verifies the
mitigations.

> **Scope.** Everything here is made for an isolated lab: a server in Docker on
> one host and a client in a Windows VM on a host-only network. The upstream
> PoC pack is a working exploit for Minecraft 26.3. Serve it only to the VM
> client of the lab, and never on a public server. The report is in
> [`report/report.md`](report/report.md).

## The attack chain

A malicious Minecraft server hands every player a resource pack. TrueType
fonts of a pack are rendered with FreeType, and loading a glyph runs the
hinting instructions stored in the font. A crafted font triggers an
out-of-bounds write in `Ins_SHZ` (FreeType 2.14.3, fixed in 2.15.0) and its
bytecode takes control of the game process. The server then only has to send
actionbar text that names the fonts of the pack one after another.

| Stage | On the wire | Where it is handled here |
|-------|-------------|--------------------------|
| Control: trigger to server console | RCON | `tools/trigger.py`, rules 1000201–1000202 |
| Join, resource pack push | Minecraft protocol | `tools/analyze_pcap.py`, rule 1000203 |
| Fetch and transfer of the pack | HTTP | rules 1000204–1000206, `tools/inspect_pack.py` |
| Actionbar trigger | Minecraft protocol | `tools/analyze_pcap.py`, rule 1000207 |
| Exploitation | not on the wire | host telemetry |

## Layout

```
docker-compose.yml        Minecraft server 26.3, pack host (nginx), Suricata sensor
minecraft/               server image, entry point, server.properties template
resourcepack/             nginx configuration, staged pack (generated)
suricata/                 sensor image, configuration, rules/ncs-minecraft.rules
tools/                    pack staging, benign twin, pack inspection, lab configuration,
                         RCON trigger, capture script, capture simulator, pcap analyzer,
                         alert correlation, vulnerable-build pinning, CVSS calculator
tests/                    unit tests of the tools and of the detection rules
docs/                     topology, vulnerability analysis, client VM, runbook,
                         detection, mitigation, examples
report/                   the project report          demo/  storyboard of the demo video
```

## Quick start: the chain with a benign pack

On the Docker host (Linux, Docker Engine with the Compose plugin, Python 3.9 or
newer, `make`, `tcpdump`):

```sh
make env                 # then edit .env: HOST_IP, IDS_IFACE, EULA
make test                # unit tests
make sim                 # synthetic captures for the analyzer and the sensor
make ids-test            # replay a synthetic capture through Suricata
make benign              # benign twin of the pack + server.properties
tools/capture.sh start
make up
```

In the VM: Multiplayer > Direct Connect `HOST_IP:25565`, accept the pack.
Back on the host:

```sh
make trigger             # actionbar sequence over RCON
tools/capture.sh stop
make analyze             # stages on the wire, SHA-1 of the pack
make correlate           # incidents from suricata/log/eve.json
```

The benign twin has the layout of the PoC pack with an ordinary font: every
stage runs and nothing is exploited.

## Reproducing the RCE

1. Prepare the vulnerable client in the VM: `docs/client-vm-setup.md`.
2. `make poc` stages the upstream pack (downloads it at a pinned commit and
   checks the published SHA-1), then `make up` reloads the server configuration.
3. Join from the vulnerable client, accept the pack, `make trigger`.
4. Record the evidence as listed in `docs/reproduction-runbook.md`.

The steps in the VM are prepared from documentation and the upstream PoC; the
runbook has empty "Observed" columns for the results of the lab.

## Detection

`suricata/rules/ncs-minecraft.rules` covers the stages that are visible on the
wire. `tools/correlate_alerts.py` raises one incident per client when stages
add up. The rules see a clear-text Minecraft stream (offline mode) and plain
HTTP; an online-mode server or HTTPS hides the stages, and the success of the
exploit never shows on the network. Details and the validation state:
`docs/detection.md`.

## Tools

| Tool | Use |
|------|-----|
| `tools/fetch_poc.py --yes` | Stage the upstream PoC pack after verifying its SHA-1; `--check` verifies a staged file |
| `tools/build_benign_pack.py` | Build the benign twin; `--font`, `--faces` |
| `tools/inspect_pack.py PACK` | Static triage: files, font definitions, TrueType font programs, anomalous `IDEF` |
| `tools/configure_lab.py` | Render `minecraft/server.properties` from `.env` and the staged pack |
| `tools/trigger.py --env-file .env` | Send the actionbar sequence; `--dry-run`, `--phases F`, `--player NAME` |
| `tools/capture.sh` | `start [filter]`, `stop`, `status`, `plan` |
| `tools/simulate_delivery.py` | Synthetic capture; `--online-mode`, `--fast`, `--faces` |
| `tools/analyze_pcap.py CAPTURE` | Report of the visible stages; `--json` |
| `tools/correlate_alerts.py EVE` | Incidents from alerts; `--window`, `--min-stages`, `--json` |
| `tools/pin_vulnerable_natives.py` | On the VM: create the vulnerable launcher instance; `--verify DLL` |
| `tools/cvss31.py VECTOR` | Base score of a CVSS v3.1 vector |

## Documentation

| Document | Content |
|----------|---------|
| `report/report.md` | The project report |
| `docs/vulnerability-analysis.md` | Root cause, versions, references, CWE, CVSS |
| `docs/lab-topology.md` | Components, traffic of the chain, sensor placement, isolation |
| `docs/client-vm-setup.md` | Patched reference client and vulnerable instance |
| `docs/reproduction-runbook.md` | Phases A to D with evidence tables |
| `docs/detection.md` | Rules, correlation, limits, validation |
| `docs/mitigation.md` | Fix, measures of a player, verification matrix |
| `demo/demo-script.md` | Storyboard of the demo video |

## References

* Upstream PoC and write-up: <https://github.com/bikini/minecraft2shell>
* FreeType fix: <https://github.com/freetype/freetype/commit/1803559c4ee407d0bcbf2a67dbe96690cee869d2>
* Disclosure: <https://www.openwall.com/lists/oss-security/2026/06/06/1>
* Project Zero issue: <https://project-zero.issues.chromium.org/issues/505355061>

Packet identifiers follow the tables for protocol 777 of
[minecraft.wiki](https://minecraft.wiki/w/Java_Edition_protocol/Packets)
(CC BY-SA 3.0).
