# Reproduction runbook

The runbook goes from a simulated check that needs no game client to the
reproduction of the RCE in the isolated VM and the verification of the
mitigations. Commands run on the Docker host in the repository directory unless
stated otherwise. Record every observation in the tables; the report quotes them.

The PoC pack is a working exploit. Serve it only to the VM client of the lab.

## Phase A: tooling check without a client

| Step | Command | Expected |
|------|---------|----------|
| A1 | `make test` | all unit tests pass |
| A2 | `make sim` | `captures/sim-delivery.pcap` and `captures/sim-online-mode.pcap` are written (synthetic) |
| A3 | `python3 tools/analyze_pcap.py captures/sim-delivery.pcap` | one Minecraft session, the pack push, 288 actionbars, the download, `SHA-1 MATCH` |
| A4 | `python3 tools/analyze_pcap.py captures/sim-online-mode.pcap` | the stream after login is reported as unreadable (encrypted) |
| A5 | `make ids-test` | `suricata -T` succeeds, the replay produces alerts, the correlation prints `INCIDENT client 192.168.56.20` |

## Phase B: the chain end to end with the benign twin pack

The benign twin has the layout of the PoC pack but an ordinary font: every
stage runs and nothing is exploited. Do this first, with any client.

| Step | Where | Command or action | Expected |
|------|-------|-------------------|----------|
| B1 | host | `make env`, then edit `.env`: `HOST_IP`, `IDS_IFACE`, `EULA=TRUE` | - |
| B2 | host | `make benign` | `resourcepack/www/resource-pack.zip` and `minecraft/server.properties` are written |
| B3 | host | `tools/capture.sh start` | tcpdump writes `captures/<time>.pcap` |
| B4 | host | `make up` | server, pack host and sensor start; `docker compose ps` shows them running |
| B5 | host | `curl -s -o /dev/null -w "%{http_code} %{size_download}\n" http://HOST_IP:PACK_HTTP_PORT/resource-pack.zip` | `200` and the pack size |
| B6 | VM | client: Multiplayer > Direct Connect `HOST_IP:25565` | the pack prompt appears; accept it; the client joins the flat, peaceful world |
| B7 | host | `make trigger` | phase F then phase A run; the log shows `accepted` for every face |
| B8 | VM | watch the action bar | one character after another (`F`, later `A`), rendered small with the lab font; the client stays in the game |
| B9 | host | `tools/capture.sh stop`, `make analyze`, `make correlate` | the analyzer prints stages 0 to 4 and `SHA-1 MATCH`; the sensor reports an incident |

## Phase C: reproduction on the vulnerable client

| Step | Where | Command or action | Expected | Observed |
|------|-------|-------------------|----------|----------|
| C1 | host | `make poc` | the upstream pack is staged, SHA-1 `f2e2859318152e32fc331d2291c2ec40ffb3c372`; `server.properties` is re-rendered | |
| C2 | host | `make up` | the server is recreated and loads the new pack hash | |
| C3 | host | `tools/capture.sh start` | capture running | |
| C4 | VM | start the **26.3-vulnerable** instance; check `freetype.dll` SHA-256 `fcac5b5a...` (see `client-vm-setup.md`) | vulnerable build confirmed | |
| C5 | VM | join `HOST_IP:25565`, accept the pack prompt | the client downloads and applies the pack, then joins the world | |
| C6 | host | `make trigger` | phase F: 144 actionbars accepted (about 95 s); quiet period 15 s; phase A begins | |
| C7 | VM | watch the game and the task bar | during phase A the game process exits and Calculator opens; the trigger log shows the client leaving | |
| C8 | host | `tools/capture.sh stop`, `make analyze` | stages 0 to 4 on the wire, `SHA-1 MATCH` with the PoC hash | |
| C9 | host | `make correlate`; `sudo less suricata/log/fast.log` | incident with stages `pack_push -> pack_fetch -> pack_transfer -> actionbar_font` | |
| C10 | host | `sudo ls suricata/log/filestore/*/` then `sudo python3 tools/inspect_pack.py <stored file>` | the stored file has the PoC SHA-1; verdict `SUSPECT`, 144 of 144 fonts flagged | |

Evidence to keep from phase C: a screen recording of C5 to C7, `captures/trigger.log`,
`docker compose logs minecraft > captures/server.log`, the client's `logs/latest.log`,
`captures/*.pcap`, `suricata/log/eve.json` and `fast.log`.

If Calculator does not open: the exploit depends on the heap layout and is
made for one exact FreeType build. Check C4 first, then confirm with the
benign twin that delivery and trigger work (phase B), and note the outcome as
it is. A run that does not execute code but crashes the client is still a
result.

## Phase D: mitigation and verification

Detailed in `mitigation.md`. Summary of the tests:

| Test | Client | Setting | Expected |
|------|--------|---------|----------|
| T1 | vulnerable | PoC pack, trigger | code execution: Calculator, client exits (phase C) |
| T2 | patched (stock 26.3) | PoC pack, trigger | no code execution, the client stays in the game; the capture shows the same network stages |
| T3 | vulnerable | Server Resource Packs: Disabled, required pack | no download (no HTTP request in the capture), the player is disconnected |
| T4 | vulnerable | prompt declined | as T3 |
| T5 | vulnerable | `ONLINE_MODE=true` | the capture shows an encrypted stream; the sensor stays silent for stages 2 and 4 |

## Isolation checklist

- [ ] The VM has a host-only adapter and no route to the Internet during the test.
- [ ] Container ports are published on `HOST_IP` only (default of `docker-compose.yml`).
- [ ] The PoC pack is removed from the pack host after the tests (`make benign` or `make down`).
- [ ] No capture, log or stored file leaves the lab except for the report.
