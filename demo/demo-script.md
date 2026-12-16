# Demo script

Storyboard for the demo video (about 9 minutes). Record the Docker host
terminal and the VM screen side by side. The demo follows
`docs/reproduction-runbook.md`; everything is recorded in the isolated lab.

| # | Time | Scene | What to show and say |
|---|------|-------|----------------------|
| 1 | 0:00 | Title | Topic, team members, repository. One sentence on scope: isolated lab, a server in Docker, a client in a VM, no public server |
| 2 | 0:30 | The chain | Diagram from `docs/lab-topology.md`: control, join, pack push, download, actionbar trigger, exploitation inside the client |
| 3 | 1:00 | Root cause | The two code snippets of `docs/vulnerability-analysis.md`: the limit of `Ins_SHZ` before and after the fix. Versions: Minecraft 26.3, stock `lwjgl-freetype:3.4.3`, FreeType 2.14.3; fixed in 2.15.0; no CVE |
| 4 | 1:45 | Lab | `docker compose ps`: server, pack host, sensor. The VM settings: host-only adapter |
| 5 | 2:15 | What the pack is | `make poc`: the download stops at the SHA-1 check; `make inspect`: verdict `SUSPECT`, 144 of 144 fonts with an `IDEF` on SHZ |
| 6 | 3:00 | Start | `tools/capture.sh start`, `make up`, the server log reaches `Done` |
| 7 | 3:30 | Benign twin (short) | With the twin pack: join, accept, `make trigger`, the characters appear in the action bar, nothing else happens. One sentence: every stage ran, no exploit |
| 8 | 4:15 | Reproduction | In the VM: hash of `freetype.dll` of the `26.3-vulnerable` instance is `fcac5b5a...`. Join, accept the pack. On the host: `make trigger`. Screen recording of the VM until Calculator opens and the game exits |
| 9 | 6:00 | Evidence on the host | `tools/capture.sh stop`, `make analyze`: stages 0–4 and `SHA-1 MATCH`. `make correlate`: `INCIDENT` with four stages. `fast.log` with the alerts, the stored pack in `suricata/log/filestore` |
| 10 | 7:00 | Mitigation | The patched stock installation: the DLL hash differs; the same pack and the same trigger, nothing happens; the capture shows the same stages. Then *Server Resource Packs: Disabled*: no download in the capture. `captures/sim-online-mode.pcap`: the blind spot of encryption |
| 11 | 8:30 | Conclusion | What a sensor can and cannot see; update first, server packs off second; link to the report |

## Checklist before recording

- [ ] `make test` passes.
- [ ] `demo/record-host.sh` dry run: it walks through the host scenes with their captions and line to say, and lists what is still missing; on the recording press Enter between scenes.
- [ ] The benign twin run works end to end (phase B of the runbook).
- [ ] Both client instances are installed and their `freetype.dll` hashes are known.
- [ ] The VM has no route to the Internet during the recording.
- [ ] Terminal font is readable on video; the trigger log is visible.

## Evidence to collect while recording

Screen recording; `captures/*.pcap`; `captures/trigger.log`;
`suricata/log/eve.json` and `fast.log`; the stored pack file; the client's
`logs/latest.log`; a process listing that shows Calculator next to the game.

## After the recording

Remove the PoC pack from the lab (`make benign` or `make down`) and put the
video link into the report and Moodle.
