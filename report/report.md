# Application Security: Minecraft client RCE through a server resource pack

**Course:** Network and Cyber Security (F26), group project
**Topic:** *minecraft2shell* — out-of-bounds write in FreeType `Ins_SHZ`: exploitation and mitigation
**Repository:** <https://github.com/Troshkins/ncs_minacraft_rce>

| Member | GitHub | Responsibilities |
|--------|--------|------------------|
| Pavel Troshkin | troshkins | lab topology, client VM and the vulnerable build, reproduction runbook, mitigation and its verification |
| Alexander Bilalov | wannebetheshy | Docker lab (Minecraft server, pack host), vulnerability analysis, report |
| Egor Neyalov | meliman | resource pack tooling (PoC staging, benign twin, static inspection), RCON trigger, demo |
| Maksim Kalinin | enter_session | traffic capture and analysis, Suricata sensor, detection rules, alert correlation |

The sections follow both outlines of the assignment:

| Assignment (project) | Assignment (Application Security) | Section |
|----------------------|-----------------------------------|---------|
| I. Goal and tasks | | 1 |
| II. Execution plan, methodology | III. Environment preparation | 2, 5 |
| III. Development of solution and tests | | 6, 8 |
| | I. Attack surface and scenarios | 3 |
| | II. Vulnerabilities description, CWE and CVSS | 4 |
| | IV. Exploit steps and defense mechanisms observation | 7, 9 |
| IV. Difficulties faced, new skills | V. Difficulties faced | 10, 11 |
| V. Conclusion, contemplations, judgment | VI. Conclusion, contemplations and judgment | 12 |

## Status of the practical part

| Part | State |
|------|-------|
| Vulnerability analysis from primary sources | done, section 4 and `docs/vulnerability-analysis.md` |
| Lab, pack tooling, trigger, capture, analyzer, rules, correlation | implemented, 93 automated tests pass |
| Static triage of the PoC pack | done: 144 of 144 fonts flagged |
| Suricata configuration test and replay of the simulated capture | prepared (`make ids-test`), to be run on the Docker host |
| Reproduction in the VM, real captures, mitigation tests, demo video | to be run by the team; the result tables have empty "Observed" columns |

## 1. Goal and tasks

**Goal.** Understand, reproduce in an isolated lab, detect and mitigate the
remote code execution that a malicious Minecraft server achieves against a
client through a crafted resource pack.

The approval asked for three things that the project answers explicitly: the
exact vulnerable versions of the client and of FreeType, the CVE or advisory
reference, and a focus on understanding and detecting the attack chain instead
of building a weaponised exploit. All exploitation stays in the isolated lab;
no public server is involved.

Tasks: analyse the vulnerability (root cause, versions, CWE, CVSS); deploy a
Minecraft server in Docker and a vulnerable client in a Windows VM; reproduce
the delivery of the PoC pack; capture and analyse the traffic; evaluate what an
IDS can detect and where it is blind; develop detection signatures; apply a
mitigation and verify it.

## 2. Execution plan and methodology

1. **Research.** Read the upstream PoC, the fix commit, the disclosure post and
   the launcher metadata. Every statement about versions in this report goes
   back to one of these sources.
2. **Safety first.** Build a *benign twin* of the PoC pack: same layout, an
   ordinary font. Every stage of the chain is developed and tested with it
   before the working exploit is used.
3. **Separation of stages.** Treat the attack as a chain of stages, decide for
   each stage whether it crosses the network, and build a tool per stage.
4. **Testable tooling.** All tools depend only on Python's standard library and
   come with unit tests. A simulator writes the wire format of the chain
   without any Minecraft software, so the analyzer and the rules can be tested
   before the lab exists.
5. **Reproduce, detect, mitigate, verify.** Run the chain in the VM with the
   sensor recording, then repeat it against the patched client and with the
   mitigations of a player, and compare.

The lab consists of a Docker host (Linux) and a Windows VM connected by a
host-only network: `docs/lab-topology.md`.

```
trigger (RCON) ──> Minecraft server 26.3 (container) ──pack push, actionbars──> client 26.3 (Windows VM)
                              │                                                        │
                              └── URL ──> nginx (container) <──── HTTP GET /resource-pack.zip ────┘
                                     Suricata (container, host network) captures the interface
```

## 3. Attack surface and scenarios

**Attack surface.** A Minecraft Java client renders TrueType fonts that a
resource pack provides with FreeType through LWJGL. A server can hand a pack to
every player who joins. Loading a glyph runs the hinting instructions stored in
the font, and the server decides which text the client renders, so it decides
which fonts are loaded and in which order.

**Scenario.**

1. The player joins the malicious server (any server address is enough).
2. The server announces a resource pack and requires it. The client asks the
   player, who accepts, or does not ask because the server is trusted.
3. The client downloads the pack over HTTP and applies it.
4. The server sends actionbar text that names the fonts of the pack one after
   another: "F" on faces 000–143, a pause, "A" on faces 000–143.
5. Rendering the text loads the glyphs; hinting reaches the out-of-bounds
   write; the font's bytecode takes control and starts a native program
   (Calculator in the PoC).

**Variations.** Online-mode servers (public servers) encrypt the stream after
the first login packet. A pack can be served over HTTPS. A player can decline
the pack, disable server packs, or play a patched client. Each variation is a
test in the verification matrix.

## 4. Vulnerability description

Full analysis: `docs/vulnerability-analysis.md`.

**Component and versions.**

| Layer | Vulnerable | Fixed |
|-------|------------|-------|
| FreeType | 2.14.3 and earlier releases with the old limit | 2.15.0 |
| `lwjgl-freetype` | stock `3.4.3`, bundling FreeType 2.14.3 | `3.4.3-mojang-2.15.0` |
| Minecraft Java Edition | 26.3 with the stock library | 26.3 with the rebuilt library from the launcher metadata |

**Reference.** No CVE is assigned (checked on 2026-12-16). The references are
Project Zero issue 505355061, FreeType work item 1420, the fix commit
`1803559c` of 2026-04-23 and the oss-security post of 2026-06-05.

**Root cause.** `Ins_SHZ` in `src/truetype/ttinterp.c` takes the number of
points to shift from the last entry of the zone's contour table, a value the
font supplies, instead of from the number of points the zone holds. A crafted
composite glyph reports more points than were allocated, and the loop writes
past the end of the heap buffer through `Move_Zp2_Point`. The fix computes the
limit as `zp2.n_points - 4`.

**From the write to code execution.** The sweep corrupts FreeType's execution
context, which makes the interpreter run a program the font installed with
`IDEF` for opcode 0x36 (SHZ). That program builds a ROP chain with regular font
instructions, pivots the stack and calls `WinExec("calc.exe")`.

**CWE.**

| CWE | Role |
|-----|------|
| CWE-787 Out-of-bounds Write | Effect: writing past the end of the point array |
| CWE-805 Buffer Access with Incorrect Length Value | Cause: a loop limit that is not the length of the buffer |
| CWE-122 Heap-based Buffer Overflow | Location: heap memory of other objects |

**CVSS 3.1.** No official score exists; `tools/cvss31.py` computes ours.

| Vector | Score | Situation |
|--------|-------|-----------|
| `AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:H` | **7.5 High** | Default: the player has to accept the pack |
| `AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H` | **8.1 High** | No prompt: trusted server or packs allowed |
| `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` | 9.8 Critical | If the exploit were reliable; it is not |

`AC:H` reflects that the exploit depends on the heap layout, tries 144 font
variants and is made for one exact FreeType build.

## 5. Environment preparation

| Component | Where | Details |
|-----------|-------|---------|
| Minecraft server 26.3 | container | vanilla jar from Mojang, checked against the SHA-1 of the version manifest; runs as an unprivileged user; RCON enabled; `require-resource-pack=true` |
| Resource pack host | container | nginx serving only `/resource-pack.zip` over HTTP |
| Suricata 7.0.14 | container, host network | local rule set, files stored, `eve.json` and `fast.log` |
| Trigger | Docker host | `tools/trigger.py`, the actionbar sequence over RCON |
| Client 26.3 | Windows VM, host-only network | vulnerable instance with the stock `lwjgl-freetype:3.4.3`, and the patched stock installation as reference |

Steps: `make env` and edit `.env`; `make benign` or `make poc` to stage a pack;
`make up` to start the lab. The client is prepared as described in
`docs/client-vm-setup.md`: because Mojang fixed the bug through the launcher
metadata, the vulnerable library is pinned on purpose with
`tools/pin_vulnerable_natives.py`, and the `freetype.dll` is verified by its
SHA-256 before the test.

## 6. The solution as a proof of concept

| Tool | Purpose |
|------|---------|
| `tools/fetch_poc.py` | Downloads the upstream pack at a pinned commit, verifies the published SHA-1 and stages it for the pack host |
| `tools/build_benign_pack.py` | Builds the benign twin of the pack with the same layout |
| `tools/inspect_pack.py` | Static triage of a pack: file list, font definitions, TrueType font programs, anomalous `IDEF` definitions |
| `tools/configure_lab.py` | Renders `server.properties`: pack URL, SHA-1, pack UUID, RCON password |
| `tools/trigger.py` | Sends the actionbar sequence of the PoC over RCON and logs what the server accepted |
| `tools/capture.sh` | Starts and stops tcpdump on the lab interface |
| `tools/simulate_delivery.py` | Writes a synthetic capture of the chain without Minecraft software |
| `tools/analyze_pcap.py` | Reassembles a capture and reports the stages that are visible on the wire |
| `suricata/rules/ncs-minecraft.rules` | Seven rules for the visible stages, with stage metadata |
| `tools/correlate_alerts.py` | Groups alerts by client and raises an incident when stages add up |
| `tools/cvss31.py` | Base score of a CVSS v3.1 vector |

**Tests.** `make test` runs 93 unit tests. They cover the checksum handling of
the pack staging, the layout of the benign twin, the bytecode scanner of the
inspector, the RCON client against a simulated server, the reassembly of TCP
streams (retransmissions, gaps, cut packets), both capture file formats, the
structure of the detection rules and the meaning of their patterns on the
simulated wire format, the alert correlation and the CVSS calculation.

**Results obtained so far.**

* Static triage of the PoC pack (`docs/examples/inspect-poc-pack.txt`): 289
  entries, 144 font definitions and 144 TrueType fonts; every font program
  starts with an `IDEF` on SHZ (opcode 0x36); verdict `SUSPECT`, 144 of 144.
  Among the 44 fonts installed on the development machine (32 with a font
  program) none is flagged.
* Analysis of the synthetic capture of the offline-mode chain
  (`docs/examples/analyze-sim-delivery.txt`): RCON control channel with 288
  actionbar commands; resource pack push; 288 `Set Action Bar Text` packets
  with 144 fonts; HTTP download of 53,895 bytes whose SHA-1 equals the announced
  hash (`SHA-1 MATCH`).
* The same chain in online mode (`docs/examples/analyze-sim-online-mode.txt`):
  after the encryption request 8,334 bytes in both directions are unreadable
  and neither the push nor the actionbars are visible.

These captures are synthetic. They show that the tooling decodes the wire
format; they are not evidence of a real run.

## 7. Exploit steps and observation of defense mechanisms

The full procedure with commands is `docs/reproduction-runbook.md`. Summary:

| Step | Action | Expected | Observed |
|------|--------|----------|----------|
| 1 | Stage the PoC pack: `make poc` | SHA-1 `f2e28593...` verified, configuration rendered | |
| 2 | Start capture and lab: `tools/capture.sh start`, `make up` | server, pack host and sensor run | |
| 3 | Verify the client: SHA-256 of `freetype.dll` | `fcac5b5a...`, the vulnerable build | |
| 4 | Join the server from the VM, accept the pack prompt | the pack is downloaded and applied | |
| 5 | `make trigger` | phase F: 144 actionbars accepted; pause; phase A | |
| 6 | Watch the VM | in phase A the game exits and Calculator opens | |
| 7 | `tools/capture.sh stop`, `make analyze` | stages 0–4 on the wire, `SHA-1 MATCH` | |
| 8 | `make correlate`, `fast.log`, file store | incident with four stages; the stored pack is flagged by the inspector | |

## 8. Network traffic: analysis and IDS detection

Details: `docs/detection.md`.

**What crosses the network.**

| Stage | Channel | Visible to a sensor? |
|-------|---------|----------------------|
| Control: trigger to server console | RCON, clear text | Yes, if the capture point lies on that path |
| Resource pack push | Minecraft protocol | Only when the stream is not encrypted and the packet is below the compression threshold (256 bytes by default) |
| Fetch and transfer of the pack | HTTP | Yes; with HTTPS only the server name and the size |
| Actionbar trigger | Minecraft protocol | Same conditions as the push |
| Exploitation | inside the client | No |

**Detection.** Seven Suricata rules cover the stages: the RCON login and the
actionbar command (1000201, 1000202), the resource pack push by its packet
structure (1000203), the HTTP fetch (1000204) and the transfer of a resource
pack, plain and with TrueType fonts (1000205, 1000206), and a burst of text
packets that name pack fonts (1000207). The two transfer rules store the pack
for offline inspection. `tools/correlate_alerts.py` raises an incident when at
least three stages are seen for one client within 300 seconds.

**Limitations.**

* An online-mode server encrypts everything after the first login packet: the
  push and the trigger are invisible. A sensor then depends on the download of
  the pack.
* With HTTPS the pack content is invisible.
* Whether the exploit succeeded never shows on the network. The traces of a
  successful and of a failed exploit are identical, as the verification matrix
  shows. Host telemetry is required: a process started by the game process.
* Legitimate packs with fonts and servers that use pack fonts for icons
  resemble the indicators. Single packets are weak evidence; the correlation of
  stages is what makes the rules useful.

**Validation state.**

| Check | Result |
|-------|--------|
| Rules well formed; patterns match the simulated wire format as intended | automated tests pass |
| Suricata accepts the rules and the configuration (`make ids-test`) | |
| Alerts on the replay of the simulated capture | |
| Alerts and incident on a real capture of the lab | |
| User-Agent of the real pack download (rule 1000204 assumes `Java/`) | |

## 9. Mitigation and verification

Details: `docs/mitigation.md`.

| # | Measure | Against |
|---|---------|---------|
| M1 | Update: let the launcher update the libraries of 26.3, or play a current release | the vulnerable parser |
| M2 | *Server Resource Packs: Disabled* | the delivery |
| M3 | Do not accept packs of unknown servers | the delivery |
| M4 | Do not pre-trust unknown servers | the skipped prompt |
| M5 | Unofficial client patch that loads fonts without hinting (third party, not verified) | the hinting program |
| M6 | Standard user account, restriction of child processes of the game | the impact |

| Test | Client | Setting | Expected | Observed |
|------|--------|---------|----------|----------|
| T1 | vulnerable | PoC pack, trigger | code execution, Calculator, client exits | |
| T2 | patched | PoC pack, trigger | no code execution; the same network stages as T1 | |
| T3 | vulnerable | Server Resource Packs: Disabled | no download, the player is disconnected | |
| T4 | vulnerable | prompt declined | as T3 | |
| T5 | vulnerable | benign twin pack | actionbar characters appear, the client stays in the game | |

## 10. Difficulties faced

Difficulties met while preparing the project:

* **No CVE, no advisory with an ID.** The versions and the root cause had to be
  established from primary sources: the fix commit, the Project Zero issue, the
  disclosure post and the launcher metadata. Third-party articles disagreed on
  details or were not reachable.
* **The upstream PoC no longer prepares its environment.** Mojang fixed the bug
  through the launcher metadata after the PoC was published. Its bootstrap
  script now downloads the patched library and stops at its own hash check.
  The vulnerable library has to be pinned deliberately
  (`tools/pin_vulnerable_natives.py`), and it is not documented how the
  official launcher treats such an instance; the hash check of `freetype.dll`
  is therefore part of every run.
* **The network shows only part of the chain.** Encryption in online mode and
  HTTPS hide the decisive stages, and the exploitation itself never crosses the
  wire. The lab runs in offline mode to make the stages observable, which had
  to be stated clearly to avoid overrating what the sensor sees.
* **Testing without the lab.** The development environment had no Minecraft
  client and no Suricata. The wire format is generated by a simulator and the
  patterns are tested against it; the replay through the real engine and the
  run in the VM are still open.

Difficulties of the lab run, to be completed by the team after the
reproduction:

> *To add:* outcome of the reproduction on the vulnerable client (success,
> crash, no effect), behaviour of the launcher with the pinned instance,
> rendering of the client in the VM, and everything that needed a workaround.

## 11. New skills acquired

Each member describes the skills of their area in their own words before
submission. Starting points:

* **Pavel:** pinning a library version through the version JSON of a launcher;
  verifying binaries by hash; Windows process creation auditing.
* **Alexander:** reading a fix commit of a C library and mapping it to CWE and
  CVSS; packaging a service safely in a container (unprivileged user, verified
  download, ports bound to one address).
* **Egor:** the structure of resource packs and TrueType fonts; static triage
  with a bytecode scanner; Source RCON protocol; safe testing with a benign twin.
* **Maksim:** TCP stream reassembly and capture file formats; the Minecraft
  protocol; writing Suricata rules with file inspection; correlating alerts to
  incidents.

## 12. Conclusion, contemplations and judgment

**Conclusion.** Joining a server and accepting its resource pack is enough to
expose a Minecraft client to attacker-controlled font bytecode, and one
out-of-bounds write in FreeType's interpreter turns that into native code
execution. The bug is a small mistake, a loop limit taken from the wrong place,
and it had a precedent in the same function sixteen years earlier. The fix
exists, Mojang delivers it through the launcher, and players are protected as
soon as their installation has the rebuilt library.

**Contemplations.**

* *The gap between the library and the game.* The fix was committed to FreeType
  in April 2026. Minecraft 26.3 was released in September 2026 with FreeType
  2.14.3, and the first FreeType release containing the fix followed in
  October. Software that bundles a library inherits its vulnerabilities on its
  own schedule, and a font parser is a realistic target for any application
  that loads fonts from untrusted input.
* *Silent fixes.* No statement of Mojang about this fix was found in a primary
  source; the launcher metadata is the evidence. Versions 1.20.5 to 1.21.11
  still list the stock library there. Players of those versions have to rely on
  the delivery measures, and defenders cannot read the change from an advisory.
* *The limits of network detection.* The stages that prove an attack, the push
  and the trigger, are readable only in an unencrypted stream, and the success
  of the exploit is invisible on the wire by design. A sensor helps with the
  delivery stage, stores the pack for inspection and shows the sequence of
  stages; it cannot replace host telemetry.
* *Working with a public exploit.* The approval asked for understanding and
  detection rather than a weaponised exploit. The project therefore references
  the upstream pack by commit and hash instead of copying it, and builds every
  stage with a benign twin first.

**Judgment.** We rate the vulnerability 7.5 (High), 8.1 without the consent
prompt. The fragility of the public exploit lowers the likelihood, not the
impact: the affected population is every player of an unpatched client, and the
exploit is tied to one build only until someone adapts it. Updating the client
is sufficient and should be the first measure; the client setting for server
packs is the second line for those who cannot update.

## Appendix A: commands

| Purpose | Command |
|---------|---------|
| Unit tests | `make test` |
| Synthetic captures | `make sim`, then `python3 tools/analyze_pcap.py captures/sim-delivery.pcap` |
| Rules through Suricata | `make ids-test` |
| Lab configuration | `make env`, edit `.env`, `make benign` or `make poc` |
| Start, state, stop | `make up`, `make ps`, `make down` |
| Capture | `tools/capture.sh start`, `tools/capture.sh stop` |
| Trigger | `make trigger` |
| Analysis | `make analyze`, `make correlate` |
| Pack inspection | `make inspect` |

## Appendix B: references

* Upstream PoC and write-up: <https://github.com/bikini/minecraft2shell>
* FreeType fix: <https://github.com/freetype/freetype/commit/1803559c4ee407d0bcbf2a67dbe96690cee869d2>
* Disclosure: <https://www.openwall.com/lists/oss-security/2026/06/06/1>
* Project Zero issue: <https://project-zero.issues.chromium.org/issues/505355061>
* Mojang version metadata: <https://piston-meta.mojang.com/mc/game/version_manifest_v2.json>
* CWE-787, CWE-805, CWE-122: <https://cwe.mitre.org/>
* CVSS 3.1: <https://www.first.org/cvss/v3.1/specs-document>
* Minecraft protocol and server settings: <https://minecraft.wiki/w/Java_Edition_protocol/Packets>, <https://minecraft.wiki/w/Server_properties> (CC BY-SA 3.0)
* Suricata documentation: <https://docs.suricata.io/>
