# Detection: what a network sensor sees of the attack chain

This note explains the rule set in `suricata/rules/ncs-minecraft.rules`, what it can and
cannot see, how the alerts are correlated into incidents, and how to validate both.

## 1. The chain on the wire

| Stage | Who talks to whom | Channel | Readable for a sensor? | Rule |
|-------|-------------------|---------|------------------------|------|
| 0. Control | trigger -> server console | RCON, TCP 25575, password in clear | Yes | 1000201, 1000202 |
| 1. Join | client -> server | Minecraft protocol, TCP 25565 | Only in offline mode | - (context) |
| 2. Resource pack push | server -> client | Minecraft protocol, configuration state | Only in offline mode | 1000203 |
| 3. Fetch and transfer | client -> pack host | HTTP | Yes; with HTTPS only the server name and sizes | 1000204, 1000205, 1000206 |
| 4. Trigger | server -> client | Minecraft protocol, play state | Only in offline mode | 1000207 |
| 5. Exploitation | inside the client process | - | Not on the wire | host telemetry |

Two properties of the Minecraft stream decide whether stages 2 and 4 are readable:

* **Encryption.** A server in online mode asks for encryption after the first login packet and
  everything after that is AES-CFB8 ciphertext. The lab runs in offline mode so that the stream
  stays readable, but a public server is in online mode. `captures/sim-online-mode.pcap`
  (`make sim`) shows the effect: `tools/analyze_pcap.py` reports all bytes after the login
  start as unreadable.
* **Compression.** With the default `network-compression-threshold` of 256 a packet smaller than
  256 bytes travels uncompressed. The resource pack push and the actionbar packets are far below
  that threshold.

## 2. The rules

Every rule carries `metadata:chain_stage <stage>, client_role <src|dest>;`. The correlation
script reads these two values to group alerts by Minecraft client.

| SID | Stage | Match | Why it matters, and what it misses |
|-----|-------|-------|------------------------------------|
| 1000201 | 0 | RCON login packet (type 3) to port 25575 | The console password crosses the network in clear. Visible only when the capture point lies between the trigger and the server |
| 1000202 | 0 | RCON command `title ... actionbar {... "font": ...}` that names a font outside the `minecraft` namespace | The server operator making the client render a pack font. Same visibility limit as above |
| 1000203 | 2 | Add Resource Pack packet by its structure: packet id, 16-byte UUID, URL, optional 40-digit SHA-1, two flag bytes | Works for every packet below the compression threshold in a clear-text stream; blind in online mode. Packet ids: 0x09 (configuration) and 0x52 (play) for 26.1-26.3, 0x07 in older releases |
| 1000204 | 3 | HTTP `GET` of a URI ending in `.zip` with a User-Agent starting with `Java/` | The fetch by the game. The User-Agent is a hypothesis that has to be confirmed from the first real capture |
| 1000205 | 3 | HTTP response body that starts with the ZIP magic and contains `pack.mcmeta` | Any Minecraft resource pack delivered over plain HTTP; the file is stored |
| 1000206 | 3 | As 1000205, plus `/font/` and `.ttf` in the body | A pack that ships TrueType fonts: the vehicle of the exploit. The file is stored |
| 1000207 | 4 | Burst of at least 10 packets in 60 s to one client whose NBT text names a font outside the `minecraft` namespace | The trigger of the exploit: 144 actionbars per phase. Blind in online mode |

Known weaknesses:

* Rules 1000205 and 1000206 also fire for legitimate packs with fonts. Many public servers ship
  their own pack, some with TrueType fonts. They are indicators, not proof.
* Rule 1000207 fires for any server that sends a lot of text in a pack font. Servers use pack
  fonts for icons, so a busy scoreboard or chat can look similar. The burst and the correlation
  with a pack download are what make it useful.
* An attacker who serves the pack over HTTPS defeats rules 1000204 to 1000206. Only the TLS
  server name and the byte count remain (`tools/analyze_pcap.py` prints the server name).
* An online-mode server defeats rules 1000203 and 1000207 as well.

## 3. Correlation

One packet rarely proves an attack. `tools/correlate_alerts.py` reads `eve.json`, assigns every
alert to the Minecraft client it concerns (`client_role` says whether that is the source or the
destination) and looks for distinct stages within a time window (300 s by default). Three or
more stages make an incident:

```
python3 tools/correlate_alerts.py suricata/log/eve.json
INCIDENT client 192.168.56.20: stages pack_push -> pack_fetch -> pack_transfer -> actionbar_font
```

The RCON stage is reported separately for the operator host: it is management traffic between
the attacker and their own server, not something the victim receives.

## 4. Beyond the network sensor

* **Stored files.** Rules 1000205 and 1000206 store the pack in
  `suricata/log/filestore/<xx>/<sha256>`. `tools/inspect_pack.py` inspects such a file offline.
* **Static triage of a pack.** The TrueType font program of every PoC font starts with an `IDEF`
  that redefines SHZ (opcode 0x36), an instruction the specification already defines.
  `tools/inspect_pack.py` flags this pattern. Measured on the development machine: 144 of 144
  fonts of the PoC pack are flagged, 0 of 32 fonts with a font program among the 44 installed
  system fonts. The check is a heuristic for triage: a clean result means none of the scanned
  indicators fired, not that the pack is safe.
* **Host telemetry for stage 5.** The exploit ends with the game process starting a child
  process and exiting. On Windows this shows up as a process creation event: a child of
  `javaw.exe` such as `calc.exe` (Sysmon event 1 or Security event 4688 with process tracking
  enabled), followed by the termination of the game. A game should never start calculator or a
  shell; an EDR rule on "child process of the Minecraft Java process" covers this stage.

## 5. Validation status

| Check | Status |
|-------|--------|
| Structure of the rules (syntax fields, unique SIDs 1000000-1999999, metadata) | automated, `make test` |
| Meaning of the patterns against the simulated wire format (`tests/test_rules.py`) | automated, `make test`: the push rule matches exactly the one resource pack packet, the font rule counts every actionbar, nothing matches the encrypted stream |
| Suricata accepts the rules and the configuration (`suricata -T`) | run `make ids-test` on the Docker host |
| Alerts on a replay of `captures/sim-delivery.pcap` | run `make ids-test`: expected are all seven SIDs and one incident for `192.168.56.20` |
| Alerts on a real capture of the lab | to be recorded during the reproduction, see `docs/reproduction-runbook.md` |
| User-Agent of the real pack download (rule 1000204) | confirm from the first real capture and adjust the rule |

The rules were written for Suricata 7.0.14 (the version of the Alpine 3.22 package used by the
sensor image). The keywords are unchanged in 8.0.

Packet identifiers follow the tables for protocol 777 (Minecraft 26.3) of
[minecraft.wiki](https://minecraft.wiki/w/Java_Edition_protocol/Packets) (CC BY-SA 3.0).
