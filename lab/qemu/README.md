# Windows client of the PoC in a QEMU guest

A Windows 10 Enterprise LTSC Evaluation guest that holds the client of the
minecraft2shell chain, installed without interaction and controlled from the
host. The native stage of the PoC depends on the Windows heap allocator, so it
needs the real Windows client: this guest provides one on any Linux host. The
host runs the same pieces as the Wine lab (Minecraft server, pack host, RCON
trigger); the stock 26.3 Windows client with the stock `lwjgl-freetype` natives
runs inside the guest. On a host with KVM the guest is expected to run at
native speed; that was not tested here, because the development host had no
KVM (the last two sections say what was verified and what was not).

## Requirements

* Linux host with QEMU (`qemu-system-x86_64`, `qemu-img`, the SDL display
  module), `xorriso`, Python 3.9 or newer, `7zz`, `ffmpeg`, `tcpdump`.
* About 60 GB of disk space and 8 GB of memory for the guest.
* The image `win10-ltsc-eval.iso`: Windows 10 Enterprise LTSC Evaluation,
  `19044.1288.211006-0501.21h2_release_svc_refresh_CLIENT_LTSC_EVAL_x64FRE_en-us.iso`
  (4,898,582,528 bytes), from Microsoft's Evaluation Center. Put it into
  `NCS_QEMU_ROOT` (see below).
* The game files from `lab/wine/prepare.py` (client 26.3, libraries, natives
  with the vulnerable `freetype.dll`, assets, Java runtime).
* Without KVM: software OpenGL for the guest, fetched by `prepare-share.py`
  (Mesa for Windows).

Everything stays on the host: the guest uses QEMU user-mode networking with no
inbound port forwards and reaches the host as `10.0.2.2`.

## Usage

```
export NCS_QEMU_ROOT=~/.cache/ncs_minacraft_rce/qemu      # image, disk, sockets, runs
export NCS_QEMU_DEPS=~/.cache/ncs_minacraft_rce/deps      # files of lab/wine/prepare.py
python3 lab/qemu/prepare-share.py --deps "$NCS_QEMU_DEPS" --out share
lab/qemu/vm.sh install              # boots the DVD with the answer-file disc; wipes the guest disk
python3 lab/qemu/vmctl.py serve --share share --inbox inbox &
python3 lab/qemu/vmctl.py ping      # "service-polls" counts the polls of the guest service
python3 lab/qemu/host.py setup      # game files and Mesa into the guest, then a check
```

The answer file creates the account `lab` (password `Lab-Pass-2026`,
administrator, automatic logon), copies the guest service to `C:\lab` and
registers it as a logon task with the highest privileges. `vmctl.py` is the
control server: a job queue for the guest, a read-only file share and an upload
inbox, all on `127.0.0.1:8767`. The service polls a main and a control channel,
so one stalled job does not block the other; jobs carry a time limit.

The evaluation build is only valid with the clock inside its own validity
period. If the desktop shows "Windows License is expired", run
`C:\lab\license.ps1` once in the guest (date, licence rearm, automatic logon),
restart the guest and freeze the state:

```
lab/qemu/vm.sh stop && lab/qemu/vm.sh run && lab/qemu/vm.sh snap    # snapshot "ready"
```

Then run the chain:

```
python3 lab/qemu/host.py run --pack resourcepack/www/resource-pack.zip
```

`host.py` starts the server on `127.0.0.1:26565`, serves the pack on 9766,
records the guest display and captures the traffic, launches the client in the
guest, clicks through the first-run dialog of the game, measures how long a
frame takes, and sends the actionbar sequence with delays derived from that
measurement (upstream: 0.65 s and 1.2 s). The guest watcher records every
`calc.exe` or `CalculatorApp.exe` with its parent process and the exit of the
game. Evidence lands in `runs/<id>/`: `vm-display.mp4`, `run.pcap`,
`server.log`, `play-status.txt`, `guest-after.png`, `result.json`.
`--gc serial`, `--no-pretouch` and `--jvm-extra=...` change the JVM options of
the client for experiments with the emulator; the default is the upstream set.

Keys can be sent to the guest with `keys.py` (for the lock screen), screenshots
taken with `vm.sh screen FILE`.

## Without KVM: pure emulation

Without KVM, `vm.sh` uses TCG. Set the number of processors with `CPUS`
(default 8) and the CPU model with `CPUMODEL` (default `Nehalem`); `TCGTHREAD`
selects multi-threaded (default) or single-threaded emulation. A private
display for recordings: `VM_DISPLAY=:96`.

## Measured on the development machine (no KVM)

QEMU 11.0.5, TCG, 10 vCPUs, 8 GB for the guest, Windows 10 Enterprise LTSC
Evaluation 19044.1288.

| Step | Result |
|------|--------|
| Unattended installation, boot from the DVD to the first logon | about 20 minutes, twice |
| Boot of the installed guest to the polling service | 81 s (multi-threaded TCG, 10 vCPUs); 8 minutes (single-threaded, 4 vCPUs) |
| Transfer of the game files into the guest (703 MB, stored zip) | 12 s |
| Unpacking 5640 files in the guest | 36 s and 343 s (Defender stayed active: tamper protection) |
| `java -version` of the guest runtime (Java 25.0.5.1) | 1.4 to 3.1 s |
| Client 26.3 under multi-threaded TCG | crashes 5 to 139 s after launch, before the game writes its log, in 4 of 4 configurations |
| Client 26.3 under single-threaded TCG (4 vCPUs) | no crash in 8 minutes, but the game log was still empty 5 minutes after the launch; abandoned |

The four crashes are all `EXCEPTION_ACCESS_VIOLATION` in JIT-compiled code
(tier 1) of the client, with the upstream JVM flags otherwise kept:

| Configuration | After | Thread | Signature |
|---------------|-------|--------|-----------|
| `-cpu max`, ZGC | 139 s | Worker-Main-2 | call to address 0 from `java.util.Comparator$$Lambda.compare` |
| `-cpu Nehalem`, ZGC | 107 s | Render thread | write to `0x000002a679ee4473` from compiled code |
| `-cpu Nehalem`, SerialGC | 109 s | Render thread | read of `0x0000000060166900` from `jdk.nio.zipfs.ZipConstants.CENFLG` |
| the same with `-XX:ActiveProcessorCount=4` and without `-XX:+AlwaysPreTouch` | 5 s | main | write to `0x000001ae4d0809dd` |

So the game itself did not run under pure emulation in this setup. In
consequence the native stage of the PoC was not exercised in the guest.

## Verified and not verified

Verified: the unattended installation; the logon task and the control channel;
the transfer of the game files; the placement of the Mesa libraries;
`java -version`; the host orchestration up to the launch of the client (server,
pack host, capture, recording, launch and watcher jobs); the licence procedure.

Not verified: the client reaching the world in the guest; the click on the
first-run dialog; the pack load; the frame measurement; the trigger and the
detection of `calc.exe`; the snapshot and resume path; `prepare-share.py` as a
script (its steps were carried out by hand); the whole lab with KVM. Whether
the PoC fires in this guest is therefore unknown.
