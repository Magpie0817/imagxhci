# imagxhci

A Windows kernel driver that drives an **xHCI controller directly**, built for
checkm8-style USB attacks on Apple bootroms.

It exists because a normal USB stack (libusb / WinUSB) cannot express what the
exploit needs. What this driver *can* do:

| Primitive | libusb | imagxhci |
|---|---|---|
| Choose the abort point precisely and read back how many bytes actually went out | ✗ coarse cancel | ✓ Stop Endpoint at a chosen moment, `sent` returned |
| Survive a stalled `EP0` without the OS re-enumerating the device | — | ✓ endpoint reset / TR Dequeue recovery is ours to control |

Repository layout: `src/` kernel driver, `tool/` user-mode test harness
(`xtest.c`), capture/replay helpers and `imagxhci_setup.c` (standalone
install/uninstall/status exe), `inf/` driver INF, `scripts/` install /
restore scripts.

---

## xHCI capabilities and limits (verified on hardware)

These are **hardware/spec properties**, not driver gaps. Each entry was tested
and the result is recorded here so nobody re-runs the experiment.

| Wanted | Result |
|---|---|
| Send **more data than `wLength`** (the A5 overflow primitive) | ✅ **Supported.** xHCI 1.1 §4.11.2.2 lists "total size of the Data Stage TD is not equal to wLength" among the conditions the xHC **shall NOT check**; transfer lengths depend strictly on the TRB Length fields. A single Data Stage TRB may carry the whole payload. *(An earlier revision of this file claimed the controller truncates at `wLength` — that measurement was wrong: it computed `sent = wLength − resid` on a malformed TD that used several Data Stage TRBs and a Chain bit on the Setup TRB. See "A5 status" below.)* |
| Send a **SETUP packet shorter than 8 bytes** (the usbliter8 primitive) | ❌ Impossible. The setup packet is embedded in the Setup TRB as a fixed 8-byte field. |
| Send data **without a status stage** | ❌ One TD per endpoint is atomic: leaving a TD unfinished blocks every following TRB on that endpoint. |
| Control inter-packet timing | ❌ The host controller pipelines packets; no software pacing. |

Anything that has to depart from the USB protocol in ways the xHC does not
support needs a programmable USB host (RP2350 / Arduino / Facedancer), not a PC.

---

## Chip support

| SoC | Devices | Exploit | Status |
|---|---|---|---|
| **A4** | iPhone 4, iPod touch 4 | limera1n | ✅ works — `xtest a4pwn` drives limera1n through this driver (deterministic Stop Endpoint abort, 2/2 on iPod touch 4); the app still has its `irecovery`-era path |
| **A6 / A6X** | iPhone 5 / 5c, iPad 4 | checkm8 | ✅ **works** — `PWND:[checkm8]` confirmed on iPhone5,4 |
| **A7** | iPhone 5s, iPad Air, iPad mini 2 | checkm8 | 🚧 flow runs end-to-end (heap grooming, overwrite, payload accepted); blocked at an `EP0` halt that macOS clears automatically and Windows does not. Replaying a reference capture next (see below) |
| **A5 / A5X** | iPhone 4S, iPad 2, iPad 3, iPod touch 5 | checkm8 | 🚧 **reopened 2026-12-17** — the "xHCI truncates at `wLength`" conclusion was withdrawn; driver TD / accounting fixes are in, full flow still under test |
| **A8 – A11** | iPhone 6 … iPhone X | checkm8 | ✅ **verified (2026-12-26)** — `xtest apwn` reaches `PWND:[checkm8]` on A8X (7001, iPad Air 2), A9 (8000), A10 (8010) and A11 (8015, iPhone 8 Plus); A8 (7000), A10X (8011) and T2 have not been run on hardware yet (see below) |
| **A12 / A13 (S4/S5)** | iPhone XS/XR, iPhone 11 | usbliter8 | ❌ **out of scope** — requires sub-8-byte SETUP packets; needs RP2350 |

### A5 status (reopened 2026-12-17)

`checkm8-a5` relies on sending 128 bytes of data under a `wLength` of 64 (and
704 bytes under 640 for the payload). The earlier "xHCI truncates at `wLength`,
A5 closed" conclusion was withdrawn:

- xHCI 1.1 §4.11.2.2 says the xHC **shall NOT check** whether the total size of
  the Data Stage TD equals `wLength`. Transfer length follows the TRB Length
  fields strictly, and the note in the spec explicitly allows violating the
  rule for non-compliant devices.
- The old driver built illegal control TDs (Chain bit on the Setup TRB, several
  Data Stage TRBs chained together) and computed `sent = wLength − resid`, which
  reports 64 both when 128 bytes were sent and when only 64 were.

What changed in the driver (1.0.0.76):

- Setup Stage TRB has no Chain bit (bit 4 is RsvdZ); a control TD is
  `Setup → single Data Stage TRB (length may exceed wLength) → Status`, all
  pushed through `Ep0Push` (fixes EP0 ring wrap / Link TRB handling).
- `sent = dlen − resid`; the raw residual is returned to `xtest`.
- `xtest tdtest <port>` probes both directions. In clean DFU state, an IN
  request with `wLength=64` and a 128-byte Data Stage TRB makes the controller
  wait for the remaining 64 bytes (proof it honours TRB Length, not `wLength`);
  an OUT 128/64 submits the first 64 bytes and the device NAKs the second,
  because the heap-priming state is not there yet.
- The `a5x` flow now issues a USB reset between `heap_feng_shui` →
  `set_global_state` → `heap_occupation`, matching the reference main loop.

Current status of the full A5 flow (iPod5,1 / 8942, updated 2026-12-24):
stage 1 completes (620-leak heap feng-shui, `stall cc=6`, `no_leak` NAK);
stage 2 reaches `state=5` after the compliant 0x40 DNLOAD, ZLP -> `state=6`,
two GET_STATUS calls report `6 -> 7` and advance to `state=8`, then the
`0x680` DNLOAD is sent partially (25 packets = `0x640`, no status stage) and
the port is reset. Stage 3 issues the no-leak request, the 64-byte overwrite
(`ovr`, no 0xCC pre-packet because xHC sends DATA1 first) and the 640-byte
payload (`payp`); both are accepted (`sent=64/640`, `cc=1`, `resid=0`). In the
ROM the overwritten object is a 0x40-byte heap block holding a
`usb_device_io_request` (TLSF header + callback at object+0x14); the write
lands at `old io_buffer + K*0x40` where K is the number of partial packets
(and the payload is copied to `0x34000000 + (K+1)*0x40`). Scanning K=0..31
(plus a `GET_DESCRIPTOR(device)` pre-request variant) still yields no PWND
marker.

Follow-up experiments (2026-12-24):

- **MPS / pending request placement is ruled out.** With the `hs` step made
  observable (a real async IN), the device does serve the queued
  `GET_DESCRIPTOR(0x81)` request: `sent=64 data=A6 03 43 00` (the 166-byte
  serial string descriptor). So EP0 IN requests do enter the endpoint queue
  and `queue+4` (MPS) is non-zero.
- **24-byte short overwrite (`A5X_TRY_SHORT=24`).** Instead of writing a
  0x40 block header this writes the request object body (callback at +0x14).
  The short packet cleanly ends the data stage (the following 640-byte
  payload is still accepted), but every K tried (25/24/26/23/22/27/21/29)
  ends with the device wedged instead of alive. A control run with the
  callback set to 0 (`A5X_TRY_CB0=1`) wedges the device the same way, so the
  write does not hit a pending request's +0x14 callback -- the "0x20
  block-header phase mismatch" hypothesis is doubtful.
- **Timing aligned with the reference sketch:** `A5X_RAW_NOLEAK=1` (the
  stage-1 `no_leak` becomes a single raw SETUP+IN64 with no retry loop),
  `A5X_BIG_WAIT_MS=3` (reset right after the partial big transfer instead of
  60 ms) and `A5X_PRE_GETDESC=1` (one `GET_DESCRIPTOR(device, 18)` before
  stage 1). With these, the 64-byte overwrite scan was restarted from K=25
  (K=25/24 clean rounds, still no PWND).
- Next: wait for the replacement USB Host Shield as a hardware reference;
  A11 work has started in parallel (below).
### A8 / A9 / A10 / A10X / A11: gaster checkm8 flow

`xtest apwn <port>` (also `a8` / `a9` / `a10` / `a11`) ports the open-source
0x7ff/gaster checkm8 flow (`checkm8_check_usb_device` +
`stage_{reset,setup,spray,patch}`, Apache-2.0). The chip is chosen from the
`CPID` in the serial string:

| CPID | chip | payload | notes |
|---|---|---|---|
| 7000 / 7001 | A8 / A8X | `payload_notA9` | 216 B (120 code + 96 struct) |
| 8000 / 8003 | A9 | `payload_A9` | 280 B (176 code + 104 struct) |
| 8010 / 8011 | A10 / A10X | `payload_notA9` | ttbr0 ROP callback table |
| 8015 | A11 (T8015) | `payload_notA9` | ttbr0 ROP callback table |
| 8012 / 8001 | T2 / 8001 | `payload_notA9` | ttbr0 ROP callback table |

- `RESET`: `DNLOAD 16` -> `ZLP` -> `GET_STATUS` must report state 6 -> 7 -> 8
  -> `DNLOAD 64` (then wait for the bus reset).
- `SETUP`: 0x800-byte truncated transfer, pad to `config_overwrite_pad`
  (0x500 for A8/A9, 0x5C0 for A10/A11), then the 0x30-byte overwrite
  (`endpoint/pad`, `io_buffer`, `status/io_len/ret_cnt/pad`, `callback`,
  `next`). STALL is expected.
- `SPRAY`: `SET_FEATURE(HALT)` must STALL, then `leak` (`GET_DESCRIPTOR(0x40)`)
  and `no_leak` (`GET_DESCRIPTOR(0xC1)`) async requests cancelled after 1 ms
  (0 bytes), three in a row, then `DFU_CLRSTATUS wLength=0xC1`. A10/A10X/A11/T2
  head the data with a ttbr0 ROP callback table (vrom +0x400 / sram +0x600,
  built like `usb_rop_callbacks`), set `callback=nop_gadget`,
  `next=insecure_memory_base` and use `patch_addr + 0x2000000`.
- `PATCH`: fire the overwritten callback (STALL+leak setup for A10/A11), send
  the payload (code + gaster struct + handler code + struct), 16 bytes suffix,
  ZLP, then poll `GET_STATUS` until the device re-enumerates with
  `PWND:[checkm8]` in its serial string.

The A9 payload and handler (`tool/payload_embed_a9.h`) are taken byte-for-byte
from gaster (Apache-2.0); `tool/payload_embed_a7.h` already carries
`payload_notA9` + handler and is reused for A8/A10/A10X/A11. The `notA9` struct
is 96 bytes (an earlier A7 prototype used 104).

Hardware results (2026-12-26, all via `xtest apwn` on a Windows xHCI port):

| chip | device | iBoot | SETUP delay that hit | result |
|---|---|---|---|---|
| A8X (7001) | iPad Air 2 | 1991.0.0.2.16 | 100 µs (`sent=0xC0`) | ✅ `PWND:[checkm8]` |
| A9 (8000) | — | 2234.0.0.3.3 | 200 µs (`sent=0x180`) | ✅ `PWND:[checkm8]` |
| A10 (8010) | — | 2696.0.0.1.33 | 1000 µs (`sent=0x500`) | ✅ `PWND:[checkm8]` |
| A11 (8015) | iPhone 8 Plus (iPhone10,2 / d21ap) | — | 1000 µs (`sent=0x500`, pad 0x540) | ✅ `PWND:[checkm8]` |

**SETUP timing is the one thing that had to be adapted for xHCI.** gaster
rotates the abort timeout over 0..5 ms and relies on the coarse cancel of libusb.
On xHCI the Stop Endpoint happens at a precisely known moment, so the 1 ms
steps simply step over the window: measured `sent` for the 0x800-byte
`DFU_DNLOAD` is 0 at 0 ms, 0x700–0x7C0 at 1 ms and 0x800 at ≥2 ms, while the
exploit needs `sent < config_overwrite_pad` (0x500 / 0x5C0). `a9_stage_setup`
therefore keeps the 30 gaster rotation tries and then falls back to a
microsecond sweep (100..1300 µs, step 50). `A9_SETUP_SWEEP=from:to:step[:loops]`
overrides it. All four devices above succeeded on the first try with the
fallback.

`pwnchk` now re-reads descriptors longer than 64 bytes with `wLength=255`
(the patched serial descriptor is 226–228 bytes and `PWND:[checkm8]` sits at
the end).

### A10: checkra1n / ra1npoc flow (`apwn13`) - `YOLO:checkra1n`

`xtest apwn13 <port>` ports the checkra1n-0.1337-style checkm8 sequence from
kok3shidoll/ra1npoc (MIT, `exploit/new.c`: `setupStage` + `triggerStage` +
`generateStage1(0x8010)`). The end payload is the checkra1n yolo shellcode
(`tool/payload_yolo_a10.h`, `exploit/shellcode/t8010.bin`, 3300 B) instead of
gaster's `PWND:[checkm8]` payload: it hooks the bootrom in memory and patches
the signature checks of the iBSS/iBoot loaded afterwards, so the device comes
back in DFU mode with `YOLO:checkra1n` in its serial string. That is the
state `turdusra1n -D` leaves the device in and the prerequisite for
`turdus_merula -o` (without the iBoot patch, recovery commands such as
`ramdisk` / `devicetree` / `rsepfirmware` are STALLed by the 11.0 iBoot).

- `SETUP`: 0x800-byte DNLOAD test transfer, then loop
  `async(0x21,1,wLength=0x800)` cancelled after a (µs) delay +
  `(0x00,0,wLength=push-sent)`; device STALL = hit (`push=0x7C0` for A10).
  Then the leak loop (`async GET_DESCRIPTOR 0x0304/0x040a 0xC0` + sync `0x40`
  expected to time out), `SET_FEATURE(HALT)` x `loop` (1) and
  `DFU_CLRSTATUS wLength=0xC1`.
- `TRIGGER`: 2x `SET_FEATURE(HALT)` -> `(0x00,0)` 0x30-byte overwrite with
  `dfu_callback.next = 0x1800b0000` -> the 4836-byte stage1 (0x600-byte JOP
  callback chain + shellcode) in 0x800 DNLOAD chunks -> `0x21/4` abort.
- The chain builder reproduces ra1npoc's `PUSH` layout (callback at +0x20,
  next at +0x28, target function at +0x78, arg at +0x70 / +0x14, stride 0x20
  with 0x80 every 3rd record). `xtest a13dump <file>` writes the generated
  stage1: it is byte-identical to openra1n's `payloads/yolo_t8010.bin`.
- The setup cancel delay is swept in µs (`A13_SETUP_US=from:to:step`, default
  starts at 0), `A13_PUSH` overrides the push threshold and `A13_LEAK_US` the
  leak cancel delay.

Status: the `apwn13` route (ra1npoc/openra1n 4860-byte stage1) was tried on
A10 and did not reach YOLO; the route that works on hardware is `apwn13L`
below.

### A10: Linux-capture replication (`apwn13L`) - `PWND:[yolo]` ✅

`xtest apwn13L <port>` replicates the successful `turdusra1n -D` run captured
on Linux (usbmon) for the same iPhone 7 (CPID 0x8010) - this is the flow that
actually works on hardware:

- RESET: `0x21/1(w=16)` -> `0x21/1(w=0)` -> `0xa1/3` x3 -> `0x21/1(w=64)`.
- SETUP: port reset, the standard enumeration requests first (descriptor /
  string reads), then `async(0x21,1,w=0x800)` cancelled at 40 us (`sent=0x40`)
  + `(0x00,0,w=0x7C0-sent)` repair -> STALL (hit), leak loop
  (`async GET_DESCRIPTOR 0x0304/0x040a 0xC0` 1 us + sync 0x40 1 ms),
  `SET_FEATURE(HALT)` x1, `DFU_CLRSTATUS wLen=193`.
- TRIGGER: port reset + enum requests, 2x `SET_FEATURE(HALT)`, `(0x00,0)`
  0x30-byte overwrite (`dfu_callback.next = 0x1800b0000`, expected STALL),
  4 DNLOAD packets (2048/2048/2048/1856 = 8000 bytes stage1), `0x21/4 w=0`
  abort -> device disconnects and re-enumerates in ~20 ms with
  `PWND:[yolo]`.
- `tool/payload_yolo_a10_L.h` is the exact 8000-byte stage1 from the capture
  (JOP chain + shellcode with ` PWND:[yolo]` + YOLO:checkra1n/GANG block +
  tail). `A13L_ABORT=<us>` overrides the SETUP cancel delay.
- Verified on hardware: 5/5 first-try successes on iPhone 7 (8010), each
  landing on `PWND:[yolo]`. Device then accepts the yolo DFU Pongo container
  and turdus_merula runs through PongoOS.
- Every `apwn13L` run appends a TSV line to `apwn13l_stats.txt` and prints
  `[apwn13L-STATS] ok/total` (`ok:yolo` / `fail:*`; `nodfu`/`skip` excluded).
- Tethered-boot stage1 variants (same capture, patched before upload):
  - `A10_TETHER=1` patches stage1 at 0xe2c/0xe30 (`mov w0,#0; mov w19,#0;
    br x8` -> `mov w0,#4; mov w19,#4; br x8`) - this is turdusra1n `-t`
    mode's extra "Applied FORCE_DFU patch" (mode 4 only; `-D` keeps 0/0).
  - `A10_PFFLAG_D=1` additionally sets the patchfinder-flags qword at 0x1ea0
    from 0x5 (`-D`) to 0xD (`-t` enables sigcheck and ORs bit 8).
  With both set, a pwned `PWND:[yolo]` DFU accepts the personalized 12.0
  `iBoot.img4` via DFU upload and comes back as `YOLO:checkra1n` (PID 1227,
  iBoot "download mode"), which is what the Pongo/SEP tethered boot needs.

### Driver 1.0.0.84: per-TRB transfer event matching

`XhciBulkOut` splits buffers >32 KB into several Normal TRBs but used to wait
for only **one** transfer event, leaving the completion events of later TRBs
in the event FIFO. The next `XhciBulkIn` popped one of those stale events and
returned a freshly zeroed 16 KB buffer (seen as spurious all-zero packets
after multi-MB usbmux writes). `EvtWaitTransferMatch(trbPhys)` now matches the
completion event to the specific TRB (and its completion code) for both
Bulk In and Bulk Out.

### Driver 1.0.0.85: port stuck in Polling auto-recovery

`IMAG_XHCI_PORT` used to skip the port reset whenever the port already looked
addressed (`PED=1`), even if the port link state was `Polling` (e.g. after a
controller hard reset left a port half-trained). It now takes the fast path
only when `PED=1` **and** `PLS == 0` (U0); otherwise it runs `XhciPortReset`
itself. `xtest reset 1` recovers the port without a driver reload.

### imagxhci-setup.exe: driver install / uninstall / status

`tool/imagxhci_setup.c` is a standalone Windows tool (build with
`tool/build_setup.sh`) that replaces the script-based install flow for end
users:

```
imagxhci-setup.exe status
imagxhci-setup.exe install [--controller "PCI\VEN_...\..."] [--no-restart]
imagxhci-setup.exe uninstall
```

`install` checks administrator rights / Secure Boot / testsigning (runs
`bcdedit /set testsigning on` and asks for a reboot if needed), imports
`imagxhci.cer` into Root + TrustedPublisher, copies `imagxhci.sys`, registers
the package with `pnputil`, picks the controller (already bound -> Apple
device parent chain -> single xHCI controller -> `--controller`), force-binds
the INF with `UpdateDriverForPlugAndPlayDevices` and restarts the device node.
`uninstall` stops the service, deletes every `oemNN.inf` that mentions
imagxhci, rescans PnP and verifies the controller is back on `usbxhci`.
Keep `imagxhci.sys`, `imagxhci.inf`, `imagxhci.cat`, `imagxhci.cer` next to
the exe.

### A4: limera1n through xHCI

`xtest a4pwn <port> [abortUs]` runs limera1n on S5L8930 / iBoot-574.4. The
payload (1392 bytes) is 16 fake heap blocks + the shellcode + the 574.4
constant table, and the sequence is the same as in the app Limera1n.cs:

```
CLRSTATUS -> DNLOAD 1392 B payload -> 0xA1/1 (1 byte)
-> 0x800 'A' DNLOAD, Stop Endpoint after abortUs
-> 0x21/2 zero length (expected to fail) -> port reset
-> zero-length DNLOAD + 3x GET_STATUS -> port reset
-> wait for re-enumeration with PWND:[limera1n]
```

`xtest a4win <port>` sweeps `abortUs` and prints `sent` so the window can be
measured; it does not advance the DFU state, so the device stays in DFU.

The 0x800 transfer on this full-speed device takes ~16 ms (`sent` ≈ 64 bytes
per 400 µs). Aborting with `Stop Endpoint` is repeatable: at `abortUs=8000`
`sent` was exactly `0x4C0` on every run and the device came back with
`PWND:[limera1n]` 2/2; the WinUSB `CancelIoEx` path is the one that only
landed ~50% of the time. `abortUs=600` (`sent=0x40`) is too early and fails
(the device reboots). After a successful pwn the device needs 20–40 s to
re-enumerate, so the wait loop re-issues the port enumeration every few
seconds for up to 60 s.

### A7: replaying a reference capture

The A7 checkm8 flow runs end-to-end on xHCI (heap grooming, overwrite, payload
accepted) but stops at an `EP0` halt that macOS clears automatically
(`ClearPipeStall`) and Windows does not.

To stop re-deriving every timing detail, `tool/xtest.c` now includes a replay
command that drives the device from a Linux `usbmon` capture of gaster's
known-good run:

```bash
python tool/make_replay.py pwn.pcapng a7replay.bin
xtest.exe replay a7replay.bin 1
```

- `make_replay.py` converts the capture into a compact table (`A7RP` magic);
  `parse_usbmon.py` dumps the raw control transfers for inspection
- OUT transfers are submitted asynchronously and stopped after 60 µs (gaster
  does not wait for them either); IN transfers are synchronous with 80 ms timeout
- re-enumeration is followed; manual replug points are announced with beeps

**Current blocker:** the reference capture is incomplete — it stops around the
start of the large payload upload, and when the device reboots mid-upload it
does not come back. A full capture ending in `PWND:[checkm8]` is needed to
finish the replay.

### Why A12 / A13 is out of scope

usbliter8 underflows the DWC2 setup-packet ring by feeding packets shorter than
the standard 8 bytes. A PC host cannot emit such a packet at all, so the exploit
is unreachable regardless of driver work. It needs an RP2350-class board acting
as the USB host.

---

## Recent driver work (2026-12-12 — 2026-12-27)

- EP0 timing work for the A10 checkra1n / turdus flow (1.0.0.81 - 1.0.0.83):
  the reference stack talks to the bootrom with ~0.2 ms gaps between control
  transfers, while this driver took ~0.8 ms per request because it rebuilt
  EP0 after every transfer. Changes:
  * 1.0.0.81: `XHCI_CTRL_REQ.TimeoutMs` bit 31 = "no retry": one attempt
    only (used by xtest for CLR_STATUS(193), the leak sync timeout and the
    trigger abort, which must be issued exactly once).
  * 1.0.0.82: successful synchronous transfers no longer run
    Stop/Reset/SetTRDeq on EP0; only failures rebuild the endpoint.
  * 1.0.0.83: `XhciRestartEp0Ex(doStop, doReset)` issues only the commands
    the EP0 state needs (SetTRDeq alone after async cancel, Stop+SetTRDeq
    after timeout, Reset+SetTRDeq after STALL) and retries with the full
    sequence only if SetTRDeq fails.
  * `xtest bench` measures per-request latency and the restart counters.

- Bulk IN endpoints (1.0.0.80): `IMAG_XHCI_BULK` with `h[1]=0xFFFFFFFE` performs
  a bulk IN transfer (`h[2]`=length, `h[3]`=timeout; result returned as
  `[16B header][data]`); a timed-out IN is recovered by Stop Endpoint → Reset
  Endpoint → Set TR Dequeue so the endpoint stays usable. `XhciConfigBulk` now
  takes the USB endpoint address (bit 7 = IN) and configures the matching IN/OUT
  ring, `XhciBulkOut` accepts zero-length transfers (ZLP), and re-addressing a
  port invalidates the bulk endpoint state. This makes recovery-mode and
  normal-mode protocols possible from userspace on top of imagxhci — verified
  with `irecovery -q` (libirecovery on the imagxhci backend, iPhone 8 Plus) and
  a usbmuxd-lite prototype (`idevice_id -l`, lockdownd connection). `inf`:
  DriverVer 1.0.0.83.

- gaster checkm8 on hardware + A4 limera1n over xHCI (2026-12-26):
  `xtest apwn` reached `PWND:[checkm8]` on A8X (7001), A9 (8000), A10
  (8010) and A11 (8015); `a9_stage_setup` falls back to a microsecond abort sweep because
  the 1 ms timeout rotation of gaster steps over the `sent < pad` window on xHCI
  (`A9_SETUP_SWEEP=from:to:step[:loops]`). Adds `a4pwn` / `a4win` (A4
  limera1n: payload + `Stop Endpoint` at a chosen microsecond; `sent=0x4C0`
  every run at 8000 µs, 2/2 on iPod touch 4) and makes `pwnchk` read the full
  serial descriptor when it is longer than 64 bytes.

EP0 recovery and control-transfer fixes (from the A5/A7 investigation):

- Async control requests accept `SplitLen` / `SplitDelayUs` (1.0.0.77): the
  data stage can be split into a Data Stage TRB (`CH=1`) followed by a Normal
  TRB, with a pause between the two doorbells (partially-formed TD
  experiments; `xtest splitest`).
- `XHCI_ASYNC_REQ.NoStatus` (1.0.0.78): submit the Data Stage TRB with `IOC` and
  no Status TRB, so `xtest` can issue raw SETUP + OUT bursts without a status
  stage (as the Arduino reference does in stage 3) and collect the result via
  Transfer Event or Stop Endpoint.
- `xtest a5x` gained raw stage-3 steps `ovr` / `payr` (no-status overwrite and
  payload transfers) and timing switches `A5X_SETTLE_MS`, `A5X_RESET_WAIT_MS`.
- `inf`: DriverVer 1.0.0.78.

- A5 parameterized scan (2026-12-23): `xtest` adds `pwnchk` (reads
  `iSerialNumber` and the string descriptor), `a5try`, raw stage-3 steps
  `ovrp` / `payp` (single DATA1 overwrite/payload with no status stage),
  and a full-round `a5x` flow selected by `A5X_TRY_K` / `A5X_TRY_P`
  (self-heal -> stage 1 -> parameterized stage 2/3 -> trigger reset;
  K=0 falls back to a SETUP-only submission via `IMAG_XHCI_LEAK`).

- A5 follow-up experiments (2026-12-24): `xtest` adds `A5X_TRY_SHORT=n`
  (n-byte short overwrite that ends the data stage early), `A5X_TRY_CB0`
  (callback=0 control), an observable async `hs` step (prints cc/sent/data),
  `A5X_RAW_NOLEAK=1` (single raw SETUP+IN `no_leak` in stage 1) and
  `A5X_BIG_WAIT_MS=3` (short reset delay after the partial big transfer).

- gaster checkm8 flow for A8 / A9 / A10 / A10X / A11 (2026-12-25):
  `xtest apwn` (also `a8`, `a9`, `a10`, `a11`) selects the chip from the
  `CPID` in the serial string and runs `RESET -> SETUP -> SPRAY -> PATCH`;
  A10/A10X/A11/T2 build the ttbr0 ROP callback table and use
  `patch_addr + 0x2000000`. Adds `tool/payload_embed_a9.h` (gaster
  `payload_A9` + handler) and fixes the `notA9` struct size to 96 bytes.


- Synchronous control transfers now restart EP0 after every transfer and on
  timeout. Previously a single `STALL` left EP0 wedged and every later transfer
  timed out — the real cause of the A5 stall deadlock.
- `XhciRecoverEp0` after `Address Device` resyncs the controller dequeue pointer
  with the software ring index (stops `cc=27` Length Invalid after a port reset).
- Control TD shape corrected (2026-12-17): the Setup TRB no longer sets the
  Chain bit (bit 4 is RsvdZ); the data stage is a **single Data Stage TRB**
  whose Length may exceed `wLength`; every EP0 TRB goes through `Ep0Push`, so
  the ring wrap / Link TRB is handled. Async control TDs include the STATUS TRB.
- `sent = dlen − resid` (was `wLength − resid`); `XHCI_CTRL` / `XHCI_ASYNC`
  return the raw residual (`OutResid`), and `xtest tdtest` was added.
- The `a5x` flow inserts USB resets between heap feng-shui → set global state →
  heap occupation, matching the reference main loop.
- Async requests take `SetupDelayUs` — a gap between the SETUP doorbell and the
  DATA doorbell, matching the ~12 ms software gap in the Arduino reference.
- `XHCI_SUBMIT` accepts a data-stage length (`DataLen`) separate from `wLength`
  for the A5 overflow experiments.
- `IMAG_XHCI_STATS` (0x91B) returns `{restart_ok, restart_fail, stopep_fail}`;
  `xtest stats` prints them.
- `IMAG_XHCI_SETFLAGS` (0x918), bit 0 = skip Reset EP after transfers (keeps
  the host-side data toggle; Reset EP would drop back to DATA0).
- `tool/xtest.c` gained the A7 `replay` command plus DFU timing/batch/leak
  probes (`dfutest*`, `dfubatch`, `dfutm`, `dfuleak`, `dfuimg`, `dfuserial`).

---

## Notes

- `Stop Endpoint` must be issued **before** `Reset Endpoint` / `Set TR Dequeue`;
  otherwise both commands are rejected and `EP0` stays wedged on the unfinished TD.
- For Normal TRB chains every TRB except the last needs `CH=1`. For control
  transfers do **not** set `CH` on Setup / single Data Stage / Status TRBs:
  Setup bit 4 is RsvdZ, and a one-TRB Data Stage TD is already the end of the
  chain. Setting CH on the Setup TRB or chaining several Data Stage TRBs makes
  the controller reject or mis-parse the TD.
- After a port reset the first asynchronous transfer always fails once; a small
  throwaway transfer absorbs it.
- `DFU_CLRSTATUS` is only legal in the DFU `ERROR` state. Sending it while the
  device is mid-download turns every following request into `cc=4`.
- Reset EP resets the host's data toggle to DATA0. When the device is expected
  to stay on DATA1, skip the reset between transfers (`SETFLAGS` bit 0).
