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
(`xtest.c`) and capture/replay helpers, `inf/` driver INF, `scripts/` install /
restore scripts.

---

## What xHCI cannot do (verified on hardware, not assumed)

These are **hardware/spec limits**, not driver gaps. Each one was tested and the
result is recorded here so nobody re-runs the experiment.

| Wanted | Result |
|---|---|
| Send **more data than `wLength`** (the A5 overflow primitive) | ❌ Impossible. The controller truncates the data stage at `wLength`; extra DATA TRBs are never executed. Measured: 128 B requested over `wLength=64` → `sent=64`, unchanged at 4 / 12 / 20 ms windows. |
| Send a **SETUP packet shorter than 8 bytes** (the usbliter8 primitive) | ❌ Impossible. The setup packet is embedded in the Setup TRB as a fixed 8-byte field. |
| Send data **without a status stage** | ❌ One TD per endpoint is atomic: leaving a TD unfinished blocks every following TRB on that endpoint. |
| Control inter-packet timing | ❌ The host controller pipelines packets; no software pacing. |

Packet generation belongs to the host controller. Anything that has to violate
the USB protocol needs a programmable USB host (RP2350 / Arduino / Facedancer),
not a PC.

---

## Chip support

| SoC | Devices | Exploit | Status |
|---|---|---|---|
| **A4** | iPhone 4, iPod touch 4 | limera1n | ✅ works — driven through `irecovery`, not this driver |
| **A6 / A6X** | iPhone 5 / 5c, iPad 4 | checkm8 | ✅ **works** — `PWND:[checkm8]` confirmed on iPhone5,4 |
| **A7** | iPhone 5s, iPad Air, iPad mini 2 | checkm8 | 🚧 flow runs end-to-end (heap grooming, overwrite, payload accepted); blocked at an `EP0` halt that macOS clears automatically and Windows does not. Replaying a reference capture next (see below) |
| **A5 / A5X** | iPhone 4S, iPad 2, iPad 3, iPod touch 5 | checkm8 | ❌ **not supported on PC** — the A5 variant depends on a heap overflow (data > `wLength`), which xHCI truncates. The PC-side route is closed; use an Arduino-class host for the community PoC |
| **A8 – A11** | iPhone 6 … iPhone X | checkm8 | ⏳ not implemented (payload work outstanding) |
| **A12 / A13 (S4/S5)** | iPhone XS/XR, iPhone 11 | usbliter8 | ❌ **out of scope** — requires sub-8-byte SETUP packets; needs RP2350 |

### Why A5 is not supported here (investigation closed)

`checkm8-a5` overwrites the adjacent heap chunk by sending 128 bytes of data
under a `wLength` of 64. On AVR that works because the firmware builds packets
itself. On xHCI the controller enforces `wLength` and silently drops the excess,
so the corruption never happens.

The rest of the A5 chain is fine and was reproduced on xHCI: 620 leaks,
`no_leak(0x81)`, the 1664-byte transfer, and the payload transfer all complete.
That work also exposed a host-side bug, now fixed: after a `STALL` the EP0 ring
was not restarted, so every later transfer timed out (measured: 507 of 620 runs
ended with Stop-EP failures before the fix).

The corrupting write itself is out of reach. Static analysis of the A5 bootrom
(DFU/UPLOAD handling, descriptors, state machine, configuration, TEST_MODE)
found no second bug reachable with well-formed control transfers (8-byte SETUP,
data ≤ `wLength`, complete TD), so there is nothing else to build on. **A5 is
therefore closed for this driver** and stays unsupported; reproducing the
community PoC requires an Arduino + MAX3421E (or similar) USB host.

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

## Recent driver work (2026-12-12 — 2026-12-14)

EP0 recovery and control-transfer fixes (from the A5/A7 investigation):

- Synchronous control transfers now restart EP0 after every transfer and on
  timeout. Previously a single `STALL` left EP0 wedged and every later transfer
  timed out — the real cause of the A5 stall deadlock.
- `XhciRecoverEp0` after `Address Device` resyncs the controller dequeue pointer
  with the software ring index (stops `cc=27` Length Invalid after a port reset).
- Setup TRB sets `CHAIN=1` when a data stage follows. Async control TDs now
  include the STATUS TRB (without it the controller never starts the TD).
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
- Every TRB in a TD except the last needs `CH=1`. Missing it makes the
  controller parse the DATA TRB as the head of a TD → `cc=27` Length Invalid.
- After a port reset the first asynchronous transfer always fails once; a small
  throwaway transfer absorbs it.
- `DFU_CLRSTATUS` is only legal in the DFU `ERROR` state. Sending it while the
  device is mid-download turns every following request into `cc=4`.
- Reset EP resets the host's data toggle to DATA0. When the device is expected
  to stay on DATA1, skip the reset between transfers (`SETFLAGS` bit 0).
