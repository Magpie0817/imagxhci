# imagxhci

A Windows kernel driver that drives an **xHCI controller directly**, built for
checkm8-style USB attacks on Apple bootroms.

It exists because a normal USB stack (libusb / WinUSB) cannot express what the
exploit needs. What this driver *can* do:

| Primitive | libusb | imagxhci |
|---|---|---|
| Choose the abort point precisely and read back how many bytes actually went out | ✗ coarse cancel | ✓ Stop Endpoint at a chosen moment, `sent` returned |
| Survive a stalled `EP0` without the OS re-enumerating the device | — | ✓ endpoint reset / TR Dequeue recovery is ours to control |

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
| **A7** | iPhone 5s, iPad Air, iPad mini 2 | checkm8 | 🚧 flow runs end-to-end (heap grooming, overwrite, payload accepted); stops at an `EP0` halt that macOS clears automatically and Windows does not |
| **A5 / A5X** | iPhone 4S, iPad 2, iPad 3, iPod touch 5 | checkm8 | ❌ **blocked** — the A5 variant depends on a heap overflow (data > `wLength`), which xHCI truncates. Use an Arduino-class host. |
| **A8 – A11** | iPhone 6 … iPhone X | checkm8 | ⏳ not implemented (payload work outstanding) |
| **A12 / A13 (S4/S5)** | iPhone XS/XR, iPhone 11 | usbliter8 | ❌ **out of scope** — requires sub-8-byte SETUP packets; needs RP2350 |

### Why A5 is blocked here

`checkm8-a5` overwrites the adjacent heap chunk by sending 128 bytes of data
under a `wLength` of 64. On AVR that works because the firmware builds packets
itself. On xHCI the controller enforces `wLength` and silently drops the excess,
so the corruption never happens.

The rest of the A5 chain is fine and already reproduced on xHCI: 620 leaks,
`no_leak(0x81)`, the 1664-byte transfer, and the payload transfer all complete.
Only the corrupting write is out of reach.

Breaking A5 from a PC therefore needs a **different** bootrom bug — one
triggerable with well-formed control transfers only (8-byte SETUP, data ≤
`wLength`, complete TD). Candidate classes: DFU state-machine confusion,
`wLength` boundary handling, use-after-free across requests, double-fetch.

### Why A12 / A13 is out of scope

usbliter8 underflows the DWC2 setup-packet ring by feeding packets shorter than
the standard 8 bytes. A PC host cannot emit such a packet at all, so the exploit
is unreachable regardless of driver work. It needs an RP2350-class board acting
as the USB host.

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
