# imagxhci

A Windows kernel driver that drives an **xHCI controller directly**, built for
checkm8-style USB attacks on Apple bootroms.

It exists because a normal USB stack (libusb / WinUSB) cannot express two things
the exploit needs, and this driver can:

| Primitive | libusb | imagxhci |
|---|---|---|
| Send **more data than the SETUP packet's `wLength`** (controlled overflow) | ✗ `wLength` is forced to the buffer size | ✓ `wLength` and data length are independent |
| **Abort a transfer mid-flight** and know exactly how many bytes went out | ✗ coarse cancel | ✓ stop endpoint at a chosen moment, read back `sent` |
| Survive a stalled `EP0` without the OS re-enumerating the device | — | ✓ endpoint reset is ours to control |

This is the same class of thing the macOS USB stack does for checkra1n-style
tooling, implemented from scratch against the xHCI spec.

---

## Status

| SoC | Devices | State |
|---|---|---|
| **A6 / A6X** | iPhone 5 / 5c, iPad 4 | ✅ **works** — `PWND:[checkm8]` confirmed on iPhone5,4 |
| **A7** | iPhone 5s, iPad Air, iPad mini 2 | ⚠️ full flow runs (7936-entry heap grooming, overwrite, payload all accepted), **not yet pwned** on Windows |
| **A5** | iPhone 4S, iPad 2, iPad 3 | ⚠️ partial — the overflow write lands, no PWND yet |

The A7/A5 gap is understood and documented in the issues/notes: after
`SET_FEATURE(ENDPOINT_HALT)` on `EP0-IN`, macOS automatically clears the pipe
stall; neither libusb nor this driver does, and the bootrom refuses a manual
`CLEAR_FEATURE` — only a port reset recovers it, which also discards the UAF
state. Contributions welcome.

---

## How it works

`imagxhci` is a KMDF driver that claims the PCI function of an Intel xHCI
controller (the inbox `USBXHCI` stack is unbound from it), then speaks the
hardware directly:

- command ring / event ring / device context array allocated as contiguous memory
- slot enable, address device, own control-transfer implementation on EP0
- TRB-level control over setup / data / status stages

On top of that sits `xtest.exe`, a small CLI that implements the checkm8
sequences for A5/A6/A7 and can dump raw xHCI state for debugging.

**This is not a USB driver for normal use.** While it is bound, no USB device on
that controller works — no keyboard, no mouse, no storage. Only bind it on a
machine you can reboot.

---

## Requirements

- Windows 10 / 11 x64
- Test signing enabled (`bcdedit /set testsigning on`, then reboot) — the driver
  is self-signed
- An **Intel** xHCI controller (AMD is untested; see issues)
- WDK + MSVC to build

## Build

```bat
build.bat
```

Produces `imagxhci.sys`, a signed `.cat`, and `xtest.exe`. Signing requires a
test certificate — the scripts create one on first run.

## Usage

```powershell
# bind the driver to the controller (reboot afterwards)
.\scripts\install.ps1

# after reboot
.\xtest.exe ports          # list ports and connected devices
.\xtest.exe go             # detect SoC and run the matching checkm8 flow

# give the controller back
.\scripts\restore-usbxhci.ps1
```

### Commands

| Command | Purpose |
|---|---|
| `ports` | port status (CCS / PLS / speed) |
| `go` | auto-detect CPID, dispatch to A5/A6/A7 |
| `a7 <port>` | A7 flow (gaster-style) |
| `a7c / a7x / a7r` | A7 flow (checkra1n-style variants, retry loop) |
| `pwn <port>` | A6 flow |
| `ctrl <rt> <req> <val> <idx> <len>` | raw control transfer, prints completion code |

---

## ⚠️ Warnings

- Binding this driver **detaches the OS from the xHCI controller**. USB input
  devices stop working immediately. Have a PS/2 keyboard or remote access ready.
- Kernel-mode code touching controller registers directly can and will bugcheck
  on hardware it wasn't tested against. Save your work first.
- `restore-usbxhci.ps1` puts the inbox driver back. If you cannot run it, boot
  into Safe Mode and use Device Manager.

## Credits

- [gaster](https://github.com/0x7ff/gaster) (Apache-2.0) — A6/A7 payloads and flow
- [checkm8-a5](https://github.com/a1exdandy/checkm8-a5) (MIT) — A5 payloads and reference
- [iPwnder32](https://github.com/LukeZGD/iPwnder32) (GPL-3.0) — A7 parameters and payload generator
- checkm8 by axi0mX

## License

GPL-3.0 — see [LICENSE](LICENSE). The A7 payload is derived from iPwnder32
(GPL-3.0), which is why this repository is GPL rather than MIT.

---

## 中文说明

Windows 上直接驱动 xHCI 控制器的内核驱动，用于 checkm8 类攻击。

之所以需要它：libusb 发不出「数据比 `wLength` 长」的控制传输，也不能精确地
「传一半就掐断」——而这两个正是 checkm8 在 A5/A6/A7 上的关键动作。

现状：**A6/A6X 已打通**（iPhone5,4 实测拿到 `PWND:[checkm8]`）；
A7 全流程可跑但尚未 pwn；A5 部分打通。

⚠️ 绑定后该控制器上的所有 USB 设备会失效，只在你能够重启的机器上使用。
