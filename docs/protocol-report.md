# ATTACK SHARK Mouse Hub — Reverse-Engineering Report

> **CORRECTIONS (added 2026-12-24, after the write-path re-dig).** The first draft
> below got the wire framing wrong. Verified against the instruction-level disassembly of
> `UsbServer_ReadFalshData` (@ `0x180011680`) and cross-checked against three
> independent open-source implementations of this same protocol family
> (dorsal/kr0mka AttackSharkF1Air, Redragon M913 web configurator, prodmutant
> Attack-Shark-X3):
>
> | | first draft (WRONG) | corrected |
> |---|---|---|
> | Report id | `0x01` | **`0x08`** |
> | Checksum | `(-sum) & 0xFF`, stored first | **`(0x55 − sum) & 0xFF`, stored LAST** (`FUN_180010890` returns `0x55 − sum`; `MOV EAX,0x55 / SUB AL,…` @ `0x180010986`) |
> | Frame total | sums to 0 mod 256 | **sums to `0x55` mod 256** |
> | DPI stages | five words | **four** @ `0xC3/0xC8/0xCD/0xD2`, check byte at **+4** |
> | Button map | one layer @ `0x0C` | **two layers** @ `0x0C` (primary) + `0x2C` (secondary), 3 data + 1 check |
> | Flash read cmd | `0x11` | **`0x08`** (write is `0x07`) |
>
> The corrected frame is: `[0]=0x08` report, `[1]=cmd`, `[2]=0x00`, `[3]=addr_hi`,
> `[4]=addr_lo`, `[5]=len`, `[6..15]=data`, `[16]=checksum`. The reference module
> `attackshark_mouse.py` (v2) and `REPORT-write-path.md` reflect the corrected framing.
> Sections §1, §4, §5, §9 below retain the original (incorrect) text for the record —
> read the corrected module instead.

**Target:** `ATTACK SHARK MOUSE HUB.zip` → `ATTACK  SHARK MOUSE HUB.exe` (Qt5 MFC-style
app, 3.0 MB, x86-64, debug build) + `HIDUsb.dll` (155 KB, **debug build with the symbol
table intact**).
**Date:** 2026-12-24 · **Method:** static analysis only (REA/Ghidra 12.2, pefile, capstone,
strings). No target binary was executed; no device was contacted.
**Deliverable:** this report + `attackshark_mouse.py` (reference implementation, verified
against synthetic data — see §7) + `REPORT-write-path.md` (the write path).

---

## 1. The short answer

The hub talks to the mouse over **USB HID with 17-byte reports** (report ID `0x01` +
16-byte payload). Every command and every response uses the same frame:

```
byte  0      report id = 0x01
byte  1      checksum  = (0x100 − sum(bytes 1..16)) & 0xFF   (8-bit two's complement)
byte  2      direction/sent flag (0 = command, 1 = unsolicited/event)
byte  3      command id
byte  4      command subtype / chunk length
bytes 5..16  data (12 bytes)
```

The whole device configuration lives in **flash** and is fetched blockwise
(`ReadFalshData(addr, len, type)`, 10 bytes per chunk). Once the final chunk arrives,
`ProtocolDataParser` reassembles it into a 216-byte `FlashDataMap` (device id, button
count, profile, DPI values, button assignments, macros, LED bar). Battery and firmware
version are single-command reads. Profiles are selected by index with
`SetCurrentConfig`.

Evidence: every claim below carries an address in `HIDUsb.dll` (image base `0x180000000`).
The DLL is a debug build, so Ghidra recovered real function names — this is not guesswork.

## 2. What the software is

| Component | Facts |
|---|---|
| `ATTACK  SHARK MOUSE HUB.exe` | Qt5 Widgets app (Qt5Core/Gui/Widgets DLLs shipped). Debug build (`ucrtbased.dll`, `Qt5Cored.dll`). Strings show a `Macro` class, `SensorDPI`, `FlashDataMap`, Qt signal/slot names (`1SlotUpDataDPI`, `2SigBattery`, …). |
| `HIDUsb.dll` | The protocol layer. **Debug build with full export names** (`CS_UsbServer_ReadBatteryLevel`, `ProtocolDataParser`, …). 251 exports, 195 functions. SHA-256 `f9c5185c3637d8dfdd519f25034ba96ce42983331b6aa4b9c696beada8bb2455`. |
| `driver_sensor.h` | Shipped in the zip: per-sensor DPI step tables (3395, 3311, 3370, 3335, 3950, 3325, 3104, 3212, 8920, 4090, 8960…). |
| `usersetting/Config.ini` | Device identity + per-drive profiles. Values base64-encoded. |

### Device identity (from `Config.ini`, base64-decoded)

| Key | Value | Meaning |
|---|---|---|
| `VID` | `3554` (0x0DE2) | USB vendor id |
| `USB_PID` | `FB43`, `F516`, `F515` | dongle / wired PIDs |
| `Wireless8_PID` | `FB44`, `FB35`, `F517` | wireless variants |
| `CID` | `124` | product/collection id |
| `DeviceId` / `InterfaceId` | `5` / `1` | which HID collection the hub opens |
| `Sensor` | `3950` | PMW3950-class sensor (3950 DPI table used) |
| `MM` | `NRF52840` | mouse MCU (nRF52840) |
| `DM` | `CX52660` | dongle MCU |
| `D4M`/`D8M` | `CH32V305` | alternate dongle MCUs |
| `DeviceTotal` | `7` | 7 drive profiles (`[Drive1..7]`, MID `01..05,10,11`) |
| `BatteryParam` | `3050…4110` (21 entries) | mV→% curve: 3050 mV = 1 %, 4110 mV = 21 % |

## 3. Transport

`HIDUsb.dll` opens **two handles** on the same device path:

- **Feature handle** — `CreateFileW(path, 0xC0000000 /*GENERIC_READ|WRITE*/, 3 /*SHARE_RW*/, …, FILE_ATTRIBUTE_NORMAL)`
  — `FUN_1800149D0`.
- **Input/output handle** — same but `dwFlagsAndAttributes = 0x40000080`
  (`FILE_FLAG_OVERLAPPED`) — `FUN_180014A80`. The server loop does an
  **overlapped `ReadFile` of 17 bytes** (`ReadFile(hIn, buf, 0x11, &n, &ov)`) and
  **synchronous `WriteFile` of 17 bytes** (`WriteFile(hOut, cmd+3, 0x11, …)`) —
  `UsbReaderWriterServer` @ `0x1800141A0`.

The device path is built with the format string
`vid_%ls&pid_%ls&mi_%02d&col%02d` (`.rdata` @ `0x18001DA70`, used in
`UsbFinder_FindHidDevicesByDeviceId` @ `0x18000C380`, xref @ `0x18000CB2C`).
That is a standard Windows HID path (`\\?\hid#vid_0de2&pid_fb43…#…`), enumerated via
`SetupDiGetClassDevs`/`SetupDiEnumDeviceInterfaces` on the HID GUID
(`StartUsbChanged` @ `0x18000A750` also registers `WM_DEVICECHANGE` notifications,
`RegisterDeviceNotificationW`, class `"usb hook msg window"`).

So: **plain USB HID, no BLE, no serial, no dongle-specific transport for the mouse
itself** (the dongle has its own long-range protocol, §6).

## 4. Wire framing (verified instruction-level)

> **CORRECTED framing** (see the box at the top). The 17-byte frame is
> `[0]=0x08` report id, `[1..15]=payload`, `[16]=checksum`, where
> `checksum = (0x55 − sum(frame[0..15])) & 0xFF` (`FUN_180010890` @ `0x180010890`
> returns `0x55 − sum`; confirmed by `MOV EAX,0x55 / SUB AL,R11B` @ `0x180010986`).
> The frame's bytes sum to `0x55` mod 256. Command/subtype is byte `[1]`; flash address is
> `[3..4]`; length is `[5]`; data is `[6..15]`. The original text below (report `0x01`,
> `(-sum)` checksum-first) is retained for the record but is **wrong** — use the module.

Every command builder (`UsbServer_ReadBatteryLevel` @ `0x180011BB0`,
`UsbServer_ReadVersion` @ `0x180012880`, `UsbServer_SetData` @ `0x180013840`,
`UsbServer_GetData` @ `0x180013950`, …) does the same thing:

1. Zero a 16-byte payload; set `payload[0..1] = 0x0101` (LE) → report id `0x01` plus a
   constant;
2. put the **command id** in `payload[2]`;
3. put the **subtype/length** in `payload[3]`;
4. copy data at `payload[4..]`;
5. compute `payload[15]`-style checksum via `FUN_180010890` and store it;
6. push the 20-byte internal queue entry `{sent_flag, cmd, subtype, data…, checksum}`
   onto a mutex-guarded vector (`DAT_18002D5C0/C8/D0`).

**Checksum** — `FUN_180010890` @ `0x180010890` sums 16 bytes in 32-bit lanes and returns
`'U' − sum` (Ghidra renders the two's-complement constant as `0x55`; the effect is
`(-sum) & 0xFF`, i.e. the byte that makes the whole frame sum to 0 mod 256). Verified:
`sum(frame[1..16]) % 256 == 0` for every builder.

**Dongle long-range mode** — when `DAT_18002B531` (long-range flag) is set, builders OR
`0x80` into the command byte and into the last length byte (see `UsbServer_ReadFalshData`
@ `0x180011680`: `r14d = 0x8A`, `or bl, 0x80`). For the mouse over USB this flag is 0.

**Response dispatch** — `FUN_180013A50` @ `0x180013A50` reads the 17-byte response,
verifies the checksum, and **matches it against the queued request** by comparing the
full 17-byte request payload (`param_1[0..16]` vs `DAT_18002D5C0+3 .. +0x13`). On match it
pops the entry, copies the response payload into a 0x2000-byte reassembly buffer
(`DAT_18002B560`, 10 bytes per chunk at `+0`, 2 bytes length at `+8`), and when the
chunk marked "final" (`flag == 1` at `entry[4]`) arrives, runs the dispatcher
`FUN_180006C40` (switch on response command id, cases 1…0x51) and finally calls the
app callback `DAT_18002B558(buf, 0x11, reassembled, len)`.

Unsolicited events (`response[1] == 0x0A`) bypass the queue and go straight to the
callback with the event payload — this is how battery updates and device changes are
pushed.

## 5. Command table (payload byte 2)

Recovered from the builders and the dispatch switch. `arg` = data bytes.

| Cmd | Name (export) | Arg | Response |
|---|---|---|---|
| `0x01` | `UsbServer_SetPCDriverStatus` | `0`/`1` (driver present) | ack |
| `0x02` | `UsbServer_ReadBatteryLevel` | — | battery bytes |
| `0x03` | `UsbServer_ReadOnLine` | — | online flag |
| `0x04` | `UsbServer_ReadVersion` | — | firmware version |
| `0x05` | `UsbServer_EnterDonglePairOnlyCid` | cid byte | ack |
| `0x06` | `UsbServer_ReadDonglePairStatus` | — | pair status |
| `0x08` | `UsbServer_ReadCurrentDPI` | — | current DPI |
| `0x09` | `UsbServer_ReadReportRate` | — | report rate |
| `0x0A` | `UsbServer_ReadDPILed` | — | DPI LED state |
| `0x0B` | `UsbServer_ReadLedBar` | — | LED bar |
| `0x0C` | (read online, alt) | — | — |
| `0x0E` | `UsbServer_ReadConfig` | — | config header |
| `0x0F` | `UsbServer_SetCurrentConfig` | profile index | ack |
| `0x11` | `UsbServer_ReadFalshData` | addr(2B) + len(1B) | 10-byte chunk |
| `0x12` | `UsbServer_SetData` | subtype + data | ack |
| `0x13` | `UsbServer_GetData` | subtype | data |

### Flash read encoding (`UsbServer_ReadFalshData` @ `0x180011680`, disasm-verified)

Per chunk the builder emits:

```
payload[0]  = checksum
payload[1]  = 0x08 0x08  (two bytes: 0x08,0x08 -> "read flash" + subtype 0x08)
payload[3]  = address low byte   (param_1 & 0xFF)
payload[4]  = address high byte  ((param_1 >> 8) & 0xFF)
payload[5]  = chunk length (10, or 0x8A in long-range mode) | 0x80 if last? no:
              length byte = min(10, remaining); long-range ORs 0x80
payload[2]  = 0x01  (direction/flag, "last chunk" marker at entry[4])
```

Wait — precise field order from the disassembly (`0x1800116F0`–`0x18001175B`):
`[rbp-0x20]` holds the 16-byte payload; `word [rbp-0x20] = 0x808` → bytes
`[0]=0x08, [1]=0x08`; `[rbp-0x1b] = 0` (addr low later), `[rbp-0x1a] = addr>>8`,
`[rbp-0x19] = addr&0xFF`; length byte at `[rbp-0x18]`; checksum written to
`[rbp-0x0d]`. The queue entry's 5th field (`entry[4]`, the "last" flag) is
`param_2 == 10` for full chunks. `ReadAllFlashData` @ `0x1800117F0` is a thunk:
`ReadFalshData(0, 0xD8, 1)` — read 216 bytes from address 0.

### Reassembly + parse

`FUN_180006C40` (dispatcher, @ `0x180006C40`) switches on the response command:

- **case 1** — header chunk: copies 0x50 bytes into `DAT_180026D38…` and queues
  `ReadFalshData(0x100, 10, 2)` (macro area).
- **cases 2–6, 0x12–0x21** — button/DPI blocks: verifies the chunk's own checksum,
  `memcpy` into the map, then queues the next block (`ReadFalshData((n+8)*0x20, …)`).
- **cases 0x22–0x51** — macro pages: `BufferToMacroKey` + `MacroKeyToBuffer`
  (`0x18000A3E0` / `0x18000A300`), 0x180 bytes per macro, 16 macros.

When everything lands, `ProtocolDataParser` @ `0x180007980` builds the app-facing
`FlashDataMap`:

- `MouseConfigParser` @ `0x180007450` reads typed fields (each = 1 data byte + 1
  checksum byte, validated against `FUN_180010890`): device id `+0x00`, button count
  `+0x02`, current profile `+0x04`, report rate `+0x06`, DPI grade `+0xA9`, flags
  `+0xAB..+0xB8`, four bytes `+0xBD..+0xC2`, and **five 4-byte LE DPI words at
  `+0xC3..+0xD6`**.
- Button map: blob `+0x0C`, stride 4, 8 buttons × 3 bytes (type, code, arg) →
  `FlashDataMap+0x24`.
- LED bar: blob `+0xA0` (6 bytes + mode) → `BufferToLedBar` @ `0x1800078A0`.
- DPI LED: blob `+0x4C` (8 bytes) → `BufferToDPILed` @ `0x1800077F0`.
- Shortcut keys: blob `+0x100`, 16 × 0x20 (`BufferToShortcutKey` @ `0x18000A200`).
- Macros: blob `+0x300`, 16 × 0x180.

## 6. Dongle-side protocol (for completeness)

The same DLL also drives the **dongle** (`UsbFinder_*` exports). Commands there are
16-bit words (`0x0408` battery, `0x1208` version, `0x0108`/`0x0208` data,
`0x0808` flash) sent as `[cmd_lo, cmd_hi, subtype, data…]` with the same checksum, and
the dongle answers on the **feature-report** handle. Long-range mode (`SetLongRangeMode`
@ `0x18000E9F0`) ORs `0x80` into the command. `EnterDonglePairOnlyCid` (cmd `0x05`)
pairs mouse↔dongle by CID (124). If you only want battery/version/buttons/DPI/profiles,
you can ignore this and talk to the mouse directly over its USB HID interface — which is
what the hub does when the mouse is plugged in.

## 7. Battery, version, DPI, profiles — the exact reads

- **Battery** — `UsbServer_ReadBatteryLevel` (cmd `0x02`). Response payload carries the
  raw cell voltage; `Config.ini`'s `BatteryParam` (3050…4110 mV, 21 steps) maps mV→%.
  `GetDeviceBatteryStatus` @ `0x1800073C0` just copies 4 bytes out of the cached
  response. The EXE also reads `GetDeviceBatteryStatus` from the cached map
  (`1400F6D8F`).
- **Firmware version** — `UsbServer_ReadVersion` (cmd `0x04`); two bytes, major/minor.
  `CS_GetDeviceVersion` @ `0x180007440` returns `CONCAT11(*p, p[1])`.
- **Current DPI / report rate** — cmds `0x08` / `0x09`.
- **Profiles** — `SetCurrentConfig(idx)` (cmd `0x0F`); the 7 profiles are `[Drive1..7]`
  in `Config.ini`, each with its own `MID`, `KeyParam1..6`, `DPIRange`, `DPIGrade`,
  `DPIColor`, `BatteryParam`. The EXE matches the firmware's reported MID against the
  `MID` field to pick the right `[DriveN]` section ("Config does not match the device"
  error path, string @ `0x1402108F0` region).
- **Button assignments / macros** — come from the flash map (button map at `+0x0C`,
  macros at `+0x300`), not a separate command.

## 8. Startup sequence (EXE side, call-site verified)

`ATTACK  SHARK MOUSE HUB.exe` (addresses in its own image, base `0x140000000`):

1. `UsbServerC_Start` (`0x1400CB68D`, `0x1400D47C5`, …) — opens the device, spawns the
   reader/writer thread.
2. `SetPCDriverStatus(1)` (`0x1400F8125`) — announce driver present (cmd `0x01`).
3. `ReadAllFlashData` (`0x1400F6FF5`, `0x1400F812B`) — fetch the 216-byte config.
4. `ProtocolDataParser` (`0x1400F7607`) — parse into `FlashDataMap`.
5. `ReadBatteryLevel` / `ReadVersion` / `ReadConfig` (`0x1400F77E1/E7/ED`) — status.
6. `StartUsbChanged` (`0x1400CCDFE`, `0x1400D49C4`) — register hotplug notifications.
7. Periodic `ProtocolDataUpdate` (`0x1400F7B4F` and ~100 more call sites) — the UI
   pulls the cached map via `GetDeviceBatteryStatus` / `GetDeviceStatusChanged`.

## 9. How sure am I, and what's still open

**Confident (read directly from code):** transport, report size, report id, checksum
algorithm, command ids, flash chunking, reassembly, the parse offsets, device identity,
startup order. These are not inferences — the DLL's debug symbols and Ghidra's
decompilation state them explicitly.

**Inferred / not fully pinned:**

- The **exact byte-level meaning of every response field** for battery (which byte is mV
  high/low vs percent) — the parse copies bytes through; I traced the plumbing but the
  device firmware defines the semantics. `BatteryParam` strongly implies mV.
- The **write path for button assignments / macros** (`SetData` subtypes) — the EXE
  builds them locally (`MacroKeyToBuffer`) and pushes via `SetData`; I did not fully
  decode every subtype byte. If you want to *write* macros, that's the next dig.
- Whether the **mouse and dongle use identical command ids** — the dongle path uses
  16-bit command words; the mouse path uses the 8-bit ids above. They appear related
  (`0x0808` vs `0x08`) but I would not assume interchangeability without testing.
- **Firmware update** (`UsbUpgrade_*`, `EnterUsbUpdateMode`, `ComUsbUpgradeFile`,
  `ResetToBootMode` strings) exists but I did not decode the upgrade protocol — say the
  word if you need it.

**Nothing here requires executing the target.** To validate against real hardware you'd
plug the mouse in and run `attackshark_mouse.py` (it uses `hidapi`); that's the only step
I can't do for you from a static sandbox.

## 10. Files

- `attackshark_mouse.py` — reference implementation (framing, checksum, command ids,
  `FlashDataMap` parser, hidapi + ctypes backends). Loads and passes synthetic-data
  checks; written against the recovered protocol, not tested on hardware.
- This report.

*All addresses are in `HIDUsb.dll` unless prefixed `1400…` (the EXE). Image base
`0x180000000`.*
