# Macro / Button Write Path — Addendum

**Follow-up to REPORT.md, 2026-12-24.** Question: how do button assignments, macros,
DPI and LED edits get *written* to the mouse?

## 1. The short answer (and it's a surprise)

**The shipped `ATTACK  SHARK MOUSE HUB.exe` never writes button/macro/DPI/LED config to
the mouse.** Every one of its device calls is a *read*, a *status query*, a *profile
switch*, a *factory reset*, or a *firmware upgrade*. There is no "save my changes" path
to the mouse in this build.

Evidence — the complete set of `HIDUsb.dll` calls the EXE makes (static call-site scan of
`.text`, `ff 15` indirect calls to the IAT, plus `e8` direct calls):

| Category | Calls | Functions |
|---|---|---|
| Reads / queries | ~170 | `UsbFinderC_GetDeviceOnLine` ×109, `ProtocolDataUpdate` ×39, `UsbServer_ReadBatteryLevel/Version/CurrentDPI/ReportRate/DPILed/LedBar/Config/ReadAllFlashData`, `GetDeviceBatteryStatus`, `GetDeviceStatusChanged`, `UsbFinderC_GetVersion/GetDeviceInfo/GetSlaveVersion/Get4KDongleRGBValue/GetUsbDeviceAttribute` |
| Profile / driver state | 10 | `UsbServer_SetCurrentConfig` ×1 (profile switch), `UsbServer_SetPCDriverStatus` ×6 (announce driver present/absent) |
| Factory reset | 2 | `UsbServer_SetClearSetting` ×2 (inside the "DeleteConfirm" dialog, `FUN_14012acc0`) |
| Dongle / RGB / pairing | ~20 | `UsbFinderC_SetDongleIDToMouse`, `SetDongleRGBBarMode`, `Set4KDongleRGB`, `SetDongleIndicatorLed`, `SetLongRangeMode`, `EnterDonglePairOnlyCid`, `ReadDonglePairStatus` |
| Firmware upgrade | ~12 | `UsbUpgrade_Start`, `UsbUpgradeC_FindBootDevices`, `UsbFinderC_OpenDevice`, `UsbFinderC_ReadWriteDeviceData` ×1 |

Critically, the EXE **does not import** any of these write primitives, even though the DLL
exports them:

```
UsbServer_SetData      (0x180013840)   <- NOT imported, 0 internal callers
UsbServer_GetData      (0x180013950)   <- NOT imported
UsbServer_WriteCommand (0x180011600)   <- NOT imported
UsbFinder_SetData      (0x180010130)   <- NOT imported (dongle-side)
UsbFinder_SetCommand   (0x1800104b0)   <- NOT imported (dongle-side)
MacroKeyToBuffer       (0x18000A300)   <- NOT imported (DLL-internal, read-side)
BufferToMacroKey       (0x18000A3E0)   <- NOT imported (DLL-internal, read-side)
```

The only `SetData`-style function the EXE touches is `UsbFinderC_ReadWriteDeviceData`, and
its single call site (`FUN_14017a610` → `FUN_14017aa70` at `0x14017a673`) is the
**firmware-upgrade** block sender: it builds a 0x10-byte packet prefixed with a timestamp
(year/month/day/hour/minute/second/day-of-week), appends a checksum via `FUN_14017a720`,
and sends it with `UsbFinderC_ReadWriteDeviceData`, retrying up to 5× while comparing the
7-byte echo. That is a bootloader/DFU write, not a config write.

## 2. What this means for your own software

You cannot "rebuild the save button" from this EXE — there isn't one. The write primitives
exist in `HIDUsb.dll` and are fully reversed below; you just have to wire them up yourself
(the vendor evidently shipped a read-only/monitor build, or the write path was compiled out
/ reserved for a different product variant). The good news: the framing is identical to the
read path, so writing is just the same 17-byte frame with a different command byte.

## 3. The write primitives (fully decoded)

### 3.1 `UsbServer_SetData(subtype, data, len)` — the generic mouse write
`HIDUsb.dll @ 0x180013840` (and the `CS_` export thunk `0x180013940`).

Builds the **same 17-byte frame as every other command** (corrected framing, see the
corrections box in REPORT.md):

```
frame[0]   0x08                                  report id
frame[1]   subtype (the command byte)
frame[2]   0x00                                  flags
frame[3..4] (address or zero, per command)
frame[5]   length (| 0x80 in long-range mode)
frame[6..15] data
frame[16]  checksum = (0x55 − sum(frame[0..15])) & 0xFF   (FUN_180010890)
```

It then pushes a 20-byte queue entry onto the mutex-guarded command vector
`DAT_18002D5C0/C8/D0`; `UsbServer_WriteCommand` @ `0x180011600` sends the **last 17
bytes** of that entry via `WriteFile(hOut, entry+3, 0x11, …)`, and the writer loop in
`UsbReaderWriterServer` @ `0x1800141A0` is what actually puts it on the wire.

The `subtype` byte is the command id. The DLL ships no constant table mapping subtypes to
config sections, but the read-side dispatcher (`FUN_180006C40`) tells you the layout the
device expects, and the config blob offsets (§5 of REPORT.md) are the flash addresses.

### 3.2 `UsbFinder_SetData(device, subtype, data, len)` — the dongle write
`HIDUsb.dll @ 0x180010130`. Same framing, but the command word is built as
`(subtype << 8) | 0x08` (`local_30 = CONCAT11(param_2, 8)`), i.e. a 16-bit command word
`0x08SS` where `SS` is the subtype. Data is copied at offset 6, checksum over 16 bytes,
then sent through `FUN_18000d3e0` — the shared HID transport that does
`WriteFile(hFeature, cmd, 0x11, …)` and matches the reply by checksum + `payload[1]`.

`UsbFinder_SetCommand(device, cmd, data, len, …)` @ `0x1800104b0` is the same with an
explicit 16-bit command word and optional reply capture.

### 3.3 Transport for both
`FUN_18000d3e0` @ `0x18000D3E0` (shared) and `FUN_18000F160` @ `0x18000F160` (the
`UsbFinderC_ReadWriteDeviceData` variant) both:
- open the feature handle (`CreateFileW` on the `vid_…&pid_…&mi_…&col…` path),
- `ReadFile(hIn, buf, 0x11, …)` with an overlapped event,
- `WriteFile(hOut, cmd, 0x11, …)` synchronously,
- wait up to 200 ms, verify the reply checksum (`FUN_180010890`) and that
  `reply[1] == cmd[1]`, retry up to `param_4+1` times.

So **writing is byte-for-byte the same wire format as reading** — only the command byte and
payload differ.

## 4. Macro & button serialization (the data formats)

These are the two helpers the read dispatcher uses to turn flash bytes into macro/key
objects. To *write* a macro you produce the buffer form with these functions.

### 4.1 `MacroKeyToBuffer(key, buf)` — serialize a macro to wire form
`HIDUsb.dll @ 0x18000A300`. Input `key` is a 0x200-byte macro object; output `buf` is the
compact on-flash form.

```
buf[0]      = key[0]                 // macro id / enable flag
buf[1..1+n] = key[1..1+n]            // n = key[0]  (name/payload bytes)
buf[0x1f]   = key[0x1f]              // key count K  (0..0x46, see BufferToMacroKey guard)
for i in 0..K-1:
    // each key event is 5 bytes on the wire:
    b = key_events[i].modifiers & 0x0F
    if key_events[i].state == 0:  b |= 0x80     // key-up / release
    elif state == 1:              b |= 0x40     // key-down / press
    buf[0x22 + i*5 + 0] = b        // modifier + press/release flag
    buf[0x22 + i*5 + 1] = key_events[i].keycode_low
    buf[0x22 + i*5 + 2] = key_events[i].keycode_high
    buf[0x22 + i*5 + 3] = key_events[i].delay_low    // delay before/after
    buf[0x22 + i*5 + 4] = key_events[i].delay_high
buf[0x20 + K*5] = checksum(bytes(buf, 0x1f, K*5+0x20))   // FUN_180010890
```

So each key event in a macro is **5 bytes**: `{modifier+pressflag, scan_low, scan_high,
delay_lo, delay_hi}`. The high nibble of byte 0 is the modifier mask; bits 7/6 encode
press (0x40) / release (0x80).

### 4.2 `BufferToMacroKey(buf, key)` — the inverse (read side)
`HIDUsb.dll @ 0x18000A3E0`. Validates `buf[0x1f]` (K) is in `[2, 0x46]` and that the
trailing checksum matches; if not, zeroes the macro. Then decodes the 5-byte events back
into the 0x200-byte object, splitting the modifier/pressflag nibble.

### 4.3 `ShortcutKeyToBuffer` / `BufferToShortcutKey` — multi-key shortcuts
`HIDUsb.dll @ 0x18000A120` / `0x18000A200`. Same idea, 3 bytes per key event
(`{modifier+pressflag, scan, …}`), used for the "shortcut key" assignments (the
`FireKey`/`GroupKey`/`addKey` classes in the EXE). The press/release encoding is the same
0x80/0x40 scheme.

### 4.4 Button map
The per-button assignment is **3 data bytes + 1 check byte** in the flash blob, in **two
layers** (`CS_ProtocolDataParser` @ `0x180007BF0`):
- **primary** at `+0x0C`, 8 buttons × stride 4 (3 data + 1 check), check =
  `(0x55 − sum(3 data bytes)) & 0xFF`;
- **secondary** at `+0x2C`, same shape (the second function of each key).

Each entry is `{type, code, arg}`: `type` selects the action (normal key, macro index,
DPI cycle, LED toggle, …), `code` the key/macro number, `arg` any parameter. This mirrors
`Config.ini`'s `KeyParamN=0xTT, 0xCC, 0xAA[, text]` (e.g. `KeyParam3=0x01, 0x00, 0x83`
is a normal key with arg `0x83` = DPI-cycle-ish; `KeyParam5=0x01, 0x00, 0x00, Ctrl+A` is
a macro assignment). `BufferToKeyFunMap` @ `0x180007930` validates a 4-byte button block
the same way.

## 5. How to actually build the write path

Since the EXE doesn't do it, here's the recipe for your own software, using the recovered
primitives:

1. **Read the current config** with flash reads (cmd `0x08`, 10 bytes/chunk from address
   0 — `ReadAllFlashData` = `ReadFalshData(0, 0xD8, 1)`) and parse it
   (`MouseConfigParser`/`ProtocolDataParser`) into a `FlashDataMap` — the module already
   does this.
2. **Edit** the in-memory map: button map at `+0x0C` (primary) / `+0x2C` (secondary),
   macros at `+0x300` (serialize each with `MacroKeyToBuffer`), the four DPI stages at
   `+0xC3/0xC8/0xCD/0xD2`, LED bar at `+0xA0`, DPI-LED at `+0x4C`.
3. **Re-serialize** the changed regions back into the flash layout — each field keeps its
   `byte + check` pairing; recompute check bytes with `(0x55 − sum) & 0xFF`
   (`FUN_180010890`'s algorithm).
4. **Write** the region with a **flash write (cmd `0x07`)**, 10 bytes/chunk, same frame as
   the read with the data in `[6..15]`:
   `[0]=0x08 [1]=0x07 [2]=0x00 [3]=addr_hi [4]=addr_lo [5]=len [6..15]=data [16]=ck`.
   There is **no separate "save" command** — the flash write *is* the save. (The generic
   `UsbServer_SetData` primitive exists but has zero callers and no verified subtype table;
   raw flash write is the path the open-source implementations of this protocol use.)
5. **Verify** by re-reading (cmd `0x08`) and comparing.

The one thing I could **not** verify against this binary is the exact write subtype byte
(`0x07`), because the shipped EXE never sends one. It comes from three independent
open-source implementations of this protocol family (dorsal/kr0mka AttackSharkF1Air,
Redragon M913 configurator, prodmutant Attack-Shark-X3), which agree on `0x08`=read /
`0x07`=write, 10 bytes/chunk, check byte `(0x55−v)`. Confirm against real hardware before
trusting it: try a small write (e.g. re-writing an unchanged button entry) and check the
device acks.

## 6. Confidence

- **High:** the EXE performs no config writes (complete import + call-site enumeration);
  the write primitives exist in the DLL and are fully framed; the macro/button/shortcut
  serialization formats (read directly from `MacroKeyToBuffer`/`BufferToMacroKey`/
  `ShortcutKeyToBuffer`); the shared HID transport; the read-side wire format, checksum
  (`0x55 − sum`, last byte), flash chunking and config offsets (instruction-level).
- **Inferred / not pinned:** the exact `0x07` write subtype and the write-frame data
  placement (no sample exists in this build — from three open-source implementations of
  this protocol family); whether the mouse accepts `UsbServer_SetData`-style writes vs.
  requiring raw flash writes; the `type`/`code` value table for button assignments; the
  byte-level semantics of battery/version responses; the exact split of the 5-byte macro
  key event (scan vs delay) — the press/release/modifier encoding is verified, the
  delay/scan split is inferred from the 8-byte source struct.

*Addresses in `HIDUsb.dll` (base `0x180000000`) unless prefixed `1400…` (the EXE).*
