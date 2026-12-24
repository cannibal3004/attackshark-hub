# Attack Shark Hub — open configurator

An Electron app for the ATTACK SHARK wireless mouse, built on a protocol
reverse-engineered from the vendor's `ATTACK SHARK MOUSE HUB.exe` +
`HIDUsb.dll` (static analysis only — see `reports/attackshark-mouse-hub/`
for the full RE report). Runs on **Windows and Linux**.

> ⚠️ **This is a clean-room reimplementation for interoperability.** It is not
> affiliated with ATTACK SHARK. Use it on hardware you own. The vendor's own
> hub is read-only in this build; this app adds the write path (see below).

## What it does

- **Status** — battery (mV + %), firmware version, profile selector, factory reset.
- **Buttons** — edit the 8-button map (type / code / arg per button) and write it.
- **DPI** — four DPI stages stored in flash.
- **Macros** — 16 macro slots (hex editor; the exact key-event encoding is
  inferred — confirm on hardware before trusting).
- **Lighting** — LED bar + DPI LED.
- **Raw flash** — direct hex read/write of the device flash, for verification
  and advanced use.

## The protocol (short version)

17-byte USB HID frames: `[0]=0x08` report id, `[1]=command`, flash ops carry
`addr@[3..4]`, `len@[5]`, `data@[6..15]`, and `[16]=checksum` where
`checksum = (0x55 − sum(frame[0..15])) & 0xFF`.

The whole configuration lives in flash (216-byte blob at address 0, fetched
10 bytes at a time). **There is no "save" command — writing flash *is* the
save.** To change anything: read the region, edit it (recomputing each field's
check byte), write it back.

Command bytes (high byte of the 16-bit command word `0xNN08`):
`0x01` driver-status, `0x02/0x03` online, `0x04` battery, `0x07` flash-write,
`0x08` flash-read, `0x09` factory-reset, `0x0E` config, `0x0F` profile,
`0x12` version.

Full details, addresses, and the reasoning are in
`reports/attackshark-mouse-hub/REPORT.md` and `REPORT-write-path.md`.

## Running it

```bash
npm install          # installs electron + (optional) node-hid
npm run start:mock   # demo mode — built-in simulator, no hardware needed
npm start            # hardware mode — talks to the real mouse over node-hid
npm test             # protocol + device unit tests (plain Node, no Electron)
```

- **Demo mode** (`npm run start:mock`) runs against an in-process flash
  simulator so you can explore the UI without a mouse.
- **Hardware mode** needs `node-hid` built for your Electron version:
  `npm run rebuild` (runs `electron-rebuild -f -w node-hid`). On Windows this
  usually just works; on Linux you may need `sudo apt install libudev-dev`
  and udev rules for the device (VID `0x0de2`).
- **Device not found?** The connect flow probes every HID interface matching
  the VID/PID (node-hid reports IDs as *signed* 16-bit values on Windows —
  the app normalises them, so `0xf517` arriving as `-2793` still matches).
  If it still fails, the error now lists every HID device Windows can see —
  check that your mouse/receiver appears there (Device Manager → Human
  Interface Devices). The mouse and the receiver may enumerate under
  *different* PIDs; if yours doesn't match the known list above, tell us the
  VID:PID it shows and we'll add it.

## Device identity

- VID `0x0de2` (3554)
- PIDs: USB `0xfb43 / 0xf516 / 0xf515`, Wireless8 `0xfb44 / 0xfb35 / 0xf517`
- Mouse MCU: nRF52840 · Dongle MCU: CX52660

## Project layout

```
src/protocol.js   pure protocol logic (frames, checksum, config parser) — no I/O
src/device.js     MockDevice + node-hid transport + ConnectionManager
src/main.js       Electron main process + IPC bridge
src/preload.js    contextBridge (renderer never touches node-hid)
renderer/         UI (index.html, app.js, styles.css)
test/run-tests.js protocol + device tests (validates against the RE'd frames)
```

## Honest caveats

- The **flash-write command byte (`0x07`)** and write-frame data placement come
  from three open-source implementations of this protocol family, not from the
  vendor binary (whose hub never writes config). Verify on real hardware with a
  small write before trusting it.
- **Macro key-event encoding** (scan vs delay split) is inferred; confirm on hardware.
- **Battery/version response byte semantics** are inferred from the mV curve.
- Not tested against real hardware by the author (static analysis + simulator only).

## License

MIT. Do whatever, no warranty.
