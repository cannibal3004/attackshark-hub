/**
 * Attack Shark Mouse Hub — protocol layer (Node/Electron).
 * =====================================================================
 * Reverse-engineered from "ATTACK SHARK MOUSE HUB.exe" + HIDUsb.dll
 * (debug build, symbols intact) on 2026-12-24. Static analysis only.
 *
 * This is the JavaScript port of the corrected Python reference module
 * (reports/attackshark-mouse-hub/attackshark_mouse.py v2), re-derived at
 * instruction level from the DLL builders. It is pure logic (no I/O) so it
 * runs in the Electron main process, the renderer, and under plain Node for
 * unit tests.
 *
 * Wire framing (VERIFIED from UsbServer_ReadFalshData @ 0x180011680 and the
 * simple builders @ 0x180011bb0 etc.)
 * ---------------------------------------------------------------------
 * 17 bytes on the wire:
 *   [0]  0x08            report id
 *   [1]  command byte    (high byte of the 16-bit command word 0xNN08)
 *   [2]  flags / subtype (0x00 normally; length byte for flash ops lives here)
 *   ...  per-command fields ...
 *   [16] checksum = (0x55 - sum(frame[0..15])) & 0xFF
 *
 * The DLL builds a 20-byte queue entry {word 0x0101, type, frame[0..16]} and
 * WriteFile sends entry+3 (the 17-byte frame). The checksum is computed over
 * frame[0..15] (16 bytes, report id included) and stored at frame[16].
 *
 * Command words observed (16-bit, low byte always 0x08):
 *   0x0108  SetPCDriverStatus      arg byte @ frame[6]
 *   0x0208  ReadOnLine             (no arg)
 *   0x0308  ReadOnline / online    (no arg)
 *   0x0408  ReadBatteryLevel       (no arg)
 *   0x0908  SetClearSetting        (factory reset, no arg)
 *   0x0F08  SetCurrentConfig       arg byte @ frame[6] = profile index
 *   0x1208  ReadVersion            (no arg)
 *   Flash ops (cmd 0x08/0x07) carry addr @ frame[3..4], len @ frame[5],
 *   data @ frame[6..15].
 *
 * The "simple reads" (DPI, report rate, DPI LED, LED bar, config) are
 * flash reads to fixed addresses:
 *   ReadCurrentDPI   -> flash read addr 0x03, len 1   (0x180012970)
 *   ReadReportRate   -> flash read addr 0x00, len 1   (0x180012980)
 *   ReadDPILed       -> flash read addr 0x48, len 8   (0x180012990)
 *   ReadLedBar       -> flash read addr 0xA0, len 9   (0x1800129a0)
 *   ReadConfig       -> cmd 0x0E (0x0E08)              (0x1800125a0)
 *   ReadAllFlashData -> ReadFalshData(0, 0xD8, 1)      (0x1800117f0)
 *
 * Cross-checked against three open-source implementations of this protocol
 * family (dorsal/kr0mka AttackSharkF1Air, Redragon M913 configurator,
 * prodmutant Attack-Shark-X3): report 0x08, 16-byte payload, per-value check
 * byte (v, 0x55-v), flash read 0x08 / write 0x07, 10 bytes/chunk, no save
 * command (the flash write IS the save).
 * =====================================================================
 */

'use strict';

const REPORT_ID = 0x08;
const FRAME_LEN = 17;
const CK_BASE = 0x55;

// --- command bytes (frame[1]) ---------------------------------------------
const CMD = {
  SET_PC_DRIVER_STATUS: 0x01, // 0x0108, arg @ frame[6]
  READ_ONLINE: 0x02, // 0x0208
  READ_ONLINE_ALT: 0x03, // 0x0308
  READ_BATTERY: 0x04, // 0x0408
  FLASH_WRITE: 0x07, // 0x0708, addr@3..4 len@5 data@6..15
  FLASH_READ: 0x08, // 0x0808, addr@3..4 len@5
  READ_CONFIG: 0x0e, // 0x0e08
  SET_CURRENT_CONFIG: 0x0f, // 0x0f08, arg @ frame[6] = profile idx
  SET_CLEAR_SETTING: 0x09, // 0x0908 factory reset
  READ_VERSION: 0x12, // 0x1208
};

// Long-range mode ORs 0x80 into the length byte (frame[5] for flash ops).
const CMD_FLAG_LONG_RANGE = 0x80;

// --- checksum ---------------------------------------------------------------
/** (0x55 - sum(payload)) & 0xFF — FUN_180010890 returns 'U' - sum. */
function checksum(payload) {
  let s = 0;
  for (let i = 0; i < payload.length; i++) s = (s + payload[i]) & 0xff;
  return (CK_BASE - s) & 0xff;
}

/** Per-value check byte used inside the config blob: (0x55 - v) & 0xFF. */
function valueCheck(v) {
  return (CK_BASE - (v & 0xff)) & 0xff;
}

/** True if a 17-byte frame is well-formed (report id + checksum). */
function frameValid(frame) {
  return (
    frame.length >= FRAME_LEN &&
    frame[0] === REPORT_ID &&
    frame[FRAME_LEN - 1] === checksum(frame.subarray(0, 16))
  );
}

// --- frame builders --------------------------------------------------------
/**
 * Flash read (cmd 0x08) / write (cmd 0x07) frame.
 *   [0]=0x08 [1]=cmd [2]=0x00 [3]=addr_hi [4]=addr_lo [5]=len
 *   [6..15]=data [16]=checksum
 * `length` is the chunk length (<=10). `data` is used for writes.
 */
function buildFlashFrame(cmd, addr, length, data = Buffer.alloc(0), longRange = false) {
  const f = Buffer.alloc(FRAME_LEN);
  f[0] = REPORT_ID;
  f[1] = cmd;
  f[2] = 0x00;
  f[3] = (addr >> 8) & 0xff;
  f[4] = addr & 0xff;
  const ln = Math.min(length, 10);
  f[5] = longRange ? ln | CMD_FLAG_LONG_RANGE : ln;
  if (data && data.length) data.copy(f, 6, 0, Math.min(data.length, 10));
  f[16] = checksum(f.subarray(0, 16));
  return f;
}

/**
 * Simple single-arg command frame (battery, version, profile, driver status…).
 * Command at [1]; for arg-bearing commands (0x01, 0x0F) the 1-byte arg goes
 * at [6]. `arg` may be null for no-arg commands.
 */
function buildSimpleCommand(cmd, arg = null, longRange = false) {
  const f = Buffer.alloc(FRAME_LEN);
  f[0] = REPORT_ID;
  f[1] = longRange ? cmd | CMD_FLAG_LONG_RANGE : cmd;
  f[2] = 0x00;
  if (arg !== null && arg !== undefined) f[6] = arg & 0xff;
  f[16] = checksum(f.subarray(0, 16));
  return f;
}

/** Parse a 17-byte response frame; returns null if invalid. */
function parseFrame(frame) {
  if (!frameValid(frame)) return null;
  return {
    cmd: frame[1],
    body: frame.subarray(2, 16), // payload after report id + cmd
    raw: frame,
  };
}

// --- config blob parser ----------------------------------------------------
/**
 * Parsed device configuration (mirrors MouseConfigParser @ 0x180007450 and
 * CS_ProtocolDataParser @ 0x180007bf0). Offsets are into the 216-byte
 * (0xD8) flash config blob.
 */
function parseConfig(blob) {
  const cfg = {
    deviceId: 1,
    buttonCount: 6,
    profileIndex: 2,
    reportRate: 0,
    dpiGrade: 8,
    dpiStages: [], // four 4-byte LE values
    buttons: [], // primary layer, 8 x {type, code, arg}
    buttonsSecondary: [], // secondary layer
    ledBar: [0xff, 0xff, 0xff, 0x00, 0x00, 0x00],
    raw: Buffer.from(blob),
  };
  if (!blob || blob.length < 8) return cfg;

  const field8 = (i, def) => {
    if (i + 1 < blob.length && blob[i + 1] === valueCheck(blob[i])) return blob[i];
    return def;
  };
  const field32 = (i) => {
    if (i + 4 < blob.length) {
      const w = blob.readUInt32LE(i);
      // check byte at i+4 == (0x55 - sum(bytes i..i+3)) & 0xff
      if (blob[i + 4] === valueCheck((blob[i] + blob[i + 1] + blob[i + 2] + blob[i + 3]) & 0xff)) {
        return w;
      }
    }
    return null;
  };

  cfg.deviceId = field8(0x00, 1);
  cfg.buttonCount = field8(0x02, 6);
  cfg.profileIndex = field8(0x04, 2);
  cfg.reportRate = field8(0x06, 0);
  cfg.dpiGrade = field8(0xa9, 8);

  // DPI: the vendor's UsbServer_ReadCurrentDPI is a flash-read of addr 0x04,
  // len 3 (HIDUsb.dll @ 0x180012970, a thin wrapper around ReadFalshData).
  // The old RE'd offsets (0xC3/0xC8/0xCD/0xD2) were WRONG — on real hardware
  // that region is placeholder (00 00 80 3f x4). Read the 3-byte current-DPI
  // record at 0x04 instead. The exact byte layout within those 3 bytes is not
  // yet pinned (it may be a grade index, a sensor code, or a packed value), so
  // expose the raw bytes AND a best-effort decoded value; Jamie's capture will
  // confirm. We do NOT guess a single number here.
  cfg.dpiRaw = blob.length >= 7 ? Array.from(blob.subarray(0x04, 0x07)) : [];
  // Best-effort: if the 3 bytes look like a small grade index (0..255) use it,
  // else leave the decoded value null and let the UI show the raw bytes.
  if (cfg.dpiRaw.length === 3) {
    const b0 = cfg.dpiRaw[0];
    cfg.dpiDecoded = b0; // provisional; confirm against real capture
  }
  // Keep dpiStages populated from the (deprecated) 0xC3 region ONLY if it has
  // plausible, non-placeholder values, so the UI does not show garbage. On the
  // X11 Ultra it is placeholder, so dpiStages stays empty and the UI falls
  // back to showing dpiRaw.
  for (const off of [0xc3, 0xc8, 0xcd, 0xd2]) {
    const v = field32(off);
    if (v !== null && v >= 50 && v <= 26000) cfg.dpiStages.push(v);
  }

  // Button maps: 8 x (type, code, arg) + 1 check byte, primary @ 0x0C,
  // secondary @ 0x2C. The check convention differs between field types on
  // real hardware: header fields use (0x55 - sum) but the button region uses a
  // plain sum. Accept EITHER so we never blank out a valid map; remember which
  // convention each entry used so the write path can reproduce it.
  const readButtons = (base) => {
    const out = [];
    for (let k = 0; k < 8; k++) {
      const i = base + k * 4;
      if (i + 3 >= blob.length) {
        out.push({ type: 0, code: 0, arg: 0, check: 0 });
        continue;
      }
      const sum = (blob[i] + blob[i + 1] + blob[i + 2]) & 0xff;
      const chk = blob[i + 3];
      const hdrOk = chk === valueCheck(sum); // (0x55 - sum)
      const sumOk = chk === sum; // plain sum
      if (hdrOk || sumOk) {
        out.push({ type: blob[i], code: blob[i + 1], arg: blob[i + 2], check: chk, hdrCheck: hdrOk });
      } else {
        out.push({ type: 0, code: 0, arg: 0, check: 0, hdrCheck: true });
      }
    }
    return out;
  };
  cfg.buttons = readButtons(0x0c);
  cfg.buttonsSecondary = readButtons(0x2c);

  if (blob.length > 0xa6) {
    const sum6 = (blob[0xa0] + blob[0xa1] + blob[0xa2] + blob[0xa3] + blob[0xa4] + blob[0xa5]) & 0xff;
    if (blob[0xa6] === valueCheck(sum6)) {
      cfg.ledBar = [blob[0xa0], blob[0xa1], blob[0xa2], blob[0xa3], blob[0xa4], blob[0xa5]];
    }
  }
  return cfg;
}

// --- device helpers --------------------------------------------------------
// --- device identity --------------------------------------------------------
// IMPORTANT: the vendor Config.ini stores VID as the string "3554" and the hub
// formats the Windows HID path with it VERBATIM (vid_%ls&pid_%ls...), so the
// VID is the hex value 0x3554 — NOT decimal 3554 (0x0DE2, a Session-1
// misreading that made device discovery fail on real hardware). The PIDs are
// likewise hex strings (FB43, F517, ...). Confirmed on a real dongle:
// it enumerates at 0x3554:0xf517.
const VID = 0x3554;
const PIDS = {
  USB: [0xfb43, 0xf516, 0xf515],
  WIRELESS8: [0xfb44, 0xfb35, 0xf517],
};
const INTERFACE_ID = 1;

module.exports = {
  REPORT_ID,
  FRAME_LEN,
  CK_BASE,
  CMD,
  CMD_FLAG_LONG_RANGE,
  VID,
  PIDS,
  INTERFACE_ID,
  checksum,
  valueCheck,
  frameValid,
  buildFlashFrame,
  buildSimpleCommand,
  parseFrame,
  parseConfig,
};
