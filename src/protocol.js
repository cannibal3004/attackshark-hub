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
 * Parsed device configuration. Offsets are into the 216-byte (0xD8) flash
 * config blob. CONFIRMED against Jamie's real hardware via controlled A/B
 * flash diffs (2026-12-24) — change one setting in the official software, dump
 * flash, diff:
 *
 *   0x00 polling rate = Hz / 125   (byte + 0x55-value check)
 *        verified: 4000Hz->0x20(32), 2000Hz->0x10(16). NOT device_id (an
 *        earlier misreading); it changes with the polling-rate setting.
 *   0x02 button_count (byte + check)
 *   0x04 high-DPI grade selector for the ACTIVE stage (byte + check).
 *        0 = the active stage value fits the 8-bit code (<=12800) and is stored
 *        normally at 0x20. Non-zero = the active stage is a high-DPI grade: the
 *        value is DPIGrade[0x04] (Config.ini table [1200,2400,3200,5600,8000,
 *        42000,6000,8000]) and the 0x20 record becomes a marker (a3 a3 55).
 *        Verified: setting the active stage to 42000 wrote 0x04=05 (=
 *        DPIGrade[5] = 42000).
 *   0x06 (byte + check; unused / zero on this firmware)
 *   0x0C DPI stage records, stride 4: {code, code, 0, check}
 *        Records 0-4 (0x0C..0x1F) = the 5 FIXED stages: DPI = (code+1)*50,
 *        code duplicated in bytes 0+1, check = (0x55-(code+code))&0xff.
 *        Verified: 1000->13 13 00 2f, 1600->1f 1f 00 17.
 *        Record 5 (0x20) = the CURRENT/ACTIVE stage value (what the UI's
 *        "stage 6" edits). Same (code+1)*50 encoding when 0x04==0; a marker
 *        when 0x04!=0 (value then comes from DPIGrade[0x04]).
 *   0x2C 8 x DPI-LED colour records, stride 4: {R, G, B, 0x55-sum check}
 *        (verified: red/green/blue/yellow/cyan/magenta match the software)
 *   0x60 button/action records, stride 4: {type, code, arg, 0x55-sum check}
 *        verified: wheel-click->right-click changed the record at 0x68 from
 *        {01,04,00,50} to {01,02,00,52}. Codes 01/02/04/08/10 = button IDs.
 *   0xA0 LED bar: 6 bytes + 0x55-sum check @0xA6, mode byte @0xA7 + check @0xA8
 *   0xA9 dpi grade (current-stage index)
 *
 * The old RE'd "four 4-byte DPI stages at 0xC3/0xC8/0xCD/0xD2" were WRONG —
 * that region is placeholder (00 00 80 3f x4) on real firmware.
 */
const DPI_BASE = 0x0c; // 5 fixed stage records + 1 active-stage record, stride 4
const DPI_FIXED_COUNT = 5; // records 0-4 are the fixed stages; record 5 is active
const DPI_LED_BASE = 0x2c; // 8 DPI-LED colour records, stride 4
const BUTTON_BASE = 0x60; // button/action records, stride 4

// Vendor DPI grade table (Config.ini DPIGrade). Used when 0x04 (the active
// stage's high-DPI selector) is non-zero: the active value is
// DPIGrade[index], not (code+1)*50.
const DPI_GRADE_TABLE = [1200, 2400, 3200, 5600, 8000, 42000, 6000, 8000];

/** Decode a DPI stage code byte to a DPI value: (code + 1) * 50. */
function dpiCodeToValue(code) {
  return (code + 1) * 50;
}
/** Encode a DPI value to a stage code byte: (DPI / 50) - 1, clamped to 0..255. */
function dpiValueToCode(dpi) {
  const code = Math.round(dpi / 50) - 1;
  return Math.max(0, Math.min(255, code));
}
/** Decode the polling-rate byte at 0x00 to Hz: value * 125. */
function pollByteToHz(v) {
  return v * 125;
}
/** Encode a polling rate in Hz to the byte at 0x00: Hz / 125, clamped 0..255. */
function pollHzToByte(hz) {
  return Math.max(0, Math.min(255, Math.round(hz / 125)));
}

function parseConfig(blob) {
  const cfg = {
    pollingHz: 1000,
    buttonCount: 6,
    profileIndex: 2,
    dpiGrade: 8,
    dpiStages: [], // decoded DPI values, one per stage record
    dpiStageRaw: [], // raw {code, check} per stage record
    dpiLeds: [], // {r,g,b,check} per colour record
    buttons: [], // {type, code, arg, check} per button record
    ledBar: [0xff, 0xff, 0xff, 0x00, 0x00, 0x00],
    raw: Buffer.from(blob),
  };
  if (!blob || blob.length < 8) return cfg;

  const field8 = (i, def) => {
    if (i + 1 < blob.length && blob[i + 1] === valueCheck(blob[i])) return blob[i];
    return def;
  };
  /** Read a stride-4 record {b0,b1,b2,check} with a 0x55-sum check; null if bad. */
  const readRec = (i) => {
    if (i + 3 >= blob.length) return null;
    const sum = (blob[i] + blob[i + 1] + blob[i + 2]) & 0xff;
    if (blob[i + 3] !== valueCheck(sum)) return null;
    return { b0: blob[i], b1: blob[i + 1], b2: blob[i + 2], check: blob[i + 3] };
  };

  // 0x00 = polling rate (Hz/125), verified by the 4000->2000 diff.
  cfg.pollingHz = pollByteToHz(field8(0x00, 8));
  cfg.buttonCount = field8(0x02, 6);
  // 0x04 = high-DPI grade selector for the ACTIVE stage. 0 = the active value
  // fits the 8-bit code (<=12800) and is stored at 0x20; non-zero = the active
  // value is DPIGrade[0x04] and 0x20 is a marker. Verified: active=42000 -> 0x04=05.
  cfg.dpiGradeIndex = field8(0x04, 0);
  cfg.dpiGrade = field8(0xa9, 8);

  // DPI stages: records 0-4 (0x0C..0x1F) are the 5 FIXED stages, record 5
  // (0x20) is the CURRENT/ACTIVE stage value (what the UI's "stage 6" edits).
  // Fixed stages: DPI = (code+1)*50. Active stage: same encoding when 0x04==0,
  // else DPIGrade[0x04] (the 0x20 record is then a marker).
  const gradeDpi =
    cfg.dpiGradeIndex > 0 && cfg.dpiGradeIndex < DPI_GRADE_TABLE.length
      ? DPI_GRADE_TABLE[cfg.dpiGradeIndex]
      : null;
  for (let k = 0; k < 6; k++) {
    const rec = readRec(DPI_BASE + k * 4);
    if (rec) {
      cfg.dpiStageRaw.push({ code: rec.b0, check: rec.check });
      // Record 5 = active stage: use the grade-table value when a high-DPI
      // grade is selected; otherwise the normal (code+1)*50.
      if (k === DPI_FIXED_COUNT && gradeDpi != null) {
        cfg.dpiStages.push(gradeDpi);
      } else {
        cfg.dpiStages.push(dpiCodeToValue(rec.b0));
      }
    } else {
      cfg.dpiStageRaw.push(null);
      cfg.dpiStages.push(null);
    }
  }
  // Expose the active-stage value separately for clarity in the UI.
  cfg.activeDpi = cfg.dpiStages[DPI_FIXED_COUNT];

  // DPI LED colours: 8 records at 0x2C, stride 4 (R,G,B + check).
  for (let k = 0; k < 8; k++) {
    const rec = readRec(DPI_LED_BASE + k * 4);
    if (rec) {
      cfg.dpiLeds.push({ r: rec.b0, g: rec.b1, b: rec.b2, check: rec.check });
    } else {
      cfg.dpiLeds.push(null);
    }
  }

  // Button/action records: stride 4 at 0x60, {type, code, arg, check}.
  // Read until a record fails its check (terminator) or we hit 16 records.
  for (let k = 0; k < 16; k++) {
    const i = BUTTON_BASE + k * 4;
    if (i + 3 >= blob.length) break;
    const rec = readRec(i);
    if (!rec) break; // terminator / end of button region
    // Skip fully-empty records (type 0) but keep reading past them.
    if (rec.b0 === 0 && rec.b1 === 0 && rec.b2 === 0) continue;
    cfg.buttons.push({ type: rec.b0, code: rec.b1, arg: rec.b2, check: rec.check });
  }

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
  DPI_BASE,
  DPI_FIXED_COUNT,
  DPI_LED_BASE,
  BUTTON_BASE,
  DPI_GRADE_TABLE,
  dpiCodeToValue,
  dpiValueToCode,
  pollByteToHz,
  pollHzToByte,
  checksum,
  valueCheck,
  frameValid,
  buildFlashFrame,
  buildSimpleCommand,
  parseFrame,
  parseConfig,
};
