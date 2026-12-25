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

/**
 * VENDOR FIELD-WRITE frame (cmd 0x07) — the REAL write path.
 *
 * Discovered by decompiling the vendor's ProtocolDataUpdate (FUN_180007ea0)
 * and ProtocolDataCompareUpdate (FUN_18000a110) in HIDUsb.dll. The vendor does
 * NOT write to raw flash addresses; it writes to NAMED FIELDS by index:
 *
 *   [0]=0x08 [1]=0x07 [2]=0x00 [3]=0x00 [4]=FIELD_IDX [5]=LEN
 *   [6..]=DATA [16]=checksum
 *
 * frame[4] is a FIELD INDEX (not an address low byte). The device firmware
 * maps each field index to its own internal config slot. Unknown indices are
 * silently ignored (the frame is echoed back but nothing changes) — this is
 * exactly why our earlier raw-address write (addr at [3..4]) failed on real
 * hardware: 0x06 is not a valid field index.
 *
 * Valid field indices (from ProtocolDataUpdate, with their data lengths):
 *   0x00 polling rate (2)      0x02 DPI stage count (2)   0x04 aux (2)
 *   0x06..0x0a unused (2)      0x4c/0x4e/0x50 field (2)   0x52 field (7)
 *   0xa0 LED bar (2)           0xa7 LED bar mode (4)      0xa9 dpi grade (2)
 *   0xab..0xbf fields (2)      0xc1/0xc3/0xc8/0xcd fields (5)   0xd2 field (4)
 *
 * `data` is the field payload (value + check bytes for 2-byte fields).
 * `longRange` ORs 0x80 into the length byte, matching the vendor's
 * DAT_18002b531 long-range mode.
 */
function buildFieldWrite(fieldIdx, data, longRange = false) {
  const f = Buffer.alloc(FRAME_LEN);
  f[0] = REPORT_ID;
  f[1] = CMD.FLASH_WRITE; // 0x07
  f[2] = 0x00;
  f[3] = 0x00; // vendor always puts 0 here (NOT an address)
  f[4] = fieldIdx & 0xff; // FIELD INDEX
  const ln = Math.min(data.length, 10);
  f[5] = longRange ? ln | CMD_FLAG_LONG_RANGE : ln;
  data.copy(f, 6, 0, ln);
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
 *   0x02 dpiStageCount (byte + check) — the ACTIVE DPI stage count (1-6).
 *        Verified by Jamie's stage-count dropdown dumps (2026-12-25):
 *        dropdown 6/5/4/3 -> 0x02 = 06/05/04/03, check OK each time. The six
 *        stage RECORDS at 0x0C..0x23 stay stored regardless; only the first
 *        0x02 stages are active. (Was mislabelled "button_count" — the mouse
 *        has 6 buttons AND 6 stages by default, so the byte was always 06
 *        until the dropdown experiment distinguished them.)
 *   0x04 (byte + check; 0 on all firmware up to 25600. Was 05 in one early
 *        42000-era dump — likely written by the vendor software's "long-range"
 *        path or leftover state; not part of the stage encoding, proven by the
 *        later 42000 dump where 0x04=00 still stored the correct value.)
 *   0x06 (byte + check; unused / zero on this firmware)
 *   0x0C 6 x DPI stage records, stride 4: {code, code, mode, check}
 *        ALL SIX are real stages (1-6). FINAL encoding, verified against 13
 *        controlled official-software dumps — byte 2 is a MODE byte, NOT zero:
 *          mode 0x00:  DPI =  50*(code+1)        range    50..12800, step 50
 *          mode 0x44:  DPI =  50*(code+1) + 12800 range 12850..25600, step 50
 *          mode 0x55:  DPI = 100*(code+1) + 25600 range 25700..51200, step 100
 *        code duplicated in bytes 0+1; check = (0x55-(code+code+mode))&0xff.
 *        Verified (set -> record -> decoded):
 *          50    -> 00 00 00 55 -> 50        12800 -> ff ff 00 57 -> 12800
 *          12850 -> 00 00 44 11 -> 12850     24000 -> df df 44 53 -> 24000
 *          25600 -> ff ff 44 13 -> 25600     38400 -> 7f 7f 55 02 -> 38400
 *          42000 -> a3 a3 55 ba -> 42000      3600 -> 47 47 00 c7 -> 3600
 *        Mode 0x55's +25600 base and step 100 match Config.ini DPIRange's
 *        26100..42000/100 segment (code 4 = 26100). Two earlier wrong models:
 *        "mod-256 wrap" (garbled 24000 as 11200) and "a3 a3 55 = marker".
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
const DPI_BASE = 0x0c; // 6 stage records, stride 4
const DPI_STAGE_COUNT = 6; // all six are real stages (1-6)
const DPI_LED_BASE = 0x2c; // 8 DPI-LED colour records, stride 4
const BUTTON_BASE = 0x60; // button/action records, stride 4

// Vendor DPI grade table (Config.ini DPIGrade). Reference only — stage values
// are stored with the mode-byte encoding below, not by grade index.
const DPI_GRADE_TABLE = [1200, 2400, 3200, 5600, 8000, 42000, 6000, 8000];

// --- DPI stage encoding (FINAL, verified vs 13 official-software dumps) ---
// A stage record is {code, code, mode, check}. The mode byte selects the
// range; the code is the position within it:
//   mode 0x00: DPI =  50*(code+1)          50..12800,  step 50
//   mode 0x44: DPI =  50*(code+1) + 12800  12850..25600, step 50
//   mode 0x55: DPI = 100*(code+1) + 25600  25700..51200, step 100
// Verified: 50->00 00 00, 12800->ff ff 00, 12850->00 00 44, 24000->df df 44,
// 25600->ff ff 44, 38400->7f 7f 55, 42000->a3 a3 55, 3600->47 47 00.
const DPI_MODES = [
  { mode: 0x00, base: 0, step: 50, max: 12800 },
  { mode: 0x44, base: 12800, step: 50, max: 25600 },
  { mode: 0x55, base: 25600, step: 100, max: 51200 },
];

/**
 * Decode a DPI stage record {b0, b2} to a DPI value.
 * mode = b2 (range selector), value = base + step*(b0+1).
 */
function dpiStageToValue(b0, modeByte) {
  const m = DPI_MODES.find((m) => m.mode === modeByte);
  if (!m) return null;
  return m.base + m.step * (b0 + 1);
}
/**
 * Encode a DPI value to a stage record {b0, mode}. Picks the smallest mode
 * whose range contains the value; null if outside 50..51200 or off-step.
 */
function dpiValueToStage(dpi) {
  for (const m of DPI_MODES) {
    if (dpi >= m.step && dpi <= m.max && (dpi - m.base) % m.step === 0) {
      return { b0: (dpi - m.base) / m.step - 1, mode: m.mode };
    }
  }
  return null;
}

// Legacy single-byte helpers (stage codes 0..255 with mode 0). Kept for
// compatibility; prefer dpiStageToValue/dpiValueToStage.
function dpiCodeToValue(code) {
  return (code + 1) * 50;
}
function dpiValueToCode(dpi) {
  const s = dpiValueToStage(dpi);
  return s ? s.b0 : null;
}
// --- polling rate (flash 0x00) ---------------------------------------------
// Vendor mapping, VERIFIED two ways (2026-12-25):
//  1. Jamie's A/B flash dumps: official set 2000Hz -> byte 0x10, 4000Hz -> 0x20.
//  2. The vendor's own Language/en.json "ReportRates" table (mouse/sensor):
//       value 8 -> 125Hz, 4 -> 250Hz, 2 -> 500Hz, 1 -> 1000Hz,
//       16 -> 2000Hz, 32 -> 4000Hz, 64 -> 8000Hz
//     (the vendor UI sends/stores these `value` bytes directly).
// The low rates count DOWN the bit positions (1000/2^n), the high rates count
// UP (125*2^n). NOTE: this mapping is SELF-INVERSE on the valid set, so
// encode and decode are the same lookup. The earlier "Hz/125" rule was an
// unverified guess and swapped the four low rates (125<->1000, 250<->500);
// Jamie caught it by setting each rate in our app and reading it in the
// official software. Bytes outside the table are undefined on this firmware.
const POLL_HZ_TABLE = [
  { byte: 0x01, hz: 1000 },
  { byte: 0x02, hz: 500 },
  { byte: 0x04, hz: 250 },
  { byte: 0x08, hz: 125 },
  { byte: 0x10, hz: 2000 },
  { byte: 0x20, hz: 4000 },
  { byte: 0x40, hz: 8000 },
];

/** Decode the polling-rate byte at flash 0x00 to Hz. null if not a valid byte. */
function pollByteToHz(v) {
  const e = POLL_HZ_TABLE.find((e) => e.byte === (v & 0xff));
  return e ? e.hz : null;
}
/** Encode a polling rate in Hz to the byte at flash 0x00. null if not a valid rate. */
function pollHzToByte(hz) {
  const e = POLL_HZ_TABLE.find((e) => e.hz === hz);
  return e ? e.byte : null;
}

function parseConfig(blob) {
  const cfg = {
    pollingHz: 1000,
    dpiStageCount: 6, // active DPI stages (1-6); records beyond it stay stored
    profileIndex: 0, // 0-based; read from blob[0x4C] (1-based) - 1 below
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

  // 0x00 = polling rate. Vendor table (Language/en.json ReportRates, confirmed
  // by Jamie's A/B dumps): byte 1=1000, 2=500, 4=250, 8=125, 16=2000, 32=4000,
  // 64=8000 Hz. Bytes outside the table decode to null (unknown).
  cfg.pollingHz = pollByteToHz(field8(0x00, 8));
  // 0x02 = ACTIVE DPI stage count (1-6), verified by the dropdown dumps.
  cfg.dpiStageCount = field8(0x02, 6);
  // 0x04 = auxiliary byte (0 on all firmware <= 25600; was 05 in one early
  // 42000-era dump — see header notes. Not part of the stage encoding.)
  cfg.aux04 = field8(0x04, 0);
  cfg.dpiGrade = field8(0xa9, 8);
  // 0x4C = profile index (1-based in the blob; stored 0-based here so the UI
  // dropdown comparison `profileIndex === i` works directly). Confirmed by
  // Jamie's 4-profile dump: P1 blob[0x4C]=0x01, P2 blob[0x4C]=0x02. The
  // vendor's ProtocolDataCompareUpdate writes field 0x4C when the profile
  // index changes (struct offset 0x54 -> field 0x4C, len 2, {value, check}).
  cfg.profileIndex = Math.max(0, field8(0x4c, 1) - 1);

  // DPI stages: ALL SIX records (0x0C..0x23) are real stages. Record =
  // {code, code, mode, check}; mode selects the range (0x00: 50..12800 step 50,
  // 0x44: 12850..25600 step 50, 0x55: 25700..51200 step 100). Verified against
  // 13 controlled official-software dumps — decode always reproduces the value
  // the official software shows.
  for (let k = 0; k < DPI_STAGE_COUNT; k++) {
    const rec = readRec(DPI_BASE + k * 4);
    if (rec) {
      cfg.dpiStageRaw.push({ code: rec.b0, mode: rec.b2, check: rec.check });
      cfg.dpiStages.push(dpiStageToValue(rec.b0, rec.b2));
    } else {
      cfg.dpiStageRaw.push(null);
      cfg.dpiStages.push(null);
    }
  }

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
  DPI_STAGE_COUNT,
  DPI_LED_BASE,
  BUTTON_BASE,
  DPI_GRADE_TABLE,
  DPI_MODES,
  dpiStageToValue,
  dpiValueToStage,
  dpiCodeToValue,
  dpiValueToCode,
  pollByteToHz,
  pollHzToByte,
  checksum,
  valueCheck,
  frameValid,
  buildFlashFrame,
  buildFieldWrite,
  buildSimpleCommand,
  parseFrame,
  parseConfig,
};
