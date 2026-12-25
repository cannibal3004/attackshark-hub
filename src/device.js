/**
 * Attack Shark Mouse Hub — device layer.
 * =======================================
 * Transport abstraction with three backends:
 *   - MockDevice   : in-process flash-memory simulator (no hardware needed;
 *                    used for dev, unit tests, and the "Demo" mode in the UI).
 *   - HidDevice    : node-hid backend for real Windows/Linux hardware.
 *
 * The ConnectionManager serialises command/response transactions (the device
 * is a request/response protocol) and assembles the 216-byte config blob from
 * 10-byte flash chunks, exactly like the vendor's ReadAllFlashData.
 */

'use strict';

const {
  CMD,
  FRAME_LEN,
  buildFlashFrame,
  buildFieldWrite,
  buildSimpleCommand,
  parseFrame,
  parseConfig,
  checksum,
  valueCheck,
  dpiValueToStage,
  pollByteToHz,
} = require('./protocol');

// ---------------------------------------------------------------------------
// Mock device
// ---------------------------------------------------------------------------
/**
 * Simulates the mouse's flash + status registers. Implements the same frame
 * protocol as real hardware so the upper layers are hardware-agnostic.
 */
class MockDevice {
  constructor() {
    this.flash = Buffer.alloc(0x2000);
    this.batteryMv = 3900; // ~ high percent on the 3050..4110 curve
    this.charging = false;
    this.fwMajor = 1;
    this.fwMinor = 3;
    this.online = true;
    this.profile = 0;
    this._seedConfig();
  }

  /**
   * Vendor field-index -> blob-offset map (from ProtocolDataUpdate decompile).
   * Field indices NOT in this table are silently ignored by the real device
   * (frame echoed, no flash change) — this is why a raw-address write failed.
   * Only the fields the self-test and UI actually write are mapped; the rest
   * are listed for completeness but the mock only needs field 0 (polling).
   */
  static get FIELD_MAP() {
    return {
      0x00: 0x00, // polling rate
      0x02: 0x02, // DPI stage count
      0x04: 0x04, // aux
      0x06: 0x06, // unused
      0x08: 0x08, // unused
      0x0a: 0x0a, // unused
      0x4c: 0x4c, // field
      0x4e: 0x4e, // field
      0x50: 0x50, // field
      0x52: 0x52, // field (len 7)
      0xa0: 0xa0, // LED bar
      0xa7: 0xa7, // LED bar mode
      0xa9: 0xa9, // dpi grade
      0xab: 0xab,
      0xad: 0xad,
      0xaf: 0xaf,
      0xb1: 0xb1,
      0xb3: 0xb3,
      0xb5: 0xb5,
      0xb7: 0xb7,
      0xb9: 0xb9,
      0xbd: 0xbd,
      0xbf: 0xbf,
      0xc1: 0xc1,
      0xc3: 0xc3,
      0xc8: 0xc8,
      0xcd: 0xcd,
      0xd2: 0xd2,
    };
  }

  _setField8(addr, v) {
    this.flash[addr] = v & 0xff;
    this.flash[addr + 1] = valueCheck(v);
  }

  _seedConfig() {
    // Mirror the CONFIRMED layout (see protocol.js parseConfig), validated
    // against Jamie's real-hardware A/B flash diffs:
    //   0x00 polling rate byte (vendor table: 1=1000, 2=500, 4=250, 8=125,
    //       16=2000, 32=4000, 64=8000 Hz) (+check), 0x02 active DPI stage count,
    //   0x0C 6 x DPI stage records {code, code, mode, check} with mode-byte
    //       ranges (0x00: 50..12800 step 50, 0x44: 12850..25600 step 50,
    //       0x55: 25700..51200 step 100),
    //   0x2C 8 x DPI-LED colour records {R,G,B,check},
    //   0x60 button/action records {type, code, arg, check},
    //   0xA0 LED bar (6 bytes + check), 0xA9 dpi grade.
    this.flash[0x00] = 16; // polling: byte 0x10 = 2000 Hz (vendor table)
    this.flash[0x01] = valueCheck(16);
    this._setField8(0x02, 6); // active DPI stage count (1-6)
    this.flash[0x04] = 0; // auxiliary byte (0 on firmware <= 25600)
    this.flash[0x05] = valueCheck(0);
    this._setField8(0x06, 0);
    this._setField8(0x4c, 1); // profile index (1-based in blob; 0-based in config)
    this._setField8(0xa9, 8); // dpi grade
    // 6 DPI stage records @ 0x0C, stride 4: {code, code, mode, check}
    const stageDpis = [1000, 2400, 3200, 5600, 8000, 12800];
    stageDpis.forEach((dpi, k) => {
      const i = 0x0c + k * 4;
      const s = dpiValueToStage(dpi);
      const code = s ? s.b0 : 0;
      const mode = s ? s.mode : 0;
      this.flash[i] = code;
      this.flash[i + 1] = code; // code duplicated
      this.flash[i + 2] = mode; // range selector
      this.flash[i + 3] = valueCheck((code + code + mode) & 0xff);
    });
    // 8 DPI-LED colour records @ 0x2C, stride 4: {R,G,B, 0x55-sum}
    const ledColors = [
      [0xff, 0x00, 0x00], [0x00, 0xff, 0x00], [0x00, 0x00, 0xff], [0xff, 0xff, 0x00],
      [0x00, 0xff, 0xff], [0xff, 0x00, 0xff], [0xff, 0x00, 0xff], [0xff, 0x00, 0xff],
    ];
    ledColors.forEach((c, k) => {
      const i = 0x2c + k * 4;
      this.flash[i] = c[0];
      this.flash[i + 1] = c[1];
      this.flash[i + 2] = c[2];
      this.flash[i + 3] = valueCheck((c[0] + c[1] + c[2]) & 0xff);
    });
    // button/action records @ 0x60, stride 4: {type, code, arg, check}
    const btns = [[1, 1, 0], [1, 2, 0], [1, 4, 0]];
    btns.forEach((b, k) => {
      const i = 0x60 + k * 4;
      this.flash[i] = b[0];
      this.flash[i + 1] = b[1];
      this.flash[i + 2] = b[2];
      this.flash[i + 3] = valueCheck((b[0] + b[1] + b[2]) & 0xff);
    });
    // LED bar @ 0xa0
    const bar = [0xff, 0x00, 0x00, 0x00, 0xff, 0x00];
    bar.forEach((b, k) => (this.flash[0xa0 + k] = b));
    this.flash[0xa6] = valueCheck(bar.reduce((a, b) => a + b, 0) & 0xff);
    this.flash[0xa7] = 1;
    this.flash[0xa8] = valueCheck(1);
  }

  /** Handle one 17-byte request frame; returns a 17-byte response or null. */
  handleFrame(frame) {
    if (!frame || frame.length < FRAME_LEN) return null;
    const cmd = frame[1];
    const resp = Buffer.alloc(FRAME_LEN);
    resp[0] = 0x08;

    switch (cmd) {
      case CMD.SET_PC_DRIVER_STATUS:
        return null; // ack-only; no response frame
      case CMD.READ_BATTERY: {
        resp[1] = CMD.READ_BATTERY;
        resp[6] = this._mvToPercent(this.batteryMv);
        resp[7] = this.batteryMv & 0xff;
        resp[8] = (this.batteryMv >> 8) & 0xff;
        resp[9] = this.charging ? 1 : 0;
        break;
      }
      case CMD.READ_VERSION:
        resp[1] = CMD.READ_VERSION;
        resp[6] = this.fwMajor;
        resp[7] = this.fwMinor;
        break;
      case CMD.READ_ONLINE:
      case CMD.READ_ONLINE_ALT:
        resp[1] = cmd;
        resp[6] = this.online ? 1 : 0;
        break;
      case CMD.SET_CURRENT_CONFIG:
        this.profile = frame[6];
        // Also update the profile index in the flash blob (0x4C, 1-based) so
        // that a subsequent readConfig reflects the switch. The real device
        // does this internally; the mock must too or the test can't verify it.
        this._setField8(0x4c, frame[6] + 1); // store 1-based in blob
        return null; // ack-only
      case CMD.SET_CLEAR_SETTING:
        this._seedConfig();
        return null; // ack-only
      case CMD.FLASH_READ: {
        const addr = (frame[3] << 8) | frame[4];
        const len = frame[5] & 0x0f;
        resp[1] = CMD.FLASH_READ;
        resp[3] = frame[3];
        resp[4] = frame[4];
        resp[5] = len;
        this.flash.copy(resp, 6, addr, addr + len);
        break;
      }
      case CMD.FLASH_WRITE: {
        // VENDOR FIELD-WRITE framing (confirmed via ProtocolDataUpdate decompile):
        //   frame[3]=0x00 (always), frame[4]=FIELD INDEX, frame[5]=len, frame[6..]=data
        // The real device maps each field index to an internal config slot.
        // Unknown indices are ignored (echoed back, no change) — this is why a
        // raw address write failed on real hardware.
        //
        // The mock simulates the KNOWN field-index -> blob-offset mapping from
        // ProtocolDataUpdate. Field indices not in the table are ignored.
        const fieldIdx = frame[4];
        const len = frame[5] & 0x0f;
        const data = frame.subarray(6, 6 + len);
        const addr = MockDevice.FIELD_MAP[fieldIdx];
        resp[1] = CMD.FLASH_WRITE;
        resp[3] = frame[3];
        resp[4] = fieldIdx;
        resp[5] = len;
        if (addr !== undefined) {
          data.copy(this.flash, addr, 0, len);
        }
        // Unknown field index: echo the frame but change nothing (matches the
        // real device's silent-ignore behaviour).
        break;
      }
      default:
        return null;
    }
    resp[16] = checksum(resp.subarray(0, 16));
    return resp;
  }

  _mvToPercent(mv) {
    // Config.ini BatteryParam: 3050mV=1% .. 4110mV=21% (linear-ish steps).
    const table = [
      3050, 3170, 3230, 3300, 3600, 3660, 3720, 3760, 3800, 3840, 3880,
      3920, 3940, 3960, 3980, 4000, 4020, 4040, 4060, 4080, 4110,
    ];
    if (mv <= table[0]) return 1;
    if (mv >= table[table.length - 1]) return 100;
    for (let i = 1; i < table.length; i++) {
      if (mv <= table[i]) {
        const pct = Math.round(((i - 1) / (table.length - 1)) * 100);
        return Math.max(1, pct);
      }
    }
    return 100;
  }

  async write(frame) {
    /* mock: nothing to send */
  }
  async read() {
    /* mock: responses are generated in send() */
    return null;
  }
  async send(frame) {
    // synchronous mock response
    return this.handleFrame(frame);
  }
  async close() {}
}

// ---------------------------------------------------------------------------
// node-hid backend
// ---------------------------------------------------------------------------
/**
 * node-hid returns vendorId/productId as SIGNED 16-bit integers on Windows
 * (and inconsistently across versions/platforms), e.g. PID 0xf517 arrives
 * as -2793. Normalise to unsigned before comparing.
 */
function normalizeId(v) {
  return (v >>> 0) & 0xffff;
}

/**
 * Real device over node-hid.
 *
 * HARDWARE FACT (confirmed on a real ATTACK SHARK X11 Ultra, 2026-12-24):
 * the device exposes MANY HID interfaces under one VID/PID (e.g. the mouse
 * enumerates as F517 across MI_00/01/02 and Col01..Col08) but ONLY ONE
 * collection actually speaks the config protocol — on that unit it was
 * `MI_01&Col05`. Every other collection is silent. So we must probe EVERY
 * interface and keep the one that ANSWERS, not just open the first.
 *
 * node-hid returns VID/PID as SIGNED 16-bit ints on Windows (0xf517 ->
 * -2793), so normalise before comparing.
 */
class HidDevice {
  constructor(vid, pid) {
    this.vid = normalizeId(vid);
    this.pid = normalizeId(pid);
    this.device = null;
    this.info = null;
  }

  /**
   * Open + probe EVERY matching interface; resolve to the one that answers
   * the protocol. Returns { info, manager }. If none answer but at least one
   * opened, throws an error carrying `opened:true` + `manager` (silent
   * fallback). If none even open, throws a descriptive error.
   */
  async open({ probe = true } = {}) {
    const HID = require('node-hid');
    const all = HID.devices();
    const candidates = all.filter(
      (d) => normalizeId(d.vendorId) === this.vid && normalizeId(d.productId) === this.pid
    );
    if (!candidates.length) {
      const seen = [...new Set(
        all.map((d) => `0x${normalizeId(d.vendorId).toString(16)}:0x${normalizeId(d.productId).toString(16)}`)
      )].join(', ');
      throw new Error(
        `No device with VID 0x${this.vid.toString(16)} PID 0x${this.pid.toString(16)}.\n` +
          `HID devices seen: ${seen || '(none)'}.\n` +
          'Check Device Manager for an unknown device under "Human Interface Devices".'
      );
    }
    busLog('hid', `found ${candidates.length} interface(s) for VID 0x${this.vid.toString(16)} PID 0x${this.pid.toString(16)}`);

    if (!probe) {
      // Caller wants the first interface without probing.
      const info = candidates[0];
      const dev = new HID.HID(info.path);
      attachErrorListener(dev);
      this.device = dev;
      this.info = info;
      const mgr = new ConnectionManager(this);
      mgr.deviceInfo = info;
      return { info, manager: mgr };
    }

    const errors = [];
    let silentManager = null; // opened-but-silent fallback
    for (const info of candidates) {
      let dev = null;
      try {
        dev = new HID.HID(info.path);
      } catch (e) {
        errors.push(`${colLabel(info)}: open failed (${e.message})`);
        continue;
      }
      attachErrorListener(dev);
      // Probe this interface with a few candidate reads (the device may be
      // asleep / slow to answer on the first try, especially on low battery).
      const resp = await probeInterfaceMulti(dev, this._probeFrames());
      if (resp) {
        // ANSWERING interface — this is the one. Bind it and return.
        busLog('hid', `PROBE ANSWERED on ${colLabel(info)}: cmd 0x${resp[1].toString(16)}`);
        this.device = dev;
        this.info = info;
        const mgr = new ConnectionManager(this);
        mgr.deviceInfo = info;
        return { info, manager: mgr };
      }
      // Silent: keep the first as a fallback, close the rest.
      busLog('hid', `probe silent on ${colLabel(info)}`);
      errors.push(`${colLabel(info)}: no protocol response`);
      if (!silentManager) {
        const owner = new HidDevice(this.vid, this.pid);
        owner.device = dev;
        owner.info = info;
        silentManager = new ConnectionManager(owner);
        silentManager.deviceInfo = info;
      } else {
        try {
          dev.close();
        } catch (e) {
          /* ignore */
        }
      }
    }

    const err = new Error(
      `Probed ${candidates.length} interface(s) for VID 0x${this.vid.toString(16)} ` +
        `PID 0x${this.pid.toString(16)}; none answered the protocol:\n` +
        errors.map((e) => '  - ' + e).join('\n')
    );
    if (silentManager) {
      err.opened = true;
      err.manager = silentManager;
    }
    throw err;
  }

  /** Probe frames to try on each interface (harmless reads). */
  _probeFrames() {
    return [
      buildSimpleCommand(CMD.READ_ONLINE),
      buildSimpleCommand(CMD.READ_ONLINE_ALT),
      buildSimpleCommand(CMD.READ_BATTERY),
    ];
  }

  async send(frame) {
    return exchange(this.device, frame);
  }

  async close() {
    if (this.device) {
      try {
        this.device.close();
      } catch (e) {
        /* ignore */
      }
      this.device = null;
    }
  }
}

/** Short label for an HID path (MI/Col), for readable logs. */
function colLabel(info) {
  const p = info.path || '';
  const mi = (p.match(/MI_(\d+)/) || [])[1];
  const col = (p.match(/Col(\d+)/) || [])[1];
  const parts = [];
  if (mi !== undefined) parts.push('MI' + mi);
  if (col !== undefined) parts.push('Col' + col);
  return parts.length ? parts.join('/') : (info.product || p.slice(0, 40));
}

// --- debug logging ---------------------------------------------------------
// device.js emits bus-log entries through a listener installed by main.js
// (see installBusLogListener). Without a listener they go to console only.
let busLogListener = null;
function busLog(scope, msg, data) {
  if (busLogListener) {
    try {
      busLogListener(scope, msg, data);
    } catch (e) {
      /* listener threw — ignore */
    }
  }
  console.log(`[bus:${scope}] ${msg}`, data === undefined ? '' : data);
}
function installBusLogListener(dev, listener) {
  busLogListener = listener;
  // Attach an 'error' listener so node-hid read errors (e.g. device unplugged)
  // don't crash the main process with an uncaught exception. node-hid emits
  // 'error' on the HID object when its internal read loop fails.
  if (dev && typeof dev.on === 'function') {
    dev.on('error', (e) => {
      busLog('hid-error', 'HID device error: ' + (e && e.message ? e.message : String(e)));
    });
  }
}
function attachErrorListener(dev) {
  if (dev && typeof dev.on === 'function') {
    dev.on('error', (e) => {
      busLog('hid-error', 'HID device error: ' + (e && e.message ? e.message : String(e)));
    });
  }
}

/**
 * Write `frame` to an open HID device and wait for the MATCHING response.
 *
 * CRITICAL (real-hardware bug fix): the device answers commands we send with
 * expectReply=false too (e.g. SET_PC_DRIVER_STATUS 0x01 returns a frame on
 * real hardware). If we don't consume those, the stale frame sits in the HID
 * buffer and gets mistaken for the answer to the NEXT command, desyncing the
 * whole request/response chain. So this function ONLY accepts a frame whose
 * command byte matches the request's — anything else (stale responses,
 * unsolicited mouse-movement reports) is ignored and we keep waiting.
 *
 * Accepts 17- or 18-byte input reports (some platforms prepend the report
 * id). Tries the plain write path first (matches the vendor DLL's WriteFile
 * on the same handle), then feature-report write as a fallback.
 */
function exchange(dev, frame, timeoutMs = 500) {
  const wantCmd = frame[1];
  return new Promise((resolve) => {
    let settled = false;
    const done = (v) => {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        try {
          dev.removeListener('data', onData);
        } catch (e) {
          /* ignore */
        }
        resolve(v);
      }
    };
    const timer = setTimeout(() => {
      busLog('xfer', `TIMEOUT waiting for cmd 0x${wantCmd.toString(16)} response (sent ${frame.toString('hex')})`);
      done(null);
    }, timeoutMs);
    const onData = (data) => {
      const buf = Buffer.from(data);
      const f = buf.length === FRAME_LEN + 1 ? buf.subarray(1) : buf;
      if (f.length < FRAME_LEN) {
        busLog('rx', `short report (${buf.length} bytes): ${buf.toString('hex')}`);
        return;
      }
      const valid = parseFrame(f.subarray(0, FRAME_LEN));
      const match = f[1] === wantCmd;
      busLog('rx', `recv ${buf.toString('hex')}  valid=${valid} cmd=0x${f[1].toString(16)} want=0x${wantCmd.toString(16)} match=${match}`);
      // Only accept a VALID frame whose command matches what we asked for.
      if (!valid) return;
      if (!match) return; // stale/unsolicited — ignore, keep waiting
      done(f.subarray(0, FRAME_LEN));
    };
    try {
      dev.on('data', onData);
      busLog('tx', `send cmd 0x${wantCmd.toString(16)}: ${frame.toString('hex')}`);
      try {
        dev.write(frame);
      } catch (e) {
        busLog('tx', 'plain write failed (' + e.message + '), trying writeReport');
        try {
          dev.writeReport(frame);
        } catch (e2) {
          try {
            dev.writeFeatureReport(frame);
          } catch (e3) {
            busLog('tx', 'all write paths failed: ' + e3.message);
            done(null);
          }
        }
      }
      // Secondary: feature-report read (the vendor DLL's feature handle).
      setTimeout(() => {
        if (settled) return;
        try {
          const f = Buffer.from(dev.getFeatureReport(0x08, FRAME_LEN - 1));
          if (
            f.length >= FRAME_LEN &&
            parseFrame(f.subarray(0, FRAME_LEN)) &&
            f[1] === wantCmd
          ) {
            done(f.subarray(0, FRAME_LEN));
          }
        } catch (e) {
          /* not supported on this interface */
        }
      }, 80);
    } catch (e) {
      done(null);
    }
  });
}

/**
 * Send a command and DISCARD any response it provokes (for ack-style commands
 * that still return a frame on real hardware, like SET_PC_DRIVER_STATUS).
 * Waits briefly for a matching frame so it doesn't leak into the next exchange.
 */
async function drain(dev, frame, timeoutMs = 120) {
  await exchange(dev, frame, timeoutMs);
}

/** Probe one open device with one frame; resolves to a valid frame or null. */
function probeInterface(dev, frame, timeoutMs = 400) {
  return exchange(dev, frame, timeoutMs);
}

/**
 * Probe one open device with SEVERAL candidate frames (each tried up to twice,
 * since a low-battery wireless mouse may sleep between USB polls and miss the
 * first request). Resolves to the first valid response, or null.
 */
async function probeInterfaceMulti(dev, frames, timeoutMs = 500) {
  for (let round = 0; round < 2; round++) {
    for (const frame of frames) {
      const resp = await exchange(dev, frame, timeoutMs);
      if (resp) return resp;
    }
  }
  return null;
}

// ---------------------------------------------------------------------------
// Connection manager
// ---------------------------------------------------------------------------
/**
 * Serialises transactions and provides the high-level API used by the UI.
 * All async; each transaction waits for the device response.
 */
class ConnectionManager {
  constructor(transport, { retries = 5 } = {}) {
    this.transport = transport;
    this.retries = retries;
    this._queue = Promise.resolve();
    this.config = null;
  }

  static async openMock() {
    const mock = new MockDevice();
    const mgr = new ConnectionManager(mock);
    await mgr.open();
    return mgr;
  }

  static async openHid(vid, pid, opts = {}) {
    const hid = new HidDevice(vid, pid);
    const { info, manager } = await hid.open(opts);
    manager.deviceInfo = info;
    await manager.open();
    return manager;
  }

  async open() {
    // Announce driver present (the vendor hub does this on connect).
    // On real hardware this command RETURNS a frame, so we must consume it
    // (drain) or it desyncs the next read. expectReply=false now drains.
    await this._transact(buildSimpleCommand(CMD.SET_PC_DRIVER_STATUS, 1), false);
  }

  async close() {
    await this._transact(buildSimpleCommand(CMD.SET_PC_DRIVER_STATUS, 0), false);
    await this.transport.close();
  }

  /**
   * Queue a transaction so only one is in flight.
   * expectReply=true  -> wait for the matching response frame, return it.
   * expectReply=false -> send and DRAIN any matching response (so ack-style
   *                     commands that still return a frame on real hardware
   *                     don't leak a stale frame into the next exchange).
   */
  _transact(frame, expectReply = true) {
    const run = async () => {
      for (let attempt = 0; attempt < this.retries; attempt++) {
        const resp = await this.transport.send(frame);
        if (expectReply) {
          if (resp && parseFrame(resp)) return resp;
        } else {
          // Drain path: transport.send already waited for a matching frame
          // (or timed out). Either way the channel is clean now.
          return null;
        }
      }
      return null;
    };
    this._queue = this._queue.then(run, run);
    return this._queue;
  }

  // --- high-level API ------------------------------------------------------
  async battery() {
    const resp = await this._transact(buildSimpleCommand(CMD.READ_BATTERY));
    if (!resp) return null;
    const p = parseFrame(resp);
    return {
      percent: p.body[4], // body starts at frame[2]; body[4] = frame[6]
      mv: p.body[5] | (p.body[6] << 8),
      charging: !!(p.body[7] & 1),
    };
  }

  async version() {
    const resp = await this._transact(buildSimpleCommand(CMD.READ_VERSION));
    if (!resp) return null;
    const p = parseFrame(resp);
    return { major: p.body[4], minor: p.body[5] };
  }

  async online() {
    const resp = await this._transact(buildSimpleCommand(CMD.READ_ONLINE));
    if (!resp) return null;
    const p = parseFrame(resp);
    return !!(p.body[4] & 1);
  }

  /** Read `length` bytes of flash at `addr`, 10 bytes per chunk. */
  async readFlash(addr, length) {
    const out = Buffer.alloc(length);
    let done = 0;
    while (done < length) {
      const ln = Math.min(10, length - done);
      const resp = await this._transact(buildFlashFrame(CMD.FLASH_READ, addr + done, ln));
      if (!resp) break;
      const p = parseFrame(resp);
      // response echoes addr@3..4 and len@5; data follows at [6..].
      // Place it at the CURRENT chunk position (done), not an absolute offset.
      const rlen = p.raw[5] & 0x0f;
      if (rlen === 0) break;
      p.raw.copy(out, done, 6, 6 + rlen);
      done += rlen;
    }
    return out;
  }

  /** Write `data` to flash at `addr`, 10 bytes per chunk. THIS IS THE SAVE. */
  async writeFlash(addr, data) {
    let ok = true;
    for (let i = 0; i < data.length; i += 10) {
      const chunk = data.subarray(i, Math.min(i + 10, data.length));
      const resp = await this._transact(buildFlashFrame(CMD.FLASH_WRITE, addr + i, chunk.length, chunk));
      if (!resp) ok = false;
    }
    return ok;
  }

  /**
   * VENDOR FIELD-WRITE (cmd 0x07) — the REAL write path.
   *
   * Discovered by decompiling the vendor's ProtocolDataUpdate (FUN_180007ea0):
   * the write frame carries a 16-BIT FLASH ADDRESS at frame[3..4] (big-endian),
   * length at frame[5], data at frame[6..]. The "field index" IS the address:
   *   [0]=0x08 [1]=0x07 [2]=0x00 [3]=addr>>8 [4]=addr&0xff [5]=LEN [6..]=DATA
   * The device accepts writes to KNOWN config addresses (0x00 polling, 0x0c DPI
   * stages, 0x2c DPI LEDs, 0x60 buttons, 0xa0 LED bar, ...) and silently
   * ignores unused regions (frame echoed, nothing changes). Verified on real
   * hardware: writing 0x00 (polling) works; writing 0x06 (unused) does not.
   *
   * This is equivalent to writeFlash but kept as the named "field" API.
   */
  async writeField(fieldIdx, data, longRange = false) {
    const resp = await this._transact(buildFieldWrite(fieldIdx, data, longRange));
    return !!resp;
  }

  /**
   * Write `data` to flash at `addr`, 10 bytes per chunk, then READ IT BACK and
   * verify the readback matches. Returns { ok, verified, readback, config,
   * error }. The readback is the ground truth — the write ACK alone proves
   * nothing (the device echoes ignored writes too). This is the path every
   * UI write button should use so we never claim success on a no-op.
   */
  async writeFlashVerified(addr, data) {
    try {
      // Write in 10-byte chunks (cmd 0x07, address at [3..4]).
      for (let i = 0; i < data.length; i += 10) {
        const chunk = data.subarray(i, Math.min(i + 10, data.length));
        const resp = await this._transact(
          buildFlashFrame(CMD.FLASH_WRITE, addr + i, chunk.length, chunk)
        );
        if (!resp) {
          return {
            ok: false,
            verified: false,
            error: 'write chunk at 0x' + (addr + i).toString(16) + ' got no response',
          };
        }
      }
      // Read back and compare.
      const readback = await this.readFlash(addr, data.length);
      const match = readback.length === data.length && readback.equals(data);
      if (!match) {
        return {
          ok: false,
          verified: false,
          readback: readback.toString('hex'),
          error:
            'write not confirmed: readback ' + readback.toString('hex') +
            ' != written ' + data.toString('hex') +
            ' (the device may have ignored this address — it is not a known ' +
            'config field, or the write needs a different framing)',
        };
      }
      const config = await this.readConfig();
      return { ok: true, verified: true, config };
    } catch (e) {
      return { ok: false, verified: false, error: e.message };
    }
  }

  /**
   * GUARDED FIELD-WRITE SELF-TEST (cmd 0x07 verification, vendor framing).
   *
   * The real device ignores raw-address writes (cmd 0x07 with an address at
   * [3..4]) — it expects a FIELD INDEX at frame[4]. This test uses the vendor's
   * field-write framing on field 0 (polling rate), which is a harmless setting
   * we can safely change and restore.
   *
   * Writes back unchanged bytes prove NOTHING — a silently-ignored write looks
   * identical. So the test writes a CHANGED polling value, confirms the readback
   * changed, then RESTORES the original and confirms the readback matches.
   *
   * Steps:
   *   1. read current polling byte (field 0, blob 0x00)   -> baseline
   *   2. write field 0 with a DIFFERENT value            -> readback must DIFFER
   *   3. write field 0 back to the original value         -> readback must EQUAL
   * Returns { ok, steps, error }. Every step is bus-logged for the Debug tab.
   */
  async flashSelfTest() {
    const FIELD = 0x00; // polling rate (blob offset 0x00)
    const steps = [];
    const step = (name, detail, ok) => {
      steps.push({ name, detail, ok });
      busLog('wtest', `step "${name}": ${detail} -> ${ok ? 'OK' : 'FAIL'}`);
    };
    try {
      // 1. Baseline: read the current polling byte + check.
      const base = await this.readFlash(0x00, 2);
      if (base.length < 2) {
        step('baseline-read', `short read (${base.length}/2 bytes)`, false);
        return { ok: false, steps, error: 'baseline read failed — is the device connected?' };
      }
      const baseVal = base[0];
      const baseHz = pollByteToHz(baseVal);
      if (baseHz == null) {
        step('baseline-read', `polling byte 0x${baseVal.toString(16).padStart(2, '0')} is not a valid rate`, false);
        return { ok: false, steps, error: 'current polling byte is not a known rate — set it via the official software first' };
      }
      step('baseline-read', `polling field 0 = 0x${baseVal.toString(16).padStart(2, '0')} (${baseHz} Hz)`, true);

      // 2. Write a DIFFERENT polling value. Pick a valid alternate: if current
      // is 2000Hz (byte 0x10), switch to 1000Hz (byte 0x01); else switch to
      // 2000Hz (byte 0x10). Both are valid rates on every firmware.
      const altVal = baseVal === 0x10 ? 0x01 : 0x10;
      const altHz = pollByteToHz(altVal);
      const altData = Buffer.from([altVal, valueCheck(altVal)]);
      const w1 = await this.writeField(FIELD, altData);
      const rb1 = await this.readFlash(0x00, 2);
      const changed = rb1.length >= 1 && rb1[0] === altVal;
      step(
        'write-changed',
        `wrote field 0 = 0x${altVal.toString(16).padStart(2, '0')} (${altHz} Hz) -> ` +
          `readback 0x${rb1.length >= 1 ? rb1[0].toString(16).padStart(2, '0') : '??'} ` +
          `(ack=${w1 ? 'yes' : 'no'})`,
        changed
      );
      if (!changed) {
        return {
          ok: false,
          steps,
          error:
            'field write NOT confirmed: the readback did not change. Either the ' +
            'device ignores cmd 0x07 on this interface, or field 0 is not writable. ' +
            'Nothing was restored because nothing changed — your settings are untouched.',
        };
      }

      // 3. Restore the original polling value and verify.
      const restoreData = Buffer.from([baseVal, valueCheck(baseVal)]);
      const w2 = await this.writeField(FIELD, restoreData);
      const rb2 = await this.readFlash(0x00, 2);
      const restored = rb2.length >= 1 && rb2[0] === baseVal;
      step(
        'restore-original',
        `wrote field 0 = 0x${baseVal.toString(16).padStart(2, '0')} (${baseHz} Hz) -> ` +
          `readback 0x${rb2.length >= 1 ? rb2[0].toString(16).padStart(2, '0') : '??'}`,
        restored
      );
      if (!restored) {
        return {
          ok: false,
          steps,
          error:
            'WARNING: the test write was confirmed but the RESTORE did not verify. ' +
            `Polling may currently be ${altHz} Hz instead of ${baseHz} Hz. ` +
            'This is a harmless setting, but re-run the test or set it via the ' +
            'official software to be sure.',
        };
      }
      return { ok: true, steps, error: null };
    } catch (e) {
      step('exception', e.message, false);
      return { ok: false, steps, error: e.message };
    }
  }

  /** Fetch + parse the 216-byte config blob. */
  async readConfig() {
    const blob = await this.readFlash(0, 0xd8);
    this.config = parseConfig(blob);
    return this.config;
  }

  async setProfile(index) {
    // cmd 0x0F (SetCurrentConfig) with the 0-based profile index as arg.
    // The device may or may not respond; treat any response (or no response)
    // as success, then re-read the config so the caller gets the updated
    // profile index from blob[0x4C].
    await this._transact(buildSimpleCommand(CMD.SET_CURRENT_CONFIG, index), false);
    return this.readConfig();
  }

  async factoryReset() {
    await this._transact(buildSimpleCommand(CMD.SET_CLEAR_SETTING), false);
    this.config = await this.readConfig();
    return true;
  }
}

module.exports = { MockDevice, HidDevice, ConnectionManager, installBusLogListener };
