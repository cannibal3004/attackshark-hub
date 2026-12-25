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
  buildSimpleCommand,
  parseFrame,
  parseConfig,
  checksum,
  valueCheck,
  dpiValueToStage,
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

  _setField8(addr, v) {
    this.flash[addr] = v & 0xff;
    this.flash[addr + 1] = valueCheck(v);
  }

  _seedConfig() {
    // Mirror the CONFIRMED layout (see protocol.js parseConfig), validated
    // against Jamie's real-hardware A/B flash diffs:
    //   0x00 polling rate = Hz/125 (+check), 0x02 active DPI stage count,
    //   0x0C 6 x DPI stage records {code, code, mode, check} with mode-byte
    //       ranges (0x00: 50..12800 step 50, 0x44: 12850..25600 step 50,
    //       0x55: 25700..51200 step 100),
    //   0x2C 8 x DPI-LED colour records {R,G,B,check},
    //   0x60 button/action records {type, code, arg, check},
    //   0xA0 LED bar (6 bytes + check), 0xA9 dpi grade.
    this.flash[0x00] = 8; // polling: 1000 Hz / 125 = 8
    this.flash[0x01] = valueCheck(8);
    this._setField8(0x02, 6); // active DPI stage count (1-6)
    this.flash[0x04] = 0; // auxiliary byte (0 on firmware <= 25600)
    this.flash[0x05] = valueCheck(0);
    this._setField8(0x06, 0);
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
        const addr = (frame[3] << 8) | frame[4];
        const len = frame[5] & 0x0f;
        frame.copy(this.flash, addr, 6, 6 + len);
        resp[1] = CMD.FLASH_WRITE;
        resp[3] = frame[3];
        resp[4] = frame[4];
        resp[5] = len;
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
   * Write `data` at `addr` and read it back; returns { written, readback,
   * match }. The readback is the ground truth — the write ACK alone proves
   * nothing about whether flash was actually programmed.
   */
  async writeVerify(addr, data) {
    const written = await this.writeFlash(addr, data);
    const readback = await this.readFlash(addr, data.length);
    const match =
      written && readback.length === data.length && readback.equals(data);
    return { written, readback, match };
  }

  /**
   * GUARDED FLASH-WRITE SELF-TEST (cmd 0x07 verification).
   *
   * Writes back unchanged bytes prove NOTHING — a silently-ignored write looks
   * identical. So the test writes a CHANGED value, confirms the readback
   * changed, then RESTORES the original and confirms the readback matches.
   *
   * Target: flash byte 0x06, the one field analysis shows is unused/zero on
   * this firmware across every dump — so even a power-loss mid-test cannot
   * corrupt a real setting. Steps:
   *   1. read original byte(s)          -> baseline
   *   2. write pattern (original^0xFF) -> readback must DIFFER from baseline
   *   3. write original back            -> readback must EQUAL baseline
   * Returns { ok, steps, error }. Every step's data is logged for the Debug
   * tab so Jamie can see exactly what the device did.
   */
  async flashSelfTest() {
    const ADDR = 0x06;
    const LEN = 2; // 0x06..0x07 (value + check byte); both unused on this fw
    const steps = [];
    const step = (name, detail, ok) => {
      steps.push({ name, detail, ok });
      busLog('wtest', `step "${name}": ${detail} -> ${ok ? 'OK' : 'FAIL'}`);
    };
    try {
      // 1. Baseline read.
      const base = await this.readFlash(ADDR, LEN);
      if (base.length < LEN) {
        step('baseline-read', `short read (${base.length}/${LEN} bytes)`, false);
        return { ok: false, steps, error: 'baseline read failed — is the device connected?' };
      }
      step('baseline-read', `0x06..0x07 = ${base.toString('hex')}`, true);

      // 2. Write a changed pattern and verify the readback differs.
      const pattern = Buffer.from(base);
      for (let i = 0; i < LEN; i++) pattern[i] ^= 0xff;
      const w1 = await this.writeVerify(ADDR, pattern);
      step(
        'write-changed',
        `wrote ${pattern.toString('hex')} -> readback ${w1.readback.toString('hex')} ` +
          `(ack=${w1.written ? 'yes' : 'no'})`,
        w1.match
      );
      if (!w1.match) {
        return {
          ok: false,
          steps,
          error:
            'flash write NOT confirmed: the readback did not match the written ' +
            'pattern. Either cmd 0x07 is ignored by this firmware/interface, or ' +
            'the write needs a different framing. Nothing was restored because ' +
            'nothing changed — your settings are untouched.',
        };
      }

      // 3. Restore the original and verify.
      const w2 = await this.writeVerify(ADDR, base);
      step(
        'restore-original',
        `wrote ${base.toString('hex')} -> readback ${w2.readback.toString('hex')}`,
        w2.match
      );
      if (!w2.match) {
        return {
          ok: false,
          steps,
          error:
            'WARNING: the test write was confirmed but the RESTORE did not ' +
            `verify. Flash 0x06..0x07 may currently hold ${w2.readback.toString('hex')} ` +
            `instead of ${base.toString('hex')}. This field is unused on this ` +
            'firmware, so behaviour should be unaffected, but re-run the test ' +
            'or set it via the official software.',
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
    const resp = await this._transact(buildSimpleCommand(CMD.SET_CURRENT_CONFIG, index), false);
    return resp === null; // ack-only success
  }

  async factoryReset() {
    await this._transact(buildSimpleCommand(CMD.SET_CLEAR_SETTING), false);
    this.config = await this.readConfig();
    return true;
  }
}

module.exports = { MockDevice, HidDevice, ConnectionManager, installBusLogListener };
