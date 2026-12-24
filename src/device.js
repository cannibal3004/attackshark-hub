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
    // Mirror the layout the parser expects, with valid check bytes.
    this._setField8(0x00, 1); // device id
    this._setField8(0x02, 6); // button count
    this._setField8(0x04, 2); // current profile index
    this._setField8(0x06, 3); // report rate
    this._setField8(0xa9, 8); // dpi grade
    const stages = [800, 1600, 3200, 6400];
    [0xc3, 0xc8, 0xcd, 0xd2].forEach((off, k) => {
      this.flash.writeUInt32LE(stages[k], off);
      // check byte = (0x55 - sum of the 4 value bytes) & 0xff (MouseConfigParser)
      const sum = (stages[k] & 0xff) + ((stages[k] >> 8) & 0xff) +
        ((stages[k] >> 16) & 0xff) + ((stages[k] >> 24) & 0xff);
      this.flash[off + 4] = (0x55 - (sum & 0xff)) & 0xff;
    });
    // primary button map @ 0x0c: 8 x {type=1, code=button#}
    for (let k = 0; k < 8; k++) {
      const i = 0x0c + k * 4;
      this.flash[i] = 1;
      this.flash[i + 1] = k + 1;
      this.flash[i + 2] = 0;
      this.flash[i + 3] = valueCheck(1 + (k + 1));
    }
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
 * Real device over node-hid. The vendor hub opens the device with
 * GENERIC_READ|GENERIC_WRITE and does overlapped ReadFile on the input
 * handle + synchronous WriteFile on the same handle — i.e. one handle,
 * input-report writes and input reports back. node-hid's `write()` (without
 * a report-id prefix) maps to that path; `writeReport()` prepends a report
 * id which the device may or may not expect, so we try `write()` first.
 *
 * The mouse and the dongle can present MULTIPLE HID interfaces under the
 * same VID/PID (mouse collection + possibly a consumer-control collection).
 * We enumerate every matching interface and PROBE each with a harmless
 * read until one answers with a valid protocol frame. That also covers the
 * "only the receiver plugged in" case, where the dongle is the device.
 */
class HidDevice {
  constructor(vid, pid) {
    this.vid = normalizeId(vid);
    this.pid = normalizeId(pid);
    this.device = null;
    this.info = null;
  }

  /**
   * Open + probe. Returns the device info of the interface that speaks the
   * protocol. Throws with a descriptive message otherwise; if at least one
   * interface OPENED but none answered, the thrown error carries
   * `opened: true` and `manager` (a ConnectionManager over the last opened
   * interface) so the caller can offer a fallback connection.
   */
  async open({ probe = true } = {}) {
    // Lazy-require so the app runs without node-hid installed (mock mode).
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

    const errors = [];
    let openedManager = null;
    for (const info of candidates) {
      let dev = null;
      try {
        dev = new HID.HID(info.path);
      } catch (e) {
        errors.push(`${info.path}: open failed (${e.message})`);
        continue;
      }
      this.device = dev;
      this.info = info;
      if (!probe) return info; // caller accepts the first candidate
      const resp = await this._probe();
      if (resp) return info;
      errors.push(`${info.path}: no protocol response`);
      // Remember this interface as a fallback (it opened; maybe the firmware
      // just doesn't answer the probe command). Wrap in a ConnectionManager
      // over a FRESH HidDevice bound to the same handle (the probe loop's
      // `this` device gets reused/closed, so give the manager its own owner).
      if (!openedManager) {
        const owner = new HidDevice(this.vid, this.pid);
        owner.device = dev;
        owner.info = info;
        openedManager = new ConnectionManager(owner);
        openedManager.deviceInfo = info;
        // Detach from the probe loop so it can continue/close cleanly.
        this.device = null;
      } else {
        try {
          dev.close();
        } catch (e) {
          /* ignore */
        }
      }
    }
    const err = new Error(
      `Found ${candidates.length} interface(s) for VID 0x${this.vid.toString(16)} ` +
        `PID 0x${this.pid.toString(16)} but none answered the protocol:\n` +
        errors.map((e) => '  - ' + e).join('\n')
    );
    if (openedManager) {
      err.opened = true;
      err.manager = openedManager;
    }
    throw err;
  }

  /** One probe exchange; resolves to a valid response frame or null. */
  _probe(timeoutMs = 400) {
    const frame = buildSimpleCommand(CMD.READ_ONLINE);
    return this._exchange(frame, timeoutMs);
  }

  /**
   * Write a frame and wait for a valid 17-byte response (or timeout).
   * Response arrives on the input-report stream ('data' event). We also try
   * a feature-report read as a secondary path, since the vendor DLL uses a
   * feature handle for some operations.
   */
  _exchange(frame, timeoutMs = 500) {
    if (!this.device) throw new Error('device not open');
    return new Promise((resolve) => {
      let settled = false;
      const done = (v) => {
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          try {
            this.device.removeListener('data', onData);
          } catch (e) {
            /* ignore */
          }
          resolve(v);
        }
      };
      const timer = setTimeout(() => done(null), timeoutMs);
      const onData = (data) => {
        const buf = Buffer.from(data);
        // Some platforms prepend the report id; accept 17- or 18-byte reads.
        const f = buf.length === FRAME_LEN + 1 ? buf.subarray(1) : buf;
        if (f.length >= FRAME_LEN && parseFrame(f.subarray(0, FRAME_LEN))) {
          done(f.subarray(0, FRAME_LEN));
        }
      };
      try {
        this.device.on('data', onData);
        // Prefer the plain write path (matches the vendor DLL's WriteFile on
        // the same handle); feature report is the fallback.
        try {
          this.device.write(frame);
        } catch (e) {
          this.device.writeFeatureReport(frame);
        }
        // Secondary: feature-report read (the vendor DLL's feature handle).
        setTimeout(() => {
          if (settled) return;
          try {
            const f = Buffer.from(this.device.getFeatureReport(0x08, FRAME_LEN - 1));
            if (f.length >= FRAME_LEN && parseFrame(f.subarray(0, FRAME_LEN))) {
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

  async send(frame) {
    return this._exchange(frame);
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
    const info = await hid.open(opts);
    const mgr = new ConnectionManager(hid);
    mgr.deviceInfo = info;
    await mgr.open();
    return mgr;
  }

  async open() {
    // Announce driver present (the vendor hub does this on connect).
    await this._transact(buildSimpleCommand(CMD.SET_PC_DRIVER_STATUS, 1), false);
  }

  async close() {
    await this._transact(buildSimpleCommand(CMD.SET_PC_DRIVER_STATUS, 0), false);
    await this.transport.close();
  }

  /** Queue a transaction so only one is in flight. */
  _transact(frame, expectReply = true) {
    const run = async () => {
      for (let attempt = 0; attempt < this.retries; attempt++) {
        const resp = await this.transport.send(frame);
        if (!expectReply) return null;
        if (resp && parseFrame(resp)) return resp;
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

module.exports = { MockDevice, HidDevice, ConnectionManager };
