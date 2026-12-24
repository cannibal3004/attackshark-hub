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
 * Real device over node-hid. The vendor hub uses two handles (feature +
 * overlapped I/O); node-hid's writeFeatureReport/readFeatureReport maps to
 * the feature handle, write/read to the I/O handle. We try output reports
 * first and fall back to feature reports, matching the DLL's behaviour.
 */
class HidDevice {
  constructor(vid, pid, interfaceId = 1) {
    this.vid = vid;
    this.pid = pid;
    this.interfaceId = interfaceId;
    this.device = null;
  }

  async open() {
    // Lazy-require so the app runs without node-hid installed (mock mode).
    const HID = require('node-hid');
    this._HID = HID;
    const devices = HID.devices().filter(
      (d) => d.vendorId === this.vid && d.productId === this.pid
    );
    if (!devices.length) {
      throw new Error(
        `No Attack Shark device found (VID 0x${this.vid.toString(16)} PID 0x${this.pid.toString(16)}). ` +
          'Is the mouse/dongle plugged in? Try Demo mode if not.'
      );
    }
    const info = devices[0];
    this.device = new HID.HID(info.path);
    return info;
  }

  async send(frame) {
    if (!this.device) throw new Error('device not open');
    // Try an output report first (report id 0x08), then feature report.
    try {
      this.device.writeReport ? this.device.writeReport(frame) : this.device.write(frame);
    } catch (e) {
      try {
        this.device.writeFeatureReport(frame);
      } catch (e2) {
        throw new Error(`write failed: ${e.message} / ${e2.message}`);
      }
    }
    // Read the response (blocking with timeout).
    return new Promise((resolve) => {
      const timer = setTimeout(() => resolve(null), 300);
      try {
        this.device.read((err, data) => {
          clearTimeout(timer);
          if (err) return resolve(null);
          resolve(Buffer.from(data));
        });
      } catch (e) {
        clearTimeout(timer);
        resolve(null);
      }
    });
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

  static async openHid(vid, pid, interfaceId) {
    const hid = new HidDevice(vid, pid, interfaceId);
    const info = await hid.open();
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
