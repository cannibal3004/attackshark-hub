/**
 * Regression test: node-hid signed VID/PID bug.
 *
 * On Windows, node-hid returns vendorId/productId as SIGNED 16-bit integers
 * (e.g. PID 0xf517 arrives as -2793). The original HidDevice.open() compared
 * them with strict === against unsigned values, so no device ever matched and
 * connect always failed with "device not found".
 *
 * This test injects a fake node-hid module that mimics that behaviour and
 * verifies:
 *   1. normalizeId maps signed values to the right unsigned ones
 *   2. HidDevice finds a candidate whose IDs come back signed
 *   3. the protocol probe selects the interface that answers (and skips the
 *      one that doesn't)
 *
 * Run with: node test/hid-normalize-test.js
 */
'use strict';

const assert = require('assert');
const path = require('path');
const Module = require('module');

// --- fake node-hid ------------------------------------------------------------
// Mimics Windows behaviour: signed 16-bit vendorId/productId, 'data' events
// carrying 17-byte frames (with a leading report-id byte on some platforms).
const fakeState = {
  devices: [],
  responders: {}, // path -> function(frameBuffer) => responseBuffer|null
  written: [],
};

function makeFakeHID() {
  class FakeHID {
    constructor(devicePath) {
      this.path = devicePath;
      this._listeners = {};
      this.closed = false;
    }
    on(evt, fn) {
      (this._listeners[evt] = this._listeners[evt] || []).push(fn);
    }
    removeListener(evt, fn) {
      const l = this._listeners[evt] || [];
      const i = l.indexOf(fn);
      if (i >= 0) l.splice(i, 1);
    }
    _emit(evt, data) {
      for (const fn of this._listeners[evt] || []) fn(data);
    }
    write(frame) {
      if (this.closed) throw new Error('device closed');
      fakeState.written.push({ path: this.path, frame: Buffer.from(frame) });
      const responder = fakeState.responders[this.path];
      const resp = responder ? responder(Buffer.from(frame)) : null;
      if (resp) {
        // Deliver asynchronously on the next tick, like real HID input reports.
        setImmediate(() => this._emit('data', resp));
      }
    }
    writeReport(frame) {
      this.write(frame);
    }
    writeFeatureReport() {
      throw new Error('feature write not supported (fake)');
    }
    getFeatureReport() {
      throw new Error('feature read not supported (fake)');
    }
    close() {
      this.closed = true;
    }
  }
  return {
    devices: () => fakeState.devices,
    HID: FakeHID,
  };
}

// Inject the fake module into the require cache BEFORE device.js lazily
// requires('node-hid').
const fakeHID = makeFakeHID();
const origResolve = Module._resolveFilename;
Module._resolveFilename = function (request, ...args) {
  if (request === 'node-hid') return 'node-hid-fake';
  return origResolve.call(this, request, ...args);
};
require.cache['node-hid-fake'] = { id: 'node-hid-fake', filename: 'node-hid-fake', loaded: true, exports: fakeHID };

// --- load the module under test ----------------------------------------------
const devicePath = path.join(__dirname, '..', 'src', 'device.js');
delete require.cache[require.resolve(devicePath)];
const { HidDevice, ConnectionManager } = require(devicePath);
const proto = require('../src/protocol');

let passed = 0;
let failed = 0;
function test(name, fn) {
  try {
    fn();
    passed++;
    console.log('  ok  ' + name);
  } catch (e) {
    failed++;
    console.log('  FAIL ' + name + '\n       ' + e.message);
  }
}
async function atest(name, fn) {
  try {
    await fn();
    passed++;
    console.log('  ok  ' + name);
  } catch (e) {
    failed++;
    console.log('  FAIL ' + name + '\n       ' + e.message);
  }
}

console.log('\n== normalizeId (the Windows signed-ID bug) ==');
// normalizeId isn't exported; test it through the public behaviour instead.
// But we can also verify the exact values node-hid produces:
test('signed 16-bit values map to the expected unsigned IDs', () => {
  // 0xf517 as signed int16 = -2793; 0xfb43 = -1213; 0x0de2 = 3554 (positive)
  assert.strictEqual((-2793 >>> 0) & 0xffff, 0xf517);
  assert.strictEqual((-1213 >>> 0) & 0xffff, 0xfb43);
  assert.strictEqual((3554 >>> 0) & 0xffff, 0x0de2);
});

console.log('\n== HidDevice discovery with signed IDs ==');
(async () => {
  // Device presents SIGNED ids, exactly like node-hid on Windows.
  // VID 0x3554 (the vendor Config.ini string "3554" used verbatim as hex).
  fakeState.devices = [
    {
      vendorId: 0x3554,
      productId: -2793, // 0xf517 as signed
      product: 'ATTACK SHARK X3',
      path: '\\\\?\\hid#fake1',
      interface: 0,
    },
  ];
  // Responder: answer the online-read (cmd 0x03) with a valid frame.
  fakeState.responders = {
    '\\\\?\\hid#fake1': (frame) => {
      if (frame[1] !== proto.CMD.READ_ONLINE) return null;
      const resp = Buffer.alloc(proto.FRAME_LEN);
      resp[0] = 0x08;
      resp[1] = proto.CMD.READ_ONLINE;
      resp[6] = 1; // online
      resp[16] = proto.checksum(resp.subarray(0, 16));
      return resp;
    },
  };

  await atest('finds device whose PID arrives signed (-2793 == 0xf517)', async () => {
    const dev = new HidDevice(proto.VID, 0xf517);
    const { info } = await dev.open();
    assert.strictEqual(info.product, 'ATTACK SHARK X3');
    await dev.close();
  });

  await atest('probe selects the answering interface, skips silent ones', async () => {
    fakeState.devices = [
      { vendorId: 0x3554, productId: -2793, product: 'silent collection', path: '\\\\?\\hid#silent' },
      { vendorId: 0x3554, productId: -2793, product: 'protocol collection', path: '\\\\?\\hid#proto' },
    ];
    fakeState.responders = {
      '\\\\?\\hid#proto': (frame) => {
        if (frame[1] !== proto.CMD.READ_ONLINE) return null;
        const resp = Buffer.alloc(proto.FRAME_LEN);
        resp[0] = 0x08;
        resp[1] = proto.CMD.READ_ONLINE;
        resp[6] = 1;
        resp[16] = proto.checksum(resp.subarray(0, 16));
        return resp;
      },
    };
    const dev = new HidDevice(proto.VID, 0xf517);
    const { info } = await dev.open();
    assert.strictEqual(info.path, '\\\\?\\hid#proto');
    await dev.close();
  });

  await atest('no match -> descriptive error listing seen devices', async () => {
    fakeState.devices = [
      { vendorId: 1234, productId: 5678, product: 'some other mouse', path: '\\\\?\\hid#other' },
    ];
    fakeState.responders = {};
    const dev = new HidDevice(proto.VID, 0xf517);
    let err = null;
    try {
      await dev.open();
    } catch (e) {
      err = e;
    }
    assert.ok(err, 'should throw');
    assert.ok(/0x4d2:0x162e/.test(err.message), 'error should list seen devices, got: ' + err.message);
    assert.ok(/VID 0x3554 PID 0xf517/.test(err.message), 'error should name the wanted VID/PID');
  });

  await atest('ConnectionManager.openHid works end-to-end with signed IDs', async () => {
    fakeState.devices = [
      { vendorId: 0x3554, productId: -2793, product: 'ATTACK SHARK X3', path: '\\\\?\\hid#e2e' },
    ];
    fakeState.responders = {
      '\\\\?\\hid#e2e': (frame) => {
        // Answer everything the manager sends during open/probe/battery.
        const resp = Buffer.alloc(proto.FRAME_LEN);
        resp[0] = 0x08;
        resp[1] = frame[1];
        if (frame[1] === proto.CMD.READ_BATTERY) {
          resp[6] = 77; // percent
          resp[7] = 0x4c; // mv low
          resp[8] = 0x0f; // mv high -> 0x0f4c = 3916
        }
        resp[16] = proto.checksum(resp.subarray(0, 16));
        return resp;
      },
    };
    const mgr = await ConnectionManager.openHid(proto.VID, 0xf517);
    const b = await mgr.battery();
    assert.strictEqual(b.percent, 77);
    assert.strictEqual(b.mv, 0x0f4c);
    await mgr.close();
  });

  await atest('opened-but-silent interface is offered as fallback (err.opened)', async () => {
    fakeState.devices = [
      { vendorId: 0x3554, productId: -2793, product: 'silent collection', path: '\\\\?\\hid#silent2' },
    ];
    fakeState.responders = {}; // nobody answers
    let err = null;
    try {
      await ConnectionManager.openHid(proto.VID, 0xf517);
    } catch (e) {
      err = e;
    }
    assert.ok(err, 'should throw');
    assert.strictEqual(err.opened, true, 'error should carry opened=true');
    assert.ok(err.manager, 'error should carry a fallback manager');
    await err.manager.close();
  });

  await atest('VID is 0x3554 (hex string from Config.ini), not 0x0DE2', async () => {
    assert.strictEqual(proto.VID, 0x3554);
  });

  console.log(`\n${passed} passed, ${failed} failed\n`);
  process.exit(failed ? 1 : 0);
})();
