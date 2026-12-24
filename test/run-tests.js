/**
 * Attack Shark Hub — protocol + device tests.
 * Run with: node test/run-tests.js   (plain Node, no Electron needed)
 *
 * Validates:
 *  1. checksum semantics against FUN_180010890 (0x55 - sum) & 0xFF
 *  2. frame builders against instruction-level disassembly-derived vectors
 *  3. response validation (frameValid)
 *  4. config parser against MouseConfigParser / CS_ProtocolDataParser offsets
 *  5. MockDevice end-to-end: connect -> read config -> write -> verify
 *  6. Python-reference cross-check vectors (generated from attackshark_mouse.py)
 */
'use strict';

const assert = require('assert');
const path = require('path');
const proto = require('../src/protocol');
const { MockDevice, ConnectionManager } = require('../src/device');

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

const hex = (buf) => Buffer.from(buf).toString('hex');

console.log('\n== checksum ==');
test('checksum of 16 zero bytes is 0x55', () => {
  assert.strictEqual(proto.checksum(Buffer.alloc(16)), 0x55);
});
test('valueCheck(1) == 0x54, valueCheck(0) == 0x55', () => {
  assert.strictEqual(proto.valueCheck(1), 0x54);
  assert.strictEqual(proto.valueCheck(0), 0x55);
  assert.strictEqual(proto.valueCheck(0xff), 0x56);
});
test('checksum makes frame sum to 0x55 mod 256', () => {
  const f = proto.buildFlashFrame(proto.CMD.FLASH_READ, 0, 10);
  let s = 0;
  for (const b of f) s = (s + b) & 0xff;
  assert.strictEqual(s, 0x55);
});

console.log('\n== frame builders (disassembly-derived vectors) ==');
test('ReadFalshData(0,10,1) chunk0 == 08 08 00 00 00 0a 00*10 3b', () => {
  // From the instruction-level disassembly of UsbServer_ReadFalshData @ 0x180011680:
  //   word[RBP-0x20]=0x101 (queue hdr), word[RBP-0x1d]=0x808 -> wire[0]=08, wire[1]=08,
  //   byte[RBP-0x1b]=0 -> wire[2], byte[RBP-0x1a]=addr>>8, byte[RBP-0x19]=addr&0xff,
  //   byte[RBP-0x18]=len(0x0a), checksum stored at RBP-0x0d = wire[16].
  // Frame = [08][08][00][00][00][0a] + 10 zero bytes + [3b] = 17 bytes.
  const f = proto.buildFlashFrame(proto.CMD.FLASH_READ, 0, 10);
  assert.strictEqual(hex(f), '08080000000a' + '00'.repeat(10) + '3b');
  assert.strictEqual(f.length, 17);
});
test('flash read at addr 0x0123 len 10', () => {
  const f = proto.buildFlashFrame(proto.CMD.FLASH_READ, 0x0123, 10);
  assert.strictEqual(f[0], 0x08);
  assert.strictEqual(f[1], 0x08);
  assert.strictEqual(f[3], 0x01);
  assert.strictEqual(f[4], 0x23);
  assert.strictEqual(f[5], 10);
  assert.strictEqual(f[16], proto.checksum(f.subarray(0, 16)));
});
test('long-range ORs 0x80 into length byte', () => {
  const f = proto.buildFlashFrame(proto.CMD.FLASH_READ, 0, 10, Buffer.alloc(0), true);
  assert.strictEqual(f[5], 10 | 0x80);
  assert.strictEqual(f[16], proto.checksum(f.subarray(0, 16)));
});
test('flash write frame carries data at [6..15]', () => {
  const data = Buffer.from([0x01, 0x02, 0x00, 0xfb]);
  const f = proto.buildFlashFrame(proto.CMD.FLASH_WRITE, 0x0c, 4, data);
  assert.strictEqual(f[1], 0x07);
  assert.strictEqual(f[3], 0x00);
  assert.strictEqual(f[4], 0x0c);
  assert.strictEqual(f[5], 4);
  assert.deepStrictEqual(Array.from(f.subarray(6, 10)), [0x01, 0x02, 0x00, 0xfb]);
  assert.strictEqual(f[16], proto.checksum(f.subarray(0, 16)));
});
test('simple command: profile switch arg at [6]', () => {
  const f = proto.buildSimpleCommand(proto.CMD.SET_CURRENT_CONFIG, 2);
  assert.strictEqual(f[1], 0x0f);
  assert.strictEqual(f[6], 2);
  assert.strictEqual(f[16], proto.checksum(f.subarray(0, 16)));
});
test('simple command: battery (no arg)', () => {
  const f = proto.buildSimpleCommand(proto.CMD.READ_BATTERY);
  assert.strictEqual(f[1], 0x04);
  assert.strictEqual(f[16], proto.checksum(f.subarray(0, 16)));
});
test('simple command: version 0x12', () => {
  const f = proto.buildSimpleCommand(proto.CMD.READ_VERSION);
  assert.strictEqual(f[1], 0x12);
});

console.log('\n== response validation ==');
test('frameValid accepts a well-formed frame', () => {
  const f = proto.buildFlashFrame(proto.CMD.FLASH_READ, 0, 10);
  assert.ok(proto.frameValid(f));
});
test('frameValid rejects a corrupted checksum', () => {
  const f = Buffer.from(proto.buildFlashFrame(proto.CMD.FLASH_READ, 0, 10));
  f[16] ^= 0xff;
  assert.ok(!proto.frameValid(f));
});
test('frameValid rejects wrong report id', () => {
  const f = Buffer.from(proto.buildFlashFrame(proto.CMD.FLASH_READ, 0, 10));
  f[0] = 0x01;
  assert.ok(!proto.frameValid(f));
});

console.log('\n== config parser ==');
function buildBlob() {
  const blob = Buffer.alloc(0xd8);
  const put8 = (i, v) => {
    blob[i] = v & 0xff;
    blob[i + 1] = proto.valueCheck(v);
  };
  const put32 = (i, v) => {
    blob.writeUInt32LE(v, i);
    const sum = (blob[i] + blob[i + 1] + blob[i + 2] + blob[i + 3]) & 0xff;
    blob[i + 4] = proto.valueCheck(sum);
  };
  put8(0x00, 1);
  put8(0x02, 6);
  put8(0x04, 2);
  put8(0x06, 3);
  put8(0xa9, 8);
  [0xc3, 0xc8, 0xcd, 0xd2].forEach((off, k) => put32(off, [800, 1600, 3200, 6400][k]));
  for (let k = 0; k < 8; k++) {
    const i = 0x0c + k * 4;
    blob[i] = 1;
    blob[i + 1] = k + 1;
    blob[i + 2] = 0;
    blob[i + 3] = proto.valueCheck(1 + (k + 1));
  }
  const bar = [0xff, 0x00, 0x00, 0x00, 0xff, 0x00];
  bar.forEach((b, k) => (blob[0xa0 + k] = b));
  blob[0xa6] = proto.valueCheck(bar.reduce((a, b) => a + b, 0) & 0xff);
  return blob;
}
test('parseConfig reads scalars + 4 DPI stages + buttons + LED bar', () => {
  const cfg = proto.parseConfig(buildBlob());
  assert.strictEqual(cfg.deviceId, 1);
  assert.strictEqual(cfg.buttonCount, 6);
  assert.strictEqual(cfg.profileIndex, 2);
  assert.strictEqual(cfg.reportRate, 3);
  assert.strictEqual(cfg.dpiGrade, 8);
  assert.deepStrictEqual(cfg.dpiStages, [800, 1600, 3200, 6400]);
  assert.strictEqual(cfg.buttons.length, 8);
  assert.strictEqual(cfg.buttons[0].type, 1);
  assert.strictEqual(cfg.buttons[0].code, 1);
  assert.strictEqual(cfg.buttons[0].arg, 0);
  assert.strictEqual(cfg.buttons[7].type, 1);
  assert.strictEqual(cfg.buttons[7].code, 8);
  assert.strictEqual(cfg.buttons[7].arg, 0);
  assert.deepStrictEqual(cfg.ledBar, [0xff, 0x00, 0x00, 0x00, 0xff, 0x00]);
});
test('parseConfig falls back to defaults on corrupted field', () => {
  const blob = buildBlob();
  blob[1] ^= 0xff; // corrupt device_id check byte
  const cfg = proto.parseConfig(blob);
  assert.strictEqual(cfg.deviceId, 1); // default, not corrupted
});

console.log('\n== Python reference cross-check ==');
// Vectors generated from reports/attackshark-mouse-hub/attackshark_mouse.py (v2).
// These must match byte-for-byte.
const PY_VECTORS = {
  // build_flash_frame(CMD_FLASH_READ, 0, 10) from attackshark_mouse.py v2:
  //   [08][08][00][00][00][0a] + 10 zero bytes + ck
  read0: '08080000000a' + '00'.repeat(10) + '3b',
};
test('JS read frame matches Python reference vector', () => {
  const f = proto.buildFlashFrame(proto.CMD.FLASH_READ, 0, 10);
  assert.strictEqual(hex(f), PY_VECTORS.read0);
});
test('JS write frame matches Python reference vector', () => {
  const f = proto.buildFlashFrame(proto.CMD.FLASH_WRITE, 0x0c, 4, Buffer.from([1, 2, 0, 0xfb]));
  // Python: body = [08][07][00][00][0c][04][01][02][00][fb] + 6 zeros, ck at [16]
  const body = Buffer.from('080700000c04010200fb' + '00'.repeat(6), 'hex');
  assert.strictEqual(body.length, 16);
  let s = 0;
  for (const b of body) s = (s + b) & 0xff;
  const ck = (0x55 - s) & 0xff;
  const expected = hex(body) + ck.toString(16).padStart(2, '0');
  assert.strictEqual(hex(f), expected);
  assert.strictEqual(f[16], ck);
});
test('JS simple-command frame matches Python build_simple_command', () => {
  // Python: build_simple_command(CMD_SET_CURRENT_CONFIG, 2)
  const f = proto.buildSimpleCommand(proto.CMD.SET_CURRENT_CONFIG, 2);
  // frame[0]=08 frame[1]=0f frame[2]=00 frame[6]=02 frame[16]=ck
  assert.strictEqual(f[0], 0x08);
  assert.strictEqual(f[1], 0x0f);
  assert.strictEqual(f[6], 2);
  assert.strictEqual(f[16], proto.checksum(f.subarray(0, 16)));
});

console.log('\n== MockDevice end-to-end ==');
(async () => {
  await atest('mock: connect reads config', async () => {
    const mgr = await ConnectionManager.openMock();
    const cfg = await mgr.readConfig();
    assert.strictEqual(cfg.deviceId, 1);
    assert.strictEqual(cfg.buttonCount, 6);
    assert.deepStrictEqual(cfg.dpiStages, [800, 1600, 3200, 6400]);
    await mgr.close();
  });
  await atest('mock: battery + version', async () => {
    const mgr = await ConnectionManager.openMock();
    const b = await mgr.battery();
    const v = await mgr.version();
    assert.ok(b.percent >= 1 && b.percent <= 100, 'percent in range, got ' + b.percent);
    assert.strictEqual(v.major, 1);
    assert.strictEqual(v.minor, 3);
    await mgr.close();
  });
  await atest('mock: writeFlash then readConfig reflects change', async () => {
    const mgr = await ConnectionManager.openMock();
    // Change DPI stage 1 from 800 to 1200 (write 4 bytes + check at 0xC3)
    const v = 1200;
    const b = [v & 0xff, (v >> 8) & 0xff, (v >> 16) & 0xff, (v >> 24) & 0xff];
    const sum = (b[0] + b[1] + b[2] + b[3]) & 0xff;
    const region = Buffer.from([...b, (0x55 - sum) & 0xff]);
    const ok = await mgr.writeFlash(0xc3, region);
    assert.ok(ok, 'writeFlash returned ok');
    const cfg = await mgr.readConfig();
    assert.strictEqual(cfg.dpiStages[0], 1200, 'DPI stage 0 updated to 1200');
    await mgr.close();
  });
  await atest('mock: setProfile acks', async () => {
    const mgr = await ConnectionManager.openMock();
    const ok = await mgr.setProfile(3);
    assert.ok(ok);
    await mgr.close();
  });
  await atest('mock: factoryReset reloads defaults', async () => {
    const mgr = await ConnectionManager.openMock();
    await mgr.factoryReset();
    const cfg = await mgr.readConfig();
    assert.deepStrictEqual(cfg.dpiStages, [800, 1600, 3200, 6400]);
    await mgr.close();
  });

  console.log(`\n${passed} passed, ${failed} failed\n`);
  process.exit(failed ? 1 : 0);
})();
