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
  // stride-4 record {b0,b1,b2,check} with 0x55-sum check
  const putRec = (i, b0, b1, b2) => {
    blob[i] = b0 & 0xff;
    blob[i + 1] = b1 & 0xff;
    blob[i + 2] = b2 & 0xff;
    blob[i + 3] = proto.valueCheck((b0 + b1 + b2) & 0xff);
  };
  put8(0x00, proto.pollHzToByte(1000)); // polling rate = Hz/125
  put8(0x02, 6);
  put8(0x04, 0); // DPI grade index: 0 = normal (code+1)*50 encoding
  put8(0x06, 0);
  put8(0xa9, 8);
  // 6 DPI stage records @ 0x0C, stride 4: {code, code, 0, check} — code duplicated
  [1000, 2400, 3200, 5600, 8000, 12800].forEach((dpi, k) => {
    const code = proto.dpiValueToCode(dpi);
    putRec(0x0c + k * 4, code, code, 0);
  });
  // 8 DPI-LED colour records @ 0x2C, stride 4: {R,G,B,check}
  const cols = [
    [0xff, 0x00, 0x00], [0x00, 0xff, 0x00], [0x00, 0x00, 0xff], [0xff, 0xff, 0x00],
    [0x00, 0xff, 0xff], [0xff, 0x00, 0xff], [0xff, 0x00, 0xff], [0xff, 0x00, 0xff],
  ];
  cols.forEach((c, k) => putRec(0x2c + k * 4, c[0], c[1], c[2]));
  // button/action records @ 0x60, stride 4: {type, code, arg, check}
  putRec(0x60, 1, 1, 0);
  putRec(0x64, 1, 2, 0);
  putRec(0x68, 1, 4, 0);
  const bar = [0xff, 0x00, 0x00, 0x00, 0xff, 0x00];
  bar.forEach((b, k) => (blob[0xa0 + k] = b));
  blob[0xa6] = proto.valueCheck(bar.reduce((a, b) => a + b, 0) & 0xff);
  return blob;
}
test('parseConfig reads polling + scalars + 6 DPI stages + DPI LEDs + buttons + LED bar', () => {
  const cfg = proto.parseConfig(buildBlob());
  assert.strictEqual(cfg.pollingHz, 1000);
  assert.strictEqual(cfg.buttonCount, 6);
  assert.strictEqual(cfg.dpiGradeIndex, 0);
  assert.strictEqual(cfg.dpiGrade, 8);
  assert.deepStrictEqual(cfg.dpiStages, [1000, 2400, 3200, 5600, 8000, 12800]);
  assert.strictEqual(cfg.dpiLeds.length, 8);
  assert.deepStrictEqual(
    cfg.dpiLeds.slice(0, 3).map((l) => [l.r, l.g, l.b]),
    [[0xff, 0, 0], [0, 0xff, 0], [0, 0, 0xff]]
  );
  assert.strictEqual(cfg.buttons.length, 3);
  assert.deepStrictEqual(cfg.buttons[0], { type: 1, code: 1, arg: 0, check: proto.valueCheck(2) });
  assert.deepStrictEqual(cfg.ledBar, [0xff, 0x00, 0x00, 0x00, 0xff, 0x00]);
});
test('dpi code<->value round-trips', () => {
  for (const dpi of [1000, 2400, 3200, 5600, 8000, 12800]) {
    assert.strictEqual(proto.dpiCodeToValue(proto.dpiValueToCode(dpi)), dpi);
  }
  // 42000 exceeds the 8-bit code range -> clamps to max (12800)
  assert.strictEqual(proto.dpiValueToCode(42000), 255);
});
test('polling Hz<->byte round-trips', () => {
  for (const hz of [125, 250, 500, 1000, 2000, 4000, 8000]) {
    assert.strictEqual(proto.pollByteToHz(proto.pollHzToByte(hz)), hz);
  }
});
test('high-DPI grade index: 0x04 selects DPI_GRADE_TABLE value for stage 6', () => {
  // Jamie's real 42000 dump: 0x04=05 -> DPI_GRADE_TABLE[5]=42000, and the
  // stage-6 record becomes a marker (a3 a3 55) rather than a (code+1)*50 value.
  const blob = Buffer.alloc(0xd8);
  blob[0x00] = 0x10; blob[0x01] = proto.valueCheck(0x10); // 2000 Hz
  blob[0x02] = 6; blob[0x03] = proto.valueCheck(6);
  blob[0x04] = 0x05; blob[0x05] = proto.valueCheck(0x05); // grade index 5
  // stages 1-5 normal: 1000,2400,3200,5600,8000
  [1000, 2400, 3200, 5600, 8000].forEach((dpi, k) => {
    const code = proto.dpiValueToCode(dpi);
    const i = 0x0c + k * 4;
    blob[i] = code; blob[i + 1] = code; blob[i + 2] = 0;
    blob[i + 3] = proto.valueCheck((code + code) & 0xff);
  });
  // stage 6 marker record (value comes from the grade table, not the code)
  blob[0x20] = 0xa3; blob[0x21] = 0xa3; blob[0x22] = 0x55;
  blob[0x23] = proto.valueCheck((0xa3 + 0xa3 + 0x55) & 0xff);
  const cfg = proto.parseConfig(blob);
  assert.strictEqual(cfg.dpiGradeIndex, 5);
  assert.strictEqual(cfg.dpiStages[5], 42000, 'stage 6 should be 42000 from the grade table');
  assert.strictEqual(cfg.dpiStages[0], 1000);
});
test('parseConfig falls back to defaults on corrupted field', () => {
  const blob = buildBlob();
  blob[1] ^= 0xff; // corrupt polling check byte
  const cfg = proto.parseConfig(blob);
  assert.strictEqual(cfg.pollingHz, 1000); // default, not corrupted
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
    assert.strictEqual(cfg.pollingHz, 1000);
    assert.strictEqual(cfg.buttonCount, 6);
    assert.deepStrictEqual(cfg.dpiStages, [1000, 2400, 3200, 5600, 8000, 12800]);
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
    // Change DPI stage 1 from 1000 to 1600: write a stage record {code,code,0,check}
    // at 0x0C. code = (1600/50)-1 = 31; check = 0x55 - (code+code+0).
    const code = 31;
    const region = Buffer.from([code, code, 0, (0x55 - (code + code)) & 0xff]);
    const ok = await mgr.writeFlash(0x0c, region);
    assert.ok(ok, 'writeFlash returned ok');
    const cfg = await mgr.readConfig();
    assert.strictEqual(cfg.dpiStages[0], 1600, 'DPI stage 0 updated to 1600');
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
    assert.deepStrictEqual(cfg.dpiStages, [1000, 2400, 3200, 5600, 8000, 12800]);
    await mgr.close();
  });

  console.log(`\n${passed} passed, ${failed} failed\n`);
  process.exit(failed ? 1 : 0);
})();
