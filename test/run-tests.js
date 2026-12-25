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
  put8(0x00, proto.pollHzToByte(1000)); // polling byte 0x01 = 1000 Hz (vendor table)
  put8(0x02, 6); // DPI stage count (active stages; 1-6)
  put8(0x04, 0); // auxiliary byte (0 on firmware <= 25600)
  put8(0x06, 0);
  put8(0xa9, 8);
  // 6 DPI stage records @ 0x0C, stride 4: {code, code, mode, check} — code
  // duplicated, mode selects the range (0x00: 50..12800 step 50, ...)
  [1000, 2400, 3200, 5600, 8000, 12800].forEach((dpi, k) => {
    const s = proto.dpiValueToStage(dpi);
    putRec(0x0c + k * 4, s.b0, s.b0, s.mode);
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
  assert.strictEqual(cfg.dpiStageCount, 6);
  assert.strictEqual(cfg.aux04, 0);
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
test('DPI stage encoding: mode-byte ranges, verified vs Jamie\'s official-software dumps', () => {
  // Jamie's controlled dumps (2026-12-25): slot-6 record bytes {code,code,mode}
  // for each DPI value set in the official software, and the value it showed.
  // Record form: {code, code, mode, check=(0x55-(code+code+mode))&0xff}.
  const vectors = [
    { rec: [0x00, 0x00, 0x00, 0x55], dpi: 50 },
    { rec: [0xff, 0xff, 0x00, 0x57], dpi: 12800 },
    { rec: [0x00, 0x00, 0x44, 0x11], dpi: 12850 },
    { rec: [0xdf, 0xdf, 0x44, 0x53], dpi: 24000 },
    { rec: [0xff, 0xff, 0x44, 0x13], dpi: 25600 },
    { rec: [0x7f, 0x7f, 0x55, 0x02], dpi: 38400 },
    { rec: [0xa3, 0xa3, 0x55, 0xba], dpi: 42000 },
    { rec: [0x47, 0x47, 0x00, 0xc7], dpi: 3600 },
  ];
  for (const v of vectors) {
    // decode
    const got = proto.dpiStageToValue(v.rec[0], v.rec[2]);
    assert.strictEqual(got, v.dpi, `decode ${v.rec.join(' ')} should be ${v.dpi}, got ${got}`);
    // checksum of the record must match
    const ck = proto.valueCheck((v.rec[0] + v.rec[1] + v.rec[2]) & 0xff);
    assert.strictEqual(ck, v.rec[3], `check of ${v.rec.join(' ')}`);
    // encode round-trip
    const s = proto.dpiValueToStage(v.dpi);
    assert.ok(s, `encode ${v.dpi}`);
    assert.strictEqual(s.b0, v.rec[0], `code for ${v.dpi}`);
    assert.strictEqual(s.mode, v.rec[2], `mode for ${v.dpi}`);
  }
  // Off-range / off-step values are rejected.
  assert.strictEqual(proto.dpiValueToStage(42001), null);
  assert.strictEqual(proto.dpiValueToStage(26050), null);
  assert.strictEqual(proto.dpiValueToStage(0), null);
});
test('0x02 = active DPI stage count (Jamie\'s dropdown dumps 6/5/4/3)', () => {
  // Jamie's four dumps (2026-12-25): the stage-count dropdown changes ONLY
  // byte 0x02 (+check) — the six stage records at 0x0C..0x23 stay stored.
  const mk = (count) => {
    const blob = Buffer.alloc(0xd8);
    blob[0x00] = 0x10; blob[0x01] = proto.valueCheck(0x10); // 2000 Hz
    blob[0x02] = count; blob[0x03] = proto.valueCheck(count);
    blob[0x04] = 0x00; blob[0x05] = proto.valueCheck(0x00);
    // stage records: 1000..8000 + 42000, identical in all four dumps
    [1000, 2400, 3200, 5600, 8000].forEach((dpi, k) => {
      const s = proto.dpiValueToStage(dpi);
      const i = 0x0c + k * 4;
      blob[i] = s.b0; blob[i + 1] = s.b0; blob[i + 2] = s.mode;
      blob[i + 3] = proto.valueCheck((s.b0 + s.b0 + s.mode) & 0xff);
    });
    const s6 = proto.dpiValueToStage(42000);
    blob[0x20] = s6.b0; blob[0x21] = s6.b0; blob[0x22] = s6.mode;
    blob[0x23] = proto.valueCheck((s6.b0 + s6.b0 + s6.mode) & 0xff);
    return blob;
  };
  for (const count of [6, 5, 4, 3]) {
    const cfg = proto.parseConfig(mk(count));
    assert.strictEqual(cfg.dpiStageCount, count, `stage count ${count}`);
    assert.strictEqual(cfg.dpiStages.length, 6, 'all 6 records still parsed');
    assert.strictEqual(cfg.dpiStages[5], 42000, 'records unchanged');
  }
  // Jamie's exact dump check bytes: 06->4f, 05->50, 04->51, 03->52
  assert.strictEqual(proto.valueCheck(6), 0x4f);
  assert.strictEqual(proto.valueCheck(5), 0x50);
  assert.strictEqual(proto.valueCheck(4), 0x51);
  assert.strictEqual(proto.valueCheck(3), 0x52);
});
test('polling Hz<->byte matches the vendor table (Language/en.json ReportRates)', () => {
  // Vendor mapping, confirmed by Jamie's A/B dumps AND the vendor's own
  // en.json: 8->125, 4->250, 2->500, 1->1000, 16->2000, 32->4000, 64->8000.
  // The low rates count DOWN the bit positions, the high rates UP. The old
  // "Hz/125" rule swapped the four low rates (125<->1000, 250<->500).
  const table = [
    [8, 125], [4, 250], [2, 500], [1, 1000],
    [16, 2000], [32, 4000], [64, 8000],
  ];
  for (const [byte, hz] of table) {
    assert.strictEqual(proto.pollByteToHz(byte), hz, `decode 0x${byte.toString(16)}`);
    assert.strictEqual(proto.pollHzToByte(hz), byte, `encode ${hz}Hz`);
    assert.strictEqual(proto.pollByteToHz(proto.pollHzToByte(hz)), hz, `round-trip ${hz}`);
  }
  // Bytes outside the table are undefined -> null, not a bogus rate.
  assert.strictEqual(proto.pollByteToHz(0x03), null);
  assert.strictEqual(proto.pollByteToHz(0x00), null);
  assert.strictEqual(proto.pollHzToByte(1500), null);
  assert.strictEqual(proto.pollHzToByte(0), null);
});
test('stage records decode through parseConfig with mode bytes', () => {
  // Blob with slot 6 = 42000 (a3 a3 55), 0x04 = 0 — decode must yield 42000.
  const blob = Buffer.alloc(0xd8);
  blob[0x00] = 0x10; blob[0x01] = proto.valueCheck(0x10); // 2000 Hz
  blob[0x02] = 6; blob[0x03] = proto.valueCheck(6);
  blob[0x04] = 0x00; blob[0x05] = proto.valueCheck(0x00);
  [1000, 2400, 3200, 5600, 8000].forEach((dpi, k) => {
    const s = proto.dpiValueToStage(dpi);
    const i = 0x0c + k * 4;
    blob[i] = s.b0; blob[i + 1] = s.b0; blob[i + 2] = s.mode;
    blob[i + 3] = proto.valueCheck((s.b0 + s.b0 + s.mode) & 0xff);
  });
  blob[0x20] = 0xa3; blob[0x21] = 0xa3; blob[0x22] = 0x55;
  blob[0x23] = proto.valueCheck((0xa3 + 0xa3 + 0x55) & 0xff);
  const cfg = proto.parseConfig(blob);
  assert.strictEqual(cfg.dpiStages[5], 42000, 'stage 6 decodes to 42000 (mode 0x55)');
  assert.strictEqual(cfg.dpiStages[0], 1000);
});
test('parseConfig falls back to defaults on corrupted field', () => {
  const blob = buildBlob();
  blob[1] ^= 0xff; // corrupt polling check byte
  const cfg = proto.parseConfig(blob);
  // Corrupted check -> field8 falls back to the default byte 8 = 125 Hz (the
  // vendor table value for byte 8), NOT the old Hz/125 guess of 1000.
  assert.strictEqual(cfg.pollingHz, 125);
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

console.log('\n== guarded flash-write self-test ==');
(async () => {
  await atest('self-test passes on a working mock', async () => {
    const mgr = await ConnectionManager.openMock();
    const before = await mgr.readFlash(0x06, 2);
    const res = await mgr.flashSelfTest();
    assert.strictEqual(res.ok, true, 'self-test should pass: ' + JSON.stringify(res));
    assert.strictEqual(res.steps.length, 3, 'three steps: baseline, write-changed, restore');
    assert.ok(res.steps.every((s) => s.ok), 'every step OK');
    const after = await mgr.readFlash(0x06, 2);
    assert.ok(before.equals(after), 'flash 0x06..0x07 restored to original');
    await mgr.close();
  });
  await atest('self-test detects an ignored write (no-op flash)', async () => {
    const mgr = await ConnectionManager.openMock();
    // Sabotage: make FLASH_WRITE a no-op (simulates firmware ignoring 0x07).
    const origHandle = mgr.transport.handleFrame.bind(mgr.transport);
    mgr.transport.handleFrame = (frame) => {
      if (frame && frame[1] === 0x07) {
        const resp = Buffer.alloc(17);
        resp[0] = 0x08;
        resp[1] = 0x07;
        resp[16] = proto.checksum(resp.subarray(0, 16));
        return resp; // ack, but no flash change
      }
      return origHandle(frame);
    };
    const res = await mgr.flashSelfTest();
    assert.strictEqual(res.ok, false, 'no-op flash must FAIL the self-test');
    assert.strictEqual(res.steps[0].ok, true, 'baseline read still OK');
    assert.strictEqual(res.steps[1].ok, false, 'write-changed step must fail');
    assert.ok(/NOT confirmed/i.test(res.error || ''), 'error explains the failure');
    await mgr.close();
  });
  await atest('self-test detects a failed restore', async () => {
    const mgr = await ConnectionManager.openMock();
    // Sabotage: writes work, but the FIRST write's data is corrupted in transit
    // (pattern write lands, restore write lands wrong) — simulate by making
    // writes apply pattern but ignore restores.
    let writeCount = 0;
    const origHandle = mgr.transport.handleFrame.bind(mgr.transport);
    mgr.transport.handleFrame = (frame) => {
      if (frame && frame[1] === 0x07) {
        writeCount++;
        if (writeCount >= 2) {
          // corrupt the restore payload
          const f = Buffer.from(frame);
          f[6] ^= 0xff;
          return origHandle(f);
        }
      }
      return origHandle(frame);
    };
    const res = await mgr.flashSelfTest();
    assert.strictEqual(res.ok, false, 'corrupted restore must FAIL');
    assert.strictEqual(res.steps[1].ok, true, 'pattern write verified');
    assert.strictEqual(res.steps[2].ok, false, 'restore step must fail');
    assert.ok(/RESTORE did not verify/i.test(res.error || ''), 'error warns about restore');
    await mgr.close();
  });
})();

console.log('\n== MockDevice end-to-end ==');
(async () => {
  await atest('mock: connect reads config', async () => {
    const mgr = await ConnectionManager.openMock();
    const cfg = await mgr.readConfig();
    assert.strictEqual(cfg.pollingHz, 2000); // mock seeds byte 0x10 = 2000 Hz
    assert.strictEqual(cfg.dpiStageCount, 6);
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
  await atest('mock: writeFlashVerified (polling) then readConfig reflects change', async () => {
    const mgr = await ConnectionManager.openMock();
    // Mock seeds byte 0x10 = 2000 Hz (vendor table). Change it to 1000 Hz
    // (byte 0x01) via the verified write path (write + readback + match).
    // Field 0 = polling at blob 0x00.
    const res = await mgr.writeFlashVerified(0x00, Buffer.from([0x01, 0x55 - 0x01]));
    assert.ok(res.ok, 'writeFlashVerified ok: ' + res.error);
    assert.ok(res.verified, 'readback matched');
    assert.strictEqual(res.config.pollingHz, 1000, 'polling updated to 1000Hz');
    await mgr.close();
  });
  await atest('mock: writeFlashVerified to unknown address FAILS verification', async () => {
    const mgr = await ConnectionManager.openMock();
    // Address 0xff is not a known config field -> the mock echoes the write but
    // does not change flash -> readback mismatch -> verified=false. This proves
    // the verified path catches ignored writes (the real-device behaviour).
    const res = await mgr.writeFlashVerified(0xff, Buffer.from([0xaa, 0x55 - 0xaa]));
    assert.ok(!res.ok, 'writeFlashVerified must fail on an unknown address');
    assert.ok(!res.verified, 'verified must be false');
    assert.ok(/not confirmed|ignored/i.test(res.error || ''), 'error explains the failure');
    await mgr.close();
  });
  await atest('mock: writeField (polling) then readConfig reflects change', async () => {
    const mgr = await ConnectionManager.openMock();
    // Change polling rate from 2000Hz (byte 0x10) to 1000Hz (byte 0x01) via
    // the vendor field-write path (field 0 = polling). Mock maps 0x00 -> blob.
    const ok = await mgr.writeField(0x00, Buffer.from([0x01, 0x55 - 0x01]));
    assert.ok(ok, 'writeField returned ok');
    const cfg = await mgr.readConfig();
    assert.strictEqual(cfg.pollingHz, 1000, 'polling updated to 1000Hz');
    await mgr.close();
  });
  await atest('mock: writeField to unknown index is ignored (no change)', async () => {
    const mgr = await ConnectionManager.openMock();
    const before = await mgr.readFlash(0x00, 2);
    // Field 0xff is not in the vendor field map -> device ignores it.
    const ok = await mgr.writeField(0xff, Buffer.from([0xaa, 0x55 - 0xaa]));
    assert.ok(ok, 'writeField still acks');
    const after = await mgr.readFlash(0x00, 2);
    assert.ok(before.equals(after), 'unknown field index did not change flash');
    await mgr.close();
  });
  await atest('mock: setProfile returns updated config with correct profileIndex', async () => {
    const mgr = await ConnectionManager.openMock();
    // setProfile now returns the re-read config (not a boolean). The mock
    // seeds blob[0x4C]=0x01 (profile 1, 0-based index 0). Switching to
    // profile 3 (0-based index 2) should update the config.
    const cfg = await mgr.setProfile(2);
    assert.ok(cfg && typeof cfg === 'object', 'setProfile returns a config object');
    assert.strictEqual(cfg.profileIndex, 2, 'profileIndex updated to 2 (0-based)');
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
