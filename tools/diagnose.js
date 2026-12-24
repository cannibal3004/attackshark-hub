/**
 * Attack Shark Hub — hardware diagnosis mode.
 * =============================================
 * Run with the mouse/receiver plugged in:
 *
 *   node tools/diagnose.js            (plain Node — needs node-hid built)
 *   npx electron tools/diagnose.js -- (if node-hid is only built for Electron)
 *
 * What it does: opens every HID interface matching the Attack Shark VID/PID
 * and fires a MATRIX of candidate command encodings at each, printing the raw
 * bytes received (if any). The vendor hub ships TWO command sets:
 *
 *   - UsbServer_*  (mouse, direct):    17-byte frames, report 0x08,
 *                                       cmd byte at [1], ck=(0x55-sum) at [16]
 *   - UsbFinder_*  (dongle/receiver):  16-bit command words like 0x0408
 *                                       (battery), 0x1208 (version)
 *
 * Jamie's device enumerates at 0x3554:0xf517 (the Wireless8/receiver PID),
 * so which set the receiver speaks is the open question this tool answers.
 *
 * Output: paste the whole log back — every raw response is gold.
 */
'use strict';

const proto = require('../src/protocol');

// --- try to load node-hid -----------------------------------------------------
let HID;
try {
  HID = require('node-hid');
} catch (e) {
  console.error('node-hid failed to load:', e.message);
  console.error('If running under plain Node, build it for Node first (npm rebuild node-hid).');
  process.exit(1);
}

function normalizeId(v) {
  return (v >>> 0) & 0xffff;
}

// --- candidate frames ---------------------------------------------------------
const { checksum, valueCheck } = proto;

function frame(cmdByte, opts = {}) {
  const f = Buffer.alloc(17);
  f[0] = 0x08;
  f[1] = cmdByte;
  if (opts.arg !== undefined) f[6] = opts.arg & 0xff;
  if (opts.addr !== undefined) {
    f[3] = (opts.addr >> 8) & 0xff;
    f[4] = opts.addr & 0xff;
    f[5] = opts.len !== undefined ? opts.len : 10;
  }
  f[16] = checksum(f.subarray(0, 16));
  return f;
}

/**
 * Dongle-style 16-bit command word frames (UsbFinder_* protocol).
 * From the RE: command words 0x0408 (battery), 0x1208 (version),
 * 0x0108/0x0208 (data), 0x0808 (flash). The exact wire layout of the
 * dongle path was never fully pinned, so we try several placements:
 *   A: [word_lo, word_hi] at [1..2]  (cmd word LE, rest zero)
 *   B: [word_hi, word_lo] at [1..2]  (cmd word BE)
 *   C: 16-bit word at [1..2] with report id 0x08 and NO checksum constraint
 * All get the standard checksum at [16] as a baseline; we also try a variant
 * with the checksum over [0..15] as usual.
 */
function dongleFrames() {
  const words = [
    ['battery 0x0408', 0x0408],
    ['version 0x1208', 0x1208],
    ['online 0x0308', 0x0308],
    ['data 0x0108', 0x0108],
    ['flash 0x0808', 0x0808],
  ];
  const out = [];
  for (const [label, w] of words) {
    const lo = w & 0xff;
    const hi = (w >> 8) & 0xff;
    // A: LE word at [1..2]
    const a = Buffer.alloc(17);
    a[0] = 0x08;
    a[1] = lo;
    a[2] = hi;
    a[16] = checksum(a.subarray(0, 16));
    out.push([`${label} LE@[1..2]`, a]);
    // B: BE word at [1..2]
    const b = Buffer.alloc(17);
    b[0] = 0x08;
    b[1] = hi;
    b[2] = lo;
    b[16] = checksum(b.subarray(0, 16));
    out.push([`${label} BE@[1..2]`, b]);
  }
  return out;
}

/** Mouse-style (UsbServer) candidate commands. */
function mouseFrames() {
  return [
    ['online 0x03', frame(proto.CMD.READ_ONLINE)],
    ['online-alt 0x02', frame(proto.CMD.READ_ONLINE_ALT)],
    ['battery 0x04', frame(proto.CMD.READ_BATTERY)],
    ['version 0x12', frame(proto.CMD.READ_VERSION)],
    ['driver-status 0x01 arg=1', frame(proto.CMD.SET_PC_DRIVER_STATUS, { arg: 1 })],
    ['flash-read @0 len10 (0x08)', frame(proto.CMD.FLASH_READ, { addr: 0, len: 10 })],
    ['flash-read @0 len10 (0x07 read?)', frame(0x07, { addr: 0, len: 10 })],
    // variant: report id 0x01 instead of 0x08 (in case this firmware differs)
    ['battery 0x04 report01', (() => {
      const f = frame(proto.CMD.READ_BATTERY);
      f[0] = 0x01;
      f[16] = checksum(f.subarray(0, 16));
      return f;
    })()],
  ];
}

// --- exchange ------------------------------------------------------------------
function exchange(dev, outFrame, timeoutMs = 350) {
  return new Promise((resolve) => {
    let settled = false;
    const done = (v) => {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        try {
          dev.removeListener('data', onData);
        } catch (e) { /* ignore */ }
        resolve(v);
      }
    };
    const timer = setTimeout(() => done(null), timeoutMs);
    const onData = (data) => {
      const buf = Buffer.from(data);
      if (buf.length) done(buf); // ANY bytes are interesting — print them raw
    };
    try {
      dev.on('data', onData);
      try {
        dev.write(outFrame);
      } catch (e) {
        try {
          dev.writeReport(outFrame);
        } catch (e2) {
          try {
            dev.writeFeatureReport(outFrame);
          } catch (e3) {
            done(null);
          }
        }
      }
    } catch (e) {
      done(null);
    }
  });
}

// --- main -----------------------------------------------------------------------
async function main() {
  const vid = proto.VID; // 0x3554
  const pids = [...proto.PIDS.USB, ...proto.PIDS.WIRELESS8];
  const all = HID.devices();
  console.log(`Looking for VID 0x${vid.toString(16)}, PIDs ${pids.map((p) => '0x' + p.toString(16)).join(', ')}`);
  console.log('All HID devices seen:');
  for (const d of all) {
    console.log(`  0x${normalizeId(d.vendorId).toString(16)}:0x${normalizeId(d.productId).toString(16)}  ${d.product || ''}  ${d.path || ''}`);
  }

  const candidates = all.filter(
    (d) => normalizeId(d.vendorId) === vid && pids.includes(normalizeId(d.productId))
  );
  if (!candidates.length) {
    console.log('\nNo matching device. If your mouse/receiver is plugged in but not listed,');
    console.log('check Device Manager and tell me the VID:PID it shows.');
    process.exit(2);
  }

  for (const info of candidates) {
    console.log(`\n=== Interface: ${info.product || '?'}  ${info.path} ===`);
    let dev;
    try {
      dev = new HID.HID(info.path);
    } catch (e) {
      console.log(`  open FAILED: ${e.message}`);
      continue;
    }

    const mouse = mouseFrames();
    const dongle = dongleFrames();
    let answered = 0;
    for (const [label, f] of [...mouse, ...dongle]) {
      const resp = await exchange(dev, f);
      if (resp) {
        answered++;
        console.log(`  [RESPONSE] ${label}`);
        console.log(`    sent: ${f.toString('hex')}`);
        console.log(`    recv (${resp.length} bytes): ${resp.toString('hex')}`);
        // Try to interpret as our standard frame
        const body = resp.length === 18 ? resp.subarray(1) : resp;
        if (proto.frameValid(body.subarray(0, 17))) {
          console.log(`    -> valid 17-byte frame, cmd=0x${body[1].toString(16)}, body=${body.subarray(2, 16).toString('hex')}`);
        }
      } else {
        console.log(`  [silent]   ${label}`);
      }
    }
    console.log(`  ${answered} response(s) on this interface`);
    try {
      dev.close();
    } catch (e) { /* ignore */ }
  }
  console.log('\nDone. Paste this whole log back.');
}

main().catch((e) => {
  console.error('diagnose failed:', e);
  process.exit(1);
});
