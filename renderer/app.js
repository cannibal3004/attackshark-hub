/**
 * Attack Shark Mouse Hub — renderer logic.
 * Talks to the main process only through window.attackshark (the preload
 * bridge). No node access here (contextIsolation + sandbox).
 */
'use strict';

const $ = (sel) => document.querySelector(sel);
const $$ = (sel) => Array.from(document.querySelectorAll(sel));

let connected = false;
let config = null;

// --- helpers ---------------------------------------------------------------
function setConnected(on, label) {
  connected = on;
  $('#status-dot').className = 'dot ' + (on ? 'on' : 'off');
  $('#status-text').textContent = label || (on ? 'Connected' : 'Disconnected');
  $$('#tab-status button, #tab-buttons button, #tab-dpi button, #tab-macros button, #tab-lighting button, #tab-raw button')
    .forEach((b) => (b.disabled = !on && b.id !== 'btn-connect' && b.id !== 'btn-mock'));
}

function hex(n, bytes = 2) {
  return n.toString(16).padStart(bytes * 2, '0');
}

function flashMsg(id, text, ok = true) {
  const el = $(id);
  el.textContent = text;
  el.style.color = ok ? 'var(--accent)' : 'var(--danger)';
  setTimeout(() => {
    el.textContent = '';
  }, 4000);
}

// --- tabs --------------------------------------------------------------------
$$('.tab').forEach((t) => {
  t.addEventListener('click', () => {
    $$('.tab').forEach((x) => x.classList.remove('active'));
    $$('.panel').forEach((x) => x.classList.remove('active'));
    t.classList.add('active');
    $('#tab-' + t.dataset.tab).classList.add('active');
  });
});

// --- connection --------------------------------------------------------------
$('#btn-connect').addEventListener('click', async () => {
  setConnected(false, 'Connecting…');
  const res = await window.attackshark.connect();
  if (res.ok) {
    const label = res.mock ? 'Demo (mock device)'
      : 'Connected ' + (res.pid || '') + (res.probed === false ? ' (UNPROBED)' : '');
    setConnected(true, label);
    if (res.warning) alert(res.warning);
    await refresh();
  } else {
    setConnected(false, 'Not found');
    alert('Could not connect: ' + (res.error || 'unknown error') +
      '\n\nTip: use the Demo button to explore the UI without hardware.');
  }
});

$('#btn-mock').addEventListener('click', async () => {
  setConnected(false, 'Starting demo…');
  const res = await window.attackshark.connect({ mock: true });
  if (res.ok) {
    setConnected(true, 'Demo (mock device)');
    await refresh();
  } else {
    setConnected(false, 'Demo failed');
  }
});

// --- status rendering --------------------------------------------------------
function renderStatus(s) {
  if (!s.connected) return;
  const b = s.battery || {};
  const pct = b.percent != null ? b.percent : 0;
  $('#battery-fill').style.width = pct + '%';
  $('#battery-text').textContent = pct + '%';
  $('#battery-detail').textContent =
    b.mv != null ? `${b.mv} mV${b.charging ? ' · charging' : ''}` : '';
  const v = s.version || {};
  $('#fw-text').textContent = v.major != null ? `v${v.major}.${v.minor}` : '—';

  // Polling rate (confirmed: flash 0x00 = Hz/125)
  const pollEl = $('#poll-text');
  if (pollEl && config) {
    pollEl.textContent = config.pollingHz != null ? config.pollingHz + ' Hz' : '—';
  }
  // Sync the polling-rate selector to the current value.
  const pollSel = $('#poll-select');
  if (pollSel && config && config.pollingHz != null) {
    pollSel.value = String(config.pollingHz);
  }

  const sel = $('#profile-select');
  sel.innerHTML = '';
  // Profile index is read from blob[0x4C] (1-based in flash, stored 0-based
  // in config). The official software shows a fixed list; keep 6 profiles.
  const count = 6;
  for (let i = 0; i < count; i++) {
    const o = document.createElement('option');
    o.value = i;
    o.textContent = 'Profile ' + (i + 1);
    if (config && config.profileIndex === i) o.selected = true;
    sel.appendChild(o);
  }
}

// --- button map --------------------------------------------------------------
// CONFIRMED via A/B flash diff: button/action records live at 0x60, stride 4,
// {type, code, arg, 0x55-sum check}. Codes are bitmask-style button IDs
// (01=left, 02=right, 04=wheel, 08/10=side...). The official software's
// "Wheel Click -> Right Click" changed the record at 0x68 from code 04 to 02.
const BUTTON_CODE_NAMES = {
  1: 'Left Click', 2: 'Right Click', 4: 'Wheel Click', 8: 'Side/Forward',
  16: 'Side/Back', 32: 'Btn 32', 64: 'Btn 64', 128: 'Btn 128',
};
const BUTTON_TYPE_NAMES = { 1: 'Key', 2: 'Multimedia', 7: 'Special', 8: 'Macro' };

function renderButtons() {
  const wrap = $('#button-map');
  wrap.innerHTML = '';
  if (!config) return;
  const buttons = config.buttons || [];
  if (!buttons.length) {
    const note = document.createElement('p');
    note.className = 'muted';
    note.textContent = 'No button records found in the config blob.';
    wrap.appendChild(note);
    return;
  }
  const table = document.createElement('table');
  table.innerHTML = '<tr><th>#</th><th>Type</th><th>Code</th><th>Arg</th><th>Check</th></tr>';
  buttons.forEach((btn, i) => {
    const tr = document.createElement('tr');
    const typeName = BUTTON_TYPE_NAMES[btn.type] || ('t' + btn.type);
    const codeName = BUTTON_CODE_NAMES[btn.code] || ('c' + btn.code);
    tr.innerHTML = `
      <td>${i + 1}</td>
      <td title="type ${btn.type}">${typeName}</td>
      <td title="code ${btn.code}">${codeName}</td>
      <td>${btn.arg}</td>
      <td class="muted">0x${btn.check.toString(16).padStart(2, '0')}</td>`;
    table.appendChild(tr);
  });
  wrap.appendChild(table);
  const note = document.createElement('p');
  note.className = 'muted';
  note.textContent =
    'Read-only view of the button/action records at flash 0x60 (confirmed by A/B diff). ' +
    'Writing button remaps is not yet enabled — the write path is unverified on hardware.';
  wrap.appendChild(note);
}

// --- DPI ----------------------------------------------------------------------
// CONFIRMED layout (13 controlled official-software dumps): all six stage
// records @ 0x0C..0x23 are real stages, record = {code, code, mode, check}.
// The MODE byte selects the range:
//   0x00: DPI =  50*(code+1)         50..12800,  step 50
//   0x44: DPI =  50*(code+1) + 12800 12850..25600, step 50
//   0x55: DPI = 100*(code+1) + 25600 25700..51200, step 100
// check = (0x55-(code+code+mode))&0xff. Decode reproduces the official
// software's displayed value for every dump tested (50..42000).
function renderDpi() {
  if (!config) return;
  const stages = config.dpiStages || [];
  const note = $('#dpi-grade-note');
  if (note) {
    note.textContent =
      `stages: ${stages.filter((v) => v != null).join(', ') || '(none read)'}`;
  }
  // Fill the 6 stage inputs. Values beyond the active stage count (0x02) stay
  // stored but unused by the device — show them greyed with a note.
  const activeCount = config.dpiStageCount != null ? config.dpiStageCount : 6;
  for (let i = 0; i < 6; i++) {
    let el = $('#dpi-' + i);
    if (!el) {
      const grid = document.querySelector('.dpi-grid');
      if (grid && i >= grid.children.length) {
        const field = document.createElement('div');
        field.className = 'field';
        field.innerHTML = `<label>Stage ${i + 1}</label><input type="number" id="dpi-${i}" min="50" max="42000" step="50" />`;
        grid.appendChild(field);
      }
      el = $('#dpi-' + i);
    }
    if (!el) continue;
    const v = stages[i];
    el.value = v != null ? v : '';
    el.placeholder = v != null ? '' : 'n/a';
    const inactive = i >= activeCount;
    el.disabled = inactive;
    el.title = inactive ? `Stage ${i + 1} inactive (stage count = ${activeCount})` : '';
    el.style.opacity = inactive ? '0.4' : '';
  }
  if (note && activeCount < 6) {
    note.textContent += ` · ${activeCount} active stage${activeCount === 1 ? '' : 's'}`;
  }
  // Render the DPI-LED colours as swatches.
  const ledWrap = $('#dpi-leds');
  if (ledWrap) {
    ledWrap.innerHTML = '';
    (config.dpiLeds || []).forEach((led, i) => {
      if (!led) return;
      const sw = document.createElement('div');
      sw.className = 'dpi-led-swatch';
      sw.title = `Stage ${i + 1}: rgb(${led.r},${led.g},${led.b})`;
      sw.style.background = `rgb(${led.r},${led.g},${led.b})`;
      ledWrap.appendChild(sw);
    });
  }
}

$('#btn-dpi-apply').addEventListener('click', async () => {
  // Write all 6 stage records @ 0x0C (stride 4, {code, code, mode, check}).
  // Encoding via protocol.dpiValueToStage (mode-byte ranges — see renderDpi).
  // Inactive stages (index >= dpiStageCount) are written with their CURRENT
  // stored values (unchanged) so we never clobber them.
  // Official software caps at 42000; values above that are rejected.
  // The write is VERIFIED by readback in the main process (writeFlashVerified)
  // — confirmed working on real hardware via the field-write self-test.
  const activeCount = config && config.dpiStageCount != null ? config.dpiStageCount : 6;
  let out = [];
  for (let i = 0; i < 6; i++) {
    const el = $('#dpi-' + i);
    let dpi = el && el.value ? +el.value : null;
    if (dpi == null) {
      flashMsg('#dpi-msg', `Stage ${i + 1} is empty`, false);
      return;
    }
    if (i >= activeCount) {
      // Inactive: rewrite the stored record unchanged (read back from config).
      const raw = config.dpiStageRaw[i];
      if (!raw) {
        flashMsg('#dpi-msg', `Stage ${i + 1} inactive and unreadable — aborting`, false);
        return;
      }
      const sum = (raw.code + raw.code + raw.mode) & 0xff;
      out.push(raw.code, raw.code, raw.mode, (0x55 - sum) & 0xff);
      continue;
    }
    if (dpi > 42000) {
      flashMsg('#dpi-msg', `Stage ${i + 1}: ${dpi} exceeds the official 42000 max`, false);
      return;
    }
    const s = window.attackshark.dpiValueToStage(dpi);
    if (!s) {
      flashMsg('#dpi-msg', `Stage ${i + 1}: ${dpi} not encodable (50..42000, off-step)`, false);
      return;
    }
    const sum = (s.b0 + s.b0 + s.mode) & 0xff;
    out.push(s.b0, s.b0, s.mode, (0x55 - sum) & 0xff);
  }
  const hexData = out.map((b) => b.toString(16).padStart(2, '0')).join('');
  const res = await window.attackshark.writeFlash(0x0c, hexData);
  if (res.ok) {
    config = res.config;
    renderDpi();
    flashMsg('#dpi-msg', 'DPI stages written + verified');
  } else {
    flashMsg('#dpi-msg', 'Write failed: ' + (res.error || ''), false);
  }
});

// --- macros -------------------------------------------------------------------
function renderMacros() {
  const wrap = $('#macro-list');
  wrap.innerHTML = '';
  for (let i = 0; i < 16; i++) {
    const card = document.createElement('div');
    card.className = 'card';
    card.innerHTML = `
      <h3>Macro ${i + 1}</h3>
      <p class="muted">flash 0x${(0x300 + i * 0x180).toString(16)}</p>
      <textarea data-m="${i}" rows="4" placeholder="hex bytes (space-separated)"></textarea>`;
    wrap.appendChild(card);
  }
}

$('#btn-macro-apply').addEventListener('click', async () => {
  const areas = $$('#macro-list textarea');
  let any = false;
  for (const ta of areas) {
    const i = +ta.dataset.m;
    const txt = ta.value.trim();
    if (!txt) continue;
    const bytes = txt.split(/[\s,]+/).filter(Boolean).map((h) => parseInt(h, 16) & 0xff);
    if (!bytes.length) continue;
    const addr = 0x300 + i * 0x180;
    // write in 10-byte chunks
    for (let j = 0; j < bytes.length; j += 10) {
      const chunk = bytes.slice(j, j + 10);
      const hexData = chunk.map((b) => b.toString(16).padStart(2, '0')).join('');
      const res = await window.attackshark.writeFlash(addr + j, hexData);
      if (!res.ok) {
        flashMsg('#macro-msg', 'Write failed at macro ' + (i + 1), false);
        return;
      }
    }
    any = true;
  }
  if (any) {
    config = (await window.attackshark.status()).config;
    flashMsg('#macro-msg', 'Macros written');
  } else {
    flashMsg('#macro-msg', 'Nothing to write');
  }
});

// --- lighting ------------------------------------------------------------------
function renderLighting() {
  if (!config) return;
  $('#ledbar').value = config.ledBar.map((b) => b.toString(16).padStart(2, '0')).join(' ');
}

$('#btn-light-apply').addEventListener('click', async () => {
  const barTxt = $('#ledbar').value.trim().split(/[\s,]+/).filter(Boolean);
  const bar = barTxt.map((h) => parseInt(h, 16) & 0xff);
  if (bar.length !== 6) {
    flashMsg('#light-msg', 'LED bar must be 6 bytes', false);
    return;
  }
  // 6 bytes + check byte @ 0xA0
  const sum = bar.reduce((a, b) => a + b, 0) & 0xff;
  const region = [...bar, (0x55 - sum) & 0xff];
  const hexData = region.map((b) => b.toString(16).padStart(2, '0')).join('');
  const res = await window.attackshark.writeFlash(0xa0, hexData);
  if (res.ok) {
    config = res.config;
    renderLighting();
    flashMsg('#light-msg', 'LED bar written');
  } else {
    flashMsg('#light-msg', 'Write failed', false);
  }
});

// --- raw flash ------------------------------------------------------------------
let lastReadHex = null; // pure hex of the last raw read, for write-back

// Read-only: dump the whole config blob (or a region) so we can see where the
// real per-stage DPI / button data actually lives on this firmware. Safe.
$('#btn-raw-read-all').addEventListener('click', async () => {
  const res = await window.attackshark.readFlash(0, 0xd8);
  if (res.ok) {
    lastReadHex = res.data;
    const bytes = res.data.match(/../g);
    let out = '';
    for (let i = 0; i < bytes.length; i += 16) {
      const row = bytes.slice(i, i + 16);
      out += i.toString(16).padStart(4, '0') + ':  ' + row.join(' ').padEnd(48) +
        ' ' + row.map((h) => (parseInt(h, 16) >= 32 && parseInt(h, 16) < 127 ? String.fromCharCode(parseInt(h, 16)) : '.')).join('') + '\n';
    }
    $('#raw-out').value = out;
    flashMsg('#raw-msg', `Read full config blob (${bytes.length} bytes) — scroll to inspect DPI/button regions`);
  } else {
    flashMsg('#raw-msg', 'Read failed: ' + (res.error || ''), false);
  }
});

$('#btn-raw-read').addEventListener('click', async () => {
  const addr = parseInt($('#raw-addr').value, 16) || 0;
  const len = parseInt($('#raw-len').value, 16) || 0xd8;
  const res = await window.attackshark.readFlash(addr, len);
  if (res.ok) {
    lastReadHex = res.data;
    const bytes = res.data.match(/../g);
    let out = '';
    for (let i = 0; i < bytes.length; i += 16) {
      const row = bytes.slice(i, i + 16);
      out += (addr + i).toString(16).padStart(4, '0') + ':  ' + row.join(' ').padEnd(48) +
        ' ' + row.map((h) => (parseInt(h, 16) >= 32 && parseInt(h, 16) < 127 ? String.fromCharCode(parseInt(h, 16)) : '.')).join('') + '\n';
    }
    $('#raw-out').value = out;
    flashMsg('#raw-msg', `Read ${bytes.length} bytes @ 0x${addr.toString(16)}`);
  } else {
    flashMsg('#raw-msg', 'Read failed', false);
  }
});

$('#btn-raw-write').addEventListener('click', async () => {
  if (!confirm('Write the hex above to the device flash? This changes the mouse config.')) return;
  const addr = parseInt($('#raw-addr').value, 16) || 0;
  if (!lastReadHex) {
    flashMsg('#raw-msg', 'Read the region first, then edit the hex and write', false);
    return;
  }
  // Write back exactly what was read (edit the textarea, then hex-encode it).
  // The textarea shows a formatted dump; we re-extract only the hex columns
  // (2-hex-char groups separated by 2+ spaces), ignoring the ASCII column.
  const lines = $('#raw-out').value.split('\n').filter((l) => l.trim());
  const hexBytes = [];
  for (const line of lines) {
    const m = line.match(/^([0-9a-f]{4}):\s{2}((?:[0-9a-f]{2} )+)/i);
    if (m) {
      hexBytes.push(...m[2].trim().split(/\s+/));
    }
  }
  if (!hexBytes.length) {
    flashMsg('#raw-msg', 'No hex data to write', false);
    return;
  }
  const res = await window.attackshark.writeFlash(addr, hexBytes.join(''));
  if (res.ok) {
    config = res.config;
    flashMsg('#raw-msg', 'Wrote ' + hexBytes.length + ' bytes');
  } else {
    flashMsg('#raw-msg', 'Write failed', false);
  }
});

// --- flash-write self-test (guarded cmd 0x07 verification) -----------------
$('#btn-selftest').addEventListener('click', async () => {
  if (!connected) {
    flashMsg('#selftest-msg', 'Connect first', false);
    return;
  }
  const ok = confirm(
    'Guarded flash-write self-test.\n\n' +
    'It writes a CHANGED pattern to flash byte 0x06 (unused on this firmware),\n' +
    'verifies the readback changed, then restores the original and verifies.\n\n' +
    'This proves cmd 0x07 writes actually reach flash without touching any\n' +
    'real setting. Continue?'
  );
  if (!ok) return;
  const btn = $('#btn-selftest');
  btn.disabled = true;
  $('#selftest-out').textContent = 'Running…';
  const res = await window.attackshark.flashSelfTest();
  btn.disabled = false;
  const lines = (res.steps || []).map(
    (s) => `${s.ok ? 'OK  ' : 'FAIL'}  ${s.name}: ${s.detail}`
  );
  $('#selftest-out').textContent = lines.join('\n');
  if (res.ok) {
    flashMsg('#selftest-msg', 'PASS — cmd 0x07 writes verified, original restored');
  } else {
    flashMsg('#selftest-msg', 'FAIL — see steps below', false);
    if (res.error) alert(res.error);
  }
  // Refresh config in case anything moved (it shouldn't have).
  const st = await window.attackshark.status();
  if (st && st.ok && st.config) {
    config = st.config;
    renderStatus(st);
  }
});

// --- polling rate --------------------------------------------------------------
$('#btn-poll').addEventListener('click', async () => {
  if (!connected) {
    flashMsg('#poll-msg', 'Connect first', false);
    return;
  }
  const hz = +$('#poll-select').value;
  const byte = window.attackshark.pollHzToByte(hz);
  if (byte == null) {
    flashMsg('#poll-msg', `${hz} Hz is not a supported rate`, false);
    return;
  }
  // Write field 0 (polling rate, flash 0x00) = {value, check}. The write is
  // VERIFIED by readback in the main process — we never claim success on an
  // ignored write.
  const data = [byte, (0x55 - byte) & 0xff];
  const hexData = data.map((b) => b.toString(16).padStart(2, '0')).join('');
  const res = await window.attackshark.writeFlash(0x00, hexData);
  if (res.ok) {
    // Full status refresh (re-reads battery, version AND config from the
    // device) — never hand-build a partial status object, or the battery /
    // firmware panels get wiped by the re-render.
    await refresh();
    flashMsg('#poll-msg', `Polling set to ${hz} Hz (verified)`);
  } else {
    flashMsg('#poll-msg', 'Write failed: ' + (res.error || ''), false);
  }
});

// --- profile / reset --------------------------------------------------------------
$('#btn-profile').addEventListener('click', async () => {
  const idx = +$('#profile-select').value;
  const res = await window.attackshark.setProfile(idx);
  if (res.ok) {
    config = res.config;
    flashMsg('#buttons-msg', '');
    await refresh();
  }
});

$('#btn-reset').addEventListener('click', async () => {
  if (!confirm('Factory reset the mouse? This clears the on-device config.')) return;
  const res = await window.attackshark.factoryReset();
  if (res.ok) {
    config = res.config;
    await refresh();
  }
});

// --- refresh ----------------------------------------------------------------------
async function refresh() {
  const s = await window.attackshark.status();
  if (s.connected) {
    config = s.config;
    if (s.silent) {
      setConnected(true, 'Connected (device silent)');
      $('#battery-text').textContent = '—';
      $('#fw-text').textContent = '—';
      alert(s.error || 'Device did not answer any read command.');
      return;
    }
    renderStatus(s);
    renderButtons();
    renderDpi();
    renderLighting();
  }
}

async function init() {
  const meta = await window.attackshark.meta();
  $('#meta-line').textContent =
    `VID ${meta.vid} · PIDs ${meta.pids.USB.map((p) => '0x' + p.toString(16)).join(',')} · ` +
    (meta.mock ? 'MOCK MODE' : 'hardware mode');
  setConnected(false);
  renderMacros();
  initDebug();
}

// --- debug log panel -------------------------------------------------------
let liveLog = [];
function initDebug() {
  // Stream live log entries from main into the panel.
  window.attackshark.onLog((entry) => {
    liveLog.push(entry);
    if (liveLog.length > 500) liveLog = liveLog.slice(-500);
    if ($('#tab-debug').classList.contains('active')) renderLog();
  });
  $('#btn-log-refresh').addEventListener('click', refreshLog);
  $('#btn-log-clear').addEventListener('click', () => {
    liveLog = [];
    renderLog();
  });
  $('#btn-log-save').addEventListener('click', async () => {
    const res = await window.attackshark.getLog();
    const text = res.ok ? res.text : liveLog.map((e) => JSON.stringify(e)).join('\n');
    const blob = new Blob([text], { type: 'text/plain' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = 'attackshark-hub-debug.log';
    a.click();
    URL.revokeObjectURL(a.href);
  });
  // Re-render when the Debug tab is opened.
  $$('.tab').forEach((t) => {
    if (t.dataset.tab === 'debug') t.addEventListener('click', refreshLog);
  });
}

function renderLog() {
  const lines = liveLog.map((e) => {
    const data = e.data !== undefined && e.data !== null ? '  ' + JSON.stringify(e.data) : '';
    return `${e.t.slice(11, 23)} [${e.scope}] ${e.msg}${data}`;
  });
  $('#log-out').value = lines.join('\n');
  $('#log-out').scrollTop = $('#log-out').scrollHeight;
}

async function refreshLog() {
  const res = await window.attackshark.getLog();
  if (res.ok) {
    $('#log-path').textContent = res.path;
    $('#log-out').value = res.text;
    $('#log-out').scrollTop = $('#log-out').scrollHeight;
  } else {
    $('#log-path').textContent = 'log file: ' + (res.error || 'unavailable');
    renderLog();
  }
}

init();
