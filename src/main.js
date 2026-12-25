/**
 * Attack Shark Mouse Hub — Electron main process.
 * ================================================
 * Creates the window and exposes the device layer over IPC. The renderer
 * never touches node-hid directly; it calls ipcRenderer.invoke('as:*') and
 * this bridge forwards to the ConnectionManager.
 *
 * Run with a real device:   npm start
 * Run in demo/mock mode:    npm run start:mock   (or ATTACKSHARK_MOCK=1)
 *
 * Debug logging: every device transaction is recorded in `busLog` (surfaced to
 * the renderer via `as:log`) AND appended to a file in the OS temp dir so it
 * survives crashes. Press "Save log" in the UI (or open the file) to share it.
 */

'use strict';

const { app, BrowserWindow, ipcMain } = require('electron');
const path = require('path');
const fs = require('fs');
const os = require('os');
const { ConnectionManager, installBusLogListener } = require('./device');
const { VID, PIDS } = require('./protocol');

const USE_MOCK = process.env.ATTACKSHARK_MOCK === '1' || process.argv.includes('--mock');

let manager = null;
let win = null;

// --- debug logging ---------------------------------------------------------
const LOG_FILE = path.join(os.tmpdir(), 'attackshark-hub-debug.log');
let logSeq = 0;
function dlog(scope, msg, data) {
  const entry = { seq: ++logSeq, t: new Date().toISOString(), scope, msg, data };
  try {
    fs.appendFileSync(LOG_FILE, JSON.stringify(entry) + '\n');
  } catch (e) {
    /* disk full / permissions — non-fatal */
  }
  if (win && !win.isDestroyed()) {
    try {
      win.webContents.send('as:log', entry);
    } catch (e) {
      /* window closing */
    }
  }
  console.log(`[${scope}] ${msg}`, data === undefined ? '' : data);
}

function createWindow() {
  win = new BrowserWindow({
    width: 1000,
    height: 720,
    minWidth: 800,
    minHeight: 560,
    title: 'Attack Shark Hub',
    backgroundColor: '#14161a',
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: false, // preload needs require() for the bridge
    },
  });
  win.removeMenu();
  win.loadFile(path.join(__dirname, '..', 'renderer', 'index.html'));
  win.on('closed', () => {
    win = null;
  });
}

// Route device-layer debug logs (device.js emits 'buslog' on the manager)
// into our logger. Installed once the manager exists.
function attachBusLogging(mgr) {
  if (!mgr || !mgr.device || typeof mgr.device.on !== 'function') return;
  installBusLogListener(mgr.device, (scope, msg, data) => dlog(scope, msg, data));
}

// --- IPC bridge -------------------------------------------------------------
/**
 * Probe every candidate (VID, PID) pair; prefer the one that ANSWERS the
 * protocol, but keep the last one that merely opened as a fallback.
 */
async function tryConnectHardware() {
  const pids = [...PIDS.USB, ...PIDS.WIRELESS8];
  const errors = [];
  let fallback = null; // last manager that opened but didn't answer
  for (const pid of pids) {
    try {
      const mgr = await ConnectionManager.openHid(VID, pid, { probe: true });
      attachBusLogging(mgr);
      manager = mgr; // BUGFIX: previously returned without binding — the
      // renderer saw "connected" but main kept manager=null, so every later
      // as:status / as:readFlash hit the !manager guard and did nothing.
      const d = mgr.deviceInfo || {};
      dlog('ipc', 'bound manager to', {
        pid: '0x' + pid.toString(16),
        interface: mgr.deviceInfo && mgr.deviceInfo.path ? mgr.deviceInfo.path.slice(-30) : '?',
      });
      return {
        ok: true,
        mock: false,
        pid: '0x' + pid.toString(16),
        product: d.product || '(unknown product)',
        probed: true,
      };
    } catch (e) {
      if (e && e.opened && e.manager) {
        if (fallback) {
          try {
            await fallback.close();
          } catch (_) {
            /* ignore */
          }
        }
        attachBusLogging(e.manager);
        fallback = e.manager;
      }
      errors.push(e.message);
    }
  }
  if (fallback) {
    manager = fallback;
    const d = fallback.deviceInfo || {};
    return {
      ok: true,
      mock: false,
      pid: '0x' + normalizePidHex(d.productId),
      product: d.product || '(unknown product)',
      probed: false,
      warning: 'interface opened but did NOT answer the probe read — the device ' +
        'is reachable but may use a different command encoding. Run ' +
        '`npm run diagnose` and send me the output.',
    };
  }
  return { ok: false, error: errors.join('\n') };
}

function normalizePidHex(v) {
  return ((v >>> 0) & 0xffff).toString(16);
}

ipcMain.handle('as:connect', async (_evt, opts = {}) => {
  try {
    dlog('ipc', 'as:connect', { mock: USE_MOCK || !!opts.mock });
    if (USE_MOCK || opts.mock) {
      manager = await ConnectionManager.openMock();
      dlog('ipc', 'connected to mock device');
      return { ok: true, mock: true };
    }
    const res = await tryConnectHardware();
    dlog('ipc', 'connect result', { ok: res.ok, probed: res.probed, warning: res.warning });
    return res;
  } catch (e) {
    dlog('ipc', 'connect threw', { error: e.message, stack: e.stack });
    return { ok: false, error: e.message };
  }
});

ipcMain.handle('as:disconnect', async () => {
  dlog('ipc', 'as:disconnect');
  if (manager) {
    try {
      await manager.close();
    } catch (e) {
      /* ignore */
    }
    manager = null;
  }
  return { ok: true };
});

ipcMain.handle('as:status', async () => {
  if (!manager) return { connected: false };
  dlog('ipc', 'as:status (battery + version + config)');
  const results = await Promise.all([
    manager.battery(),
    manager.version(),
    manager.readConfig(),
  ]);
  const [battery, version, config] = results;
  const silent = !battery && !version;
  if (silent) {
    dlog('ipc', 'status: device silent (no battery/version/config)');
  }
  return {
    connected: true,
    silent,
    battery,
    version,
    config,
    error: silent ? 'device did not answer any read command' : null,
  };
});

ipcMain.handle('as:readFlash', async (_evt, { addr, length } = {}) => {
  if (!manager) return { ok: false, error: 'not connected' };
  try {
    dlog('ipc', 'as:readFlash', { addr: '0x' + addr.toString(16), length });
    const data = await manager.readFlash(addr, length);
    return { ok: true, data: data.toString('hex') };
  } catch (e) {
    dlog('ipc', 'as:readFlash threw', { error: e.message });
    return { ok: false, error: e.message };
  }
});

ipcMain.handle('as:writeFlash', async (_evt, { addr, data } = {}) => {
  if (!manager) return { ok: false, error: 'not connected' };
  try {
    dlog('ipc', 'as:writeFlash', { addr: '0x' + addr.toString(16), len: data.length / 2 });
    const res = await manager.writeFlashVerified(addr, Buffer.from(data, 'hex'));
    return { ok: res.ok, verified: res.verified, config: res.config, error: res.error };
  } catch (e) {
    dlog('ipc', 'as:writeFlash threw', { error: e.message });
    return { ok: false, error: e.message };
  }
});

// Guarded flash-write self-test (cmd 0x07 verification): writes a CHANGED
// pattern to the unused byte 0x06, verifies the readback changed, then
// restores the original. See ConnectionManager.flashSelfTest for details.
ipcMain.handle('as:flashSelfTest', async () => {
  if (!manager) return { ok: false, error: 'not connected', steps: [] };
  dlog('ipc', 'as:flashSelfTest (guarded 0x06 write/verify/restore)');
  try {
    const res = await manager.flashSelfTest();
    dlog('ipc', 'as:flashSelfTest done', { ok: res.ok, steps: res.steps.length });
    return res;
  } catch (e) {
    dlog('ipc', 'as:flashSelfTest threw', { error: e.message });
    return { ok: false, error: e.message, steps: [] };
  }
});

ipcMain.handle('as:setProfile', async (_evt, index) => {
  if (!manager) return { ok: false, error: 'not connected' };
  try {
    dlog('ipc', 'as:setProfile', { index });
    const config = await manager.setProfile(index);
    return { ok: true, config };
  } catch (e) {
    return { ok: false, error: e.message };
  }
});

ipcMain.handle('as:factoryReset', async () => {
  if (!manager) return { ok: false, error: 'not connected' };
  try {
    dlog('ipc', 'as:factoryReset');
    const config = await manager.factoryReset();
    return { ok: true, config };
  } catch (e) {
    return { ok: false, error: e.message };
  }
});

ipcMain.handle('as:meta', () => ({
  vid: '0x' + VID.toString(16),
  pids: { USB: PIDS.USB, WIRELESS8: PIDS.WIRELESS8 },
  mock: USE_MOCK,
}));

ipcMain.handle('as:log', () => {
  // Return the in-memory log buffer so the renderer can show/save it.
  try {
    return { ok: true, path: LOG_FILE, text: fs.readFileSync(LOG_FILE, 'utf8') };
  } catch (e) {
    return { ok: false, error: e.message };
  }
});

ipcMain.handle('as:saveLog', async (_evt, text) => {
  // The renderer asks main to write the log text to a user-chosen path via a
  // data URL download is overkill; instead we just echo it back for the UI to
  // trigger a download, and also confirm the temp file path.
  return { ok: true, path: LOG_FILE, text };
});

app.whenReady().then(() => {
  try {
    fs.appendFileSync(LOG_FILE, `\n===== session start ${new Date().toISOString()} =====\n`);
  } catch (e) {
    /* ignore */
  }
  dlog('main', 'app ready', { node: process.versions.node, electron: process.versions.electron });
  createWindow();
  app.on('activate', () => {
    if (BrowserWindow.getAllWindows().length === 0) createWindow();
  });
});

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') app.quit();
});

// Catch-all: log any uncaught exception instead of crashing silently.
process.on('uncaughtException', (e) => {
  dlog('fatal', 'uncaughtException', { error: e.message, stack: e.stack });
});
process.on('unhandledRejection', (e) => {
  dlog('fatal', 'unhandledRejection', { error: e && e.message });
});