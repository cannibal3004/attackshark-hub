/**
 * Attack Shark Mouse Hub — Electron main process.
 * ================================================
 * Creates the window and exposes the device layer over IPC. The renderer
 * never touches node-hid directly; it calls ipcRenderer.invoke('as:*') and
 * this bridge forwards to the ConnectionManager.
 *
 * Run with a real device:   npm start
 * Run in demo/mock mode:    npm run start:mock   (or ATTACKSHARK_MOCK=1)
 */

'use strict';

const { app, BrowserWindow, ipcMain } = require('electron');
const path = require('path');
const { ConnectionManager } = require('./device');
const { VID, PIDS } = require('./protocol');

const USE_MOCK = process.env.ATTACKSHARK_MOCK === '1' || process.argv.includes('--mock');

let manager = null;
let win = null;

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

// --- IPC bridge -------------------------------------------------------------
/**
 * Probe every candidate (VID, PID) pair; prefer the one that ANSWERS the
 * protocol, but keep the last one that merely opened as a fallback (some
 * firmwares are silent on the probe read yet work for real commands).
 */
async function tryConnectHardware() {
  const pids = [...PIDS.USB, ...PIDS.WIRELESS8];
  const errors = [];
  let fallback = null; // last manager that opened but didn't answer
  for (const pid of pids) {
    try {
      const mgr = await ConnectionManager.openHid(VID, pid, { probe: true });
      const d = mgr.deviceInfo || {};
      return {
        ok: true,
        mock: false,
        pid: '0x' + pid.toString(16),
        product: d.product || '(unknown product)',
        probed: true,
      };
    } catch (e) {
      if (e && e.opened && e.manager) {
        // Opened but no protocol answer — remember as fallback, keep trying.
        if (fallback) {
          try {
            await fallback.close();
          } catch (_) {
            /* ignore */
          }
        }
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
    if (USE_MOCK || opts.mock) {
      manager = await ConnectionManager.openMock();
      return { ok: true, mock: true };
    }
    return await tryConnectHardware();
  } catch (e) {
    return { ok: false, error: e.message };
  }
});

ipcMain.handle('as:disconnect', async () => {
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
  const results = await Promise.all([
    manager.battery(),
    manager.version(),
    manager.online(),
    manager.readConfig(),
  ]);
  const [battery, version, online, config] = results;
  const allNull = battery === null && version === null && online === null;
  if (allNull) {
    return {
      connected: true,
      silent: true,
      error: 'Device opened but did not answer any read command. ' +
        'Run `npm run diagnose` (device plugged in) and send me the output.',
      config,
    };
  }
  return { connected: true, battery, version, online, config };
});

ipcMain.handle('as:readFlash', async (_evt, { addr, length }) => {
  if (!manager) return { ok: false, error: 'not connected' };
  const buf = await manager.readFlash(addr, length);
  return { ok: true, data: buf.toString('hex') };
});

ipcMain.handle('as:writeFlash', async (_evt, { addr, data }) => {
  if (!manager) return { ok: false, error: 'not connected' };
  const ok = await manager.writeFlash(addr, Buffer.from(data, 'hex'));
  // Re-read config so the UI reflects the change.
  const config = ok ? await manager.readConfig() : null;
  return { ok, config };
});

ipcMain.handle('as:setProfile', async (_evt, index) => {
  if (!manager) return { ok: false, error: 'not connected' };
  const ok = await manager.setProfile(index);
  const config = ok ? await manager.readConfig() : null;
  return { ok, config };
});

ipcMain.handle('as:factoryReset', async () => {
  if (!manager) return { ok: false, error: 'not connected' };
  await manager.factoryReset();
  return { ok: true, config: manager.config };
});

ipcMain.handle('as:meta', async () => ({
  mock: USE_MOCK,
  vid: '0x' + VID.toString(16),
  pids: PIDS,
}));

// --- app lifecycle ----------------------------------------------------------
app.whenReady().then(() => {
  createWindow();
  app.on('activate', () => {
    if (BrowserWindow.getAllWindows().length === 0) createWindow();
  });
});

app.on('window-all-closed', async () => {
  if (manager) {
    try {
      await manager.close();
    } catch (e) {
      /* ignore */
    }
  }
  if (process.platform !== 'darwin') app.quit();
});
