/**
 * Attack Shark Mouse Hub — preload bridge.
 * Exposes a minimal, promise-based API to the renderer over contextBridge.
 */
'use strict';

const { contextBridge, ipcRenderer } = require('electron');
const proto = require('../src/protocol');

contextBridge.exposeInMainWorld('attackshark', {
  connect: (opts) => ipcRenderer.invoke('as:connect', opts),
  disconnect: () => ipcRenderer.invoke('as:disconnect'),
  status: () => ipcRenderer.invoke('as:status'),
  readFlash: (addr, length) => ipcRenderer.invoke('as:readFlash', { addr, length }),
  writeFlash: (addr, hexData) => ipcRenderer.invoke('as:writeFlash', { addr, data: hexData }),
  flashSelfTest: () => ipcRenderer.invoke('as:flashSelfTest'),
  setProfile: (index) => ipcRenderer.invoke('as:setProfile', index),
  factoryReset: () => ipcRenderer.invoke('as:factoryReset'),
  meta: () => ipcRenderer.invoke('as:meta'),
  getLog: () => ipcRenderer.invoke('as:log'),
  onLog: (cb) => {
    ipcRenderer.on('as:log', (_evt, entry) => cb(entry));
  },
  // Pure protocol helpers (no I/O) for the renderer: encode a DPI value to a
  // stage record {b0, mode} or null if not encodable; polling rate to its
  // flash byte or null if unsupported.
  dpiValueToStage: (dpi) => proto.dpiValueToStage(dpi),
  pollHzToByte: (hz) => proto.pollHzToByte(hz),
  pollByteToHz: (b) => proto.pollByteToHz(b),
});
