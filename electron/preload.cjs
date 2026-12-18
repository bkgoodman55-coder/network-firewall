const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('networkFirewallDesktop', {
  invoke: (cmd, args) => ipcRenderer.invoke('nf:invoke', cmd, args),
  windowControl: (action) => ipcRenderer.invoke('nf:window', action),
  onSmartScanProgress: (callback) => {
    const listener = (_event, payload) => callback(payload);
    ipcRenderer.on('smart-scan-progress', listener);
    return () => ipcRenderer.removeListener('smart-scan-progress', listener);
  },
  onAvScanProgress: (callback) => {
    const listener = (_event, payload) => callback(payload);
    ipcRenderer.on('av-scan-progress', listener);
    return () => ipcRenderer.removeListener('av-scan-progress', listener);
  },
  onTelemetryUpdated: (callback) => {
    const listener = (_event, payload) => callback(payload);
    ipcRenderer.on('telemetry-updated', listener);
    return () => ipcRenderer.removeListener('telemetry-updated', listener);
  },
  onNavigate: (callback) => {
    const listener = (_event, section) => callback(section);
    ipcRenderer.on('nf-navigate', listener);
    return () => ipcRenderer.removeListener('nf-navigate', listener);
  },
});
