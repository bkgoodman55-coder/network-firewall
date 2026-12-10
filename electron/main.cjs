const { app, BrowserWindow, ipcMain, Tray, Menu, nativeImage, nativeTheme, Notification } = require('electron');
const path = require('path');
const { createBackend } = require('./backend.cjs');

let mainWindow = null;
let tray = null;
let isQuitting = false;

function navigateRenderer(section) {
  if (!mainWindow) return;
  if (mainWindow.isMinimized()) mainWindow.restore();
  mainWindow.show();
  mainWindow.focus();
  mainWindow.webContents.send('nf-navigate', section);
}

function createTray() {
  try {
    const iconPath = path.join(__dirname, '..', 'src-tauri', 'icons', 'icon.ico');
    const img = nativeImage.createFromPath(iconPath);
    tray = new Tray(img);
    tray.setToolTip('Network Firewall — Real-Time Protection Active');
    const contextMenu = Menu.buildFromTemplate([
      { label: 'Open Network Firewall', click: () => navigateRenderer('dashboard') },
      { label: 'Run Smart Scan', click: () => navigateRenderer('smart-scan') },
      { label: 'Password Vault', click: () => navigateRenderer('vault') },
      { label: 'Connected Devices', click: () => navigateRenderer('devices') },
      { type: 'separator' },
      {
        label: 'Quit Network Firewall',
        click: () => {
          isQuitting = true;
          app.quit();
        },
      },
    ]);
    tray.setContextMenu(contextMenu);
    tray.on('double-click', () => navigateRenderer('dashboard'));
  } catch {}
}

function createWindow() {
  mainWindow = new BrowserWindow({
    width: 1380,
    height: 880,
    minWidth: 1024,
    minHeight: 700,
    title: 'Network Firewall — Complete System Security & Credential Protection',
    backgroundColor: '#090A0F',
    icon: path.join(__dirname, '..', 'src-tauri', 'icons', 'icon.ico'),
    autoHideMenuBar: true,
    show: false,
    webPreferences: {
      preload: path.join(__dirname, 'preload.cjs'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: false,
    },
  });

  mainWindow.once('ready-to-show', () => {
    mainWindow.show();
  });

  mainWindow.on('close', (e) => {
    if (!isQuitting && tray) {
      e.preventDefault();
      mainWindow.hide();
    }
  });

  mainWindow.loadFile(path.join(__dirname, '..', 'dist', 'index.html'));
}

app.whenReady().then(() => {
  const dataDir = path.join(app.getPath('userData'), 'data');
  const emitEvent = (channel, payload) => {
    if (channel === 'desktop-notify' && Notification.isSupported()) {
      const n = new Notification({
        title: payload.title || 'Network Firewall Security Alert',
        body: payload.body || '',
        icon: path.join(__dirname, '..', 'src-tauri', 'icons', 'icon.ico'),
      });
      n.on('click', () => navigateRenderer('devices'));
      n.show();
      return;
    }
    if (mainWindow && !mainWindow.isDestroyed()) {
      mainWindow.webContents.send(channel, payload);
    }
  };
  const backend = createBackend(dataDir, emitEvent);

  ipcMain.handle('nf:invoke', async (_event, cmd, args) => {
    if (cmd === 'save_settings' && args?.settings?.theme) {
      nativeTheme.themeSource = args.settings.theme === 'light' ? 'light' : 'dark';
    }
    const handler = backend[cmd];
    if (!handler) {
      throw new Error(`Unknown command: ${cmd}`);
    }
    return await handler(args || {});
  });

  // Sync Windows native titlebar theme on startup
  try {
    const st = backend.get_settings();
    nativeTheme.themeSource = st?.theme === 'light' ? 'light' : 'dark';
  } catch {
    nativeTheme.themeSource = 'dark';
  }

  createWindow();
  createTray();

  app.on('activate', () => {
    if (BrowserWindow.getAllWindows().length === 0) createWindow();
    else mainWindow.show();
  });
});

app.on('before-quit', () => {
  isQuitting = true;
});

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin' && isQuitting) app.quit();
});
