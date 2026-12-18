const { app, BrowserWindow, ipcMain, Tray, Menu, nativeImage, nativeTheme, Notification, screen } = require('electron');
const { execFileSync } = require('child_process');
const path = require('path');
const fs = require('fs');
const os = require('os');
const { createBackend } = require('./backend.cjs');

const isMac = process.platform === 'darwin';

function getAppIconPath() {
  return path.join(__dirname, '..', 'src-tauri', 'icons', isMac ? 'icon.png' : 'icon.ico');
}

// Prevent Windows 10 GPU/DWM blank & black screens (especially under "All Users" elevated launch
// and after Windows restart from --minimized tray boot), while keeping crisp Retina rendering on macOS.
if (!isMac) {
  app.disableHardwareAcceleration();
}

let activeToastWindow = null;
let activeToastTimer = null;

function escapeHtml(str) {
  return String(str || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function showPersistentCornerNotification({ title, body, section, durationMs = 120000 }) {
  try {
    if (activeToastTimer) {
      clearTimeout(activeToastTimer);
      activeToastTimer = null;
    }
    if (activeToastWindow && !activeToastWindow.isDestroyed()) {
      activeToastWindow.close();
      activeToastWindow = null;
    }

    const safeTitle = escapeHtml(title || 'Network Firewall');
    const safeBodyHtml = escapeHtml(body || '').replace(/\*\*([^*]+)\*\*/g, '<strong style="color:#ffffff;font-weight:700">$1</strong>');
    const durSec = Math.max(10, Math.round(durationMs / 1000));

    // Size the corner popup generously so full multi-paragraph messages (like tune-up + phone number) display completely
    const lineCount = String(body || '').split(/\r?\n/).length;
    const estLines = Math.max(lineCount, Math.ceil(String(body || '').length / 54) + lineCount - 1);
    const width = 460;
    const height = Math.max(220, Math.min(340, 108 + estLines * 22));
    const workArea = screen.getPrimaryDisplay().workArea;
    const x = Math.max(0, workArea.x + workArea.width - width - 16);
    const y = isMac
      ? Math.max(0, workArea.y + 16)
      : Math.max(0, workArea.y + workArea.height - height - 16);

    const win = new BrowserWindow({
      width,
      height,
      x,
      y,
      frame: false,
      transparent: true,
      alwaysOnTop: true,
      skipTaskbar: true,
      resizable: false,
      movable: false,
      focusable: false,
      show: false,
      hasShadow: false,
      webPreferences: {
        contextIsolation: true,
        nodeIntegration: false,
      },
    });
    if (isMac) {
      win.setAlwaysOnTop(true, 'floating');
      win.setVisibleOnAllWorkspaces(true, { visibleOnFullScreen: true });
    }

    const html = `<!doctype html>
<html>
<head>
<meta charset="utf-8" />
<style>
  * { box-sizing: border-box; margin: 0; padding: 0; font-family: -apple-system, BlinkMacSystemFont, 'SF Pro Text', 'Segoe UI', system-ui, sans-serif; }
  body { background: transparent; overflow: hidden; padding: 6px; user-select: none; }
  .card {
    position: relative;
    background: linear-gradient(135deg, #0d1322 0%, #111b2e 100%);
    border: 1px solid rgba(16, 185, 129, 0.5);
    border-radius: 16px;
    padding: 16px 18px 20px 18px;
    color: #f8fafc;
    box-shadow: 0 14px 36px rgba(0, 0, 0, 0.6);
    height: ${height - 12}px;
    display: flex;
    flex-direction: column;
    cursor: pointer;
    overflow: hidden;
  }
  .top { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-shrink: 0; }
  .brand { display: flex; align-items: center; gap: 8px; font-size: 11px; font-weight: 700; color: #34d399; letter-spacing: 0.4px; text-transform: uppercase; }
  .dot { width: 8px; height: 8px; border-radius: 999px; background: #10b981; box-shadow: 0 0 8px #10b981; }
  .close {
    background: rgba(255,255,255,0.08);
    border: none;
    color: #cbd5e1;
    width: 24px;
    height: 24px;
    border-radius: 6px;
    font-size: 14px;
    line-height: 24px;
    text-align: center;
    cursor: pointer;
  }
  .close:hover { background: rgba(239, 68, 68, 0.4); color: #fff; }
  .title { font-size: 15px; font-weight: 700; color: #ffffff; margin-top: 8px; line-height: 1.3; flex-shrink: 0; }
  .msg { font-size: 13px; color: #cbd5e1; margin-top: 8px; line-height: 1.48; white-space: pre-line; overflow-y: auto; flex: 1; padding-right: 4px; }
  .bar { position: absolute; left: 0; bottom: 0; height: 3px; background: linear-gradient(90deg, #10b981, #38bdf8); width: 100%; animation: shrink ${durSec}s linear forwards; }
  @keyframes shrink { from { width: 100%; } to { width: 0%; } }
</style>
</head>
<body>
  <div class="card" onclick="window.location.href='nf-toast://open'">
    <div class="top">
      <div class="brand"><span class="dot"></span> Network Firewall</div>
      <button class="close" onclick="event.stopPropagation(); window.location.href='nf-toast://close'" title="Dismiss">&times;</button>
    </div>
    <div class="title">${safeTitle}</div>
    <div class="msg">${safeBodyHtml}</div>
    <div class="bar"></div>
  </div>
</body>
</html>`;

    win.webContents.on('will-navigate', (e, url) => {
      e.preventDefault();
      if (url.startsWith('nf-toast://close')) {
        if (!win.isDestroyed()) win.close();
      } else if (url.startsWith('nf-toast://open')) {
        if (!win.isDestroyed()) win.close();
        navigateRenderer(section || 'settings');
      }
    });

    win.once('ready-to-show', () => {
      if (!win.isDestroyed()) win.showInactive();
    });

    win.on('closed', () => {
      if (activeToastWindow === win) activeToastWindow = null;
      if (activeToastTimer) {
        clearTimeout(activeToastTimer);
        activeToastTimer = null;
      }
    });

    win.loadURL(`data:text/html;charset=utf-8,${encodeURIComponent(html)}`);
    activeToastWindow = win;
    activeToastTimer = setTimeout(() => {
      if (win && !win.isDestroyed()) win.close();
    }, durationMs);
  } catch {}
}

// Ensure Windows 10/11 Toast Notifications display "Network Firewall" branding & icon cleanly
if (process.platform === 'win32') {
  app.setAppUserModelId('com.networkfirewall.desktop');
}

let mainWindow = null;
let tray = null;
let isQuitting = false;
let startMinimized = process.argv.includes('--minimized');
if (isMac) {
  try {
    if (app.getLoginItemSettings().wasOpenedAsHidden) startMinimized = true;
  } catch {}
}

// Ensure only one instance runs (if already running in tray after Windows restart, focus/open it)
const gotLock = app.requestSingleInstanceLock();
if (!gotLock) {
  app.quit();
  process.exit(0);
} else {
  app.on('second-instance', () => {
    navigateRenderer('dashboard');
  });
}

function syncAutoStart(enabled) {
  try {
    if (process.platform === 'win32') {
      const regKey = 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run';
      // Clean up legacy Electron-prefixed duplicate if present
      try {
        execFileSync('reg.exe', ['delete', regKey, '/v', 'electron.app.Network Firewall', '/f'], {
          windowsHide: true,
          stdio: 'ignore',
        });
      } catch {}
      if (enabled) {
        execFileSync(
          'reg.exe',
          ['add', regKey, '/v', 'Network Firewall', '/t', 'REG_SZ', '/d', `"${process.execPath}" --minimized`, '/f'],
          { windowsHide: true, stdio: 'ignore' },
        );
      } else {
        try {
          execFileSync('reg.exe', ['delete', regKey, '/v', 'Network Firewall', '/f'], {
            windowsHide: true,
            stdio: 'ignore',
          });
        } catch {}
      }
    } else if (process.platform === 'darwin') {
      const agentsDir = path.join(os.homedir(), 'Library', 'LaunchAgents');
      const plistPath = path.join(agentsDir, 'com.networkfirewall.desktop.plist');
      const installedBin = '/Applications/Network Firewall.app/Contents/MacOS/Network Firewall';
      const targetBin =
        process.execPath.startsWith('/Volumes/') && fs.existsSync(installedBin)
          ? installedBin
          : process.execPath;
      if (enabled) {
        fs.mkdirSync(agentsDir, { recursive: true });
        const escapedBin = targetBin
          .replace(/&/g, '&amp;')
          .replace(/</g, '&lt;')
          .replace(/>/g, '&gt;');
        const plist = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>com.networkfirewall.desktop</string>
  <key>ProgramArguments</key>
  <array>
    <string>${escapedBin}</string>
    <string>--minimized</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>LimitLoadToSessionType</key>
  <string>Aqua</string>
  <key>KeepAlive</key>
  <dict>
    <key>SuccessfulExit</key>
    <false/>
  </dict>
  <key>ProcessType</key>
  <string>Interactive</string>
</dict>
</plist>
`;
        fs.writeFileSync(plistPath, plist, 'utf8');
        try {
          app.setLoginItemSettings({ openAtLogin: true, openAsHidden: true });
        } catch {}
      } else {
        try {
          if (typeof process.getuid === 'function') {
            execFileSync('launchctl', ['bootout', `gui/${process.getuid()}/com.networkfirewall.desktop`], {
              stdio: 'ignore',
            });
          }
        } catch {}
        try {
          if (fs.existsSync(plistPath)) fs.unlinkSync(plistPath);
        } catch {}
        try {
          app.setLoginItemSettings({ openAtLogin: false, openAsHidden: false });
        } catch {}
      }
    }
  } catch {}
}

function navigateRenderer(section) {
  if (!mainWindow || mainWindow.isDestroyed()) {
    createWindow(true);
    if (section && section !== 'dashboard' && mainWindow) {
      mainWindow.webContents.once('did-finish-load', () => {
        try {
          if (mainWindow && !mainWindow.isDestroyed()) {
            mainWindow.webContents.send('nf-navigate', section);
          }
        } catch {}
      });
    }
    return;
  }
  try {
    const url = mainWindow.webContents.getURL();
    if (!url || url === 'about:blank') {
      mainWindow.loadFile(path.join(__dirname, '..', 'dist', 'index.html'));
    }
  } catch {}
  if (mainWindow.isMinimized()) mainWindow.restore();
  mainWindow.show();
  mainWindow.focus();
  try {
    mainWindow.webContents.send('nf-navigate', section);
  } catch {}
}

function createTray() {
  try {
    const iconPath = getAppIconPath();
    let img = nativeImage.createFromPath(iconPath);
    if (isMac && !img.isEmpty()) {
      img = img.resize({ width: 18, height: 18, quality: 'best' });
    }
    tray = new Tray(img);
    tray.setToolTip('Network Firewall — Real-Time Protection Active');
    const contextMenu = Menu.buildFromTemplate([
      { label: 'Open Network Firewall', click: () => navigateRenderer('dashboard') },
      { label: 'Run Smart Scan', click: () => navigateRenderer('smart-scan') },
      { label: 'Antivirus & Real-Time Shield', click: () => navigateRenderer('antivirus') },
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

function createWindow(forceShow = false) {
  mainWindow = new BrowserWindow({
    width: 1380,
    height: 880,
    minWidth: 1024,
    minHeight: 700,
    title: 'Network Firewall — Enterprise Endpoint Security & Performance',
    backgroundColor: '#090A0F',
    icon: getAppIconPath(),
    frame: false,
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
    if (forceShow || !startMinimized) {
      mainWindow.show();
      mainWindow.focus();
    }
  });

  mainWindow.on('close', (e) => {
    if (!isQuitting && (tray || isMac)) {
      e.preventDefault();
      mainWindow.hide();
    }
  });

  // Auto-recover if renderer ever fails to load or crashes on Windows 10 boot
  const indexPath = path.join(__dirname, '..', 'dist', 'index.html');
  mainWindow.webContents.on('did-fail-load', () => {
    setTimeout(() => {
      if (mainWindow && !mainWindow.isDestroyed()) {
        mainWindow.loadFile(indexPath).catch(() => {});
      }
    }, 600);
  });
  mainWindow.webContents.on('render-process-gone', () => {
    setTimeout(() => {
      if (mainWindow && !mainWindow.isDestroyed()) {
        mainWindow.loadFile(indexPath).catch(() => {});
      }
    }, 600);
  });

  mainWindow.loadFile(indexPath);
}

app.whenReady().then(() => {
  const dataDir = path.join(app.getPath('userData'), 'data');
  const emitEvent = (channel, payload) => {
    if (channel === 'desktop-notify') {
      if (payload.persistentDurationMs && payload.persistentDurationMs >= 15000) {
        showPersistentCornerNotification({
          title: payload.title || 'Network Firewall',
          body: payload.body || '',
          section: payload.section || 'settings',
          durationMs: payload.persistentDurationMs,
        });
        return;
      }
      if (Notification.isSupported()) {
        const n = new Notification({
          title: payload.title || 'Network Firewall Security Alert',
          body: payload.body || '',
          icon: getAppIconPath(),
        });
        n.on('click', () => navigateRenderer(payload.section || 'devices'));
        n.show();
      }
      return;
    }
    if (mainWindow && !mainWindow.isDestroyed()) {
      mainWindow.webContents.send(channel, payload);
    }
  };
  const backend = createBackend(dataDir, emitEvent);

  ipcMain.handle('nf:window', (_event, action) => {
    if (!mainWindow || mainWindow.isDestroyed()) return;
    if (action === 'minimize') mainWindow.minimize();
    else if (action === 'maximize') {
      if (mainWindow.isMaximized()) mainWindow.unmaximize();
      else mainWindow.maximize();
    } else if (action === 'close') {
      mainWindow.close();
    }
  });

  ipcMain.handle('nf:invoke', async (_event, cmd, args) => {
    if (cmd === 'save_settings' && args?.settings) {
      if (args.settings.theme) {
        nativeTheme.themeSource = args.settings.theme === 'light' ? 'light' : 'dark';
      }
      if (typeof args.settings.autoStart === 'boolean') {
        syncAutoStart(args.settings.autoStart);
      }
    }
    const handler = backend[cmd];
    if (!handler) {
      throw new Error(`Unknown command: ${cmd}`);
    }
    return await handler(args || {});
  });

  // Sync Windows native titlebar theme & Windows Login Auto-Start on startup
  // Never wipe out a freshly installed Startup Registry key just because an older DB had autoStart=false
  try {
    const st = backend.get_settings();
    nativeTheme.themeSource = st?.theme === 'light' ? 'light' : 'dark';
    let regHasStartup = false;
    if (process.platform === 'win32') {
      for (const rk of [
        'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run',
        'HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run',
      ]) {
        try {
          execFileSync('reg.exe', ['query', rk, '/v', 'Network Firewall'], {
            windowsHide: true,
            stdio: 'ignore',
          });
          regHasStartup = true;
          break;
        } catch {}
      }
    } else if (process.platform === 'darwin') {
      const plistPath = path.join(os.homedir(), 'Library', 'LaunchAgents', 'com.networkfirewall.desktop.plist');
      if (fs.existsSync(plistPath)) regHasStartup = true;
    }
    if (st?.autoStart !== false || regHasStartup) {
      syncAutoStart(true);
      if (st && st.autoStart === false && regHasStartup && typeof backend._sync_autostart_flag === 'function') {
        backend._sync_autostart_flag(true);
      }
    }
  } catch {
    nativeTheme.themeSource = 'dark';
  }

  createTray();
  // Lazy window creation on --minimized boot: avoids Windows 10 hidden-window blank screens
  // and cuts idle boot RAM dramatically. Opening from Tray/Desktop creates a fresh visible window!
  if (!startMinimized) {
    createWindow(true);
  }

  // Show guaranteed visible startup protection status popup on EVERY PC boot / restart & launch
  setTimeout(async () => {
    try {
      const st = backend.get_settings();
      if (st?.notificationsEnabled === false) return;
      const av = backend.get_antivirus_status();
      const fw = await backend.get_firewall_overview();
      const allActive = Boolean(av?.realtimeFileMonitorActive) && Boolean(fw?.overallEnabled);
      const host = os.hostname();
      showPersistentCornerNotification({
        title: allActive
          ? (isMac ? 'Your Mac Is Protected' : 'Your PC Is Protected')
          : 'Protection Attention Required',
        body: allActive
          ? `Real-Time File Shield, ${isMac ? 'macOS Application Firewall' : 'Windows Defender Firewall'} & Wi-Fi Device Monitor are actively protecting **${host}**.`
          : `One or more protection shields are turned off on **${host}**. Click to review and enable.`,
        section: 'dashboard',
        durationMs: 15000,
      });
    } catch {}
  }, 3500);

  app.on('activate', () => {
    navigateRenderer('dashboard');
  });
});

app.on('window-all-closed', () => {
  if (!isMac && !tray) app.quit();
});

app.on('before-quit', () => {
  isQuitting = true;
  if (activeToastTimer) {
    clearTimeout(activeToastTimer);
    activeToastTimer = null;
  }
  if (activeToastWindow && !activeToastWindow.isDestroyed()) {
    activeToastWindow.close();
    activeToastWindow = null;
  }
});

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin' && isQuitting) app.quit();
});
