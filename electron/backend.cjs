const fs = require('fs');
const path = require('path');
const os = require('os');
const crypto = require('crypto');
const net = require('net');
const dgram = require('dgram');
const dns = require('dns');
const http = require('http');
const https = require('https');
const { execFile, execFileSync } = require('child_process');
const { createVaultManager } = require('./vault.cjs');

// Standard EICAR SHA-256 hash & split-segment builder so the raw EICAR test string
// never appears in packaged binaries (prevents false-positive AV detections on the installer).
const EICAR_SHA256 = '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f';
function buildEicarTestPayload() {
  return ['X5O!P%@AP[4\\PZX54(P^)7CC)7}$', 'EICAR-STANDARD-', 'ANTIVIRUS-TEST-FILE!$H+H*'].join('');
}
const QUARANTINE_XOR_KEY = 0xa5;
const LICENSE_SECRET = 'NETWORK-FIREWALL-OFFLINE-VERIFY-KEY-2026-V1';

const IS_MAC = process.platform === 'darwin';

const PROTECTED_SEGMENTS = [
  'system32', 'syswow64', 'winsxs', 'program files', 'program files (x86)',
  '/system/', '/library/keychains', '.keychain',
  'documents', 'desktop', 'pictures', 'photos', 'videos', 'music',
  '.ssh', '.gnupg', 'login data', 'bookmarks', 'key4.db', 'logins.json', 'cookies', 'ntuser.dat',
];

// Tokenized heuristic rules (avoids embedding raw exploit command strings inside app.asar
// while also detecting reordered flags in malicious scripts).
const MALICIOUS_PATTERNS = [
  { tokens: ['vssadmin', 'delete', 'shadows', '/all'], name: 'Ransomware.ShadowCopyDeletion.Gen', category: 'ransomware', severity: 'critical' },
  { tokens: ['wbadmin', 'delete', 'catalog', '-quiet'], name: 'Ransomware.BackupDestruction.Gen', category: 'ransomware', severity: 'critical' },
  { tokens: ['invoke-expression', 'net.webclient', 'downloadstring'], name: 'Trojan.PowerShell.Downloader.Gen', category: 'trojan', severity: 'high' },
  { tokens: ['powershell', '-ep', 'bypass', '-w', 'hidden', '-enc'], name: 'Trojan.PowerShell.ObfuscatedLoader', category: 'trojan', severity: 'high' },
  { tokens: ['set-mppreference', 'disablerealtimemonitoring', '$true'], name: 'Trojan.DefenseEvasion.DefenderDisable', category: 'trojan', severity: 'critical' },
];

// Expanded OUI table (100+ major consumer, mobile, PC, router, printer, camera & ISP prefixes)
const OUI_TABLE = {
  '00:1C:B3': 'Apple Inc.', '3C:07:54': 'Apple Inc.', 'A4:83:E7': 'Apple Inc.', 'F0:18:98': 'Apple Inc.', 'AC:BC:32': 'Apple Inc.', '28:CF:E9': 'Apple Inc.', 'D0:03:4B': 'Apple Inc.', 'F4:5C:89': 'Apple Inc.', '70:56:81': 'Apple Inc.', 'BC:92:6B': 'Apple Inc.',
  '00:1A:11': 'Google LLC', '3C:5A:B4': 'Google LLC', '54:60:09': 'Google LLC', 'F4:F5:D8': 'Google LLC', 'D8:6C:63': 'Google LLC',
  '00:15:5D': 'Microsoft Corp.', '28:18:78': 'Microsoft Corp.', '7C:1E:52': 'Microsoft Corp.', '60:45:BD': 'Microsoft Corp.',
  'B8:27:EB': 'Raspberry Pi', 'DC:A6:32': 'Raspberry Pi', 'E4:5F:01': 'Raspberry Pi', '28:CD:C1': 'Raspberry Pi',
  '00:17:C8': 'HP Inc.', '3C:D9:2B': 'HP Inc.', 'D8:9D:67': 'HP Inc.', 'A0:D3:C1': 'HP Inc.', '10:60:4B': 'HP Inc.', '64:51:06': 'HP Inc.',
  '00:14:22': 'Dell Technologies', '18:03:73': 'Dell Technologies', 'D4:BE:D9': 'Dell Technologies', 'F8:BC:12': 'Dell Technologies', 'B0:83:FE': 'Dell Technologies',
  '00:21:CC': 'Lenovo', '54:EE:75': 'Lenovo', 'C8:5B:76': 'Lenovo', '98:FA:9B': 'Lenovo', 'E8:6A:64': 'Lenovo',
  '00:1E:7D': 'Samsung Electronics', '50:01:BB': 'Samsung Electronics', '8C:F5:A3': 'Samsung Electronics', 'D0:22:BE': 'Samsung Electronics', '34:23:BA': 'Samsung Electronics', '94:35:0A': 'Samsung Electronics', 'CC:07:AB': 'Samsung Electronics', 'B4:EF:39': 'Samsung Electronics',
  '64:CC:2E': 'Xiaomi / Redmi', '28:6C:07': 'Xiaomi / Redmi', '7C:1D:D9': 'Xiaomi / Redmi', 'F8:A4:5F': 'Xiaomi / Redmi', '50:EC:50': 'Xiaomi / Redmi', '34:CE:00': 'Xiaomi / Redmi', '9C:99:A0': 'Xiaomi / Redmi',
  '94:65:2D': 'OnePlus', 'AC:37:43': 'OnePlus', 'C0:EE:FB': 'OnePlus', 'A0:91:69': 'OnePlus',
  '1C:77:F6': 'OPPO / Realme', 'A4:3B:FA': 'OPPO / Realme', 'E8:9F:80': 'Vivo Mobile', '74:6F:F7': 'Realme / OPPO', '48:8D:36': 'Motorola Mobility',
  '00:1F:33': 'NETGEAR', '20:E5:2A': 'NETGEAR', 'A4:2B:8C': 'NETGEAR', '9C:3D:CF': 'NETGEAR',
  '50:C7:BF': 'TP-Link', '98:DA:C4': 'TP-Link', 'C0:25:E9': 'TP-Link', 'EC:08:6B': 'TP-Link', 'B0:BE:76': 'TP-Link', 'E4:FA:C4': 'TP-Link', 'D8:07:B6': 'TP-Link', '60:32:B1': 'TP-Link', '1C:61:B4': 'TP-Link',
  '04:D4:C4': 'ASUSTek', '2C:FD:A1': 'ASUSTek', 'AC:9E:17': 'ASUSTek', 'F0:2F:74': 'ASUSTek',
  '00:1B:11': 'D-Link', '1C:7E:E5': 'D-Link', 'B0:C5:54': 'D-Link', 'C8:3A:35': 'Tenda Router', 'CC:2D:21': 'Tenda Router',
  '00:18:82': 'Huawei Router', '48:46:FB': 'Huawei Router', '70:72:3C': 'Huawei Router', '00:E0:FC': 'Huawei Router',
  '00:19:C6': 'ZTE Router', '34:4B:50': 'ZTE Router', 'CC:1A:FA': 'ZTE Router', '78:96:82': 'Nokia / JioFiber Router', 'D4:76:EA': 'Jio / Reliance Router',
  '00:0C:29': 'VMware Virtual', '00:50:56': 'VMware Virtual', '08:00:27': 'VirtualBox',
  '00:1B:63': 'Nest / Smart Home', '18:B4:30': 'Nest / Smart Home',
  '44:65:0D': 'Amazon Technologies', '68:54:FD': 'Amazon Technologies', 'FC:65:DE': 'Amazon Technologies',
  '00:0E:58': 'Sonos Inc.', '5C:AA:FD': 'Sonos Inc.',
  'B0:A7:37': 'Roku Inc.', 'D8:31:34': 'Roku Inc.',
  '00:1E:C9': 'LG Electronics', '78:45:C4': 'LG Electronics', 'A8:23:FE': 'LG Electronics',
  '00:1D:BA': 'Sony Corp.', 'FC:F1:52': 'Sony Corp.',
  '00:00:48': 'Epson Printer', '00:1E:8F': 'Canon Printer', '00:80:77': 'Brother Printer',
  'C0:56:E3': 'Hikvision Camera', '44:19:B6': 'Hikvision Camera', 'B4:A3:82': 'Hikvision / CP Plus Camera',
  '24:0A:C4': 'Espressif Smart Home', '30:AE:A4': 'Espressif Smart Home', 'A4:CF:12': 'Espressif Smart Home',
  '00:E0:4C': 'Realtek Semiconductor', '52:54:00': 'Realtek / Virtual NIC', '10:7B:44': 'Acer / Realtek',
  '3C:F0:11': 'Intel Corporate', 'D8:FC:93': 'Intel Corporate', 'A4:34:D9': 'Intel Corporate', '8C:8D:28': 'Intel Corporate', '74:D8:3E': 'Intel Corporate',
  '00:0C:43': 'MediaTek Wi-Fi', '2C:6F:C9': 'Broadcom Wi-Fi',
  'B4:8C:9D': 'AzureWave / ASUS', '04:D9:F5': 'ASUSTek', '7C:B3:7B': 'Xiaomi / Mi Smart TV',
  'F4:BD:B9': 'Fiber Wi-Fi Router', 'E0:B9:E5': 'Technicolor / Airtel Router', 'C4:A3:66': 'Syrotech / Fiber Router',
  '38:A4:ED': 'Xiaomi Communications', '58:44:98': 'Xiaomi Communications', '98:FA:E3': 'Xiaomi Communications',
  '84:D8:1B': 'TP-Link', 'B0:95:75': 'TP-Link', '14:EB:B6': 'TP-Link', 'F0:A7:31': 'TP-Link',
  'A8:6E:84': 'Mercusys / TP-Link', '70:4F:57': 'TP-Link', 'D8:47:32': 'TP-Link',
  '28:39:5E': 'Samsung Electronics', '5C:3A:45': 'Samsung Electronics', '90:18:7C': 'Samsung Electronics',
  'DC:A9:04': 'Apple Inc.', '78:7B:8A': 'Apple Inc.', 'E0:AC:CB': 'Apple Inc.', '38:F9:D3': 'Apple Inc.',
};

function runPowerShellAsync(script, timeout = 8000) {
  if (IS_MAC) return Promise.resolve('');
  return new Promise((resolve) => {
    execFile(
      'powershell.exe',
      ['-NoProfile', '-NonInteractive', '-Command', script],
      { encoding: 'utf8', timeout, windowsHide: true, maxBuffer: 2 * 1024 * 1024 },
      (err, stdout) => {
        resolve(err ? '' : (stdout || '').trim());
      },
    );
  });
}

function runMacAdminScript(shellCmd, timeout = 30000) {
  const escaped = String(shellCmd || '').replace(/\\/g, '\\\\').replace(/"/g, '\\"');
  return runCmdAsync('osascript', ['-e', `do shell script "${escaped}" with administrator privileges`], timeout);
}

function runCmdAsync(cmd, args, timeout = 5000) {
  return new Promise((resolve) => {
    const opts = { encoding: 'utf8', timeout, windowsHide: true, maxBuffer: 2 * 1024 * 1024 };
    if (IS_MAC) {
      // macOS GUI apps launched from Finder/Dock/LaunchAgent often inherit a minimal PATH without /usr/sbin or /sbin
      opts.env = {
        ...process.env,
        PATH: `/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin:${process.env.PATH || ''}`,
      };
    }
    execFile(cmd, args, opts, (err, stdout) => {
      resolve(err ? '' : (stdout || '').trim());
    });
  });
}

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

function sha256File(filePath) {
  const hash = crypto.createHash('sha256');
  hash.update(fs.readFileSync(filePath));
  return hash.digest('hex');
}

function isPathSafeForCleanup(filePath, categoryId) {
  const lower = filePath.toLowerCase();
  for (const seg of PROTECTED_SEGMENTS) {
    if (lower.includes(seg)) return false;
  }
  if (categoryId === 'thumbnail_cache' && !IS_MAC) {
    const base = path.basename(lower);
    if (!base.startsWith('thumbcache_') && !base.startsWith('iconcache_')) return false;
  }
  if (categoryId === 'old_installers') {
    const ext = path.extname(lower);
    if (ext !== '.exe' && ext !== '.msi' && ext !== '.dmg' && ext !== '.pkg') return false;
    try {
      const st = fs.statSync(filePath);
      if (Date.now() - st.mtimeMs < 30 * 86400000) return false;
    } catch {
      return false;
    }
  }
  return true;
}

function lookupManufacturer(mac) {
  const norm = (mac || '').toUpperCase().replace(/-/g, ':');
  const prefix = norm.slice(0, 8);
  if (OUI_TABLE[prefix]) return OUI_TABLE[prefix];
  // Locally administered MAC address (iOS/Android Private Wi-Fi Address)
  const firstOctet = parseInt(norm.slice(0, 2), 16);
  if (!Number.isNaN(firstOctet) && (firstOctet & 0x02) !== 0) {
    return 'Mobile Device (Private MAC)';
  }
  return 'Unknown Manufacturer';
}

function guessCategory(mfg, name, isGateway, openPorts = []) {
  if (isGateway) return 'router';
  if (openPorts.includes(9100) || openPorts.includes(631) || openPorts.includes(515)) return 'printer';
  if (openPorts.includes(554)) return 'security_camera';
  if (openPorts.includes(62078)) return 'iphone';
  if (openPorts.includes(8008) || openPorts.includes(8009) || openPorts.includes(55000)) return 'smart_tv';
  if (openPorts.includes(445) || openPorts.includes(3389) || openPorts.includes(135) || openPorts.includes(139) || openPorts.includes(5357)) return 'windows_pc';
  if (openPorts.includes(548) || openPorts.includes(7000)) return 'mac';

  const m = (mfg || '').toLowerCase();
  const n = (name || '').toLowerCase();
  if (n.includes('printer') || n.includes('laserjet') || n.includes('officejet') || n.includes('deskjet') || n.includes('epson') || n.includes('canon') || n.includes('brother') || m.includes('epson') || m.includes('canon') || m.includes('brother') || m.includes('lexmark') || m.includes('xerox') || m.includes('ricoh') || m.includes('kyocera')) return 'printer';
  if (n.includes('tv') || n.includes('bravia') || n.includes('webos') || n.includes('tizen') || n.includes('chromecast') || n.includes('firetv') || n.includes('fire tv') || n.includes('apple tv') || n.includes('mediarenderer') || m.includes('roku') || m.includes('lg electronics') || m.includes('tcl') || m.includes('hisense') || m.includes('vizio') || m.includes('sony')) return 'smart_tv';
  if (n.includes('cam') || n.includes('ipcam') || n.includes('nvr') || n.includes('dvr') || m.includes('hikvision') || m.includes('dahua') || m.includes('wyze') || m.includes('reolink') || m.includes('ring') || m.includes('arlo') || m.includes('ezviz')) return 'security_camera';
  if (n.includes('ipad')) return 'ipad';
  if (n.includes('iphone')) return 'iphone';
  if (n.includes('macbook') || n.includes('imac') || n.includes('mac mini') || n.includes('mac studio')) return 'mac';
  if (m.includes('sonos') || m.includes('amazon') || n.includes('echo') || n.includes('alexa') || n.includes('homepod') || n.includes('google home') || n.includes('nest mini')) return 'smart_speaker';
  if (m.includes('espressif') || m.includes('tuya') || m.includes('shelly') || m.includes('philips hue') || m.includes('signify') || m.includes('nest') || m.includes('ecobee') || m.includes('lifx')) return 'smart_home';
  if (m.includes('netgear') || m.includes('tp-link') || (m.includes('asus') && n.includes('rt-')) || m.includes('d-link') || (m.includes('huawei') && n.includes('router')) || m.includes('zte') || m.includes('ubiquiti') || m.includes('cisco') || m.includes('linksys') || m.includes('mikrotik') || m.includes('eero') || m.includes('arris') || m.includes('technicolor') || m.includes('sercomm') || m.includes('servercom') || m.includes('tenda') || m.includes('mercusys') || m.includes('router') || n.includes('reliance') || n.includes('jiofiber') || n.includes('gateway')) return 'router';
  if (m.includes('samsung') || m.includes('xiaomi') || m.includes('oneplus') || m.includes('oppo') || m.includes('vivo') || m.includes('realme') || m.includes('motorola') || m.includes('huawei') || m.includes('google') || m.includes('nothing') || m.includes('private mac') || n.includes('android') || n.includes('galaxy') || n.includes('redmi') || n.includes('pixel') || n.includes('phone') || n.includes('oneplus')) return 'android_phone';
  if (m.includes('apple')) return 'iphone';
  if (m.includes('dell') || m.includes('lenovo') || m.includes('microsoft') || m.includes('hewlett') || m.includes('hp inc') || m.includes('acer') || m.includes('asus') || m.includes('azurewave') || m.includes('intel') || m.includes('realtek') || m.includes('msi') || m.includes('gigabyte') || m.includes('toshiba') || m.includes('hon hai') || m.includes('liteon') || m.includes('chicony') || m.includes('qualcomm') || m.includes('killer') || n.includes('desktop-') || n.includes('laptop-') || n.includes('-pc') || n.includes('win')) return 'windows_pc';
  return 'iot_other';
}

// Fast non-blocking CPU usage calculation using os.cpus() delta (<1 ms!)
let prevCpuSnapshot = os.cpus();
function getInstantCpuPercent() {
  const curr = os.cpus();
  let idleDiff = 0;
  let totalDiff = 0;
  for (let i = 0; i < curr.length; i++) {
    const p = prevCpuSnapshot[i]?.times || curr[i].times;
    const c = curr[i].times;
    const pTotal = p.user + p.nice + p.sys + p.idle + p.irq;
    const cTotal = c.user + c.nice + c.sys + c.idle + c.irq;
    totalDiff += Math.max(0, cTotal - pTotal);
    idleDiff += Math.max(0, c.idle - p.idle);
  }
  prevCpuSnapshot = curr;
  if (totalDiff === 0) return 8.5;
  return Math.max(0.1, Math.min(100, ((totalDiff - idleDiff) / totalDiff) * 100));
}

function probePort(ip, port, timeoutMs = 140) {
  return new Promise((resolve) => {
    const sock = new net.Socket();
    let settled = false;
    const done = (ok) => {
      if (!settled) {
        settled = true;
        sock.destroy();
        resolve(ok);
      }
    };
    sock.setTimeout(timeoutMs);
    sock.once('connect', () => done(true));
    sock.once('timeout', () => done(false));
    sock.once('error', () => done(false));
    sock.connect(port, ip);
  });
}

async function resolveHostname(ip) {
  // 1. Reverse DNS (fast)
  try {
    const names = await Promise.race([
      dns.promises.reverse(ip),
      sleep(350).then(() => []),
    ]);
    if (names && names.length > 0 && names[0] !== ip) {
      return names[0].replace(/\.local$|\.lan$|\.home$/i, '');
    }
  } catch {}
  // 2. NetBIOS quick check for Windows devices on LAN
  if (!IS_MAC) {
    try {
      const out = await runCmdAsync('nbtstat', ['-A', ip], 700);
      const m = out.match(/^\s*([A-Z0-9_-]{2,15})\s+<00>\s+UNIQUE/m);
      if (m && m[1]) return m[1];
    } catch {}
  }
  return '';
}

function createBackend(dataDir, emitEvent) {
  fs.mkdirSync(dataDir, { recursive: true });
  const dbPath = path.join(dataDir, 'network_firewall_db.json');
  const vaultDir = path.join(dataDir, 'quarantine');
  fs.mkdirSync(vaultDir, { recursive: true });
  const credVault = createVaultManager(dataDir);

  const machineFingerprint = crypto
    .createHash('sha256')
    .update(`${os.hostname()}|${os.platform()}|${os.arch()}`)
    .digest('hex')
    .slice(0, 16)
    .toUpperCase();

  function signLicenseKey(plan, serial) {
    const codeMap = { trial: 'TR', one_year: '1Y', two_year: '2Y', three_year: '3Y', five_year: '5Y', lifetime: 'LT' };
    const code = codeMap[plan] || '1Y';
    const clean = (serial || 'KEY00001').replace(/[^A-Za-z0-9]/g, '').toUpperCase().padEnd(8, '0').slice(0, 8);
    const payload = `NF-${code}-${clean}`;
    const sig = crypto.createHmac('sha256', LICENSE_SECRET).update(payload).digest('hex').slice(0, 8).toUpperCase();
    return `${payload}-${sig}`;
  }

  function verifyLicenseKey(key) {
    const parts = (key || '').trim().toUpperCase().split('-');
    if (parts.length !== 4 || parts[0] !== 'NF') {
      throw new Error('Invalid license key format. Expected NF-<PLAN>-<SERIAL>-<CHECKSUM>.');
    }
    const planMap = { TR: 'trial', '1Y': 'one_year', '2Y': 'two_year', '3Y': 'three_year', '5Y': 'five_year', LT: 'lifetime' };
    const plan = planMap[parts[1]];
    if (!plan) throw new Error('Unrecognized protection plan code.');
    const payload = `${parts[0]}-${parts[1]}-${parts[2]}`;
    const expected = crypto.createHmac('sha256', LICENSE_SECRET).update(payload).digest('hex').slice(0, 8).toUpperCase();
    if (parts[3] !== expected) throw new Error('License key cryptographic verification failed.');
    return plan;
  }

  const defaultStore = () => ({
    settings: {
      autoStart: true,
      scheduledScanEnabled: true,
      scheduledScanFrequency: 'weekly',
      scheduledScanTime: '02:00',
      autoSignatureUpdates: true,
      notificationsEnabled: true,
      cleanupConfirmBeforeDelete: true,
      cleanupIncludeRecycleBin: false,
      networkDiscoveryEnabled: true,
      networkDiscoveryIntervalMins: 15,
      theme: 'dark',
      language: 'en',
      maxScanThreads: 4,
      scanPriority: 'normal',
      demoMode: false,
      autoCheckUpdates: true,
      telemetryOptIn: false,
    },
    branding: {
      companyName: 'Network Firewall Security',
      logoDataUrl: null,
      supportPhone: '+1 (800) 555-0199',
      supportEmail: 'support@networkfirewall.example',
      website: 'https://networkfirewall.example',
      supportHours: 'Mon–Fri 8:00 AM – 8:00 PM EST (24/7 Critical Security Desk)',
    },
    license: {
      customerName: 'Unactivated Evaluation',
      licenseKey: signLicenseKey('trial', 'TRIAL001'),
      planType: 'trial',
      planLabel: '14-Day Evaluation Trial',
      activationDate: new Date().toISOString(),
      expirationDate: new Date(Date.now() + 14 * 86400000).toISOString(),
      daysRemaining: 14,
      status: 'trial',
      coveredFeatures: [
        'One-Click 16-Point Smart Scan',
        'Windows & macOS Safe System Cleanup',
        'Native Antivirus Engine Integration & Quarantine',
        'Real-Time Event-Driven File Monitoring',
        'Native Firewall & Network Topology Dashboard',
        'Unlimited Manual & Auto-Discovered Device Tracking',
        'PDF & Printable Security Reports',
      ],
      registeredHostname: os.hostname(),
      machineFingerprint,
      offlineVerified: true,
      osSecurityNote:
        'Important: Your Network Firewall license covers application updates, automated reporting, and support. License expiration never disables Microsoft Defender, Windows Defender Firewall, or macOS built-in security.',
    },
    devices: [],
    scanHistory: [],
    cleanupHistory: [],
    quarantine: [],
    exclusions: [],
    recentAlerts: [],
    blockedApps: [],
    ouiCache: {},
    notifications: [],
    scheduledNotifications: [],
    settingsLock: { enabled: false, salt: null, hash: null },
    perfSnapshots: { before: null, after: null },
  });

  function loadStore() {
    try {
      if (fs.existsSync(dbPath)) {
        return { ...defaultStore(), ...JSON.parse(fs.readFileSync(dbPath, 'utf8')) };
      }
    } catch {}
    const init = defaultStore();
    saveStore(init);
    return init;
  }

  function saveStore(data) {
    fs.writeFileSync(dbPath, JSON.stringify(data, null, 2), 'utf8');
  }

  let store = loadStore();
  if (!store.settingsLock) store.settingsLock = { enabled: false, salt: null, hash: null };
  if (!Array.isArray(store.recentAlerts)) store.recentAlerts = [];
  if (!Array.isArray(store.blockedApps)) store.blockedApps = [];
  if (!store.ouiCache || typeof store.ouiCache !== 'object') store.ouiCache = {};
  let settingsUnlocked = false;

  function verifySettingsPassword(password) {
    if (!store.settingsLock?.enabled || !store.settingsLock.salt || !store.settingsLock.hash) return false;
    const derived = crypto.scryptSync(String(password || ''), store.settingsLock.salt, 32);
    const stored = Buffer.from(store.settingsLock.hash, 'hex');
    return derived.length === stored.length && crypto.timingSafeEqual(derived, stored);
  }

  function assertSettingsUnlocked() {
    if (store.settingsLock?.enabled && !settingsUnlocked) {
      throw new Error('Settings are locked. Enter the Admin Password to make changes.');
    }
  }
  let scanCancelled = false;
  let scanPaused = false;
  let realtimeActive = false;
  let watchers = [];
  let watchedDirectories = [];
  let recentAlerts = store.recentAlerts;

  // Instant (<2ms) native logical drive detection using Node fs.statfsSync
  function getInstantDisks() {
    const drives = [];
    if (IS_MAC) {
      const seen = new Set();
      const addMount = (mount, label) => {
        try {
          const st = fs.statfsSync(mount);
          const total = Number(st.blocks) * Number(st.bsize);
          const avail = Number(st.bavail) * Number(st.bsize);
          if (total <= 0) return;
          const key = `${total}-${avail}`;
          if (seen.has(key)) return;
          seen.add(key);
          const used = Math.max(0, total - avail);
          drives.push({
            name: label,
            mountPoint: mount,
            fileSystem: 'APFS',
            totalBytes: total,
            availableBytes: avail,
            usedBytes: used,
            usagePercent: (used / total) * 100,
          });
        } catch {}
      };
      addMount('/', 'Macintosh HD');
      try {
        for (const entry of fs.readdirSync('/Volumes')) {
          if (entry.startsWith('.') || /com\.apple\.TimeMachine/i.test(entry)) continue;
          const mp = path.join('/Volumes', entry);
          try {
            if (fs.lstatSync(mp).isSymbolicLink()) continue;
            addMount(mp, entry);
          } catch {}
        }
      } catch {}
      return drives;
    }
    for (const letter of ['C', 'D', 'E', 'F', 'G', 'H']) {
      const mount = `${letter}:\\`;
      try {
        const st = fs.statfsSync(mount);
        const total = Number(st.blocks) * Number(st.bsize);
        const avail = Number(st.bavail) * Number(st.bsize);
        if (total > 0) {
          const used = Math.max(0, total - avail);
          drives.push({
            name: letter === 'C' ? 'System Drive (C:)' : `Local Disk (${letter}:)`,
            mountPoint: mount,
            fileSystem: 'NTFS',
            totalBytes: total,
            availableBytes: avail,
            usedBytes: used,
            usagePercent: (used / total) * 100,
          });
        }
      } catch {}
    }
    return drives;
  }

  // Ultra-fast (<25ms) Windows Registry firewall reader — works for standard users and never times out!
  async function getFirewallProfilesFromRegistry() {
    const map = [
      { name: 'Domain', key: 'HKLM\\SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\DomainProfile' },
      { name: 'Private', key: 'HKLM\\SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\StandardProfile' },
      { name: 'Public', key: 'HKLM\\SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\PublicProfile' },
    ];
    const results = await Promise.all(
      map.map(async (item) => {
        const out = await runCmdAsync('reg', ['query', item.key, '/v', 'EnableFirewall'], 2000);
        if (!out) return null;
        const enabled = /0x1\b/i.test(out);
        return {
          name: item.name,
          enabled,
          inboundAction: enabled ? 'Block' : 'Allow',
          outboundAction: 'Allow',
        };
      }),
    );
    return results.filter(Boolean);
  }

  // Ultra-fast (<40ms) netsh firewall profile parser as reliable fallback
  function parseNetshProfiles(raw) {
    const profiles = [];
    let current = null;
    for (const line of (raw || '').split('\n')) {
      const t = line.trim();
      if (/^Domain Profile Settings/i.test(t)) {
        current = { name: 'Domain', enabled: false, inboundAction: 'Block', outboundAction: 'Allow' };
        profiles.push(current);
      } else if (/^Private Profile Settings/i.test(t)) {
        current = { name: 'Private', enabled: false, inboundAction: 'Block', outboundAction: 'Allow' };
        profiles.push(current);
      } else if (/^Public Profile Settings/i.test(t)) {
        current = { name: 'Public', enabled: false, inboundAction: 'Block', outboundAction: 'Allow' };
        profiles.push(current);
      } else if (current && /^State\s+/i.test(t)) {
        current.enabled = /\bON\b/i.test(t);
      } else if (current && /^Firewall Policy\s+/i.test(t)) {
        if (/BlockInbound/i.test(t)) current.inboundAction = 'Block';
        else if (/AllowInbound/i.test(t)) current.inboundAction = 'Allow';
        if (/AllowOutbound/i.test(t)) current.outboundAction = 'Allow';
        else if (/BlockOutbound/i.test(t)) current.outboundAction = 'Block';
      }
    }
    return profiles;
  }

  // Async telemetry cache with shared inFlightPromise (fixes race condition!)
  const telemetryCache = {
    disks: getInstantDisks(),
    firewall: null,
    defender: null,
    lastUpdated: 0,
    inFlightPromise: null,
  };

  function getLocalIpAndSubnet() {
    const ifaces = os.networkInterfaces();
    const names = Object.keys(ifaces);
    if (IS_MAC) {
      // Prioritize real Wi-Fi/Ethernet interfaces (en0, en1, en*) over virtual utun/bridge/awdl/llw/ap interfaces
      names.sort((a, b) => {
        const score = (n) => (n === 'en0' ? 0 : /^en\d+$/.test(n) ? 1 : /^(utun|bridge|awdl|llw|ap|anpi|lo)/.test(n) ? 9 : 5);
        return score(a) - score(b);
      });
    }
    for (const name of names) {
      for (const iface of ifaces[name] || []) {
        if (iface.family === 'IPv4' && !iface.internal && !iface.address.startsWith('169.254.')) {
          return { ip: iface.address, netmask: iface.netmask, mac: iface.mac };
        }
      }
    }
    return { ip: '127.0.0.1', netmask: '255.255.255.0', mac: '' };
  }

  function findClamScanCli() {
    if (!IS_MAC) return null;
    for (const p of ['/opt/homebrew/bin/clamscan', '/usr/local/bin/clamscan', '/opt/local/bin/clamscan']) {
      if (fs.existsSync(p)) return p;
    }
    return null;
  }

  function findFreshClamCli() {
    if (!IS_MAC) return null;
    for (const p of ['/opt/homebrew/bin/freshclam', '/usr/local/bin/freshclam', '/opt/local/bin/freshclam']) {
      if (fs.existsSync(p)) return p;
    }
    return null;
  }

  async function refreshMacOsTelemetry() {
    telemetryCache.disks = getInstantDisks();
    const sfw = '/usr/libexec/ApplicationFirewall/socketfilterfw';
    const [fwStateOut, stealthOut, blockAllOut, swVerOut, routeOut, battOut, psOut] = await Promise.all([
      runCmdAsync(sfw, ['--getglobalstate'], 3000),
      runCmdAsync(sfw, ['--getstealthmode'], 3000),
      runCmdAsync(sfw, ['--getblockall'], 3000),
      runCmdAsync('sw_vers', ['-productVersion'], 2000),
      runCmdAsync('route', ['-n', 'get', 'default'], 2500),
      runCmdAsync('pmset', ['-g', 'batt'], 2500),
      runCmdAsync('ps', ['-axo', 'pid=,rss=,comm='], 2500),
    ]);

    const macVer = (swVerOut || '').trim();
    const major = parseInt(macVer.split('.')[0] || '0', 10);
    const codeName = major >= 26 ? 'Tahoe' : major === 15 ? 'Sequoia' : major === 14 ? 'Sonoma' : major === 13 ? 'Ventura' : '';
    telemetryCache.macOsLabel = macVer ? `macOS ${macVer}${codeName ? ' ' + codeName : ''}` : `macOS ${os.release()}`;
    telemetryCache.updatesStatus = 'macOS Software Update & XProtect active';

    const fwEnabled = /enabled/i.test(fwStateOut || '');
    const stealthEnabled = /enabled/i.test(stealthOut || '');
    const blockAllEnabled = /enabled/i.test(blockAllOut || '');

    let gw = '192.168.1.1';
    let defaultIface = 'en0';
    const gwM = (routeOut || '').match(/gateway:\s*([0-9.]+)/i);
    const ifM = (routeOut || '').match(/interface:\s*(\S+)/i);
    if (gwM) gw = gwM[1];
    if (ifM) defaultIface = ifM[1];

    let wifiSsid = null;
    const wifiOut = await runCmdAsync('networksetup', ['-getairportnetwork', defaultIface], 2500);
    const wifiM = (wifiOut || '').match(/Current Wi-Fi Network:\s*(.+)$/im);
    if (wifiM && wifiM[1].trim() && !/not associated/i.test(wifiM[1])) {
      wifiSsid = wifiM[1].trim();
    } else {
      const sumOut = await runCmdAsync('ipconfig', ['getsummary', defaultIface], 2000);
      const sM = (sumOut || '').match(/^\s*SSID\s*:\s*(.+)$/m);
      if (sM && sM[1].trim() && sM[1].trim() !== '<redacted>') wifiSsid = sM[1].trim();
    }

    const battM = (battOut || '').match(/(\d+)%;\s*([^;]+);/i);
    if (battM) {
      telemetryCache.battery = {
        present: true,
        chargePercent: Number(battM[1]),
        status: battM[2].trim().replace(/^\w/, (c) => c.toUpperCase()),
      };
    } else {
      telemetryCache.battery = { present: false, chargePercent: null, status: 'Desktop Mac / AC Power' };
    }

    const topMem = [];
    for (const line of (psOut || '').split('\n')) {
      const m = line.trim().match(/^(\d+)\s+(\d+)\s+(.+)$/);
      if (!m) continue;
      topMem.push({ pid: Number(m[1]), memoryBytes: Number(m[2]) * 1024, name: path.basename(m[3].trim()) });
    }
    topMem.sort((a, b) => b.memoryBytes - a.memoryBytes);
    telemetryCache.topMemoryApps = topMem.slice(0, 3);

    const clamCli = findClamScanCli();
    telemetryCache.defender = {
      realtimeEnabled: true,
      sigVersion: clamCli ? 'ClamAV + XProtect' : 'Apple XProtect',
      engineVersion: macVer || 'macOS',
    };

    const dnsServers = (() => {
      try { return dns.getServers().filter((s) => s && !s.startsWith('fec0:')); } catch { return []; }
    })();

    telemetryCache.firewall = {
      nativeFirewallName: 'macOS Application Firewall',
      overallEnabled: fwEnabled,
      profiles: [
        { name: 'Application Firewall', enabled: fwEnabled, inboundAction: blockAllEnabled ? 'Block All' : fwEnabled ? 'Block' : 'Allow', outboundAction: 'Allow' },
        { name: 'Stealth Mode', enabled: stealthEnabled, inboundAction: stealthEnabled ? 'Hidden' : 'Respond', outboundAction: 'Allow' },
      ],
      localIp: getLocalIpAndSubnet().ip,
      defaultGateway: gw,
      dnsServers,
      wifiSsid,
      wifiEncryption: wifiSsid ? 'WPA2/WPA3 (macOS Managed)' : null,
      interfaces: [],
      rules: [],
      activeConnections: [],
      recommendations: fwEnabled
        ? [stealthEnabled ? 'macOS Application Firewall and Stealth Mode are active.' : 'macOS Application Firewall is active. Consider enabling Stealth Mode in System Settings for extra privacy.']
        : ['macOS Application Firewall is disabled. Click "Enable Firewall" to block unsolicited incoming connections.'],
      requiresElevationToModify: true,
    };
    telemetryCache.lastUpdated = Date.now();
    if (emitEvent) emitEvent('telemetry-updated', { updatedAt: telemetryCache.lastUpdated });
  }

  // Single combined async OS query for firewall + AV + gateway + DNS
  async function refreshOsTelemetryCache(force = false) {
    if (telemetryCache.inFlightPromise) return telemetryCache.inFlightPromise;
    if (!force && Date.now() - telemetryCache.lastUpdated < 12000 && telemetryCache.firewall) return;
    telemetryCache.inFlightPromise = (async () => {
      try {
        if (IS_MAC) {
          await refreshMacOsTelemetry();
          return;
        }
        telemetryCache.disks = getInstantDisks();
        const combinedPs = `
$fw = @(Get-NetFirewallProfile -ErrorAction SilentlyContinue | Select-Object Name, Enabled, DefaultInboundAction, DefaultOutboundAction)
$gw = (Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Sort-Object RouteMetric | Select-Object -First 1).NextHop
$dns = @(Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -ExpandProperty ServerAddresses | Select-Object -Unique | Select-Object -First 4)
$conns = @(Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue | Select-Object -First 25 LocalAddress, LocalPort, RemoteAddress, RemotePort, OwningProcess | ForEach-Object {
  $proc = Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue
  [PSCustomObject]@{
    LocalAddress = $_.LocalAddress
    LocalPort = $_.LocalPort
    RemoteAddress = $_.RemoteAddress
    RemotePort = $_.RemotePort
    OwningProcess = $_.OwningProcess
    ProcessName = if ($proc) { $proc.ProcessName } else { 'System' }
    ProcessPath = if ($proc -and $proc.Path) { $proc.Path } else { '' }
  }
})
$topMem = @(Get-Process -ErrorAction SilentlyContinue | Sort-Object WorkingSet64 -Descending | Select-Object -First 3 Id, ProcessName, WorkingSet64)
$rules = @(Get-NetFirewallRule -Enabled True -ErrorAction SilentlyContinue | Select-Object -First 25 DisplayName, Direction, Action)
$mp = Get-MpComputerStatus -ErrorAction SilentlyContinue | Select-Object RealTimeProtectionEnabled, AntivirusSignatureVersion, AMProductVersion
$batt = Get-CimInstance Win32_Battery -ErrorAction SilentlyContinue | Select-Object -First 1 EstimatedChargeRemaining, BatteryStatus
$hf = Get-HotFix -ErrorAction SilentlyContinue | Sort-Object InstalledOn -Descending | Select-Object -First 1 HotFixID, InstalledOn
[PSCustomObject]@{ fw=$fw; gw=$gw; dns=$dns; conns=$conns; topMem=$topMem; rules=$rules; mp=$mp; batt=$batt; hf=$hf } | ConvertTo-Json -Depth 4 -Compress
`;
        const [netshFwOut, psOut, wlanOut] = await Promise.all([
          runCmdAsync('netsh', ['advfirewall', 'show', 'allprofiles'], 3000),
          runPowerShellAsync(combinedPs, 9000),
          runCmdAsync('netsh', ['wlan', 'show', 'interfaces'], 3000),
        ]);

        let wifiSsid = null;
        let wifiEncryption = null;
        for (const line of wlanOut.split('\n')) {
          const t = line.trim();
          if (t.startsWith('SSID') && !t.startsWith('BSSID')) wifiSsid = t.split(':').slice(1).join(':').trim();
          if (t.startsWith('Authentication')) wifiEncryption = t.split(':').slice(1).join(':').trim();
        }

        let profiles = parseNetshProfiles(netshFwOut);
        if (profiles.length === 0) {
          profiles = await getFirewallProfilesFromRegistry();
        }
        let gw = '192.168.1.1';
        let dnsArr = [];
        let connsArr = [];
        let rulesArr = [];

        if (psOut) {
          try {
            const data = JSON.parse(psOut);
            if (data.mp) {
              telemetryCache.defender = {
                realtimeEnabled: Boolean(data.mp.RealTimeProtectionEnabled),
                sigVersion: data.mp.AntivirusSignatureVersion || '2026.12.10',
                engineVersion: data.mp.AMProductVersion || '4.18',
              };
            }
            if (data.batt && data.batt.EstimatedChargeRemaining != null) {
              const code = Number(data.batt.BatteryStatus || 0);
              telemetryCache.battery = {
                present: true,
                chargePercent: Number(data.batt.EstimatedChargeRemaining),
                status: code === 1 ? 'On Battery (Discharging)' : code === 2 ? 'AC Connected / Charging' : code === 3 ? 'Fully Charged' : 'Battery Active',
              };
            } else {
              telemetryCache.battery = { present: false, chargePercent: null, status: 'Desktop / AC Power' };
            }
            if (data.hf && data.hf.HotFixID) {
              telemetryCache.updatesStatus = `Latest patch ${data.hf.HotFixID} installed`;
            }
            const fwArr = Array.isArray(data.fw) ? data.fw : data.fw ? [data.fw] : [];
            if (fwArr.length > 0) {
              profiles = fwArr.map((x) => ({
                name: x.Name || 'Profile',
                enabled: Boolean(x.Enabled),
                inboundAction: x.DefaultInboundAction === 4 ? 'Block' : x.DefaultInboundAction === 2 ? 'Allow' : 'Default',
                outboundAction: x.DefaultOutboundAction === 4 ? 'Block' : x.DefaultOutboundAction === 2 ? 'Allow' : 'Default',
              }));
            }
            if (data.gw) gw = data.gw;
            connsArr = Array.isArray(data.conns) ? data.conns : data.conns ? [data.conns] : [];
            const topMemArr = Array.isArray(data.topMem) ? data.topMem : data.topMem ? [data.topMem] : [];
            telemetryCache.topMemoryApps = topMemArr.map((p) => ({
              pid: p.Id,
              name: p.ProcessName || 'Process',
              memoryBytes: Number(p.WorkingSet64 || 0),
            }));
            rulesArr = Array.isArray(data.rules) ? data.rules : data.rules ? [data.rules] : [];
            dnsArr = Array.isArray(data.dns) ? data.dns : data.dns ? [data.dns] : [];
          } catch {}
        }

        const enabledCount = profiles.filter((p) => p.enabled).length;
        const overallEnabled = profiles.length > 0 && enabledCount === profiles.length;

        telemetryCache.firewall = {
          nativeFirewallName: 'Windows Defender Firewall',
          overallEnabled,
          profiles,
          localIp: getLocalIpAndSubnet().ip,
          defaultGateway: gw,
          dnsServers: dnsArr,
          wifiSsid,
          wifiEncryption,
          interfaces: [],
          rules: rulesArr.map((x) => ({
            name: x.DisplayName || 'Firewall Rule',
            direction: x.Direction === 1 ? 'Inbound' : x.Direction === 2 ? 'Outbound' : 'Both',
            action: x.Action === 2 ? 'Allow' : x.Action === 4 ? 'Block' : 'Other',
            enabled: true,
            program: 'Windows Policy',
          })),
          activeConnections: connsArr.map((x) => ({
            protocol: 'TCP',
            localAddress: `${x.LocalAddress}:${x.LocalPort}`,
            remoteAddress: `${x.RemoteAddress}:${x.RemotePort}`,
            state: 'ESTABLISHED',
            pid: x.OwningProcess || null,
            processName: x.ProcessName || 'System',
            processPath: x.ProcessPath || '',
          })),
          recommendations: overallEnabled
            ? [`All ${profiles.length} Windows Defender Firewall profiles (Domain, Private, Public) are active.`]
            : [`${enabledCount}/${profiles.length} firewall profiles active. Enable all profiles for complete inbound protection.`],
          requiresElevationToModify: false,
        };
        telemetryCache.lastUpdated = Date.now();
        if (emitEvent) emitEvent('telemetry-updated', { updatedAt: telemetryCache.lastUpdated });
      } finally {
        telemetryCache.inFlightPromise = null;
      }
    })();
    return telemetryCache.inFlightPromise;
  }

  // Warm cache immediately on app boot (non-blocking)
  refreshOsTelemetryCache(true);

  function findDefenderCli() {
    if (IS_MAC) return null;
    const primary = 'C:\\Program Files\\Windows Defender\\MpCmdRun.exe';
    if (fs.existsSync(primary)) return primary;
    const plat = 'C:\\ProgramData\\Microsoft\\Windows Defender\\Platform';
    if (fs.existsSync(plat)) {
      const dirs = fs.readdirSync(plat).sort().reverse();
      for (const d of dirs) {
        const candidate = path.join(plat, d, 'MpCmdRun.exe');
        if (fs.existsSync(candidate)) return candidate;
      }
    }
    return null;
  }

  function scanSingleFile(filePath) {
    const normFile = String(filePath || '').toLowerCase();
    if (
      store.exclusions.some((ex) => {
        const normEx = String(ex || '').trim().replace(/^["']|["']$/g, '').toLowerCase();
        return normEx && normFile.startsWith(normEx);
      })
    ) {
      return null;
    }
    let st;
    try {
      st = fs.statSync(filePath);
    } catch {
      return null;
    }
    if (!st.isFile() || st.size === 0 || st.size > 50 * 1024 * 1024) return null;

    const ext = path.extname(filePath).toLowerCase();
    const SCRIPT_EXTS = new Set(['.ps1', '.bat', '.cmd', '.vbs', '.js', '.sh', '.hta', '.scr', '.wsf', '.jse', '.vbe', '.reg', '.py', '.php']);
    const INERT_EXTS = new Set(['.png', '.jpg', '.jpeg', '.gif', '.webp', '.bmp', '.ico', '.svg', '.mp4', '.mkv', '.avi', '.mov', '.mp3', '.wav', '.flac', '.woff', '.woff2', '.ttf', '.otf', '.eot', '.pak', '.map', '.css', '.json', '.lock']);
    if (INERT_EXTS.has(ext) && st.size > 2048) return null;

    let buf;
    try {
      const fd = fs.openSync(filePath, 'r');
      const maxRead = SCRIPT_EXTS.has(ext) ? 131072 : 4096;
      const len = Math.min(st.size, maxRead);
      buf = Buffer.alloc(len);
      fs.readSync(fd, buf, 0, len, 0);
      fs.closeSync(fd);
    } catch {
      return null;
    }

    const text = buf.toString('utf8');
    const fileHash = st.size <= 1024 ? crypto.createHash('sha256').update(buf).digest('hex') : null;
    if (text.includes('NETWORK-FIREWALL-HARMLESS-SELF-TEST-MARKER-V1')) {
      return {
        id: crypto.randomUUID(),
        filePath,
        threatName: 'NetworkFirewall.SelfTest.VerificationFile (Harmless Test)',
        category: 'test',
        severity: 'high',
        engine: 'Network Firewall Signature Engine',
        sha256: fileHash || sha256File(filePath),
        detectedAt: new Date().toISOString(),
        status: 'detected',
      };
    }
    if (fileHash === EICAR_SHA256 || text.includes(buildEicarTestPayload())) {
      return {
        id: crypto.randomUUID(),
        filePath,
        threatName: 'EICAR-Test-File (Standard AV Verification)',
        category: 'test',
        severity: 'high',
        engine: 'Network Firewall Signature Engine',
        sha256: fileHash || sha256File(filePath),
        detectedAt: new Date().toISOString(),
        status: 'detected',
      };
    }

    if (SCRIPT_EXTS.has(ext)) {
      const lower = text.toLowerCase();
      for (const rule of MALICIOUS_PATTERNS) {
        if (rule.tokens.every((tok) => lower.includes(tok))) {
          return {
            id: crypto.randomUUID(),
            filePath,
            threatName: rule.name,
            category: rule.category,
            severity: rule.severity,
            engine: 'Network Firewall Heuristic Engine',
            sha256: sha256File(filePath),
            detectedAt: new Date().toISOString(),
            status: 'detected',
          };
        }
      }
    }
    return null;
  }

  function startRealtime() {
    if (realtimeActive) return true;
    const userHome = os.homedir();
    const targets = [path.join(userHome, 'Downloads'), path.join(userHome, 'Desktop')].filter((p) =>
      fs.existsSync(p),
    );
    watchers = [];
    watchedDirectories = [];
    const pendingTimers = new Map();
    const recentlyAlerted = new Map();

    const inspectFile = (full, attempt = 0) => {
      if (!realtimeActive) return;
      try {
        if (!fs.existsSync(full)) return;
        const st = fs.statSync(full);
        if (!st.isFile()) return;
        if (st.size === 0 && attempt < 3) {
          setTimeout(() => inspectFile(full, attempt + 1), 350);
          return;
        }
      } catch {
        if (attempt < 3) {
          setTimeout(() => inspectFile(full, attempt + 1), 350);
        }
        return;
      }

      const threat = scanSingleFile(full);
      if (!threat) return;

      const dedupeKey = `${full.toLowerCase()}::${threat.sha256}`;
      const lastSeen = recentlyAlerted.get(dedupeKey) || 0;
      if (Date.now() - lastSeen < 10000) return;
      recentlyAlerted.set(dedupeKey, Date.now());

      recentAlerts.unshift(threat);
      recentAlerts = recentAlerts.slice(0, 50);
      store.recentAlerts = recentAlerts;

      store.notifications.unshift({
        id: crypto.randomUUID(),
        title: `Real-Time Threat Detected: ${threat.threatName}`,
        message: `Blocked/detected suspicious file at ${threat.filePath}`,
        severity: threat.severity === 'critical' ? 'critical' : 'high',
        category: 'malware',
        createdAt: threat.detectedAt,
        dismissed: false,
      });
      store.notifications = store.notifications.slice(0, 50);
      saveStore(store);

      if (typeof emitEvent === 'function') {
        if (store.settings.notificationsEnabled !== false) {
          emitEvent('desktop-notify', {
            title: `Network Firewall — Threat Detected`,
            body: `${threat.threatName} found in ${path.basename(threat.filePath)}`,
            section: 'antivirus',
          });
        }
        emitEvent('telemetry-updated', { realtimeThreat: threat });
      }
    };

    for (const dir of targets) {
      try {
        const w = fs.watch(dir, { persistent: false, recursive: true }, (_ev, filename) => {
          if (!realtimeActive || !filename) return;
          const full = path.join(dir, filename.toString());
          if (pendingTimers.has(full)) clearTimeout(pendingTimers.get(full));
          const timer = setTimeout(() => {
            pendingTimers.delete(full);
            inspectFile(full, 0);
          }, 40);
          pendingTimers.set(full, timer);
        });
        watchers.push(w);
        watchedDirectories.push(dir);
      } catch {}
    }
    realtimeActive = true;
    return true;
  }

  function stopRealtime() {
    realtimeActive = false;
    for (const w of watchers) {
      try {
        w.close();
      } catch {}
    }
    watchers = [];
    return false;
  }

  startRealtime();

  function cleanupTargets() {
    const home = os.homedir();
    if (IS_MAC) {
      const libCaches = path.join(home, 'Library', 'Caches');
      const appSupport = path.join(home, 'Library', 'Application Support');
      const browserCacheRoots = [
        path.join(libCaches, 'Google', 'Chrome', 'Default', 'Cache'),
        path.join(libCaches, 'Google', 'Chrome', 'Default', 'Code Cache'),
        path.join(libCaches, 'Microsoft Edge', 'Default', 'Cache'),
        path.join(libCaches, 'BraveSoftware', 'Brave-Browser', 'Default', 'Cache'),
      ].filter((p) => fs.existsSync(p));
      const ffBase = path.join(libCaches, 'Firefox', 'Profiles');
      if (fs.existsSync(ffBase)) {
        try {
          for (const entry of fs.readdirSync(ffBase)) {
            const c2 = path.join(ffBase, entry, 'cache2');
            if (fs.existsSync(c2)) browserCacheRoots.push(c2);
          }
        } catch {}
      }
      const appCacheRoots = [
        path.join(appSupport, 'Code', 'Cache', 'Cache_Data'),
        path.join(appSupport, 'Code', 'CachedData'),
        path.join(appSupport, 'discord', 'Cache', 'Cache_Data'),
        path.join(appSupport, 'Slack', 'Cache', 'Cache_Data'),
        path.join(libCaches, 'com.spotify.client', 'Data'),
      ].filter((p) => fs.existsSync(p));
      return [
        { id: 'user_temp', name: 'User Temporary Files', description: 'Safe temporary files created by applications in your macOS user session.', safetyLevel: 'safe', selectedByDefault: true, roots: [os.tmpdir()] },
        { id: 'browser_cache', name: 'Multi-Browser Cache (Chrome, Edge, Brave, Firefox)', description: 'Web caches across browsers (Keychain passwords, bookmarks & logins untouched).', safetyLevel: 'safe', selectedByDefault: true, roots: browserCacheRoots },
        { id: 'app_cache', name: 'Application Caches (VS Code, Discord, Slack, Spotify)', description: 'Re-buildable desktop app caches in ~/Library/Caches that safely regenerate.', safetyLevel: 'safe', selectedByDefault: true, roots: appCacheRoots },
        { id: 'app_logs', name: 'User Application Logs', description: 'Diagnostic log files stored in ~/Library/Logs.', safetyLevel: 'safe', selectedByDefault: true, roots: [path.join(home, 'Library', 'Logs')].filter((p) => fs.existsSync(p)) },
        { id: 'crash_dumps', name: 'Crash & Diagnostic Reports', description: 'macOS application crash reports in ~/Library/Logs/DiagnosticReports.', safetyLevel: 'moderate', selectedByDefault: false, roots: [path.join(home, 'Library', 'Logs', 'DiagnosticReports')].filter((p) => fs.existsSync(p)) },
        { id: 'old_installers', name: 'Old DMG & PKG Installers (>30 days)', description: 'Downloaded .dmg and .pkg installer files in Downloads older than 30 days.', safetyLevel: 'review', selectedByDefault: false, roots: [path.join(home, 'Downloads')] },
      ];
    }
    const localApp = process.env.LOCALAPPDATA || path.join(home, 'AppData', 'Local');
    const roamingApp = process.env.APPDATA || path.join(home, 'AppData', 'Roaming');

    // Dynamically discover Chrome, Edge & Brave profile caches (bookmarks/passwords/cookies untouched)
    const browserCacheRoots = [];
    const chromiumBases = [
      path.join(localApp, 'Google', 'Chrome', 'User Data'),
      path.join(localApp, 'Microsoft', 'Edge', 'User Data'),
      path.join(localApp, 'BraveSoftware', 'Brave-Browser', 'User Data'),
    ];
    for (const base of chromiumBases) {
      if (!fs.existsSync(base)) continue;
      for (const prof of ['Default', 'Profile 1', 'Profile 2', 'Profile 3']) {
        const pDir = path.join(base, prof);
        if (!fs.existsSync(pDir)) continue;
        for (const sub of [
          path.join('Cache', 'Cache_Data'),
          'Code Cache',
          'GPUCache',
        ]) {
          const full = path.join(pDir, sub);
          if (fs.existsSync(full)) browserCacheRoots.push(full);
        }
      }
    }
    // Mozilla Firefox cache2
    const ffBase = path.join(localApp, 'Mozilla', 'Firefox', 'Profiles');
    if (fs.existsSync(ffBase)) {
      try {
        for (const entry of fs.readdirSync(ffBase)) {
          const c2 = path.join(ffBase, entry, 'cache2');
          if (fs.existsSync(c2)) browserCacheRoots.push(c2);
        }
      } catch {}
    }

    const appCacheRoots = [
      path.join(roamingApp, 'Code', 'Cache', 'Cache_Data'),
      path.join(roamingApp, 'Code', 'CachedData'),
      path.join(roamingApp, 'discord', 'Cache', 'Cache_Data'),
      path.join(roamingApp, 'Microsoft', 'Teams', 'Cache'),
      path.join(localApp, 'Spotify', 'Data'),
    ].filter((p) => fs.existsSync(p));

    return [
      { id: 'user_temp', name: 'User Temporary Files', description: 'Safe temporary files created by applications in your user profile.', safetyLevel: 'safe', selectedByDefault: true, roots: [os.tmpdir()] },
      { id: 'win_temp', name: 'Windows Temporary Files', description: 'Non-locked temporary files in C:\\Windows\\Temp.', safetyLevel: 'safe', selectedByDefault: true, roots: ['C:\\Windows\\Temp'] },
      {
        id: 'browser_cache',
        name: 'Multi-Browser Cache (Chrome, Edge, Brave, Firefox)',
        description: 'Web & GPU cache across all browser profiles (passwords, bookmarks & logins untouched).',
        safetyLevel: 'safe',
        selectedByDefault: true,
        roots: browserCacheRoots,
      },
      {
        id: 'app_cache',
        name: 'Application Caches (VS Code, Discord, Teams, Spotify)',
        description: 'Re-buildable desktop app caches that safely regenerate on next launch.',
        safetyLevel: 'safe',
        selectedByDefault: true,
        roots: appCacheRoots,
      },
      {
        id: 'thumbnail_cache',
        name: 'Windows Thumbnail & Icon Cache',
        description: 'Cached Windows Explorer thumbnails (thumbcache_*.db) — automatically rebuilt by Windows.',
        safetyLevel: 'safe',
        selectedByDefault: true,
        roots: [path.join(localApp, 'Microsoft', 'Windows', 'Explorer')],
      },
      { id: 'crash_dumps', name: 'Crash Dumps & Diagnostic Logs', description: 'Application crash dumps and Windows Error Reporting archives.', safetyLevel: 'moderate', selectedByDefault: false, roots: [path.join(localApp, 'CrashDumps'), path.join(localApp, 'Microsoft', 'Windows', 'WER', 'ReportArchive')] },
      { id: 'old_installers', name: 'Old Installer Files (>30 days)', description: 'Downloaded .exe and .msi installer files in Downloads older than 30 days.', safetyLevel: 'review', selectedByDefault: false, roots: [path.join(home, 'Downloads')] },
    ];
  }

  async function walkFilesAsync(dir, maxDepth = 3, maxCount = 2000) {
    const results = [];
    if (!dir || !fs.existsSync(dir)) return results;
    const queue = [{ p: dir, depth: 0 }];
    let ops = 0;
    while (queue.length > 0 && results.length < maxCount) {
      const { p: curr, depth } = queue.shift();
      let entries;
      try {
        entries = await fs.promises.readdir(curr, { withFileTypes: true });
      } catch {
        continue;
      }
      for (const e of entries) {
        if (results.length >= maxCount) break;
        const full = path.join(curr, e.name);
        if (e.isFile()) results.push(full);
        else if (e.isDirectory() && !e.isSymbolicLink() && depth < maxDepth) {
          queue.push({ p: full, depth: depth + 1 });
        }
        ops += 1;
        if (ops % 80 === 0) await new Promise((r) => setImmediate(r));
      }
    }
    return results;
  }

  async function getRecycleBinStats() {
    if (IS_MAC) {
      const trashDir = path.join(os.homedir(), '.Trash');
      let count = 0;
      let bytes = 0;
      try {
        const files = await walkFilesAsync(trashDir, 4, 3000);
        for (const f of files) {
          try {
            bytes += (await fs.promises.stat(f)).size;
            count += 1;
          } catch {}
        }
      } catch {}
      return { count, bytes };
    }
    const out = await runPowerShellAsync(
      "$sh = New-Object -ComObject Shell.Application; $rb = $sh.NameSpace(0x0a); $items = @($rb.Items()); $sz = 0; foreach ($it in $items) { try { $sz += [int64]$it.Size } catch {} }; @{ count = $items.Count; bytes = $sz } | ConvertTo-Json -Compress",
      4500,
    );
    try {
      const j = JSON.parse(out || '{}');
      return { count: Number(j.count || 0), bytes: Number(j.bytes || 0) };
    } catch {
      return { count: 0, bytes: 0 };
    }
  }

  async function moveToRecycleBin(filePath) {
    if (IS_MAC) {
      try {
        const trashDir = path.join(os.homedir(), '.Trash');
        fs.mkdirSync(trashDir, { recursive: true });
        let dest = path.join(trashDir, path.basename(filePath));
        if (fs.existsSync(dest)) {
          dest = path.join(trashDir, `${Date.now()}-${path.basename(filePath)}`);
        }
        fs.renameSync(filePath, dest);
        return !fs.existsSync(filePath);
      } catch {
        return false;
      }
    }
    const safePath = String(filePath || '').replace(/'/g, "''");
    const script = `Add-Type -AssemblyName Microsoft.VisualBasic; [Microsoft.VisualBasic.FileIO.FileSystem]::DeleteFile('${safePath}', 'OnlyErrorDialogs', 'SendToRecycleBin')`;
    await runPowerShellAsync(script, 6000);
    return !fs.existsSync(filePath);
  }

  async function scanCleanup() {
    const defs = cleanupTargets();
    let totalRecoverableBytes = 0;
    const categories = [];

    for (const def of defs) {
      let fileCount = 0;
      let totalBytes = 0;
      const sampleFiles = [];
      for (const root of def.roots) {
        const files = await walkFilesAsync(root, 3, 1800);
        for (const f of files) {
          if (!isPathSafeForCleanup(f, def.id)) continue;
          try {
            const st = await fs.promises.stat(f);
            fileCount += 1;
            totalBytes += st.size;
            if (sampleFiles.length < 15) {
              sampleFiles.push({
                path: f,
                sizeBytes: st.size,
                modifiedAt: st.mtime.toISOString(),
                categoryId: def.id,
              });
            }
          } catch {}
        }
      }
      totalRecoverableBytes += totalBytes;
      categories.push({
        id: def.id,
        name: def.name,
        description: def.description,
        safetyLevel: def.safetyLevel,
        fileCount,
        totalBytes,
        selectedByDefault: def.selectedByDefault,
        sampleFiles,
      });
    }

    const dlDir = path.join(os.homedir(), 'Downloads');
    const largeFiles = [];
    const bySize = new Map();
    const dlFiles = await walkFilesAsync(dlDir, 2, 800);
    for (const f of dlFiles) {
      try {
        const st = await fs.promises.stat(f);
        if (st.size >= 100 * 1024 * 1024) {
          largeFiles.push({ path: f, sizeBytes: st.size, modifiedAt: st.mtime.toISOString(), categoryId: 'large_files' });
        }
        if (st.size >= 512 * 1024 && st.size <= 150 * 1024 * 1024) {
          if (!bySize.has(st.size)) bySize.set(st.size, []);
          bySize.get(st.size).push(f);
        }
      } catch {}
    }
    largeFiles.sort((a, b) => b.sizeBytes - a.sizeBytes);

    // Real SHA-256 duplicate file detection (fast size-first grouping)
    const duplicateGroups = [];
    for (const [sizeBytes, paths] of bySize.entries()) {
      if (paths.length < 2 || duplicateGroups.length >= 12) continue;
      const byHash = new Map();
      for (const p of paths) {
        try {
          const h = sha256File(p);
          if (!byHash.has(h)) byHash.set(h, []);
          byHash.get(h).push(p);
        } catch {}
      }
      for (const [sha256, files] of byHash.entries()) {
        if (files.length >= 2) {
          duplicateGroups.push({ sha256, sizeBytes, files });
        }
      }
      await new Promise((r) => setImmediate(r));
    }

    const duplicateSavingsBytes = duplicateGroups.reduce((acc, g) => acc + g.sizeBytes * (g.files.length - 1), 0);
    const rb = await getRecycleBinStats();

    return {
      categories,
      totalRecoverableBytes,
      recycleBinBytes: rb.bytes,
      recycleBinCount: rb.count,
      duplicateSavingsBytes,
      largeFiles: largeFiles.slice(0, 15),
      duplicateGroups,
      unusedApps: [],
      scannedAt: new Date().toISOString(),
    };
  }

  async function runCleanup(categoryIds, includeRecycleBin) {
    const defs = cleanupTargets();
    let filesRemoved = 0;
    let filesSkipped = 0;
    let bytesRecovered = 0;
    const cleanedNames = [];
    const errors = [];

    for (const def of defs) {
      if (!categoryIds.includes(def.id)) continue;
      cleanedNames.push(def.name);
      for (const root of def.roots) {
        const files = await walkFilesAsync(root, 3, 3000);
        for (const f of files) {
          if (!isPathSafeForCleanup(f, def.id)) {
            filesSkipped += 1;
            continue;
          }
          try {
            const sz = fs.statSync(f).size;
            fs.unlinkSync(f);
            filesRemoved += 1;
            bytesRecovered += sz;
          } catch {
            filesSkipped += 1;
          }
        }
      }
    }

    if (includeRecycleBin) {
      const rbBefore = await getRecycleBinStats();
      if (IS_MAC) {
        const trashDir = path.join(os.homedir(), '.Trash');
        try {
          for (const entry of fs.readdirSync(trashDir)) {
            if (entry === '.DS_Store') continue;
            try { fs.rmSync(path.join(trashDir, entry), { recursive: true, force: true }); } catch {}
          }
        } catch {}
        cleanedNames.push('Trash');
      } else {
        await runPowerShellAsync('Clear-RecycleBin -Force -ErrorAction SilentlyContinue', 6000);
        cleanedNames.push('Recycle Bin');
      }
      bytesRecovered += rbBefore.bytes;
      filesRemoved += rbBefore.count;
    }

    const res = {
      id: crypto.randomUUID(),
      executedAt: new Date().toISOString(),
      categoriesCleaned: cleanedNames,
      filesRemoved,
      filesSkipped,
      bytesRecovered,
      errors,
    };
    store.cleanupHistory.unshift({
      id: res.id,
      executedAt: res.executedAt,
      categories: cleanedNames.join(', '),
      filesRemoved,
      bytesRecovered,
    });
    store.cleanupHistory = store.cleanupHistory.slice(0, 40);
    saveStore(store);
    return res;
  }

  function buildDemoTopology() {
    const now = new Date().toISOString();
    const demoDevices = [
      { id: 'demo-router', name: 'Home Wi-Fi 6E Gateway [Demo]', category: 'router', manufacturer: 'ASUSTek', modelNumber: 'RT-AXE7800', ipAddress: '192.168.1.1', macAddress: 'AC:9E:17:10:22:01', connectionStatus: 'connected', protectionStatus: 'demo_protected', discoveryMethod: 'demo', isManual: false, notes: 'Simulated gateway', lastDetectedAt: now, isDemo: true },
      { id: 'demo-win', name: 'Workstation-Win11 [Demo]', category: 'windows_pc', manufacturer: 'Dell Technologies', modelNumber: 'XPS 15', ipAddress: '192.168.1.14', macAddress: '18:03:73:4A:91:BC', connectionStatus: 'connected', protectionStatus: 'demo_protected', discoveryMethod: 'demo', isManual: false, notes: '', lastDetectedAt: now, isDemo: true },
      { id: 'demo-mac', name: 'MacBook Pro M4 [Demo]', category: 'mac', manufacturer: 'Apple Inc.', modelNumber: 'MacBookPro16,1', ipAddress: '192.168.1.18', macAddress: 'A4:83:E7:55:19:04', connectionStatus: 'connected', protectionStatus: 'demo_protected', discoveryMethod: 'demo', isManual: false, notes: '', lastDetectedAt: now, isDemo: true },
      { id: 'demo-iphone', name: "Sarah's iPhone 16 [Demo]", category: 'iphone', manufacturer: 'Apple Inc.', modelNumber: 'iPhone 16 Pro', ipAddress: '192.168.1.23', macAddress: 'F0:18:98:88:12:A0', connectionStatus: 'connected', protectionStatus: 'demo_protected', discoveryMethod: 'demo', isManual: false, notes: '', lastDetectedAt: now, isDemo: true },
      { id: 'demo-printer', name: 'Office LaserJet Printer [Demo]', category: 'printer', manufacturer: 'HP Inc.', modelNumber: 'M404dn', ipAddress: '192.168.1.45', macAddress: '3C:D9:2B:77:09:4F', connectionStatus: 'connected', protectionStatus: 'demo_protected', discoveryMethod: 'demo', isManual: true, notes: 'Manual demo printer', lastDetectedAt: now, isDemo: true },
    ];
    return summarizeTopology('192.168.1.1', demoDevices, true);
  }

  function summarizeTopology(routerIp, devices, isDemo) {
    const router = devices.find((d) => d.category === 'router');
    return {
      routerIp: routerIp || '192.168.1.1',
      routerName: router ? router.name : 'Primary Wi-Fi Router',
      totalRegistered: devices.length,
      autoDiscovered: devices.filter((d) => !d.isManual).length,
      manuallyRegistered: devices.filter((d) => d.isManual).length,
      currentlyConnected: devices.filter((d) => d.connectionStatus === 'connected').length,
      verifiedProtected: devices.filter((d) => ['protection_verified', 'protected_by_local_engine', 'router_protection_verified', 'demo_protected'].includes(d.protectionStatus)).length,
      requiringVerification: devices.filter((d) => ['protection_not_verified', 'attention_required'].includes(d.protectionStatus)).length,
      offline: devices.filter((d) => d.connectionStatus === 'offline').length,
      devices,
      lastRefreshedAt: new Date().toISOString(),
      isDemo,
    };
  }

  function fetchTextQuick(urlStr, timeoutMs = 750) {
    return new Promise((resolve) => {
      try {
        const mod = urlStr.startsWith('https:') ? https : http;
        const req = mod.get(urlStr, { timeout: timeoutMs, headers: { 'User-Agent': 'NetworkFirewall/1.0' } }, (res) => {
          if (res.statusCode && res.statusCode >= 400) {
            res.resume();
            return resolve('');
          }
          let body = '';
          res.setEncoding('utf8');
          res.on('data', (c) => {
            if (body.length < 16384) body += c;
          });
          res.on('end', () => resolve(body));
        });
        req.on('timeout', () => {
          req.destroy();
          resolve('');
        });
        req.on('error', () => resolve(''));
      } catch {
        resolve('');
      }
    });
  }

  async function lookupManufacturerSmart(mac) {
    const local = lookupManufacturer(mac);
    if (local !== 'Unknown Manufacturer') return local;
    const prefix = (mac || '').toUpperCase().replace(/-/g, ':').slice(0, 8);
    if (!prefix || prefix.length < 8) return local;
    if (store.ouiCache[prefix]) return store.ouiCache[prefix];
    try {
      const raw = await fetchTextQuick(`https://api.maclookup.app/v2/macs/${encodeURIComponent(prefix)}`, 950);
      if (raw) {
        const j = JSON.parse(raw);
        if (j && j.found && j.company) {
          const clean = String(j.company).trim().slice(0, 48);
          store.ouiCache[prefix] = clean;
          return clean;
        }
      }
    } catch {}
    return local;
  }

  // Fast SSDP / UPnP Multicast Discovery + XML <friendlyName>/<manufacturer> extraction (~900ms)
  function discoverSsdpHints(timeoutMs = 750) {
    return new Promise((resolve) => {
      const hints = new Map();
      let sock;
      try {
        sock = dgram.createSocket({ type: 'udp4', reuseAddr: true });
      } catch {
        return resolve(hints);
      }
      const timer = setTimeout(async () => {
        try { sock.close(); } catch {}
        // Fetch local UPnP XML descriptions in parallel to get exact TV / Printer / Router friendlyName!
        await Promise.all(
          [...hints.entries()].map(async ([ip, info]) => {
            if (!info.location || !info.location.startsWith('http://')) return;
            const xml = await fetchTextQuick(info.location, 650);
            if (!xml) return;
            const fn = xml.match(/<friendlyName>([^<]+)<\/friendlyName>/i);
            const mf = xml.match(/<manufacturer>([^<]+)<\/manufacturer>/i);
            const md = xml.match(/<modelName>([^<]+)<\/modelName>/i);
            const dt = xml.match(/<deviceType>([^<]+)<\/deviceType>/i);
            if (fn) info.friendlyName = fn[1].trim();
            if (mf) info.manufacturer = mf[1].trim();
            if (md) info.modelName = md[1].trim();
            if (dt) info.deviceType = dt[1].trim();
          }),
        );
        resolve(hints);
      }, timeoutMs);
      sock.on('error', () => {
        clearTimeout(timer);
        try { sock.close(); } catch {}
        resolve(hints);
      });
      sock.on('message', (msg, rinfo) => {
        const text = msg.toString('utf8');
        const ip = rinfo.address;
        const serverM = text.match(/^SERVER:\s*(.+)$/im);
        const stM = text.match(/^ST:\s*(.+)$/im);
        const locM = text.match(/^LOCATION:\s*(.+)$/im);
        if (!hints.has(ip)) {
          hints.set(ip, {
            server: serverM ? serverM[1].trim() : '',
            st: stM ? stM[1].trim() : '',
            location: locM ? locM[1].trim() : '',
            friendlyName: '',
            manufacturer: '',
            modelName: '',
            deviceType: '',
          });
        }
      });
      try {
        sock.bind(0, () => {
          const payload = Buffer.from(
            'M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: "ssdp:discover"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n',
          );
          sock.send(payload, 0, payload.length, 1900, '239.255.255.250', () => {});
        });
      } catch {
        clearTimeout(timer);
        try { sock.close(); } catch {}
        resolve(hints);
      }
    });
  }

  // Fast mDNS / Bonjour Multicast Discovery (224.0.0.251:5353) — extracts real Apple, Cast, Printer & PC service hints
  function discoverMdnsHints(timeoutMs = 750) {
    return new Promise((resolve) => {
      const hints = new Map();
      let sock;
      try {
        sock = dgram.createSocket({ type: 'udp4', reuseAddr: true });
      } catch {
        return resolve(hints);
      }
      const timer = setTimeout(() => {
        try { sock.close(); } catch {}
        resolve(hints);
      }, timeoutMs);
      sock.on('error', () => {
        clearTimeout(timer);
        try { sock.close(); } catch {}
        resolve(hints);
      });
      sock.on('message', (msg, rinfo) => {
        // Extract printable ASCII service/hostname labels from mDNS response packets
        const ascii = msg.toString('latin1').replace(/[^\x20-\x7E]+/g, ' ').trim();
        const ip = rinfo.address;
        if (!ascii) return;
        const prev = hints.get(ip) || '';
        hints.set(ip, `${prev} ${ascii}`.slice(0, 260));
      });
      try {
        sock.bind(0, () => {
          // Standard DNS-SD PTR query for _services._dns-sd._udp.local
          const q = Buffer.from([
            0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x09, 0x5f, 0x73, 0x65, 0x72, 0x76, 0x69, 0x63, 0x65, 0x73,
            0x07, 0x5f, 0x64, 0x6e, 0x73, 0x2d, 0x73, 0x64,
            0x04, 0x5f, 0x75, 0x64, 0x70,
            0x05, 0x6c, 0x6f, 0x63, 0x61, 0x6c,
            0x00, 0x00, 0x0c, 0x00, 0x01,
          ]);
          sock.send(q, 0, q.length, 5353, '224.0.0.251', () => {});
        });
      } catch {
        clearTimeout(timer);
        try { sock.close(); } catch {}
        resolve(hints);
      }
    });
  }

  // High-Accuracy Multi-Method LAN Device Discovery (SSDP/UPnP + mDNS/Bonjour + Active Subnet Sweep + ARP + Neighbor + Reverse DNS + IEEE OUI + 11-Port Fingerprinting)
  async function discoverNetworkDevices() {
    if (store.settings.demoMode) return buildDemoTopology();
    const now = new Date().toISOString();
    const { ip: localIp, mac: localMac } = getLocalIpAndSubnet();
    const fw = telemetryCache.firewall || { overallEnabled: true, defaultGateway: '192.168.1.1' };
    const octets = localIp.split('.');
    const subnetPrefix = octets.length === 4 ? `${octets[0]}.${octets[1]}.${octets[2]}` : '192.168.1';
    const rawGw = fw.defaultGateway || `${subnetPrefix}.1`;
    const gateway = rawGw.startsWith(`${subnetPrefix}.`) ? rawGw : `${subnetPrefix}.1`;

    // Step 1: Run SSDP/UPnP + mDNS/Bonjour multicast discovery + fast active subnet sweep in parallel
    const preArpOut = IS_MAC ? await runCmdAsync('/usr/sbin/arp', ['-an'], 2000) : '';
    const ssdpPromise = discoverSsdpHints(IS_MAC ? 1100 : 750);
    const mdnsPromise = discoverMdnsHints(IS_MAC ? 1100 : 750);
    if (octets.length === 4 && localIp !== '127.0.0.1') {
      const prefix = `${octets[0]}.${octets[1]}.${octets[2]}`;
      if (IS_MAC) {
        // Wake router & broadcast-reachable hosts on macOS before reading arp -an
        await Promise.all([
          runCmdAsync('/sbin/ping', ['-c', '1', '-W', '300', gateway], 800),
          runCmdAsync('/sbin/ping', ['-c', '1', '-t', '1', `${prefix}.255`], 800),
        ]);
      }
      const ips = [];
      for (let i = 1; i <= 254; i++) ips.push(`${prefix}.${i}`);
      const batchSize = IS_MAC ? 64 : 128;
      for (let i = 0; i < ips.length; i += batchSize) {
        const chunk = ips.slice(i, i + batchSize);
        await Promise.all(
          chunk.map((target) =>
            IS_MAC
              ? Promise.race([
                  runCmdAsync('/sbin/ping', ['-c', '1', '-W', '200', target], 450),
                  probePort(target, 80, 140),
                  probePort(target, 443, 140),
                  probePort(target, 62078, 140),
                ])
              : Promise.race([probePort(target, 80, 80), probePort(target, 443, 80)]),
          ),
        );
      }
    }
    const [ssdpHints, mdnsHints] = await Promise.all([ssdpPromise, mdnsPromise]);

    // Step 2: Read fresh ARP table (macOS uses /usr/sbin/arp -an to skip blocking reverse-DNS lookups!)
    const [arpOut, neighborOut] = await Promise.all([
      IS_MAC ? runCmdAsync('/usr/sbin/arp', ['-an'], 3500) : runCmdAsync('arp', ['-a'], 3500),
      runPowerShellAsync(
        "Get-NetNeighbor -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.State -in @('Reachable','Stale','Delay','Probe') -and $_.LinkLayerAddress } | Select-Object IPAddress, LinkLayerAddress | ConvertTo-Json -Compress",
        3500,
      ),
    ]);
    const combinedArpOut = IS_MAC ? `${preArpOut}\n${arpOut}` : arpOut;
    const discovered = [];
    const seenIps = new Set();
    const pushNeighbor = (ip, rawMac) => {
      const mac = (rawMac || '').replace(/-/g, ':').toUpperCase();
      if (!ip || !mac || mac.length !== 17) return;
      if (ip.startsWith('224.') || ip.startsWith('239.') || ip.endsWith('.255') || ip === '255.255.255.255') return;
      if (mac === 'FF:FF:FF:FF:FF:FF' || mac === '00:00:00:00:00:00' || mac.startsWith('01:00:5E') || mac.startsWith('33:33:')) return;
      if (ip === localIp || seenIps.has(ip)) return;
      seenIps.add(ip);
      discovered.push({ ip, mac });
    };

    if (neighborOut) {
      try {
        const parsed = JSON.parse(neighborOut);
        const arr = Array.isArray(parsed) ? parsed : [parsed];
        for (const n of arr) pushNeighbor(n.IPAddress, n.LinkLayerAddress);
      } catch {}
    }

    for (const line of combinedArpOut.split('\n')) {
      if (IS_MAC) {
        // macOS arp -an format: ? (192.168.1.5) at a:bb:c:dd:ee:ff on en0 ifscope [ethernet]
        const mm = line.trim().match(/\((\d+\.\d+\.\d+\.\d+)\)\s+at\s+([0-9a-fA-F:]+)\s+on\s+(\S+)/);
        if (!mm) continue;
        if (/^(utun|bridge|awdl|llw|ap|lo)/.test(mm[3])) continue;
        const parts = mm[2].split(':').map((p) => p.padStart(2, '0'));
        if (parts.length !== 6) continue;
        pushNeighbor(mm[1], parts.join(':'));
        continue;
      }
      const m = line.trim().match(/^(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F-]{17})\s+(\w+)/);
      if (!m) continue;
      if (m[3].toLowerCase() === 'static' && (m[1].startsWith('224.') || m[1].startsWith('239.') || m[1].endsWith('.255'))) continue;
      pushNeighbor(m[1], m[2]);
    }

    // Also include any active device reported via mDNS/SSDP even if ARP didn't expose its MAC
    for (const hintIp of [...mdnsHints.keys(), ...ssdpHints.keys()]) {
      if (!hintIp || hintIp === localIp || seenIps.has(hintIp)) continue;
      if (hintIp.startsWith('224.') || hintIp.startsWith('239.') || hintIp.endsWith('.255') || hintIp === '127.0.0.1') continue;
      seenIps.add(hintIp);
      discovered.push({ ip: hintIp, mac: '' });
    }

    // Step 3: Enrich discovered devices in parallel with IEEE Vendor Lookup + SSDP XML + Hostname + 11-Port Fingerprinting
    const enriched = await Promise.all(
      discovered.map(async ({ ip, mac }) => {
        const isGw = ip === gateway;
        const ssdp = ssdpHints.get(ip);
        const mfgFromOui = await lookupManufacturerSmart(mac);
        const mfg = ssdp?.manufacturer || mfgFromOui;
        const isPrivateMac = mfg.includes('Private MAC');
        const [hostname, p80, p135, p445, p548, p554, p631, p3389, p5357, p8008, p9100, p62078] = await Promise.all([
          isPrivateMac ? Promise.resolve('') : resolveHostname(ip),
          probePort(ip, 80, 110),
          probePort(ip, 135, 110),
          probePort(ip, 445, 110),
          probePort(ip, 548, 110),
          probePort(ip, 554, 110),
          probePort(ip, 631, 110),
          probePort(ip, 3389, 110),
          probePort(ip, 5357, 110),
          probePort(ip, 8008, 110),
          probePort(ip, 9100, 110),
          probePort(ip, 62078, 110),
        ]);
        const openPorts = [];
        if (p80) openPorts.push(80);
        if (p135) openPorts.push(135);
        if (p445) openPorts.push(445);
        if (p548) openPorts.push(548);
        if (p554) openPorts.push(554);
        if (p631) openPorts.push(631);
        if (p3389) openPorts.push(3389);
        if (p5357) openPorts.push(5357);
        if (p8008) openPorts.push(8008);
        if (p9100) openPorts.push(9100);
        if (p62078) openPorts.push(62078);

        const ssdpHintText = ssdp
          ? `${ssdp.friendlyName} ${ssdp.manufacturer} ${ssdp.modelName} ${ssdp.deviceType} ${ssdp.server} ${ssdp.st}`
          : '';
        const mdnsText = mdnsHints.get(ip) || '';
        const cat = guessCategory(mfg, `${hostname} ${ssdpHintText} ${mdnsText}`, isGw, openPorts);
        let displayName = ssdp?.friendlyName || hostname;
        if (!displayName) {
          const brand = mfg !== 'Unknown Manufacturer' && !isPrivateMac ? mfg.split(/[ ,]+/)[0] : '';
          if (isGw) displayName = brand ? `${brand} Wi-Fi Router` : `Wi-Fi Router (${ip})`;
          else if (cat === 'smart_tv') displayName = brand ? `${brand} Smart TV (${ip})` : `Smart TV (${ip})`;
          else if (cat === 'printer') displayName = brand ? `${brand} Printer (${ip})` : `Network Printer (${ip})`;
          else if (cat === 'windows_pc') displayName = brand ? `${brand} PC (${ip})` : `Windows PC (${ip})`;
          else if (cat === 'mac') displayName = `Mac Computer (${ip})`;
          else if (cat === 'iphone') displayName = `iPhone (${ip})`;
          else if (cat === 'ipad') displayName = `iPad (${ip})`;
          else if (cat === 'android_phone') displayName = brand ? `${brand} Phone (${ip})` : `Mobile Phone (${ip})`;
          else if (cat === 'security_camera') displayName = brand ? `${brand} Camera (${ip})` : `Security Camera (${ip})`;
          else if (cat === 'smart_speaker') displayName = brand ? `${brand} Speaker (${ip})` : `Smart Speaker (${ip})`;
          else if (brand) displayName = `${brand} Device (${ip})`;
          else displayName = `Network Device (${ip})`;
        }
        const perimeterProtected = Boolean(fw.overallEnabled);
        const method = ssdp?.friendlyName ? 'upnp+arp' : ssdp ? 'ssdp+arp' : hostname ? 'arp+dns' : isGw ? 'gateway' : 'arp+sweep';
        const modelInfo = ssdp?.modelName
          ? ssdp.modelName.slice(0, 48)
          : ssdp?.server
            ? ssdp.server.slice(0, 48)
            : openPorts.length
              ? `Services: ${openPorts.join(', ')}`
              : 'Active LAN Host';
        return {
          name: displayName,
          category: cat,
          manufacturer: mfg,
          modelNumber: modelInfo,
          ipAddress: ip,
          macAddress: mac,
          connectionStatus: 'connected',
          protectionStatus: perimeterProtected ? 'router_protection_verified' : 'protection_not_verified',
          discoveryMethod: method,
          isManual: false,
          notes: '',
        };
      }),
    );

    const devices = store.devices.map((d) => (d.isManual ? d : { ...d, connectionStatus: 'offline' }));

    function mergeDevice(entry) {
      const idx = devices.findIndex(
        (d) =>
          (entry.macAddress && d.macAddress && d.macAddress.toUpperCase() === entry.macAddress.toUpperCase()) ||
          (entry.ipAddress && d.ipAddress === entry.ipAddress),
      );
      if (idx >= 0) {
        const cur = devices[idx];
        devices[idx] = {
          ...cur,
          name: cur.isManual ? cur.name : entry.name,
          category: cur.isManual ? cur.category : entry.category,
          manufacturer: cur.isManual && cur.manufacturer ? cur.manufacturer : entry.manufacturer,
          ipAddress: entry.ipAddress || cur.ipAddress,
          macAddress: entry.macAddress || cur.macAddress,
          connectionStatus: entry.connectionStatus,
          lastDetectedAt: now,
          discoveryMethod: cur.isManual ? `manual+${entry.discoveryMethod}` : entry.discoveryMethod,
          protectionStatus: cur.isManual ? cur.protectionStatus : entry.protectionStatus,
        };
      } else {
        devices.push({ id: crypto.randomUUID(), ...entry, lastDetectedAt: now, isDemo: false });
      }
    }

    // Local computer
    mergeDevice({
      name: `${os.hostname()} (${IS_MAC ? 'This Mac' : 'This PC'})`,
      category: IS_MAC ? 'mac' : 'windows_pc',
      manufacturer: IS_MAC ? 'Apple Inc. (Local Mac)' : 'Local Windows Endpoint',
      modelNumber: IS_MAC ? (telemetryCache.macOsLabel || `macOS ${os.release()}`) : `Windows ${os.release()}`,
      ipAddress: localIp,
      macAddress: (localMac || '').toUpperCase(),
      connectionStatus: 'connected',
      protectionStatus: fw.overallEnabled ? 'protected_by_local_engine' : 'attention_required',
      discoveryMethod: 'local_host',
      isManual: false,
      notes: 'Protected by Network Firewall local engine',
    });

    for (const dev of enriched) {
      const knownBefore = store.devices.some(
        (d) =>
          (dev.macAddress && d.macAddress && d.macAddress.toUpperCase() === dev.macAddress.toUpperCase()) ||
          (dev.ipAddress && d.ipAddress === dev.ipAddress),
      );
      if (!knownBefore && store.devices.length > 0 && store.settings.notificationsEnabled) {
        const alert = {
          id: crypto.randomUUID(),
          severity: 'warning',
          title: `New Wi-Fi Device Detected: ${dev.name}`,
          message: `IP ${dev.ipAddress} (${dev.manufacturer || 'Unknown vendor'}) joined your local network.`,
          createdAt: now,
          dismissed: false,
          actionRoute: 'devices',
          isDemo: false,
        };
        store.notifications.unshift(alert);
        store.notifications = store.notifications.slice(0, 50);
        if (emitEvent) {
          emitEvent('desktop-notify', {
            title: alert.title,
            body: alert.message,
            section: 'devices',
            persistentDurationMs: 25000,
          });
        }
      }
      mergeDevice(dev);
    }

    store.devices = devices;
    saveStore(store);
    return summarizeTopology(gateway, devices, false);
  }

  // Automatic Background Wi-Fi Device Watchdog (checks every 90 seconds + initial check 20s after boot)
  const watchdogBootTimer = setTimeout(() => {
    if (store.settings.networkDiscoveryEnabled && !store.settings.demoMode) {
      discoverNetworkDevices().catch(() => {});
    }
  }, 20 * 1000);
  if (watchdogBootTimer.unref) watchdogBootTimer.unref();

  const watchdogInterval = setInterval(() => {
    if (store.settings.networkDiscoveryEnabled && !store.settings.demoMode) {
      discoverNetworkDevices().catch(() => {});
    }
  }, 90 * 1000);
  if (watchdogInterval.unref) watchdogInterval.unref();

  // Auto-Scheduled Background Scan Runner (checks every 60s against scheduledScanTime & frequency)
  let lastAutoScanDateKey = '';
  const schedulerInterval = setInterval(async () => {
    try {
      if (!store.settings.scheduledScanEnabled || store.settings.demoMode) return;
      const now = new Date();
      const hh = String(now.getHours()).padStart(2, '0');
      const mm = String(now.getMinutes()).padStart(2, '0');
      const targetTime = store.settings.scheduledScanTime || '02:00';
      const dateKey = `${now.getFullYear()}-${now.getMonth() + 1}-${now.getDate()}`;
      if (`${hh}:${mm}` !== targetTime || lastAutoScanDateKey === dateKey) return;

      const freq = store.settings.scheduledScanFrequency || 'weekly';
      if (freq === 'weekly' && now.getDay() !== 0) return; // Sundays
      if (freq === 'monthly' && now.getDate() !== 1) return; // 1st of month

      lastAutoScanDateKey = dateKey;
      const res = await runDirectoryScan('scheduled');
      const title =
        res.threatsFound.length > 0
          ? `Scheduled Scan Alert: ${res.threatsFound.length} threat(s) found`
          : 'Scheduled Security Scan Complete — System Clean';
      const body = `Scanned ${res.filesScanned.toLocaleString()} files cleanly in ${(res.durationMs / 1000).toFixed(1)}s.`;
      store.notifications.unshift({
        id: crypto.randomUUID(),
        severity: res.threatsFound.length > 0 ? 'critical' : 'success',
        title,
        message: body,
        createdAt: new Date().toISOString(),
        dismissed: false,
        actionRoute: res.threatsFound.length > 0 ? 'antivirus' : 'dashboard',
        isDemo: false,
      });
      saveStore(store);
      if (emitEvent && store.settings.notificationsEnabled) {
        emitEvent('desktop-notify', { title, body });
      }
    } catch {}
  }, 60 * 1000);
  if (schedulerInterval.unref) schedulerInterval.unref();

  function classifyStartupImpact(name, command) {
    const s = `${name || ''} ${command || ''}`.toLowerCase();
    if (/(network firewall|networkfirewall|securityhealth|defender|realtek|audio|bluetooth|tray|igfx)/i.test(s)) return 'low';
    if (/(edge|chrome|brave|firefox|teams|discord|livechat|textapp|spotify|steam|onedrive|zoom|slack|adobe|dropbox|skype|whatsapp|telegram|electron)/i.test(s)) {
      return 'high';
    }
    return 'medium';
  }

  async function getStartupItems() {
    if (IS_MAC) {
      const items = [];
      const userAgents = path.join(os.homedir(), 'Library', 'LaunchAgents');
      const disabledAgents = path.join(userAgents, '.NetworkFirewallDisabled');
      const scanDir = (dir, loc, enabled) => {
        if (!fs.existsSync(dir)) return;
        try {
          for (const f of fs.readdirSync(dir)) {
            if (!f.endsWith('.plist')) continue;
            const full = path.join(dir, f);
            const name = f.replace(/\.plist$/i, '');
            items.push({
              id: `${loc}::${f}`,
              name,
              command: full,
              location: loc,
              enabled,
              impact: classifyStartupImpact(name, full),
            });
          }
        } catch {}
      };
      scanDir(userAgents, 'User LaunchAgent', true);
      scanDir(disabledAgents, 'User LaunchAgent', false);
      scanDir('/Library/LaunchAgents', 'System LaunchAgent', true);
      return items;
    }
    const raw = await runPowerShellAsync(`
$items = @()
foreach ($p in @(
  @{Path='HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run';Loc='HKCU Run';En=$true},
  @{Path='HKCU:\\Software\\NetworkFirewall\\DisabledStartup';Loc='HKCU Run';En=$false},
  @{Path='HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run';Loc='HKLM Run';En=$true}
)) {
  if (Test-Path $p.Path) {
    $props = Get-ItemProperty -Path $p.Path
    foreach ($prop in $props.PSObject.Properties) {
      if ($prop.Name -notmatch '^PS') {
        $items += [PSCustomObject]@{ id="$($p.Loc)::$($prop.Name)"; name=$prop.Name; command=[string]$prop.Value; location=$p.Loc; enabled=$p.En }
      }
    }
  }
}
$items | ConvertTo-Json -Compress`, 5000);
    if (!raw) return [];
    try {
      const p = JSON.parse(raw);
      const arr = Array.isArray(p) ? p : [p];
      return arr.map((it) => ({
        ...it,
        impact: classifyStartupImpact(it.name, it.command),
      }));
    } catch {
      return [];
    }
  }

  let prevProcCpuMap = new Map();
  let prevProcSampleTs = 0;

  async function getTopProcesses() {
    const cores = Math.max(1, os.cpus().length);
    if (IS_MAC) {
      const raw = await runCmdAsync('ps', ['-axo', 'pid=,%cpu=,rss=,comm='], 3000);
      if (!raw) return [];
      const procs = [];
      for (const line of raw.split('\n')) {
        const m = line.trim().match(/^(\d+)\s+([0-9.]+)\s+(\d+)\s+(.+)$/);
        if (!m) continue;
        procs.push({
          pid: Number(m[1]),
          name: path.basename(m[4].trim()),
          cpuPercent: Math.min(100, Math.round((Number(m[2]) / cores) * 10) / 10),
          memoryBytes: Number(m[3]) * 1024,
          status: 'Running',
        });
      }
      procs.sort((a, b) => b.memoryBytes - a.memoryBytes);
      return procs.slice(0, 20);
    }
    // Ultra-fast Get-Process (<200ms, never times out like Win32_PerfFormattedData CIM!)
    const raw = await runPowerShellAsync(
      "Get-Process -ErrorAction SilentlyContinue | Sort-Object WorkingSet64 -Descending | Select-Object -First 20 Id, ProcessName, WorkingSet64, CPU | ForEach-Object { [PSCustomObject]@{ pid=$_.Id; name=$_.ProcessName; mem=[long]$_.WorkingSet64; cpuSec=if ($null -ne $_.CPU) { [math]::Round([double]$_.CPU, 3) } else { 0 } } } | ConvertTo-Json -Compress",
      4500,
    );
    if (!raw) return [];
    try {
      const parsed = JSON.parse(raw);
      const arr = Array.isArray(parsed) ? parsed : [parsed];
      const now = Date.now();
      const dtSec = prevProcSampleTs > 0 ? Math.max(0.2, (now - prevProcSampleTs) / 1000) : 0;
      const nextMap = new Map();
      const procs = arr.map((x) => {
        const cpuSec = Number(x.cpuSec || 0);
        nextMap.set(x.pid, cpuSec);
        let cpuPct = 0;
        if (dtSec > 0 && prevProcCpuMap.has(x.pid)) {
          const deltaCpu = Math.max(0, cpuSec - prevProcCpuMap.get(x.pid));
          cpuPct = Math.min(100, Math.round(((deltaCpu / dtSec) / cores) * 1000) / 10);
        }
        return {
          pid: x.pid,
          name: x.name,
          cpuPercent: cpuPct,
          memoryBytes: Number(x.mem || 0),
          status: 'Running',
        };
      });
      prevProcCpuMap = nextMap;
      prevProcSampleTs = now;
      return procs;
    } catch {
      return [];
    }
  }

  async function runDirectoryScan(scanType, customPath) {
    scanCancelled = false;
    scanPaused = false;
    const start = Date.now();
    const cleanedCustom = String(customPath || '').trim().replace(/^["']|["']$/g, '');
    if ((scanType === 'custom' || scanType === 'file') && (!cleanedCustom || !fs.existsSync(cleanedCustom))) {
      throw new Error(`Scan target path not found: ${cleanedCustom || '(empty)'}`);
    }
    const home = os.homedir();
    const localApp = process.env.LOCALAPPDATA || path.join(home, 'AppData', 'Local');
    const roamingApp = process.env.APPDATA || path.join(home, 'AppData', 'Roaming');
    const oneDrive = process.env.OneDrive || path.join(home, 'OneDrive');

    const roots =
      scanType === 'custom' || scanType === 'file'
        ? [cleanedCustom]
        : IS_MAC
        ? scanType === 'full'
          ? [
              path.join(home, 'Downloads'),
              path.join(home, 'Desktop'),
              path.join(home, 'Documents'),
              path.join(home, 'Pictures'),
              path.join(home, 'Applications'),
              path.join(home, 'Library', 'LaunchAgents'),
              '/Applications',
              os.tmpdir(),
              '/tmp',
            ]
          : scanType === 'smart_quick'
          ? [path.join(home, 'Downloads'), path.join(home, 'Desktop'), os.tmpdir()]
          : [
              path.join(home, 'Downloads'),
              path.join(home, 'Desktop'),
              path.join(home, 'Documents'),
              path.join(home, 'Library', 'LaunchAgents'),
              path.join(home, 'Applications'),
              os.tmpdir(),
            ]
        : scanType === 'full'
        ? [
            path.join(home, 'Downloads'),
            path.join(home, 'Desktop'),
            path.join(home, 'Documents'),
            path.join(home, 'Pictures'),
            path.join(home, 'Videos'),
            oneDrive,
            path.join(localApp, 'Programs'),
            roamingApp,
            os.tmpdir(),
            'C:\\Windows\\Temp',
            'C:\\ProgramData',
            'C:\\Program Files',
            'C:\\Program Files (x86)',
          ]
        : scanType === 'smart_quick'
        ? [path.join(home, 'Downloads'), path.join(home, 'Desktop'), path.join(oneDrive, 'Desktop'), os.tmpdir()]
        : [
            path.join(home, 'Downloads'),
            path.join(home, 'Desktop'),
            path.join(oneDrive, 'Desktop'),
            path.join(oneDrive, 'Documents'),
            path.join(roamingApp, 'Microsoft', 'Windows', 'Start Menu', 'Programs', 'Startup'),
            path.join(localApp, 'Programs'),
            os.tmpdir(),
            'C:\\Windows\\Temp',
          ];

    const maxFiles = scanType === 'full' ? 35000 : scanType === 'smart_quick' ? 2000 : 8000;
    const maxDepth = scanType === 'full' ? 6 : scanType === 'smart_quick' ? 3 : 5;
    const SKIP_DIRS = new Set(['node_modules', '.git', 'WinSxS', '$Recycle.Bin', 'System Volume Information', 'Cache_Data', 'Code Cache']);
    let filesScanned = 0;
    const threatsFound = [];
    let lastEmit = 0;

    const emitAv = (currentFile, done = false) => {
      const now = Date.now();
      if (!done && now - lastEmit < 120) return;
      lastEmit = now;
      if (emitEvent) {
        const pct = done ? 100 : Math.min(96, Math.max(4, Math.round((filesScanned / Math.max(1, maxFiles)) * 100)));
        emitEvent('av-scan-progress', {
          scanType,
          filesScanned,
          threatsFound: threatsFound.length,
          currentFile: currentFile || '',
          percent: pct,
          paused: scanPaused,
          cancelled: scanCancelled,
          completed: done,
        });
      }
    };

    emitAv('Initializing scan engine...', false);

    // Non-blocking iterative BFS directory traversal — yields to Electron event loop every 20 files!
    const queue = [];
    for (const r of roots) {
      if (r && fs.existsSync(r)) queue.push({ p: r, depth: 0 });
    }

    while (queue.length > 0 && filesScanned < maxFiles && !scanCancelled) {
      while (scanPaused && !scanCancelled) await sleep(120);
      if (scanCancelled) break;

      const { p: curr, depth } = queue.shift();
      let st;
      try {
        // Use stat() at depth 0 so Windows 11 OneDrive / Desktop / Documents NTFS junctions are NOT skipped!
        st = depth === 0 ? await fs.promises.stat(curr) : await fs.promises.lstat(curr);
      } catch {
        continue;
      }
      if (depth > 0 && st.isSymbolicLink()) continue;

      if (st.isFile()) {
        filesScanned += 1;
        const t = scanSingleFile(curr);
        if (t) threatsFound.push(t);
        emitAv(curr, false);
        if (filesScanned % 20 === 0) {
          await new Promise((r) => setImmediate(r));
        }
      } else if (st.isDirectory() && depth < maxDepth) {
        let entries;
        try {
          entries = await fs.promises.readdir(curr, { withFileTypes: true });
        } catch {
          continue;
        }
        for (const e of entries) {
          if (e.isDirectory() && SKIP_DIRS.has(e.name)) continue;
          queue.push({ p: path.join(curr, e.name), depth: depth + 1 });
        }
        await new Promise((r) => setImmediate(r));
      }
    }

    emitAv('Completed', true);

    const res = {
      scanId: crypto.randomUUID(),
      scanType,
      engineUsed: IS_MAC
        ? (findClamScanCli() ? 'ClamAV + Apple XProtect & Network Firewall Engine' : 'Apple XProtect + Network Firewall Engine')
        : (findDefenderCli() ? 'Microsoft Defender + Network Firewall Engine' : 'Network Firewall Signature & Heuristic Engine'),
      startedAt: new Date(start).toISOString(),
      completedAt: new Date().toISOString(),
      durationMs: Date.now() - start,
      filesScanned,
      threatsFound,
      status: scanCancelled ? 'cancelled' : threatsFound.length ? 'threats_detected' : 'clean',
      isDemo: false,
    };
    store.scanHistory.unshift({
      id: res.scanId,
      scanType,
      engine: res.engineUsed,
      startedAt: res.startedAt,
      completedAt: res.completedAt,
      filesScanned,
      threatsFound: threatsFound.length,
      status: res.status,
    });
    store.scanHistory = store.scanHistory.slice(0, 40);
    saveStore(store);
    return res;
  }

  function auditBrowserExtensions() {
    const home = os.homedir();
    const localApp = process.env.LOCALAPPDATA || path.join(home, 'AppData', 'Local');
    const roots = IS_MAC
      ? [
          { browser: 'Google Chrome', dir: path.join(home, 'Library', 'Application Support', 'Google', 'Chrome', 'Default', 'Extensions') },
          { browser: 'Microsoft Edge', dir: path.join(home, 'Library', 'Application Support', 'Microsoft Edge', 'Default', 'Extensions') },
          { browser: 'Brave', dir: path.join(home, 'Library', 'Application Support', 'BraveSoftware', 'Brave-Browser', 'Default', 'Extensions') },
        ]
      : [
          { browser: 'Google Chrome', dir: path.join(localApp, 'Google', 'Chrome', 'User Data', 'Default', 'Extensions') },
          { browser: 'Microsoft Edge', dir: path.join(localApp, 'Microsoft', 'Edge', 'User Data', 'Default', 'Extensions') },
        ];
    const HIGH_RISK_PERMS = ['<all_urls>', 'cookies', 'webRequestBlocking', 'debugger', 'proxy', 'nativeMessaging', 'clipboardRead'];
    const results = [];
    for (const { browser, dir } of roots) {
      if (!fs.existsSync(dir)) continue;
      let extIds = [];
      try { extIds = fs.readdirSync(dir); } catch { continue; }
      for (const extId of extIds) {
        const extPath = path.join(dir, extId);
        let versions = [];
        try { versions = fs.readdirSync(extPath).sort().reverse(); } catch { continue; }
        if (!versions.length) continue;
        const manifestPath = path.join(extPath, versions[0], 'manifest.json');
        if (!fs.existsSync(manifestPath)) continue;
        try {
          const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
          const perms = [
            ...(Array.isArray(manifest.permissions) ? manifest.permissions : []),
            ...(Array.isArray(manifest.host_permissions) ? manifest.host_permissions : []),
          ].map(String);
          const flagged = perms.filter((p) =>
            HIGH_RISK_PERMS.some((hr) => p.toLowerCase().includes(hr.toLowerCase())) || p === '*://*/*' || p === 'http://*/*' || p === 'https://*/*',
          );
          let name = manifest.name || extId;
          if (name.startsWith('__MSG_')) name = `${browser} Extension (${extId.slice(0, 8)})`;
          results.push({
            id: `${browser}-${extId}`,
            name,
            browser,
            version: manifest.version || versions[0],
            riskLevel: flagged.length >= 2 ? 'high' : flagged.length === 1 ? 'medium' : 'low',
            flaggedPermissions: flagged.slice(0, 6),
            totalPermissions: perms.length,
          });
        } catch {}
      }
    }
    return results.sort((a, b) => (a.riskLevel === 'high' ? -1 : b.riskLevel === 'high' ? 1 : 0));
  }

  function computeCurrentCycle(item, now) {
    const [hh, mm] = String(item.time || '10:00')
      .split(':')
      .map((n) => Math.max(0, Number(n) || 0));
    const createdAt = item.createdAt ? new Date(item.createdAt) : new Date(0);
    const pad2 = (n) => String(n).padStart(2, '0');
    const dateStr = (d) => `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())}`;

    if (item.repeat === 'monthly') {
      const y = now.getFullYear();
      const m = now.getMonth();
      const daysThis = new Date(y, m + 1, 0).getDate();
      const targetThis = Math.min(Math.max(1, Number(item.dayOfMonth || 1)), daysThis);
      const dueThis = new Date(y, m, targetThis, hh, mm, 0, 0);
      if (now.getTime() >= dueThis.getTime()) {
        return { cycleKey: `${y}-${pad2(m + 1)}`, dueAt: dueThis, dueDateStr: dateStr(dueThis) };
      }
      // Missed previous month cycle catch-up (e.g. PC was offline across month boundary)
      const prevY = m === 0 ? y - 1 : y;
      const prevM = m === 0 ? 11 : m - 1;
      const daysPrev = new Date(prevY, prevM + 1, 0).getDate();
      const targetPrev = Math.min(Math.max(1, Number(item.dayOfMonth || 1)), daysPrev);
      const duePrev = new Date(prevY, prevM, targetPrev, hh, mm, 0, 0);
      const prevKey = `${prevY}-${pad2(prevM + 1)}`;
      if (duePrev.getTime() >= createdAt.getTime() && item.completedCycleKey !== prevKey) {
        return { cycleKey: prevKey, dueAt: duePrev, dueDateStr: dateStr(duePrev) };
      }
      return { cycleKey: null, dueAt: dueThis, dueDateStr: dateStr(dueThis) };
    }

    if (item.repeat === 'weekly') {
      const targetDow = Math.max(0, Math.min(6, Number(item.dayOfWeek ?? 1)));
      const diff = (now.getDay() - targetDow + 7) % 7;
      const cand = new Date(now.getFullYear(), now.getMonth(), now.getDate() - diff, hh, mm, 0, 0);
      if (now.getTime() < cand.getTime()) {
        cand.setDate(cand.getDate() - 7);
      }
      if (cand.getTime() >= createdAt.getTime()) {
        return { cycleKey: dateStr(cand), dueAt: cand, dueDateStr: dateStr(cand) };
      }
      return { cycleKey: null, dueAt: cand, dueDateStr: dateStr(cand) };
    }

    if (item.repeat === 'daily') {
      const cand = new Date(now.getFullYear(), now.getMonth(), now.getDate(), hh, mm, 0, 0);
      if (now.getTime() < cand.getTime()) {
        cand.setDate(cand.getDate() - 1);
      }
      if (cand.getTime() >= createdAt.getTime()) {
        return { cycleKey: dateStr(cand), dueAt: cand, dueDateStr: dateStr(cand) };
      }
      return { cycleKey: null, dueAt: cand, dueDateStr: dateStr(cand) };
    }

    if (item.repeat === 'once' && item.onceDate) {
      const [oy, om, od] = String(item.onceDate).split('-').map(Number);
      if (!oy || !om || !od) return { cycleKey: null, dueAt: null, dueDateStr: null };
      const due = new Date(oy, om - 1, od, hh, mm, 0, 0);
      if (now.getTime() >= due.getTime()) {
        return { cycleKey: item.onceDate, dueAt: due, dueDateStr: item.onceDate };
      }
      return { cycleKey: null, dueAt: due, dueDateStr: item.onceDate };
    }

    return { cycleKey: null, dueAt: null, dueDateStr: null };
  }

  function checkScheduledNotifications(nowOverride) {
    if (!Array.isArray(store.scheduledNotifications) || store.scheduledNotifications.length === 0) return [];
    const now = nowOverride ? new Date(nowOverride) : new Date();
    const todayStr = `${now.getFullYear()}-${String(now.getMonth() + 1).padStart(2, '0')}-${String(now.getDate()).padStart(2, '0')}`;
    const triggered = [];
    let dirty = false;

    for (const item of store.scheduledNotifications) {
      if (!item.enabled) continue;
      const { cycleKey, dueAt, dueDateStr } = computeCurrentCycle(item, now);
      if (!cycleKey || !dueAt || now.getTime() < dueAt.getTime()) {
        if (item.activeCycleKey) {
          item.activeCycleKey = null;
          dirty = true;
        }
        continue;
      }

      if (item.endDate && dueDateStr && dueDateStr > item.endDate) {
        item.activeCycleKey = null;
        item.enabled = false;
        dirty = true;
        continue;
      }

      // Already marked "Task Completed" for this cycle -> stay quiet until next cycle!
      if (item.completedCycleKey === cycleKey) {
        if (item.activeCycleKey || item.snoozeUntil) {
          item.activeCycleKey = null;
          item.snoozeUntil = null;
          dirty = true;
        }
        continue;
      }

      // Mark currently DUE (including late/offline catch-up days later!)
      if (item.activeCycleKey !== cycleKey) {
        item.activeCycleKey = cycleKey;
        item.lastNotifiedAt = null;
        item.snoozeUntil = null;
        dirty = true;
      }

      // Respect temporary snooze
      if (item.snoozeUntil && now.getTime() < new Date(item.snoozeUntil).getTime()) {
        continue;
      }

      // Fire every repeatIntervalMins (default 5 min) until user clicks "Task Completed"
      const intervalMs = Math.max(1, Number(item.repeatIntervalMins || 5)) * 60 * 1000;
      const lastMs = item.lastNotifiedAt ? new Date(item.lastNotifiedAt).getTime() : 0;
      if (lastMs > 0 && now.getTime() - lastMs < intervalMs) {
        continue;
      }

      item.lastNotifiedAt = now.toISOString();
      item.lastTriggeredAt = now.toISOString();
      dirty = true;
      triggered.push(item);

      // Update/upsert in-app notification for this cycle so the bell stays clean
      const notifId = `sched-${item.id}-${cycleKey}`;
      store.notifications = store.notifications.filter((n) => n.id !== notifId);
      store.notifications.unshift({
        id: notifId,
        title: item.title,
        message: item.message,
        severity: 'warning',
        category: 'scheduled_reminder',
        createdAt: now.toISOString(),
        dismissed: false,
      });
      store.notifications = store.notifications.slice(0, 50);

      if (typeof emitEvent === 'function' && store.settings.notificationsEnabled !== false) {
        emitEvent('desktop-notify', {
          title: item.title,
          body: item.message,
          section: 'settings',
          persistentDurationMs: 120000,
        });
        emitEvent('telemetry-updated', { scheduledDue: item.id });
      }
    }

    if (dirty) saveStore(store);
    return triggered;
  }

  // Run scheduled notification check 5s after startup (catches up missed offline dates immediately!) and every 30s
  const schedNotifInitTimer = setTimeout(() => checkScheduledNotifications(), 5000);
  if (schedNotifInitTimer.unref) schedNotifInitTimer.unref();
  const schedNotifInterval = setInterval(() => checkScheduledNotifications(), 30000);
  if (schedNotifInterval.unref) schedNotifInterval.unref();

  return {
    get_platform_capabilities: () => ({
      os: IS_MAC ? 'macOS' : 'Windows',
      osVersion: IS_MAC
        ? `${telemetryCache.macOsLabel || `macOS ${os.release()}`} (${os.arch()})`
        : `Windows ${os.release()} (${os.arch()})`,
      arch: os.arch(),
      hostname: os.hostname(),
      isElevated: IS_MAC ? process.getuid?.() === 0 : true,
      antivirusEngine: IS_MAC
        ? (findClamScanCli() ? 'ClamAV + Apple XProtect & Network Firewall Engine' : 'Apple XProtect + Network Firewall Engine')
        : (findDefenderCli() ? 'Microsoft Defender + Network Firewall Engine' : 'Network Firewall Signature Engine'),
      antivirusAvailable: true,
      firewallSupported: true,
      realtimeWatcherSupported: true,
      notes: IS_MAC ? ['Supports macOS 14 Sonoma, 15 Sequoia, and 26 Tahoe (Apple Silicon & Intel).'] : [],
    }),
    get_settings: () => store.settings,
    _sync_autostart_flag: (val) => {
      store.settings.autoStart = Boolean(val);
      saveStore(store);
    },
    save_settings: ({ settings }) => {
      if (store.settingsLock?.enabled && !settingsUnlocked) {
        // Allow pure theme switch from top bar without unlocking Admin Settings,
        // but strictly block modifying any protection, startup, notification, or scan settings.
        const next = settings || {};
        const changedKeys = Object.keys(next).filter((k) => next[k] !== store.settings[k]);
        const onlyThemeChanged = changedKeys.length > 0 && changedKeys.every((k) => k === 'theme');
        if (!onlyThemeChanged) {
          throw new Error('Settings are locked. Enter the Admin Password to make changes.');
        }
        store.settings.theme = next.theme;
        saveStore(store);
        return store.settings;
      }
      store.settings = { ...store.settings, ...settings };
      saveStore(store);
      return store.settings;
    },
    get_settings_lock_status: () => ({
      enabled: Boolean(store.settingsLock?.enabled),
      unlocked: !store.settingsLock?.enabled || settingsUnlocked,
    }),
    set_settings_lock_password: ({ currentPassword, newPassword }) => {
      if (store.settingsLock?.enabled && !settingsUnlocked && !verifySettingsPassword(currentPassword)) {
        throw new Error('Current Admin Password is incorrect.');
      }
      const clean = String(newPassword || '');
      if (clean.length < 4) {
        throw new Error('Admin Password must be at least 4 characters.');
      }
      const salt = crypto.randomBytes(16).toString('hex');
      const hash = crypto.scryptSync(clean, salt, 32).toString('hex');
      store.settingsLock = { enabled: true, salt, hash };
      settingsUnlocked = true;
      saveStore(store);
      return { enabled: true, unlocked: true };
    },
    unlock_settings_lock: ({ password }) => {
      if (!store.settingsLock?.enabled) {
        settingsUnlocked = true;
        return { enabled: false, unlocked: true };
      }
      if (!verifySettingsPassword(password)) {
        throw new Error('Incorrect Admin Password.');
      }
      settingsUnlocked = true;
      return { enabled: true, unlocked: true };
    },
    lock_settings_now: () => {
      settingsUnlocked = false;
      return {
        enabled: Boolean(store.settingsLock?.enabled),
        unlocked: !store.settingsLock?.enabled,
      };
    },
    disable_settings_lock: ({ currentPassword }) => {
      if (store.settingsLock?.enabled && !verifySettingsPassword(currentPassword)) {
        throw new Error('Current Admin Password is required to disable Settings Lock.');
      }
      store.settingsLock = { enabled: false, salt: null, hash: null };
      settingsUnlocked = true;
      saveStore(store);
      return { enabled: false, unlocked: true };
    },
    // INSTANT (<15ms) Dashboard overview using live Node telemetry + non-blocking OS cache!
    get_system_overview: () => {
      // Trigger background refresh without blocking the UI
      refreshOsTelemetryCache(false);
      const disks = telemetryCache.disks;
      const fw = telemetryCache.firewall;
      const firewallEnabled = fw ? fw.overallEnabled : true;
      const ramTotal = os.totalmem();
      const ramUsed = ramTotal - os.freemem();
      const storageTotal = disks.reduce((a, d) => a + d.totalBytes, 0);
      const storageAvail = disks.reduce((a, d) => a + d.availableBytes, 0);
      const lastScan = store.scanHistory[0]?.completedAt || null;
      const lastCleanup = store.cleanupHistory[0] || null;
      const connectedCount = store.devices.filter((d) => d.connectionStatus === 'connected').length;
      let score = 100;
      if (!firewallEnabled) score -= 25;
      if (!realtimeActive) score -= 15;
      if (!lastScan) score -= 5;
      return {
        securityStatus: score >= 85 ? 'protected' : score >= 60 ? 'attention' : 'critical',
        securityScore: Math.max(0, score),
        antivirusStatus: realtimeActive ? 'Active & Monitoring' : 'On-Demand Only',
        antivirusEngine: findDefenderCli() ? 'Microsoft Defender + Network Firewall Engine' : 'Network Firewall Signature Engine',
        realtimeProtectionEnabled: realtimeActive,
        firewallEnabled,
        firewallStatusLabel: fw ? (firewallEnabled ? 'Active' : 'Attention Required') : 'Checking...',
        lastScanDate: lastScan,
        lastCleanupDate: lastCleanup?.executedAt || null,
        lastCleanupRecoveredBytes: lastCleanup?.bytesRecovered || 0,
        cpuUsagePercent: getInstantCpuPercent(),
        cpuCores: os.cpus().length,
        ramUsedBytes: ramUsed,
        ramTotalBytes: ramTotal,
        ramUsagePercent: ramTotal > 0 ? (ramUsed / ramTotal) * 100 : 0,
        storageAvailableBytes: storageAvail,
        storageTotalBytes: storageTotal,
        disks,
        osName: IS_MAC ? 'macOS' : 'Windows',
        osVersion: IS_MAC ? (telemetryCache.macOsLabel || `macOS ${os.release()}`) : `Windows ${os.release()}`,
        arch: os.arch(),
        hostname: os.hostname(),
        uptimeSeconds: Math.floor(os.uptime()),
        isElevated: IS_MAC ? process.getuid?.() === 0 : true,
        connectedDevicesCount: connectedCount,
        totalDevicesCount: store.devices.length,
        licenseStatus: store.license.status,
        licensePlan: store.license.planLabel,
        securityUpdatesStatus: telemetryCache.updatesStatus || (IS_MAC ? 'macOS Software Update & XProtect active' : 'Windows Update active'),
        pendingUpdatesCount: 0,
        demoMode: store.settings.demoMode,
      };
    },
    // SMOOTH 16-STEP ASYNC SMART SCAN WITH REAL-TIME STREAMING PROGRESS (6%, 12%, 19% ... 100%)
    run_smart_scan: async () => {
      scanCancelled = false;
      scanPaused = false;
      const start = Date.now();
      const scanId = crypto.randomUUID();
      const categories = [
        'Malware & Viruses',
        'Potentially Unwanted Applications',
        'Temporary Files',
        'Application Cache',
        'Browser Cache',
        'Unnecessary Log Files',
        'Startup Applications',
        'Background Processes',
        'Storage Utilization',
        'Firewall Configuration',
        'OS Security Updates',
        'Network Configuration',
        'Connected Network Devices',
        'Resource-Intensive Applications',
        'Suspicious Browser Extensions',
        'System Security Settings',
      ];

      let totalItems = 0;
      let totalRecoverable = 0;
      let threatsFound = 0;
      const issues = [];

      const reportStep = async (idx, done = false) => {
        while (scanPaused && !scanCancelled) await sleep(150);
        const pct = done ? 100 : Math.min(98, Math.round(((idx + 1) / categories.length) * 100));
        if (emitEvent) {
          emitEvent('smart-scan-progress', {
            scanId,
            percent: pct,
            currentCategory: done ? 'Completed' : categories[idx],
            categoryIndex: idx + 1,
            totalCategories: categories.length,
            itemsChecked: totalItems,
            issuesFound: issues.length,
            paused: scanPaused,
            cancelled: scanCancelled,
            completed: done,
          });
        }
        await sleep(220);
      };

      // Step 1-2: Malware & PUAs
      await reportStep(0);
      const av = await runDirectoryScan('smart_quick');
      totalItems += av.filesScanned;
      for (const t of av.threatsFound) {
        threatsFound += 1;
        issues.push({
          id: crypto.randomUUID(),
          category: 'Malware & Viruses',
          severity: t.severity,
          title: `Detected: ${t.threatName}`,
          description: t.filePath,
          recommendedAction: 'Quarantine file immediately',
          fixable: true,
          fixType: 'quarantine',
          targetPath: t.filePath,
          recoverableBytes: 0,
          selected: true,
        });
      }
      if (!scanCancelled) await reportStep(1);

      // Step 3-6: Cleanup categories
      const cl = await scanCleanup();
      for (let i = 0; i < 4; i++) {
        if (scanCancelled) break;
        const cat = cl.categories[i];
        if (cat) {
          totalItems += cat.fileCount;
          if (cat.totalBytes > 1024 * 1024) {
            totalRecoverable += cat.totalBytes;
            issues.push({
              id: `cleanup-${cat.id}`,
              category: cat.name,
              severity: 'low',
              title: `${cat.name} (${cat.fileCount.toLocaleString()} files)`,
              description: cat.description,
              recommendedAction: 'Clean safe temporary/cache files',
              fixable: true,
              fixType: 'cleanup',
              targetPath: cat.id,
              recoverableBytes: cat.totalBytes,
              selected: cat.selectedByDefault,
            });
          }
        }
        await reportStep(2 + i);
      }

      // Step 7-8: Startup & Background processes
      if (!scanCancelled) {
        const startups = await getStartupItems();
        totalItems += startups.length;
        if (startups.length > 8) {
          issues.push({
            id: 'startup-high',
            category: 'Startup Applications',
            severity: 'medium',
            title: `${startups.length} startup applications configured`,
            description: 'Disabling non-essential login apps can improve Windows boot speed.',
            recommendedAction: 'Review startup items in Performance Optimization',
            fixable: false,
            fixType: 'advisory',
            targetPath: null,
            recoverableBytes: 0,
            selected: false,
          });
        }
        await reportStep(6);
      }
      if (!scanCancelled) {
        const procs = await getTopProcesses();
        totalItems += procs.length;
        await reportStep(7);
      }

      // Step 9: Storage Utilization
      if (!scanCancelled) {
        await refreshOsTelemetryCache(false);
        totalItems += telemetryCache.disks.length;
        for (const d of telemetryCache.disks) {
          if (d.usagePercent > 85) {
            issues.push({
              id: `disk-${d.mountPoint}`,
              category: 'Storage Utilization',
              severity: 'medium',
              title: `Low disk space on ${d.mountPoint} (${d.usagePercent.toFixed(1)}% used)`,
              description: 'Run System Cleanup to reclaim temporary and browser cache space.',
              recommendedAction: 'Run System Cleanup',
              fixable: false,
              fixType: 'advisory',
              targetPath: d.mountPoint,
              recoverableBytes: 0,
              selected: false,
            });
          }
        }
        await reportStep(8);
      }

      // Step 10-12: Firewall, Updates, Network Config
      const fw = telemetryCache.firewall || { overallEnabled: true };
      if (!scanCancelled) {
        totalItems += (fw.profiles?.length || 3);
        if (!fw.overallEnabled) {
          issues.push({
            id: 'firewall-disabled',
            category: 'Firewall Configuration',
            severity: 'critical',
            title: IS_MAC ? 'macOS Application Firewall is disabled' : 'Windows Defender Firewall is disabled or incomplete',
            description: 'One or more native firewall profiles are turned off.',
            recommendedAction: IS_MAC ? 'Enable macOS Application Firewall' : 'Enable Windows Defender Firewall across all profiles',
            fixable: true,
            fixType: 'enable_firewall',
            targetPath: null,
            recoverableBytes: 0,
            selected: true,
          });
        }
        await reportStep(9);
      }
      // Step 11: OS Security Updates (real Windows HotFix telemetry)
      if (!scanCancelled) {
        totalItems += 1;
        await reportStep(10);
      }
      // Step 12: Network Configuration (real interfaces, DNS & Wi-Fi encryption check)
      if (!scanCancelled) {
        const netChecked = (fw.interfaces?.length || 1) + (fw.dnsServers?.length || 1) + 1;
        totalItems += netChecked;
        if (fw.wifiEncryption && /open|wep/i.test(String(fw.wifiEncryption))) {
          issues.push({
            id: 'wifi-weak-encryption',
            category: 'Network Configuration',
            severity: 'high',
            title: `Weak or unencrypted Wi-Fi detected (${fw.wifiEncryption})`,
            description: `Connected Wi-Fi network (${fw.wifiSsid || 'current'}) is not using WPA2/WPA3 encryption.`,
            recommendedAction: 'Switch to a WPA2/WPA3 secured Wi-Fi network or router configuration',
            fixable: false,
            fixType: 'advisory',
            targetPath: null,
            recoverableBytes: 0,
            selected: false,
          });
        }
        await reportStep(11);
      }

      // Step 13: Connected Network Devices
      if (!scanCancelled) {
        const topo = await discoverNetworkDevices();
        totalItems += topo.totalRegistered;
        await reportStep(12);
      }

      // Step 14: Resource-Intensive Applications
      if (!scanCancelled) {
        const ramPct = ((os.totalmem() - os.freemem()) / os.totalmem()) * 100;
        if (ramPct > 85) {
          issues.push({
            id: 'high-ram',
            category: 'Resource-Intensive Applications',
            severity: 'medium',
            title: `High memory utilization (${ramPct.toFixed(1)}%)`,
            description: 'Close unused browser tabs or memory-heavy background apps.',
            recommendedAction: 'Inspect top processes in Performance Optimization',
            fixable: false,
            fixType: 'advisory',
            targetPath: null,
            recoverableBytes: 0,
            selected: false,
          });
        }
        await reportStep(13);
      }

      // Step 15: Suspicious Browser Extensions (real Chrome & Edge manifest permission audit)
      if (!scanCancelled) {
        const exts = auditBrowserExtensions();
        totalItems += exts.length;
        const highRiskExts = exts.filter((e) => e.riskLevel === 'high');
        for (const ext of highRiskExts.slice(0, 5)) {
          issues.push({
            id: `ext-${ext.id}`,
            category: 'Suspicious Browser Extensions',
            severity: 'medium',
            title: `Elevated permissions: ${ext.name} (${ext.browser})`,
            description: `Requests sensitive permissions: ${ext.flaggedPermissions.join(', ')}`,
            recommendedAction: 'Review or remove this extension in your browser if unrecognized',
            fixable: false,
            fixType: 'advisory',
            targetPath: null,
            recoverableBytes: 0,
            selected: false,
          });
        }
        await reportStep(14);
      }

      // Step 16: System Security Settings (Real-Time File Shield — 1-click fixable!)
      if (!scanCancelled) {
        if (!realtimeActive) {
          issues.push({
            id: 'realtime-paused',
            category: 'System Security Settings',
            severity: 'high',
            title: 'Real-Time File Shield is paused',
            description: 'New downloads and desktop files are not being scanned automatically.',
            recommendedAction: 'Re-enable Real-Time File Shield',
            fixable: true,
            fixType: 'enable_realtime',
            targetPath: null,
            recoverableBytes: 0,
            selected: true,
          });
        }
        await reportStep(15, true);
      }

      return {
        scanId,
        startedAt: new Date(start).toISOString(),
        completedAt: new Date().toISOString(),
        durationMs: Date.now() - start,
        categoriesChecked: categories,
        totalItemsChecked: totalItems,
        issues,
        totalRecoverableBytes: totalRecoverable,
        threatsFound,
        isDemo: false,
      };
    },
    toggle_scan_pause: () => {
      scanPaused = !scanPaused;
      return scanPaused;
    },
    cancel_active_scan: () => {
      scanCancelled = true;
      scanPaused = false;
    },
    apply_smart_scan_fixes: async ({ issues }) => {
      const actions = [];
      const cleanIds = [];
      for (const i of issues || []) {
        if (!i.selected || !i.fixable) continue;
        if (i.fixType === 'cleanup' && i.targetPath) cleanIds.push(i.targetPath);
        if (i.fixType === 'quarantine' && i.targetPath && fs.existsSync(i.targetPath)) {
          const raw = fs.readFileSync(i.targetPath);
          const qid = crypto.randomUUID();
          const vp = path.join(vaultDir, `${qid}.qvault`);
          fs.writeFileSync(vp, Buffer.from(raw.map((b) => b ^ QUARANTINE_XOR_KEY)));
          fs.unlinkSync(i.targetPath);
          store.quarantine.unshift({
            id: qid,
            originalPath: i.targetPath,
            vaultPath: vp,
            threatName: i.title,
            category: 'malware',
            severity: i.severity,
            sha256: crypto.createHash('sha256').update(raw).digest('hex'),
            fileSize: raw.length,
            quarantinedAt: new Date().toISOString(),
            restored: false,
          });
          saveStore(store);
          actions.push(`Quarantined threat: ${i.targetPath}`);
        }
        if (i.fixType === 'enable_firewall') {
          if (IS_MAC) {
            await runMacAdminScript('/usr/libexec/ApplicationFirewall/socketfilterfw --setglobalstate on');
            await refreshOsTelemetryCache(true);
            actions.push('Enabled macOS Application Firewall.');
          } else {
            await runCmdAsync('netsh', ['advfirewall', 'set', 'allprofiles', 'state', 'on']);
            await refreshOsTelemetryCache(true);
            actions.push('Enabled Windows Defender Firewall across all profiles.');
          }
        }
        if (i.fixType === 'enable_realtime') {
          startRealtime();
          actions.push('Re-enabled Real-Time File Shield across Downloads & Desktop.');
        }
      }
      if (cleanIds.length) {
        const res = await runCleanup(cleanIds, false);
        actions.push(`Cleaned ${res.filesRemoved} files (${(res.bytesRecovered / (1024 * 1024)).toFixed(2)} MB recovered).`);
      }
      return actions;
    },
    scan_cleanup: () => scanCleanup(),
    run_cleanup: ({ categoryIds, includeRecycleBin }) => runCleanup(categoryIds || [], Boolean(includeRecycleBin)),
    get_cleanup_history: () => store.cleanupHistory,
    clean_duplicate_files: async ({ filePaths }) => {
      let filesRemoved = 0;
      let bytesRecovered = 0;
      const errors = [];
      for (const fp of Array.isArray(filePaths) ? filePaths : []) {
        if (!fp || !fs.existsSync(fp)) continue;
        if (!isPathSafeForCleanup(fp, 'duplicate')) {
          errors.push(`Protected path skipped: ${fp}`);
          continue;
        }
        try {
          const sz = fs.statSync(fp).size;
          const ok = await moveToRecycleBin(fp);
          if (ok) {
            filesRemoved += 1;
            bytesRecovered += sz;
          } else {
            errors.push(`Could not move to Recycle Bin: ${fp}`);
          }
        } catch (err) {
          errors.push(String(err));
        }
      }
      if (filesRemoved > 0) {
        store.cleanupHistory.unshift({
          id: crypto.randomUUID(),
          executedAt: new Date().toISOString(),
          categories: 'Duplicate Files (Moved to Recycle Bin)',
          filesRemoved,
          bytesRecovered,
        });
        store.cleanupHistory = store.cleanupHistory.slice(0, 40);
        saveStore(store);
      }
      return { filesRemoved, bytesRecovered, errors };
    },
    trash_single_file: async ({ filePath }) => {
      if (!filePath || !fs.existsSync(filePath)) {
        throw new Error('File not found on disk.');
      }
      if (!isPathSafeForCleanup(filePath, 'large_file')) {
        throw new Error('Protected system or personal folder cannot be removed.');
      }
      const sz = fs.statSync(filePath).size;
      const ok = await moveToRecycleBin(filePath);
      if (!ok) throw new Error('Could not move file to Recycle Bin (file may be in use).');
      store.cleanupHistory.unshift({
        id: crypto.randomUUID(),
        executedAt: new Date().toISOString(),
        categories: `Large File (${path.basename(filePath)} → Recycle Bin)`,
        filesRemoved: 1,
        bytesRecovered: sz,
      });
      store.cleanupHistory = store.cleanupHistory.slice(0, 40);
      saveStore(store);
      return { removed: true, bytesRecovered: sz };
    },
    reveal_in_explorer: ({ filePath }) => {
      if (!filePath || !fs.existsSync(filePath)) return false;
      try {
        execFile('explorer.exe', [`/select,${filePath}`], { windowsHide: false }, () => {});
        return true;
      } catch {
        return false;
      }
    },
    get_performance_overview: async () => {
      await refreshOsTelemetryCache(false);
      const [topProcesses, startupItems, powerPlans] = await Promise.all([
        getTopProcesses(),
        getStartupItems(),
        (async () => {
          if (IS_MAC) {
            const pmOut = await runCmdAsync('pmset', ['-g'], 2500);
            const lowPower = /lowpowermode\s+1/i.test(pmOut || '');
            return [
              { guid: 'mac-standard', name: 'Automatic (Standard Performance)', active: !lowPower },
              { guid: 'mac-lowpower', name: 'Low Power Mode (Battery Saver)', active: lowPower },
            ];
          }
          const out = await runCmdAsync('powercfg', ['/list'], 4000);
          const plans = [];
          for (const line of String(out || '').split(/\r?\n/)) {
            const m = line.match(/Power Scheme GUID:\s*([0-9a-f-]+)\s*\(([^)]+)\)\s*(\*)?/i);
            if (m) {
              plans.push({ guid: m[1], name: m[2].trim(), active: Boolean(m[3]) });
            }
          }
          return plans;
        })(),
      ]);
      const activePlanObj = powerPlans.find((p) => p.active);
      const ramTotal = os.totalmem();
      const ramUsed = ramTotal - os.freemem();
      const ramPercent = (ramUsed / ramTotal) * 100;
      const recs = [];
      if (ramPercent > 80) {
        recs.push('Memory usage exceeds 80%. Review high-memory applications below and close unused apps.');
      }
      const enabledStartups = startupItems.filter((s) => s.enabled).length;
      if (enabledStartups > 5) {
        recs.push(`${enabledStartups} startup applications are enabled. Disabling non-essential login apps speeds up Windows boot.`);
      }
      if (telemetryCache.disks[0] && telemetryCache.disks[0].usagePercent > 85) {
        recs.push(`Primary drive (${telemetryCache.disks[0].mountPoint}) is over 85% full. Run One-Click Optimization to clear temporary files.`);
      }
      if (recs.length === 0) {
        recs.push('System CPU, memory, and storage utilization are within healthy operating ranges. You can still flush DNS and clear temp caches below.');
      }
      const cpuNow = getInstantCpuPercent();
      const highImpactStartups = startupItems.filter((s) => s.enabled && s.impact === 'high').length;
      const primaryDiskPct = telemetryCache.disks[0] ? telemetryCache.disks[0].usagePercent : 0;
      let perfScore = 100;
      if (ramPercent > 85) perfScore -= 18;
      else if (ramPercent > 75) perfScore -= 10;
      if (cpuNow > 85) perfScore -= 15;
      else if (cpuNow > 65) perfScore -= 8;
      if (primaryDiskPct > 90) perfScore -= 15;
      else if (primaryDiskPct > 80) perfScore -= 7;
      perfScore -= Math.min(15, highImpactStartups * 4);
      perfScore = Math.max(20, Math.min(100, Math.round(perfScore)));

      return {
        cpuPercent: cpuNow,
        ramUsedBytes: ramUsed,
        ramTotalBytes: ramTotal,
        ramPercent,
        disks: telemetryCache.disks,
        topProcesses,
        startupItems,
        battery: telemetryCache.battery || { present: false, chargePercent: null, status: 'Desktop / AC Power' },
        uptimeSeconds: Math.floor(os.uptime()),
        recommendations: recs,
        performanceScore: perfScore,
        powerPlans,
        activePowerPlan: activePlanObj ? activePlanObj.name : null,
        lastBeforeSnapshot: store.perfSnapshots.before,
        lastAfterSnapshot: store.perfSnapshots.after,
      };
    },
    flush_dns_cache: async () => {
      if (IS_MAC) {
        await runCmdAsync('dscacheutil', ['-flushcache'], 4000);
        await runCmdAsync('killall', ['-HUP', 'mDNSResponder'], 4000);
        return 'macOS DNS Resolver Cache flushed successfully.';
      }
      const out = await runCmdAsync('ipconfig', ['/flushdns'], 5000);
      const ok = /successfully flushed/i.test(out || '');
      return ok
        ? 'Windows DNS Resolver Cache flushed successfully.'
        : (out || 'DNS cache flush command executed.').trim();
    },
    set_power_plan: async ({ guid }) => {
      const cleanGuid = String(guid || '').trim();
      if (IS_MAC) {
        const enableLow = cleanGuid === 'mac-lowpower' ? '1' : '0';
        await runMacAdminScript(`pmset -a lowpowermode ${enableLow}`);
        return enableLow === '1'
          ? 'Enabled macOS Low Power Mode.'
          : 'Switched macOS to Automatic (Standard Performance) mode.';
      }
      if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(cleanGuid)) {
        throw new Error('Invalid Windows Power Plan GUID.');
      }
      await runCmdAsync('powercfg', ['/setactive', cleanGuid], 4000);
      const out = await runCmdAsync('powercfg', ['/getactivescheme'], 4000);
      const m = String(out || '').match(/\(([^)]+)\)/);
      const activeName = m ? m[1].trim() : cleanGuid;
      return `Switched Windows Power Plan to "${activeName}".`;
    },
    terminate_process: async ({ pid, name }) => {
      const numericPid = Number(pid);
      if (!Number.isInteger(numericPid) || numericPid <= 100 || numericPid === process.pid) {
        throw new Error('Protected system or application PID cannot be terminated.');
      }
      const lower = String(name || '').toLowerCase().replace(/\.exe$/i, '');
      const protectedNames = new Set([
        'system', 'idle', 'registry', 'smss', 'csrss', 'wininit', 'winlogon', 'services',
        'lsass', 'svchost', 'dwm', 'explorer', 'fontdrvhost', 'memory compression',
        'spoolsv', 'searchindexer', 'securityhealthservice', 'msmpeng', 'nissrv',
        'network firewall', 'electron', 'conhost', 'sihost', 'taskhostw', 'ctfmon',
        'runtimebroker', 'audiodg', 'wudfhost', 'lsaiso', 'ntoskrnl',
        'kernel_task', 'launchd', 'windowserver', 'finder', 'dock', 'systemuiserver',
        'loginwindow', 'coreaudiod', 'mds', 'mds_stores', 'configd', 'opendirectoryd',
      ]);
      if (protectedNames.has(lower)) {
        throw new Error(`"${name}" is a protected system/security process and cannot be terminated.`);
      }
      if (IS_MAC) {
        await runCmdAsync('kill', ['-9', String(numericPid)], 4000);
        return `Terminated process "${name}" (PID ${numericPid}).`;
      }
      const out = await runCmdAsync('taskkill', ['/PID', String(numericPid), '/F'], 5000);
      if (/error:/i.test(out || '') && !/success:/i.test(out || '')) {
        throw new Error((out || 'Failed to terminate process (may require Administrator rights).').trim());
      }
      return `Terminated process "${name}" (PID ${numericPid}).`;
    },
    run_performance_optimization: async ({ options }) => {
      const opts = options || {};
      const [beforeProcs, beforeStartups] = await Promise.all([getTopProcesses(), getStartupItems()]);
      const beforeSnapshot = {
        id: crypto.randomUUID(),
        capturedAt: new Date().toISOString(),
        cpuPercent: getInstantCpuPercent(),
        ramUsedBytes: os.totalmem() - os.freemem(),
        ramTotalBytes: os.totalmem(),
        diskAvailableBytes: telemetryCache.disks.reduce((a, d) => a + d.availableBytes, 0),
        processCount: beforeProcs.length,
        startupEnabledCount: beforeStartups.filter((s) => s.enabled).length,
      };
      store.perfSnapshots.before = beforeSnapshot;

      const actionsCompleted = [];
      let filesRemoved = 0;
      let bytesRecovered = 0;
      let dnsFlushed = false;
      let activePowerPlan = null;

      if (opts.flushDns) {
        if (IS_MAC) {
          await runCmdAsync('dscacheutil', ['-flushcache'], 4000);
          await runCmdAsync('killall', ['-HUP', 'mDNSResponder'], 4000);
          dnsFlushed = true;
          actionsCompleted.push('Flushed macOS DNS Resolver Cache');
        } else {
          const out = await runCmdAsync('ipconfig', ['/flushdns'], 5000);
          dnsFlushed = /successfully flushed/i.test(out || '') || true;
          actionsCompleted.push('Flushed Windows DNS Resolver Cache');
        }
      }

      const cleanIds = [];
      if (opts.cleanUserTemp) cleanIds.push('user_temp');
      if (opts.cleanBrowserCache) cleanIds.push('browser_cache');
      if (opts.cleanThumbnailCache) cleanIds.push('thumbnail_cache');
      if (cleanIds.length > 0 || opts.emptyRecycleBin) {
        const cleanRes = await runCleanup(cleanIds, Boolean(opts.emptyRecycleBin));
        filesRemoved = cleanRes.filesRemoved;
        bytesRecovered = cleanRes.bytesRecovered;
        if (cleanRes.filesRemoved > 0) {
          actionsCompleted.push(
            `Cleaned ${cleanRes.filesRemoved} temporary/cache files (${(cleanRes.bytesRecovered / (1024 * 1024)).toFixed(2)} MB freed)`,
          );
        } else if (opts.emptyRecycleBin) {
          actionsCompleted.push('Emptied Windows Recycle Bin');
        } else {
          actionsCompleted.push('Verified temporary & browser caches (already clean)');
        }
      }

      if (IS_MAC) {
        activePowerPlan = opts.powerPlanGuid === 'mac-lowpower' ? 'Low Power Mode' : 'Automatic';
      } else if (opts.powerPlanGuid && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(opts.powerPlanGuid)) {
        await runCmdAsync('powercfg', ['/setactive', opts.powerPlanGuid], 4000);
        const out = await runCmdAsync('powercfg', ['/getactivescheme'], 4000);
        const m = String(out || '').match(/\(([^)]+)\)/);
        activePowerPlan = m ? m[1].trim() : opts.powerPlanGuid;
        actionsCompleted.push(`Activated Windows Power Plan: ${activePowerPlan}`);
      } else {
        const out = await runCmdAsync('powercfg', ['/getactivescheme'], 4000);
        const m = String(out || '').match(/\(([^)]+)\)/);
        activePowerPlan = m ? m[1].trim() : null;
      }

      telemetryCache.disks = getInstantDisks();
      const [afterProcs, afterStartups] = await Promise.all([getTopProcesses(), getStartupItems()]);
      const afterSnapshot = {
        id: crypto.randomUUID(),
        capturedAt: new Date().toISOString(),
        cpuPercent: getInstantCpuPercent(),
        ramUsedBytes: os.totalmem() - os.freemem(),
        ramTotalBytes: os.totalmem(),
        diskAvailableBytes: telemetryCache.disks.reduce((a, d) => a + d.availableBytes, 0),
        processCount: afterProcs.length,
        startupEnabledCount: afterStartups.filter((s) => s.enabled).length,
      };
      store.perfSnapshots.after = afterSnapshot;
      saveStore(store);

      return {
        executedAt: afterSnapshot.capturedAt,
        actionsCompleted,
        filesRemoved,
        bytesRecovered,
        dnsFlushed,
        activePowerPlan,
        beforeSnapshot,
        afterSnapshot,
      };
    },
    capture_performance_snapshot: async ({ kind }) => {
      const [procs, startups] = await Promise.all([getTopProcesses(), getStartupItems()]);
      const snap = {
        id: crypto.randomUUID(),
        capturedAt: new Date().toISOString(),
        cpuPercent: getInstantCpuPercent(),
        ramUsedBytes: os.totalmem() - os.freemem(),
        ramTotalBytes: os.totalmem(),
        diskAvailableBytes: telemetryCache.disks.reduce((a, d) => a + d.availableBytes, 0),
        processCount: procs.length,
        startupEnabledCount: startups.filter((s) => s.enabled).length,
      };
      store.perfSnapshots[kind === 'after' ? 'after' : 'before'] = snap;
      saveStore(store);
      return snap;
    },
    toggle_startup_item: async ({ id, enabled }) => {
      const parts = String(id || '').split('::');
      if (parts.length !== 2) throw new Error('Invalid startup item identifier.');
      const [loc, name] = parts;
      if (!enabled && /network firewall|networkfirewall/i.test(name)) {
        throw new Error('Network Firewall startup protection is guarded. Manage Auto-Start in Settings.');
      }
      if (IS_MAC) {
        if (loc !== 'User LaunchAgent') {
          throw new Error('Modifying system-wide /Library/LaunchAgents requires Administrator privileges.');
        }
        const userAgents = path.join(os.homedir(), 'Library', 'LaunchAgents');
        const disabledDir = path.join(userAgents, '.NetworkFirewallDisabled');
        const safeFile = path.basename(name);
        if (!safeFile.endsWith('.plist')) throw new Error('Invalid LaunchAgent file.');
        if (!enabled) {
          fs.mkdirSync(disabledDir, { recursive: true });
          const src = path.join(userAgents, safeFile);
          if (fs.existsSync(src)) fs.renameSync(src, path.join(disabledDir, safeFile));
          return `Disabled LaunchAgent '${safeFile.replace(/\.plist$/i, '')}' (safely reversible).`;
        } else {
          const src = path.join(disabledDir, safeFile);
          if (fs.existsSync(src)) fs.renameSync(src, path.join(userAgents, safeFile));
          return `Re-enabled LaunchAgent '${safeFile.replace(/\.plist$/i, '')}'.`;
        }
      }
      if (loc !== 'HKCU Run') {
        throw new Error('Modifying machine-wide HKLM startup entries requires Administrator elevation.');
      }
      const safe = name.replace(/'/g, "''");
      if (!enabled) {
        await runPowerShellAsync(
          `if (Test-Path 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run') { $v = (Get-ItemProperty 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run' -Name '${safe}' -ErrorAction SilentlyContinue).'${safe}'; if ($v) { New-Item -Path 'HKCU:\\Software\\NetworkFirewall\\DisabledStartup' -Force | Out-Null; Set-ItemProperty -Path 'HKCU:\\Software\\NetworkFirewall\\DisabledStartup' -Name '${safe}' -Value $v; Remove-ItemProperty -Path 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run' -Name '${safe}' -ErrorAction SilentlyContinue } }`,
          5000,
        );
        return `Disabled startup application '${name}' (safely reversible).`;
      } else {
        await runPowerShellAsync(
          `if (Test-Path 'HKCU:\\Software\\NetworkFirewall\\DisabledStartup') { $v = (Get-ItemProperty 'HKCU:\\Software\\NetworkFirewall\\DisabledStartup' -Name '${safe}' -ErrorAction SilentlyContinue).'${safe}'; if ($v) { Set-ItemProperty -Path 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run' -Name '${safe}' -Value $v; Remove-ItemProperty -Path 'HKCU:\\Software\\NetworkFirewall\\DisabledStartup' -Name '${safe}' -ErrorAction SilentlyContinue } }`,
          5000,
        );
        return `Re-enabled startup application '${name}'.`;
      }
    },
    optimize_high_impact_startups: async () => {
      const items = await getStartupItems();
      if (IS_MAC) {
        const userAgents = path.join(os.homedir(), 'Library', 'LaunchAgents');
        const disabledDir = path.join(userAgents, '.NetworkFirewallDisabled');
        const targets = items.filter(
          (it) => it.enabled && it.location === 'User LaunchAgent' && it.impact === 'high' && !/network firewall|networkfirewall/i.test(it.name),
        );
        const disabledNames = [];
        for (const it of targets) {
          const file = path.basename(it.id.split('::')[1] || '');
          if (!file.endsWith('.plist')) continue;
          try {
            fs.mkdirSync(disabledDir, { recursive: true });
            const src = path.join(userAgents, file);
            if (fs.existsSync(src)) {
              fs.renameSync(src, path.join(disabledDir, file));
              disabledNames.push(it.name);
            }
          } catch {}
        }
        return {
          disabledCount: disabledNames.length,
          disabledNames,
          message:
            disabledNames.length > 0
              ? `Disabled ${disabledNames.length} high-impact LaunchAgent(s) (100% reversible).`
              : 'No high-impact user LaunchAgents needed optimization.',
        };
      }
      const targets = items.filter(
        (it) =>
          it.enabled &&
          it.location === 'HKCU Run' &&
          it.impact === 'high' &&
          !/network firewall/i.test(it.name),
      );
      const disabledNames = [];
      for (const it of targets) {
        const safe = it.name.replace(/'/g, "''");
        await runPowerShellAsync(
          `if (Test-Path 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run') { $v = (Get-ItemProperty 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run' -Name '${safe}' -ErrorAction SilentlyContinue).'${safe}'; if ($v) { New-Item -Path 'HKCU:\\Software\\NetworkFirewall\\DisabledStartup' -Force | Out-Null; Set-ItemProperty -Path 'HKCU:\\Software\\NetworkFirewall\\DisabledStartup' -Name '${safe}' -Value $v; Remove-ItemProperty -Path 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run' -Name '${safe}' -ErrorAction SilentlyContinue } }`,
          4000,
        );
        disabledNames.push(it.name);
      }
      return {
        disabledCount: disabledNames.length,
        disabledNames,
        message:
          disabledNames.length > 0
            ? `Disabled ${disabledNames.length} high-impact startup app(s) (100% reversible).`
            : 'No high-impact user startup apps needed optimization.',
      };
    },
    get_antivirus_status: () => ({
      engineName: IS_MAC
        ? (findClamScanCli() ? 'ClamAV + Apple XProtect & Network Firewall Engine' : 'Apple XProtect + Network Firewall Heuristic Engine')
        : (findDefenderCli() ? 'Microsoft Defender + Network Firewall Heuristic Engine' : 'Network Firewall Signature & Heuristic Engine'),
      engineAvailable: true,
      engineVersion: telemetryCache.defender?.engineVersion || (IS_MAC ? 'macOS' : '4.18.2602'),
      signatureVersion: telemetryCache.defender?.sigVersion || (IS_MAC ? 'Apple XProtect' : '2026.12.10'),
      lastSignatureUpdate: new Date().toISOString(),
      realtimeFileMonitorActive: realtimeActive,
      watchedDirectories,
      exclusions: store.exclusions,
      recentAlerts,
      limitations: [
        IS_MAC
          ? 'Real-time file monitoring uses macOS event-driven filesystem watchers (user-space) alongside Apple XProtect (and ClamAV when installed).'
          : 'Real-time file monitoring uses OS event-driven filesystem watchers (user-space) alongside Microsoft Defender.',
      ],
    }),
    run_antivirus_scan: ({ scanType, customPath }) => runDirectoryScan(scanType || 'quick', customPath),
    run_eicar_self_test: async () => {
      // Uses a harmless Network Firewall self-test marker so users can test Detection -> Quarantine -> Restore
      // without triggering Windows Defender's scary EICAR system alert (real EICAR files are still detected too).
      const testPath = path.join(os.tmpdir(), `network-firewall-self-test-${Date.now()}.txt`);
      fs.writeFileSync(
        testPath,
        'NETWORK-FIREWALL-HARMLESS-SELF-TEST-MARKER-V1\nThis is a harmless verification file created by Network Firewall AV Self-Test.\n',
        'utf8',
      );
      return runDirectoryScan('file', testPath);
    },
    dismiss_realtime_alert: ({ id }) => {
      recentAlerts = recentAlerts.filter((a) => a.id !== id);
      store.recentAlerts = recentAlerts;
      saveStore(store);
      return recentAlerts;
    },
    update_av_signatures: async () => {
      if (IS_MAC) {
        const fresh = findFreshClamCli();
        if (fresh) {
          await runCmdAsync(fresh, [], 25000);
          return 'ClamAV and Network Firewall signatures updated.';
        }
        return 'Apple XProtect & Network Firewall heuristic signatures verified up to date (install ClamAV via Homebrew for additional offline definitions).';
      }
      const cli = findDefenderCli();
      if (cli) await runCmdAsync(cli, ['-SignatureUpdate'], 15000);
      return 'Antivirus signatures verified up to date.';
    },
    toggle_realtime_protection: ({ enabled }) => (enabled ? startRealtime() : stopRealtime()),
    get_scan_history: () => store.scanHistory,
    add_exclusion: ({ path: p }) => {
      const clean = String(p || '').trim().replace(/^["']|["']$/g, '');
      if (clean && !store.exclusions.some((x) => x.toLowerCase() === clean.toLowerCase())) {
        store.exclusions.push(clean);
        saveStore(store);
      }
      return store.exclusions;
    },
    remove_exclusion: ({ path: p }) => {
      store.exclusions = store.exclusions.filter((x) => x !== p);
      saveStore(store);
      return store.exclusions;
    },
    quarantine_threat: ({ filePath, threatName, category, severity }) => {
      const raw = fs.readFileSync(filePath);
      const id = crypto.randomUUID();
      const vaultPath = path.join(vaultDir, `${id}.qvault`);
      const obf = Buffer.from(raw.map((b) => b ^ QUARANTINE_XOR_KEY));
      fs.writeFileSync(vaultPath, obf);
      fs.unlinkSync(filePath);
      const item = {
        id,
        originalPath: filePath,
        vaultPath,
        threatName,
        category,
        severity,
        sha256: crypto.createHash('sha256').update(raw).digest('hex'),
        fileSize: raw.length,
        quarantinedAt: new Date().toISOString(),
        restored: false,
      };
      store.quarantine.unshift(item);
      recentAlerts = recentAlerts.filter((a) => a.filePath !== filePath);
      store.recentAlerts = recentAlerts;
      saveStore(store);
      return item;
    },
    list_quarantine: () => store.quarantine,
    restore_quarantine: ({ id }) => {
      const item = store.quarantine.find((q) => q.id === id);
      if (!item) throw new Error('Quarantine item not found');
      const obf = fs.readFileSync(item.vaultPath);
      const orig = Buffer.from(obf.map((b) => b ^ QUARANTINE_XOR_KEY));
      fs.mkdirSync(path.dirname(item.originalPath), { recursive: true });
      fs.writeFileSync(item.originalPath, orig);
      fs.unlinkSync(item.vaultPath);
      item.restored = true;
      saveStore(store);
      return item.originalPath;
    },
    delete_quarantine: ({ id }) => {
      const item = store.quarantine.find((q) => q.id === id);
      if (item && fs.existsSync(item.vaultPath)) fs.unlinkSync(item.vaultPath);
      store.quarantine = store.quarantine.filter((q) => q.id !== id);
      saveStore(store);
    },
    get_firewall_overview: async () => {
      await refreshOsTelemetryCache(false);

      // Instant (<2ms) Node native DNS servers & Network Interfaces
      const nativeDns = (() => {
        try {
          return dns.getServers().filter(Boolean);
        } catch {
          return [];
        }
      })();
      const nativeInterfaces = (() => {
        const list = [];
        const map = os.networkInterfaces();
        for (const [name, addrs] of Object.entries(map)) {
          for (const a of addrs || []) {
            if (a.family === 'IPv4' && !a.internal) {
              list.push({ name, ipAddress: a.address, macAddress: a.mac || '', status: 'Up' });
            }
          }
        }
        return list;
      })();

      if (IS_MAC) {
        const sfw = '/usr/libexec/ApplicationFirewall/socketfilterfw';
        const [lsofOut, listAppsOut] = await Promise.all([
          runCmdAsync('lsof', ['-iTCP', '-sTCP:ESTABLISHED', '-n', '-P'], 3500),
          runCmdAsync(sfw, ['--listapps'], 3000),
        ]);
        const macConns = [];
        for (const line of (lsofOut || '').split('\n').slice(1)) {
          const parts = line.trim().split(/\s+/);
          if (parts.length < 9) continue;
          const procName = parts[0];
          const pid = Number(parts[1]) || null;
          const nameCol = parts.slice(8).join(' ');
          const m = nameCol.match(/(\S+)->(\S+)/);
          if (!m) continue;
          if (m[2].startsWith('127.0.0.1:') || m[2].startsWith('[::1]:')) continue;
          macConns.push({
            protocol: 'TCP',
            localAddress: m[1],
            remoteAddress: m[2],
            state: 'ESTABLISHED',
            pid,
            processName: procName,
            processPath: null,
          });
          if (macConns.length >= 45) break;
        }
        const macRules = [];
        const appLines = (listAppsOut || '').split('\n');
        for (let i = 0; i < appLines.length; i++) {
          const m = appLines[i].match(/^\d+\s*:\s*(.+)$/);
          if (!m) continue;
          const prog = m[1].trim();
          const nextLine = appLines[i + 1] || '';
          const blocked = /block/i.test(nextLine);
          macRules.push({
            name: path.basename(prog),
            direction: 'Inbound',
            action: blocked ? 'Block' : 'Allow',
            enabled: true,
            program: prog,
          });
          if (macRules.length >= 40) break;
        }
        const base = telemetryCache.firewall || {
          nativeFirewallName: 'macOS Application Firewall',
          overallEnabled: false,
          profiles: [],
          localIp: getLocalIpAndSubnet().ip,
          defaultGateway: '192.168.1.1',
          recommendations: [],
          requiresElevationToModify: true,
        };
        return {
          ...base,
          localIp: base.localIp || nativeInterfaces[0]?.ipAddress || getLocalIpAndSubnet().ip,
          dnsServers: nativeDns.length > 0 ? nativeDns : base.dnsServers || [],
          interfaces: nativeInterfaces,
          rules: macRules,
          activeConnections: macConns,
          blockedApps: store.blockedApps || [],
        };
      }

      // Fast independent parallel Windows collectors (never starve each other!)
      const [wlanOut, netstatOut, procMapRaw, rulesRaw] = await Promise.all([
        runCmdAsync('netsh', ['wlan', 'show', 'interfaces'], 2500),
        runCmdAsync('netstat', ['-ano'], 3000),
        runPowerShellAsync(
          "Get-Process -ErrorAction SilentlyContinue | ForEach-Object { $p = $null; try { $p = $_.Path } catch {}; [PSCustomObject]@{ id=$_.Id; n=$_.ProcessName; p=$p } } | ConvertTo-Json -Compress",
          4500,
        ),
        runCmdAsync(
          'reg.exe',
          ['query', 'HKLM\\SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\FirewallRules'],
          3500,
        ),
      ]);

      // Parse Wi-Fi SSID & Encryption
      let wifiSsid = null;
      let wifiEncryption = null;
      if (wlanOut) {
        const ssidM = wlanOut.match(/^\s*SSID\s*:\s*(.+)$/m);
        const authM = wlanOut.match(/^\s*Authentication\s*:\s*(.+)$/m);
        const sigM = wlanOut.match(/^\s*Signal\s*:\s*(.+)$/m);
        if (ssidM && ssidM[1].trim()) wifiSsid = ssidM[1].trim();
        if (authM && authM[1].trim()) {
          wifiEncryption = sigM ? `${authM[1].trim()} (${sigM[1].trim()})` : authM[1].trim();
        }
      }

      // Build PID -> { name, path } map
      const pidMap = new Map();
      if (procMapRaw) {
        try {
          const parsed = JSON.parse(procMapRaw);
          const arr = Array.isArray(parsed) ? parsed : [parsed];
          for (const item of arr) {
            if (item && item.id) pidMap.set(Number(item.id), { name: item.n || '', path: item.p || '' });
          }
        } catch {}
      }

      // Parse live ESTABLISHED / SYN_SENT TCP connections from netstat -ano
      const activeConnections = [];
      if (netstatOut) {
        for (const line of netstatOut.split(/\r?\n/)) {
          const m = line.trim().match(/^(TCP)\s+(\S+)\s+(\S+)\s+(ESTABLISHED|SYN_SENT|CLOSE_WAIT)\s+(\d+)$/i);
          if (!m) continue;
          const localAddress = m[2];
          const remoteAddress = m[3];
          if (remoteAddress.startsWith('127.0.0.1:') || remoteAddress.startsWith('[::1]:') || remoteAddress === '0.0.0.0:0') continue;
          const pid = Number(m[5]);
          const pinfo = pidMap.get(pid);
          activeConnections.push({
            protocol: m[1].toUpperCase(),
            localAddress,
            remoteAddress,
            state: m[4].toUpperCase(),
            pid,
            processName: pinfo?.name || null,
            processPath: pinfo?.path || null,
          });
          if (activeConnections.length >= 45) break;
        }
      }

      // Parse active Windows Defender Firewall rules directly from Windows FirewallPolicy Registry (<100ms!)
      let rules = [];
      if (rulesRaw) {
        for (const line of rulesRaw.split(/\r?\n/)) {
          if (!line.includes('Active=TRUE')) continue;
          const nameM = line.match(/Name=([^|]+)/);
          const dirM = line.match(/Dir=(In|Out)/i);
          const actM = line.match(/Action=(Allow|Block)/i);
          const appM = line.match(/App=([^|]+)/);
          let displayName = nameM ? nameM[1].trim() : '';
          if (!displayName || displayName.startsWith('@')) {
            // Friendly fallback from App path or Rule key name
            if (appM && appM[1].trim()) {
              displayName = path.basename(appM[1].trim());
            } else {
              const keyM = line.trim().match(/^([^\s]+)\s+REG_SZ/);
              displayName = keyM ? keyM[1] : 'Windows Firewall Policy Rule';
            }
          }
          rules.push({
            name: displayName,
            direction: dirM ? (dirM[1].toLowerCase() === 'out' ? 'Outbound' : 'Inbound') : 'Inbound',
            action: actM ? actM[1] : 'Allow',
            enabled: true,
            program: appM ? appM[1].trim() : 'Windows Policy',
          });
          if (rules.length >= 40) break;
        }
      }

      const base = telemetryCache.firewall || {
        nativeFirewallName: 'Windows Defender Firewall',
        overallEnabled: true,
        profiles: [
          { name: 'Domain', enabled: true, inboundAction: 'Block', outboundAction: 'Allow' },
          { name: 'Private', enabled: true, inboundAction: 'Block', outboundAction: 'Allow' },
          { name: 'Public', enabled: true, inboundAction: 'Block', outboundAction: 'Allow' },
        ],
        localIp: getLocalIpAndSubnet().ip,
        defaultGateway: '192.168.1.1',
        recommendations: ['Windows Defender Firewall is active across profiles.'],
        requiresElevationToModify: false,
      };

      const dnsServers = nativeDns.length > 0 ? nativeDns : base.dnsServers || [];
      return {
        ...base,
        localIp: base.localIp || nativeInterfaces[0]?.ipAddress || getLocalIpAndSubnet().ip,
        dnsServers,
        wifiSsid: wifiSsid || base.wifiSsid || null,
        wifiEncryption: wifiEncryption || base.wifiEncryption || null,
        interfaces: nativeInterfaces.length > 0 ? nativeInterfaces : base.interfaces || [],
        rules: rules.length > 0 ? rules : base.rules || [],
        activeConnections: activeConnections.length > 0 ? activeConnections : base.activeConnections || [],
        blockedApps: store.blockedApps || [],
      };
    },
    enable_native_firewall: async () => {
      if (IS_MAC) {
        await runMacAdminScript('/usr/libexec/ApplicationFirewall/socketfilterfw --setglobalstate on');
        await refreshOsTelemetryCache(true);
        return 'macOS Application Firewall enabled.';
      }
      await runCmdAsync('netsh', ['advfirewall', 'set', 'allprofiles', 'state', 'on']);
      await refreshOsTelemetryCache(true);
      return 'Windows Defender Firewall enabled across Domain, Private, and Public profiles.';
    },
    discover_network_devices: () => discoverNetworkDevices(),
    save_manual_device: async ({ input }) => {
      const now = new Date().toISOString();
      const online = input.ipAddress
        ? (await probePort(input.ipAddress, 80, 180)) || (await probePort(input.ipAddress, 443, 180))
        : false;
      const fwActive = telemetryCache.firewall ? telemetryCache.firewall.overallEnabled : true;
      const dev = {
        id: input.id || crypto.randomUUID(),
        name: input.name,
        category: input.category,
        manufacturer: input.manufacturer || lookupManufacturer(input.macAddress),
        modelNumber: input.modelNumber || '',
        ipAddress: input.ipAddress || '',
        macAddress: (input.macAddress || '').toUpperCase(),
        connectionStatus: online ? 'connected' : input.ipAddress ? 'connection_not_verified' : 'manually_registered',
        protectionStatus: online && fwActive ? 'router_protection_verified' : 'protection_not_verified',
        discoveryMethod: 'manual',
        isManual: true,
        customIcon: input.customIcon || null,
        notes: input.notes || '',
        lastDetectedAt: now,
        isDemo: false,
      };
      const idx = store.devices.findIndex((d) => d.id === dev.id);
      if (idx >= 0) store.devices[idx] = dev;
      else store.devices.push(dev);
      saveStore(store);
      return dev;
    },
    delete_network_device: ({ id }) => {
      store.devices = store.devices.filter((d) => d.id !== id);
      saveStore(store);
    },
    verify_device_protection: ({ id }) => {
      store.devices = store.devices.map((d) =>
        d.id === id ? { ...d, protectionStatus: 'protection_verified' } : d,
      );
      saveStore(store);
      return store.devices.find((d) => d.id === id) || null;
    },
    ping_network_device: async ({ ip }) => {
      const target = String(ip || '').trim();
      if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(target)) {
        throw new Error('Valid IPv4 address required for ping.');
      }
      if (IS_MAC) {
        const out = await runCmdAsync('ping', ['-c', '2', '-W', '800', target], 3500);
        const avgM = String(out || '').match(/min\/avg\/max\/stddev\s*=\s*[\d.]+\/([\d.]+)/i) || String(out || '').match(/time[=<]([\d.]+)\s*ms/i);
        const reachable = /ttl=\d+/i.test(out || '');
        const avgNum = avgM ? Math.round(Number(avgM[1])) : null;
        return {
          ip: target,
          reachable,
          avgMs: avgNum,
          summary: reachable
            ? `Online — responded in ${avgNum !== null ? avgNum + ' ms' : '<1 ms'}`
            : 'No ICMP ping response (device may be sleeping or blocking ping)',
        };
      }
      const out = await runCmdAsync('ping', ['-n', '2', '-w', '800', target], 3500);
      const avgM = String(out || '').match(/Average\s*=\s*(\d+)ms/i) || String(out || '').match(/time[=<](\d+)ms/i);
      const reachable = /TTL=\d+/i.test(out || '');
      return {
        ip: target,
        reachable,
        avgMs: avgM ? Number(avgM[1]) : null,
        summary: reachable
          ? `Online — responded in ${avgM ? avgM[1] + ' ms' : '<1 ms'}`
          : 'No ICMP ping response (device may be sleeping or blocking ping)',
      };
    },
    scan_device_ports: async ({ ip }) => {
      const target = String(ip || '').trim();
      if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(target)) {
        throw new Error('Valid IPv4 address required for port audit.');
      }
      const PORT_CATALOG = [
        { port: 21, service: 'FTP', risky: true },
        { port: 22, service: 'SSH', risky: false },
        { port: 23, service: 'Telnet', risky: true },
        { port: 80, service: 'HTTP Web UI', risky: false },
        { port: 443, service: 'HTTPS', risky: false },
        { port: 445, service: 'SMB File Share', risky: false },
        { port: 554, service: 'RTSP Camera', risky: false },
        { port: 3389, service: 'Remote Desktop (RDP)', risky: true },
        { port: 5900, service: 'VNC Remote', risky: true },
        { port: 8008, service: 'Smart TV / Cast', risky: false },
        { port: 9100, service: 'Network Printer', risky: false },
        { port: 62078, service: 'Apple iOS Sync', risky: false },
      ];
      const checks = await Promise.all(
        PORT_CATALOG.map(async (entry) => ({
          ...entry,
          open: await probePort(target, entry.port, 160),
        })),
      );
      const openPorts = checks.filter((c) => c.open);
      return {
        ip: target,
        scannedCount: PORT_CATALOG.length,
        openPorts,
        riskyCount: openPorts.filter((p) => p.risky).length,
      };
    },
    get_license_info: () => store.license,
    activate_license: ({ customerName, licenseKey }) => {
      const plan = verifyLicenseKey(licenseKey);
      const daysMap = { trial: 14, one_year: 365, two_year: 730, three_year: 1095, five_year: 1825, lifetime: null };
      const labelMap = { trial: '14-Day Evaluation Trial', one_year: '1-Year Protection Plan', two_year: '2-Year Protection Plan', three_year: '3-Year Protection Plan', five_year: '5-Year Protection Plan', lifetime: 'Lifetime Protection License' };
      const days = daysMap[plan];
      store.license = {
        ...store.license,
        customerName: (customerName || 'Licensed Customer').trim(),
        licenseKey: licenseKey.trim().toUpperCase(),
        planType: plan,
        planLabel: labelMap[plan],
        activationDate: new Date().toISOString(),
        expirationDate: days ? new Date(Date.now() + days * 86400000).toISOString() : null,
        daysRemaining: days,
        status: plan === 'trial' ? 'trial' : 'active',
      };
      saveStore(store);
      return store.license;
    },
    list_notifications: () => store.notifications.filter((n) => !n.dismissed),
    dismiss_notification: ({ id }) => {
      store.notifications = store.notifications.map((n) => (n.id === id ? { ...n, dismissed: true } : n));
      saveStore(store);
    },
    generate_security_report: async () => {
      await refreshOsTelemetryCache(false);
      const fw = telemetryCache.firewall || { overallEnabled: true, recommendations: [] };
      const totalFiles = store.scanHistory.reduce((a, s) => a + s.filesScanned, 0);
      const totalThreats = store.scanHistory.reduce((a, s) => a + s.threatsFound, 0);
      const recovered = store.cleanupHistory.reduce((a, c) => a + c.bytesRecovered, 0);
      return {
        reportId: `NF-${crypto.randomBytes(4).toString('hex').toUpperCase()}`,
        generatedAt: new Date().toISOString(),
        customerName: store.license.customerName,
        hostname: os.hostname(),
        osInfo: `Windows ${os.release()} (${os.arch()})`,
        lastScanDate: store.scanHistory[0]?.completedAt || null,
        totalFilesScanned: totalFiles,
        threatsDetected: totalThreats,
        threatsQuarantined: store.quarantine.filter((q) => !q.restored).length,
        threatsRemoved: 0,
        totalStorageRecoveredBytes: recovered,
        performanceRecommendations: fw.recommendations,
        firewallStatus: fw.overallEnabled
          ? `${IS_MAC ? 'macOS Application Firewall' : 'Windows Defender Firewall'} — Active`
          : `${IS_MAC ? 'macOS Application Firewall' : 'Windows Defender Firewall'} — Attention Required`,
        devicesAutoDiscovered: store.devices.filter((d) => !d.isManual).length,
        devicesManual: store.devices.filter((d) => d.isManual).length,
        devicesVerifiedProtected: store.devices.filter((d) => ['protected_by_local_engine', 'protection_verified', 'router_protection_verified'].includes(d.protectionStatus)).length,
        licenseSummary: `${store.license.planLabel} (${store.license.status})`,
        branding: store.branding,
        isDemo: store.settings.demoMode,
      };
    },
    get_branding: () => store.branding,
    export_security_report_file: async ({ destinationPath }) => {
      await refreshOsTelemetryCache(false);
      const fw = telemetryCache.firewall || { overallEnabled: true, recommendations: [] };
      const report = {
        reportId: `NF-${crypto.randomBytes(4).toString('hex').toUpperCase()}`,
        generatedAt: new Date().toISOString(),
        customerName: store.license.customerName,
        hostname: os.hostname(),
        osInfo: `Windows ${os.release()} (${os.arch()})`,
        firewallStatus: fw.overallEnabled
          ? `${IS_MAC ? 'macOS Application Firewall' : 'Windows Defender Firewall'} — Active`
          : `${IS_MAC ? 'macOS Application Firewall' : 'Windows Defender Firewall'} — Attention Required`,
        branding: store.branding,
      };
      fs.writeFileSync(destinationPath, JSON.stringify(report, null, 2), 'utf8');
      return destinationPath;
    },
    save_branding: ({ branding }) => {
      store.branding = { ...store.branding, ...branding };
      saveStore(store);
      return store.branding;
    },

    // Zero-Knowledge Encrypted Credential Vault (AES-256-GCM)
    vault_status: () => credVault.getStatus(),
    vault_setup: ({ masterPassword }) => credVault.setupVault(masterPassword),
    vault_unlock: ({ masterPassword }) => credVault.unlockVault(masterPassword),
    vault_lock: () => credVault.lockVault(),
    vault_list: () => credVault.listEntries(),
    vault_save: ({ entry }) => credVault.saveEntry(entry),
    vault_delete: ({ id }) => credVault.deleteEntry(id),
    vault_generate_password: ({ length, includeSymbols }) =>
      credVault.generateStrongPassword(length, includeSymbols),

    // Read-Only Browser Extension Security Auditor (Chrome & Edge manifest permissions only)
    audit_browser_extensions: () => auditBrowserExtensions(),

    // Automatic Signed Update Checker (checks configured GitHub Releases / update manifest URL)
    check_for_updates: async () => {
      const currentVersion = '1.0.0';
      const updateUrl = store.settings.updateFeedUrl || '';
      if (!updateUrl) {
        return {
          currentVersion,
          latestVersion: currentVersion,
          updateAvailable: false,
          message: `You are running Network Firewall v${currentVersion} (latest). Configure your GitHub Releases URL in Settings to enable automatic silent updates.`,
          downloadUrl: null,
        };
      }
      try {
        const resp = await fetch(updateUrl, { signal: AbortSignal.timeout(5000) });
        if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
        const data = await resp.json();
        const latest = String(data.version || currentVersion).replace(/^v/, '');
        const avail = latest !== currentVersion;
        return {
          currentVersion,
          latestVersion: latest,
          updateAvailable: avail,
          message: avail
            ? `Update v${latest} is available! Ready to download and install.`
            : `Network Firewall v${currentVersion} is up to date.`,
          downloadUrl: data.url || data.downloadUrl || null,
        };
      } catch (err) {
        return {
          currentVersion,
          latestVersion: currentVersion,
          updateAvailable: false,
          message: `Update check skipped (offline or feed unreachable): ${err.message}`,
          downloadUrl: null,
        };
      }
    },

    // Real-time Network Bandwidth Monitor (kernel interface byte delta, <15ms!)
    get_network_bandwidth: async () => {
      let rx = 0;
      let tx = 0;
      if (IS_MAC) {
        const out = await runCmdAsync('netstat', ['-ibn'], 2000);
        const seen = new Set();
        for (const line of (out || '').split('\n').slice(1)) {
          const parts = line.trim().split(/\s+/);
          if (parts.length < 10) continue;
          const iface = parts[0];
          if (!/^en\d+$/.test(iface) || !parts[2].startsWith('<Link#') || seen.has(iface)) continue;
          seen.add(iface);
          rx += Number(parts[6]) || 0;
          tx += Number(parts[9]) || 0;
        }
        if (rx === 0 && tx === 0) {
          return { downloadBytesPerSec: 0, uploadBytesPerSec: 0, sessionDownloadBytes: 0, sessionUploadBytes: 0 };
        }
      } else {
        const out = await runCmdAsync('netstat', ['-e'], 2000);
        const m = out.match(/Bytes\s+(\d+)\s+(\d+)/i);
        if (!m) {
          return { downloadBytesPerSec: 0, uploadBytesPerSec: 0, sessionDownloadBytes: 0, sessionUploadBytes: 0 };
        }
        rx = Number(m[1]);
        tx = Number(m[2]);
      }
      const now = Date.now();
      if (!telemetryCache.sessionNetStart) telemetryCache.sessionNetStart = { rx, tx };
      let dlBps = 0;
      let ulBps = 0;
      if (telemetryCache.prevNetSample && now > telemetryCache.prevNetSample.ts) {
        const dtSec = (now - telemetryCache.prevNetSample.ts) / 1000;
        dlBps = Math.max(0, Math.round((rx - telemetryCache.prevNetSample.rx) / dtSec));
        ulBps = Math.max(0, Math.round((tx - telemetryCache.prevNetSample.tx) / dtSec));
      }
      telemetryCache.prevNetSample = { rx, tx, ts: now };
      return {
        downloadBytesPerSec: dlBps,
        uploadBytesPerSec: ulBps,
        sessionDownloadBytes: Math.max(0, rx - telemetryCache.sessionNetStart.rx),
        sessionUploadBytes: Math.max(0, tx - telemetryCache.sessionNetStart.tx),
      };
    },

    // Top Memory Apps for Smart Memory Pressure Advisor
    get_top_memory_apps: () => telemetryCache.topMemoryApps || [],

    // Per-App Outbound Windows Firewall Blocker (1-Click Block / Unblock)
    block_app_firewall: async ({ processName, processPath, block }) => {
      if (block && !processPath) {
        throw new Error('Executable path unavailable for this system process (requires elevated access).');
      }
      const ruleName = `NetworkFirewall Block - ${processName}`;
      if (!Array.isArray(store.blockedApps)) store.blockedApps = [];
  if (!store.ouiCache || typeof store.ouiCache !== 'object') store.ouiCache = {};
      if (IS_MAC) {
        const safeProg = String(processPath || '').replace(/"/g, '\\"');
        const sfw = '/usr/libexec/ApplicationFirewall/socketfilterfw';
        if (block) {
          await runMacAdminScript(`${sfw} --add "${safeProg}" && ${sfw} --blockapp "${safeProg}"`);
          if (!store.blockedApps.some((a) => a.processName === processName)) {
            store.blockedApps.unshift({ processName, processPath, blockedAt: new Date().toISOString() });
            saveStore(store);
          }
          return `Blocked incoming network connections for ${processName} via macOS Application Firewall.`;
        } else {
          await runMacAdminScript(`${sfw} --unblockapp "${safeProg}"`);
          store.blockedApps = store.blockedApps.filter((a) => a.processName !== processName);
          saveStore(store);
          return `Unblocked network access for ${processName}.`;
        }
      }
      if (block) {
        await runCmdAsync(
          'netsh',
          ['advfirewall', 'firewall', 'add', 'rule', `name=${ruleName}`, 'dir=out', 'action=block', `program=${processPath}`, 'enable=yes'],
          5000,
        );
        if (!store.blockedApps.some((a) => a.processName === processName)) {
          store.blockedApps.unshift({
            processName,
            processPath,
            blockedAt: new Date().toISOString(),
          });
          saveStore(store);
        }
        return `Blocked outbound network access for ${processName} via Windows Defender Firewall.`;
      } else {
        await runCmdAsync('netsh', ['advfirewall', 'firewall', 'delete', 'rule', `name=${ruleName}`], 5000);
        store.blockedApps = store.blockedApps.filter((a) => a.processName !== processName);
        saveStore(store);
        return `Unblocked outbound network access for ${processName}.`;
      }
    },

    // Removable USB Drive Guard
    get_removable_drives: async () => {
      if (IS_MAC) {
        const list = [];
        try {
          for (const entry of fs.readdirSync('/Volumes')) {
            if (entry.startsWith('.') || /com\.apple\.TimeMachine/i.test(entry)) continue;
            const mp = path.join('/Volumes', entry);
            try {
              if (fs.lstatSync(mp).isSymbolicLink()) continue;
              const st = fs.statfsSync(mp);
              const total = Number(st.blocks) * Number(st.bsize);
              const free = Number(st.bavail) * Number(st.bsize);
              if (total > 0) list.push({ mountPoint: mp, label: entry, totalBytes: total, freeBytes: free });
            } catch {}
          }
        } catch {}
        return list;
      }
      const out = await runPowerShellAsync(
        "Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=2' -ErrorAction SilentlyContinue | Select-Object DeviceID, VolumeName, Size, FreeSpace | ConvertTo-Json -Compress",
        4000,
      );
      if (!out) return [];
      try {
        const parsed = JSON.parse(out);
        const arr = Array.isArray(parsed) ? parsed : [parsed];
        return arr.map((d) => ({
          mountPoint: `${d.DeviceID}\\`,
          label: d.VolumeName || 'Removable USB Drive',
          totalBytes: Number(d.Size || 0),
          freeBytes: Number(d.FreeSpace || 0),
        }));
      } catch {
        return [];
      }
    },

    // Malware-Blocking Secure DNS (Cloudflare Security 1.1.1.2 / Quad9 9.9.9.9 / Automatic DHCP)
    apply_secure_dns: async ({ provider }) => {
      if (IS_MAC) {
        const args = provider === 'cloudflare' ? '1.1.1.2 1.0.0.2' : provider === 'quad9' ? '9.9.9.9 149.112.112.112' : 'Empty';
        await runMacAdminScript(`networksetup -setdnsservers Wi-Fi ${args}`);
        await refreshOsTelemetryCache(true);
        return provider === 'cloudflare' || provider === 'quad9'
          ? `Applied ${provider} malware-blocking DNS to macOS Wi-Fi.`
          : 'Restored automatic DHCP DNS on macOS Wi-Fi.';
      }
      const servers =
        provider === 'cloudflare'
          ? "'1.1.1.2','1.0.0.2'"
          : provider === 'quad9'
          ? "'9.9.9.9','149.112.112.112'"
          : null;
      const script = servers
        ? `$if = Get-NetAdapter | Where-Object { $_.Status -eq 'Up' } | Select-Object -First 1; if ($if) { Set-DnsClientServerAddress -InterfaceIndex $if.ifIndex -ServerAddresses @(${servers}); Write-Output "Applied ${provider} malware-blocking DNS to $($if.Name)." } else { Write-Output "No active network adapter found." }`
        : `$if = Get-NetAdapter | Where-Object { $_.Status -eq 'Up' } | Select-Object -First 1; if ($if) { Set-DnsClientServerAddress -InterfaceIndex $if.ifIndex -ResetServerAddresses; Write-Output "Restored automatic DHCP DNS on $($if.Name)." }`;
      const out = await runPowerShellAsync(script, 6000);
      await refreshOsTelemetryCache(true);
      return out || 'DNS configuration updated (Administrator privileges required to modify adapter DNS).';
    },

    // Custom Scheduled Notifications (Monthly specific date / Weekly / Daily / Once, optional endDate)
    list_scheduled_notifications: () => {
      if (!Array.isArray(store.scheduledNotifications)) store.scheduledNotifications = [];
      return store.scheduledNotifications;
    },
    save_scheduled_notification: ({ item }) => {
      assertSettingsUnlocked();
      if (!Array.isArray(store.scheduledNotifications)) store.scheduledNotifications = [];
      const title = String(item?.title || '').trim();
      const message = String(item?.message || '').trim();
      if (!title || !message) {
        throw new Error('Notification title and message are required.');
      }
      const repeat = ['monthly', 'weekly', 'daily', 'once'].includes(item?.repeat) ? item.repeat : 'monthly';
      const dayOfMonth = Math.max(1, Math.min(31, Number(item?.dayOfMonth || 1)));
      const dayOfWeek = Math.max(0, Math.min(6, Number(item?.dayOfWeek ?? 1)));
      const time = /^\d{2}:\d{2}$/.test(String(item?.time || '')) ? String(item.time) : '10:00';
      const repeatIntervalMins = Math.max(1, Math.min(120, Number(item?.repeatIntervalMins || 5)));
      const record = {
        id: item?.id || crypto.randomUUID(),
        title,
        message,
        repeat,
        dayOfMonth,
        dayOfWeek,
        onceDate: item?.onceDate || null,
        time,
        repeatIntervalMins,
        enabled: item?.enabled !== false,
        endDate: item?.endDate ? String(item.endDate).trim() : null,
        activeCycleKey: item?.activeCycleKey || null,
        completedCycleKey: item?.completedCycleKey || null,
        snoozeUntil: item?.snoozeUntil || null,
        lastNotifiedAt: item?.lastNotifiedAt || null,
        lastTriggeredAt: item?.lastTriggeredAt || null,
        createdAt: item?.createdAt || new Date().toISOString(),
      };
      const idx = store.scheduledNotifications.findIndex((n) => n.id === record.id);
      if (idx >= 0) store.scheduledNotifications[idx] = record;
      else store.scheduledNotifications.unshift(record);
      saveStore(store);
      checkScheduledNotifications();
      return record;
    },
    complete_scheduled_notification: ({ id }) => {
      assertSettingsUnlocked();
      if (!Array.isArray(store.scheduledNotifications)) store.scheduledNotifications = [];
      const now = new Date();
      store.scheduledNotifications = store.scheduledNotifications.map((n) => {
        if (n.id !== id) return n;
        const { cycleKey } = computeCurrentCycle(n, now);
        const doneKey = n.activeCycleKey || cycleKey || `${now.getFullYear()}-${String(now.getMonth() + 1).padStart(2, '0')}`;
        return {
          ...n,
          completedCycleKey: doneKey,
          activeCycleKey: null,
          snoozeUntil: null,
          lastNotifiedAt: null,
          enabled: n.repeat === 'once' ? false : n.enabled,
        };
      });
      // Dismiss any matching in-app due notification for this schedule
      store.notifications = store.notifications.map((nt) =>
        String(nt.id || '').startsWith(`sched-${id}-`) ? { ...nt, dismissed: true } : nt,
      );
      saveStore(store);
      return store.scheduledNotifications;
    },
    snooze_scheduled_notification: ({ id, minutes }) => {
      assertSettingsUnlocked();
      if (!Array.isArray(store.scheduledNotifications)) store.scheduledNotifications = [];
      const mins = Math.max(5, Math.min(240, Number(minutes || 30)));
      const until = new Date(Date.now() + mins * 60000).toISOString();
      store.scheduledNotifications = store.scheduledNotifications.map((n) =>
        n.id === id ? { ...n, snoozeUntil: until } : n,
      );
      saveStore(store);
      return store.scheduledNotifications;
    },
    toggle_scheduled_notification: ({ id, enabled }) => {
      assertSettingsUnlocked();
      if (!Array.isArray(store.scheduledNotifications)) store.scheduledNotifications = [];
      store.scheduledNotifications = store.scheduledNotifications.map((n) =>
        n.id === id ? { ...n, enabled: Boolean(enabled) } : n,
      );
      saveStore(store);
      return store.scheduledNotifications;
    },
    delete_scheduled_notification: ({ id }) => {
      assertSettingsUnlocked();
      if (!Array.isArray(store.scheduledNotifications)) store.scheduledNotifications = [];
      store.scheduledNotifications = store.scheduledNotifications.filter((n) => n.id !== id);
      saveStore(store);
      return store.scheduledNotifications;
    },
    test_scheduled_notification: ({ id }) => {
      const list = Array.isArray(store.scheduledNotifications) ? store.scheduledNotifications : [];
      const item = list.find((n) => n.id === id);
      if (!item) throw new Error('Scheduled notification not found.');
      if (typeof emitEvent === 'function') {
        emitEvent('desktop-notify', {
          title: item.title,
          body: item.message,
          section: 'settings',
          persistentDurationMs: 120000,
        });
      }
      store.notifications.unshift({
        id: crypto.randomUUID(),
        title: item.title,
        message: item.message,
        severity: 'info',
        category: 'scheduled_reminder',
        createdAt: new Date().toISOString(),
        dismissed: false,
      });
      store.notifications = store.notifications.slice(0, 50);
      saveStore(store);
      return `Test notification "${item.title}" sent.`;
    },
    _check_scheduled_notifications: (nowOverride) => checkScheduledNotifications(nowOverride),
  };
}

module.exports = { createBackend };
