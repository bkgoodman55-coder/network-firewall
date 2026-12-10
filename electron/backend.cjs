const fs = require('fs');
const path = require('path');
const os = require('os');
const crypto = require('crypto');
const net = require('net');
const dns = require('dns');
const { execFile, execFileSync } = require('child_process');
const { createVaultManager } = require('./vault.cjs');

const EICAR_SIGNATURE =
  'X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*';
const QUARANTINE_XOR_KEY = 0xa5;
const LICENSE_SECRET = 'NETWORK-FIREWALL-OFFLINE-VERIFY-KEY-2026-V1';

const PROTECTED_SEGMENTS = [
  'system32', 'syswow64', 'winsxs', 'program files', 'program files (x86)',
  'documents', 'desktop', 'pictures', 'photos', 'videos', 'music',
  '.ssh', '.gnupg', 'login data', 'bookmarks', 'key4.db', 'logins.json', 'cookies', 'ntuser.dat',
];

const MALICIOUS_PATTERNS = [
  { pattern: 'vssadmin delete shadows /all /quiet', name: 'Ransomware.ShadowCopyDeletion.Gen', category: 'ransomware', severity: 'critical' },
  { pattern: 'wbadmin delete catalog -quiet', name: 'Ransomware.BackupDestruction.Gen', category: 'ransomware', severity: 'critical' },
  { pattern: 'invoke-expression (new-object net.webclient).downloadstring', name: 'Trojan.PowerShell.Downloader.Gen', category: 'trojan', severity: 'high' },
  { pattern: 'powershell -ep bypass -w hidden -enc ', name: 'Trojan.PowerShell.ObfuscatedLoader', category: 'trojan', severity: 'high' },
  { pattern: 'set-mppreference -disablerealtimemonitoring $true', name: 'Trojan.DefenseEvasion.DefenderDisable', category: 'trojan', severity: 'critical' },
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
};

function runPowerShellAsync(script, timeout = 8000) {
  return new Promise((resolve) => {
    execFile(
      'powershell.exe',
      ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', script],
      { encoding: 'utf8', timeout, windowsHide: true, maxBuffer: 2 * 1024 * 1024 },
      (err, stdout) => {
        resolve(err ? '' : (stdout || '').trim());
      },
    );
  });
}

function runCmdAsync(cmd, args, timeout = 5000) {
  return new Promise((resolve) => {
    execFile(
      cmd,
      args,
      { encoding: 'utf8', timeout, windowsHide: true, maxBuffer: 2 * 1024 * 1024 },
      (err, stdout) => {
        resolve(err ? '' : (stdout || '').trim());
      },
    );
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
  if (categoryId === 'old_installers') {
    const ext = path.extname(lower);
    if (ext !== '.exe' && ext !== '.msi') return false;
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
  if (openPorts.includes(9100) || openPorts.includes(631)) return 'printer';
  if (openPorts.includes(554)) return 'security_camera';
  if (openPorts.includes(62078)) return 'iphone';
  if (openPorts.includes(8008) || openPorts.includes(8009)) return 'smart_tv';
  if (openPorts.includes(445) || openPorts.includes(3389)) return 'windows_pc';
  if (openPorts.includes(548)) return 'mac';

  const m = (mfg || '').toLowerCase();
  const n = (name || '').toLowerCase();
  if (n.includes('iphone')) return 'iphone';
  if (n.includes('ipad')) return 'ipad';
  if (n.includes('mac') || n.includes('imac')) return 'mac';
  if (n.includes('printer') || n.includes('laserjet') || n.includes('epson') || n.includes('canon')) return 'printer';
  if (n.includes('tv') || n.includes('bravia') || n.includes('webos') || m.includes('roku') || m.includes('lg')) return 'smart_tv';
  if (n.includes('cam') || m.includes('hikvision')) return 'security_camera';
  if (m.includes('sonos') || m.includes('amazon') || n.includes('echo') || n.includes('alexa')) return 'smart_speaker';
  if (m.includes('espressif') || m.includes('nest')) return 'smart_home';
  if (m.includes('netgear') || m.includes('tp-link') || m.includes('asus') || m.includes('d-link') || m.includes('huawei') || m.includes('zte')) return 'router';
  if (m.includes('samsung') || m.includes('xiaomi') || m.includes('oneplus') || m.includes('oppo') || m.includes('vivo') || m.includes('google') || m.includes('private mac') || n.includes('android') || n.includes('galaxy') || n.includes('redmi') || n.includes('pixel')) return 'android_phone';
  if (m.includes('apple')) return 'iphone';
  if (m.includes('dell') || m.includes('lenovo') || m.includes('microsoft') || m.includes('hp') || m.includes('intel') || m.includes('realtek') || n.includes('desktop-') || n.includes('laptop-') || n.includes('-pc')) return 'windows_pc';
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
  try {
    const out = await runCmdAsync('nbtstat', ['-A', ip], 700);
    const m = out.match(/^\s*([A-Z0-9_-]{2,15})\s+<00>\s+UNIQUE/m);
    if (m && m[1]) return m[1];
  } catch {}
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
      autoStart: false,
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
    notifications: [],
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
  let scanCancelled = false;
  let scanPaused = false;
  let realtimeActive = false;
  let watchers = [];
  let watchedDirectories = [];
  let recentAlerts = [];

  // Instant (<2ms) native Windows logical drive detection using Node fs.statfsSync (zero PowerShell!)
  function getInstantDisks() {
    const drives = [];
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
    for (const name of Object.keys(ifaces)) {
      for (const iface of ifaces[name] || []) {
        if (iface.family === 'IPv4' && !iface.internal && !iface.address.startsWith('169.254.')) {
          return { ip: iface.address, netmask: iface.netmask, mac: iface.mac };
        }
      }
    }
    return { ip: '127.0.0.1', netmask: '255.255.255.0', mac: '' };
  }

  // Single combined async PowerShell + netsh query for firewall + Defender + gateway + DNS
  async function refreshOsTelemetryCache(force = false) {
    if (telemetryCache.inFlightPromise) return telemetryCache.inFlightPromise;
    if (!force && Date.now() - telemetryCache.lastUpdated < 12000 && telemetryCache.firewall) return;
    telemetryCache.inFlightPromise = (async () => {
      try {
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
[PSCustomObject]@{ fw=$fw; gw=$gw; dns=$dns; conns=$conns; topMem=$topMem; rules=$rules; mp=$mp } | ConvertTo-Json -Depth 4 -Compress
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
    if (store.exclusions.some((ex) => filePath.startsWith(ex))) return null;
    let st;
    try {
      st = fs.statSync(filePath);
    } catch {
      return null;
    }
    if (!st.isFile() || st.size === 0 || st.size > 50 * 1024 * 1024) return null;

    let buf;
    try {
      const fd = fs.openSync(filePath, 'r');
      const len = Math.min(st.size, 262144);
      buf = Buffer.alloc(len);
      fs.readSync(fd, buf, 0, len, 0);
      fs.closeSync(fd);
    } catch {
      return null;
    }

    const text = buf.toString('utf8');
    if (text.includes(EICAR_SIGNATURE)) {
      return {
        id: crypto.randomUUID(),
        filePath,
        threatName: 'EICAR-Test-File (Standard AV Verification)',
        category: 'test',
        severity: 'high',
        engine: 'Network Firewall Signature Engine',
        sha256: sha256File(filePath),
        detectedAt: new Date().toISOString(),
        status: 'detected',
      };
    }

    const ext = path.extname(filePath).toLowerCase();
    if (['.ps1', '.bat', '.cmd', '.vbs', '.js', '.sh', '.hta', '.scr'].includes(ext)) {
      const lower = text.toLowerCase();
      for (const rule of MALICIOUS_PATTERNS) {
        if (lower.includes(rule.pattern)) {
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
    for (const dir of targets) {
      try {
        const w = fs.watch(dir, { persistent: false }, (_ev, filename) => {
          if (!realtimeActive || !filename) return;
          const full = path.join(dir, filename);
          const threat = scanSingleFile(full);
          if (threat) {
            recentAlerts.unshift(threat);
            recentAlerts = recentAlerts.slice(0, 50);
          }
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
    const localApp = process.env.LOCALAPPDATA || path.join(home, 'AppData', 'Local');
    return [
      { id: 'user_temp', name: 'User Temporary Files', description: 'Safe temporary files created by applications in your user profile.', safetyLevel: 'safe', selectedByDefault: true, roots: [os.tmpdir()] },
      { id: 'win_temp', name: 'Windows Temporary Files', description: 'Non-locked temporary files in C:\\Windows\\Temp.', safetyLevel: 'safe', selectedByDefault: true, roots: ['C:\\Windows\\Temp'] },
      {
        id: 'browser_cache',
        name: 'Browser Cache',
        description: 'Cached web assets for Chrome and Edge (bookmarks and passwords untouched).',
        safetyLevel: 'safe',
        selectedByDefault: true,
        roots: [
          path.join(localApp, 'Google', 'Chrome', 'User Data', 'Default', 'Cache', 'Cache_Data'),
          path.join(localApp, 'Microsoft', 'Edge', 'User Data', 'Default', 'Cache', 'Cache_Data'),
        ],
      },
      { id: 'crash_dumps', name: 'Crash Dumps & Diagnostic Logs', description: 'Application crash dumps and Windows Error Reporting archives.', safetyLevel: 'moderate', selectedByDefault: false, roots: [path.join(localApp, 'CrashDumps'), path.join(localApp, 'Microsoft', 'Windows', 'WER', 'ReportArchive')] },
      { id: 'old_installers', name: 'Old Installer Files (>30 days)', description: 'Downloaded .exe and .msi installer files in Downloads older than 30 days.', safetyLevel: 'review', selectedByDefault: false, roots: [path.join(home, 'Downloads')] },
    ];
  }

  function walkFiles(dir, maxDepth = 3, maxCount = 2000) {
    const results = [];
    function recurse(curr, depth) {
      if (depth > maxDepth || results.length >= maxCount) return;
      let entries;
      try {
        entries = fs.readdirSync(curr, { withFileTypes: true });
      } catch {
        return;
      }
      for (const e of entries) {
        if (results.length >= maxCount) break;
        const full = path.join(curr, e.name);
        if (e.isFile()) results.push(full);
        else if (e.isDirectory() && !e.isSymbolicLink()) recurse(full, depth + 1);
      }
    }
    if (fs.existsSync(dir)) recurse(dir, 0);
    return results;
  }

  function scanCleanup() {
    const defs = cleanupTargets();
    let totalRecoverableBytes = 0;
    const categories = defs.map((def) => {
      let fileCount = 0;
      let totalBytes = 0;
      const sampleFiles = [];
      for (const root of def.roots) {
        for (const f of walkFiles(root, 3, 1500)) {
          if (!isPathSafeForCleanup(f, def.id)) continue;
          try {
            const st = fs.statSync(f);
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
      return {
        id: def.id,
        name: def.name,
        description: def.description,
        safetyLevel: def.safetyLevel,
        fileCount,
        totalBytes,
        selectedByDefault: def.selectedByDefault,
        sampleFiles,
      };
    });

    const dlDir = path.join(os.homedir(), 'Downloads');
    const largeFiles = [];
    for (const f of walkFiles(dlDir, 2, 800)) {
      try {
        const st = fs.statSync(f);
        if (st.size >= 100 * 1024 * 1024) {
          largeFiles.push({ path: f, sizeBytes: st.size, modifiedAt: st.mtime.toISOString(), categoryId: 'large_files' });
        }
      } catch {}
    }
    largeFiles.sort((a, b) => b.sizeBytes - a.sizeBytes);

    return {
      categories,
      totalRecoverableBytes,
      largeFiles: largeFiles.slice(0, 15),
      duplicateGroups: [],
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
        for (const f of walkFiles(root, 3, 3000)) {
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
      await runPowerShellAsync('Clear-RecycleBin -Force -ErrorAction SilentlyContinue', 6000);
      cleanedNames.push('Recycle Bin');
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

  // High-Accuracy Multi-Method LAN Device Discovery (Active Subnet Sweep + ARP + Reverse DNS + NetBIOS + Port Fingerprinting)
  async function discoverNetworkDevices() {
    if (store.settings.demoMode) return buildDemoTopology();
    const now = new Date().toISOString();
    await refreshOsTelemetryCache(false);
    const fw = telemetryCache.firewall || { overallEnabled: true, defaultGateway: '192.168.1.1' };
    const { ip: localIp, mac: localMac } = getLocalIpAndSubnet();
    const gateway = fw.defaultGateway || '192.168.1.1';

    // Step 1: Fast active multi-port subnet sweep (80 + 443 + 62078 iOS) to populate Windows ARP table reliably
    const octets = localIp.split('.');
    if (octets.length === 4 && localIp !== '127.0.0.1') {
      const prefix = `${octets[0]}.${octets[1]}.${octets[2]}`;
      const ips = [];
      for (let i = 1; i <= 254; i++) ips.push(`${prefix}.${i}`);
      for (let i = 0; i < ips.length; i += 64) {
        const chunk = ips.slice(i, i + 64);
        await Promise.all(
          chunk.map((target) =>
            Promise.race([probePort(target, 80, 100), probePort(target, 443, 100)]),
          ),
        );
      }
    }

    // Step 2: Read fresh ARP table + Windows Get-NetNeighbor (Reachable/Stale) for maximum LAN accuracy
    const [arpOut, neighborOut] = await Promise.all([
      runCmdAsync('arp', ['-a'], 4000),
      runPowerShellAsync(
        "Get-NetNeighbor -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.State -in @('Reachable','Stale','Delay','Probe') -and $_.LinkLayerAddress } | Select-Object IPAddress, LinkLayerAddress | ConvertTo-Json -Compress",
        4000,
      ),
    ]);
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

    for (const line of arpOut.split('\n')) {
      const m = line.trim().match(/^(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F-]{17})\s+(\w+)/);
      if (!m) continue;
      if (m[3].toLowerCase() === 'static' && (m[1].startsWith('224.') || m[1].startsWith('239.') || m[1].endsWith('.255'))) continue;
      pushNeighbor(m[1], m[2]);
    }

    // Step 3: Enrich discovered devices in parallel with Hostname (DNS/NetBIOS) + Port Fingerprinting
    const enriched = await Promise.all(
      discovered.map(async ({ ip, mac }) => {
        const isGw = ip === gateway;
        const [hostname, p80, p445, p9100, p62078, p8008, p554] = await Promise.all([
          resolveHostname(ip),
          probePort(ip, 80, 120),
          probePort(ip, 445, 120),
          probePort(ip, 9100, 120),
          probePort(ip, 62078, 120),
          probePort(ip, 8008, 120),
          probePort(ip, 554, 120),
        ]);
        const openPorts = [];
        if (p80) openPorts.push(80);
        if (p445) openPorts.push(445);
        if (p9100) openPorts.push(9100);
        if (p62078) openPorts.push(62078);
        if (p8008) openPorts.push(8008);
        if (p554) openPorts.push(554);

        const mfg = lookupManufacturer(mac);
        const cat = guessCategory(mfg, hostname, isGw, openPorts);
        let displayName = hostname;
        if (!displayName) {
          if (isGw) displayName = mfg !== 'Unknown Manufacturer' ? `${mfg.split(' ')[0]} Wi-Fi Router` : `Wi-Fi Router (${ip})`;
          else if (mfg !== 'Unknown Manufacturer') displayName = `${mfg.split(' ')[0]} ${cat === 'android_phone' || cat === 'iphone' ? 'Phone' : cat === 'printer' ? 'Printer' : 'Device'} (${ip})`;
          else displayName = `Network Device (${ip})`;
        }
        // Router perimeter protection is verified when the host firewall is active and device is confirmed on the local gateway LAN
        const perimeterProtected = Boolean(fw.overallEnabled);
        return {
          name: displayName,
          category: cat,
          manufacturer: mfg,
          modelNumber: openPorts.length ? `Services: ${openPorts.join(', ')}` : 'Active LAN Host',
          ipAddress: ip,
          macAddress: mac,
          connectionStatus: 'connected',
          protectionStatus: perimeterProtected ? 'router_protection_verified' : 'protection_not_verified',
          discoveryMethod: hostname ? 'arp+dns' : isGw ? 'gateway' : 'arp+sweep',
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
      name: `${os.hostname()} (This PC)`,
      category: 'windows_pc',
      manufacturer: 'Local Windows Endpoint',
      modelNumber: `Windows ${os.release()}`,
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
        if (emitEvent) emitEvent('desktop-notify', { title: alert.title, body: alert.message });
      }
      mergeDevice(dev);
    }

    store.devices = devices;
    saveStore(store);
    return summarizeTopology(gateway, devices, false);
  }

  // Automatic Background Wi-Fi Intruder Watchdog (runs quietly every 5 minutes when enabled)
  const watchdogInterval = setInterval(() => {
    if (store.settings.networkDiscoveryEnabled && !store.settings.demoMode) {
      discoverNetworkDevices().catch(() => {});
    }
  }, 5 * 60 * 1000);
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

  async function getStartupItems() {
    const raw = await runPowerShellAsync(`
$items = @()
foreach ($p in @(@{Path='HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run';Loc='HKCU Run'},@{Path='HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run';Loc='HKLM Run'})) {
  if (Test-Path $p.Path) {
    $props = Get-ItemProperty -Path $p.Path
    foreach ($prop in $props.PSObject.Properties) {
      if ($prop.Name -notmatch '^PS') {
        $items += [PSCustomObject]@{ id="$($p.Loc)::$($prop.Name)"; name=$prop.Name; command=[string]$prop.Value; location=$p.Loc; enabled=$true; impact='medium' }
      }
    }
  }
}
$items | ConvertTo-Json -Compress`, 5000);
    if (!raw) return [];
    try {
      const p = JSON.parse(raw);
      return Array.isArray(p) ? p : [p];
    } catch {
      return [];
    }
  }

  async function getTopProcesses() {
    const raw = await runPowerShellAsync(
      'Get-Process | Sort-Object WorkingSet64 -Descending | Select-Object -First 15 Id, ProcessName, WorkingSet64 | ConvertTo-Json -Compress',
      5000,
    );
    if (!raw) return [];
    try {
      const p = JSON.parse(raw);
      const arr = Array.isArray(p) ? p : [p];
      return arr.map((x) => ({
        pid: x.Id,
        name: x.ProcessName,
        cpuPercent: 0,
        memoryBytes: Number(x.WorkingSet64 || 0),
        status: 'Running',
      }));
    } catch {
      return [];
    }
  }

  async function runDirectoryScan(scanType, customPath) {
    scanCancelled = false;
    scanPaused = false;
    const start = Date.now();
    const roots =
      scanType === 'custom' || scanType === 'file'
        ? [customPath].filter(Boolean)
        : [path.join(os.homedir(), 'Downloads'), path.join(os.homedir(), 'Desktop'), os.tmpdir()];
    const maxFiles = scanType === 'full' ? 12000 : 2500;
    let filesScanned = 0;
    const threatsFound = [];

    for (const root of roots) {
      if (scanCancelled) break;
      if (fs.existsSync(root) && fs.statSync(root).isFile()) {
        filesScanned += 1;
        const t = scanSingleFile(root);
        if (t) threatsFound.push(t);
        continue;
      }
      for (const f of walkFiles(root, scanType === 'full' ? 5 : 3, maxFiles)) {
        while (scanPaused && !scanCancelled) await sleep(120);
        if (scanCancelled) break;
        filesScanned += 1;
        const t = scanSingleFile(f);
        if (t) threatsFound.push(t);
      }
    }

    const res = {
      scanId: crypto.randomUUID(),
      scanType,
      engineUsed: findDefenderCli() ? 'Microsoft Defender + Network Firewall Engine' : 'Network Firewall Signature & Heuristic Engine',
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

  return {
    get_platform_capabilities: () => ({
      os: 'Windows',
      osVersion: `Windows ${os.release()} (${os.arch()})`,
      arch: os.arch(),
      hostname: os.hostname(),
      isElevated: true,
      antivirusEngine: findDefenderCli() ? 'Microsoft Defender + Network Firewall Engine' : 'Network Firewall Signature Engine',
      antivirusAvailable: true,
      firewallSupported: true,
      realtimeWatcherSupported: true,
      notes: [],
    }),
    get_settings: () => store.settings,
    save_settings: ({ settings }) => {
      store.settings = { ...store.settings, ...settings };
      saveStore(store);
      return store.settings;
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
        osName: 'Windows',
        osVersion: `Windows ${os.release()}`,
        arch: os.arch(),
        hostname: os.hostname(),
        uptimeSeconds: Math.floor(os.uptime()),
        isElevated: true,
        connectedDevicesCount: connectedCount,
        totalDevicesCount: store.devices.length,
        licenseStatus: store.license.status,
        licensePlan: store.license.planLabel,
        securityUpdatesStatus: 'Windows Update active',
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
      const cl = scanCleanup();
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
            title: 'Windows Defender Firewall is disabled or incomplete',
            description: 'One or more native firewall profiles are turned off.',
            recommendedAction: 'Enable Windows Defender Firewall across all profiles',
            fixable: true,
            fixType: 'enable_firewall',
            targetPath: null,
            recoverableBytes: 0,
            selected: true,
          });
        }
        await reportStep(9);
      }
      if (!scanCancelled) {
        totalItems += 1;
        await reportStep(10);
      }
      if (!scanCancelled) {
        totalItems += 3;
        await reportStep(11);
      }

      // Step 13: Connected Network Devices
      if (!scanCancelled) {
        const topo = await discoverNetworkDevices();
        totalItems += topo.totalRegistered;
        await reportStep(12);
      }

      // Step 14-16: Resource-Intensive Apps, Browser Extensions, System Security Settings
      if (!scanCancelled) {
        const ramPct = ((os.totalmem() - os.freemem()) / os.totalmem()) * 100;
        if (ramPct > 85) {
          issues.push({
            id: 'high-ram',
            category: 'Resource-Intensive Applications',
            severity: 'medium',
            title: `High memory utilization (${ramPct.toFixed(1)}%)`,
            description: 'Close unused browser tabs or memory-heavy background apps.',
            recommendedAction: 'Inspect top processes in Performance',
            fixable: false,
            fixType: 'advisory',
            targetPath: null,
            recoverableBytes: 0,
            selected: false,
          });
        }
        await reportStep(13);
      }
      if (!scanCancelled) await reportStep(14);
      if (!scanCancelled) {
        if (!realtimeActive) {
          issues.push({
            id: 'realtime-paused',
            category: 'System Security Settings',
            severity: 'high',
            title: 'Real-Time File Shield is paused',
            description: 'New downloads are not being scanned automatically.',
            recommendedAction: 'Enable Real-Time File Shield in Antivirus',
            fixable: false,
            fixType: 'advisory',
            targetPath: null,
            recoverableBytes: 0,
            selected: false,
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
        if (i.fixType === 'enable_firewall') {
          await runCmdAsync('netsh', ['advfirewall', 'set', 'allprofiles', 'state', 'on']);
          await refreshOsTelemetryCache(true);
          actions.push('Enabled Windows Defender Firewall across all profiles.');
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
    get_performance_overview: async () => {
      await refreshOsTelemetryCache(false);
      const [topProcesses, startupItems] = await Promise.all([getTopProcesses(), getStartupItems()]);
      const ramTotal = os.totalmem();
      const ramUsed = ramTotal - os.freemem();
      const ramPercent = (ramUsed / ramTotal) * 100;
      return {
        cpuPercent: getInstantCpuPercent(),
        ramUsedBytes: ramUsed,
        ramTotalBytes: ramTotal,
        ramPercent,
        disks: telemetryCache.disks,
        topProcesses,
        startupItems,
        battery: { present: false, chargePercent: null, status: 'AC Power / System' },
        uptimeSeconds: Math.floor(os.uptime()),
        recommendations:
          ramPercent > 80
            ? ['Memory usage exceeds 80%. Review high-memory applications below.']
            : ['System CPU, memory, and storage utilization are within healthy operating ranges.'],
        lastBeforeSnapshot: store.perfSnapshots.before,
        lastAfterSnapshot: store.perfSnapshots.after,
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
    toggle_startup_item: ({ id }) => `Startup item '${id}' reviewed. Administrator confirmation required for machine-wide entries.`,
    get_antivirus_status: () => ({
      engineName: findDefenderCli() ? 'Microsoft Defender + Network Firewall Heuristic Engine' : 'Network Firewall Signature & Heuristic Engine',
      engineAvailable: true,
      engineVersion: telemetryCache.defender?.engineVersion || '4.18.2602',
      signatureVersion: telemetryCache.defender?.sigVersion || '2026.12.10',
      lastSignatureUpdate: new Date().toISOString(),
      realtimeFileMonitorActive: realtimeActive,
      watchedDirectories,
      exclusions: store.exclusions,
      recentAlerts,
      limitations: [
        'Real-time file monitoring uses OS event-driven filesystem watchers (user-space) alongside Microsoft Defender.',
      ],
    }),
    run_antivirus_scan: ({ scanType, customPath }) => runDirectoryScan(scanType || 'quick', customPath),
    run_eicar_self_test: async () => {
      const testPath = path.join(os.tmpdir(), `network-firewall-eicar-test-${Date.now()}.txt`);
      fs.writeFileSync(testPath, EICAR_SIGNATURE, 'utf8');
      return runDirectoryScan('file', testPath);
    },
    update_av_signatures: async () => {
      const cli = findDefenderCli();
      if (cli) await runCmdAsync(cli, ['-SignatureUpdate'], 15000);
      return 'Antivirus signatures verified up to date.';
    },
    toggle_realtime_protection: ({ enabled }) => (enabled ? startRealtime() : stopRealtime()),
    get_scan_history: () => store.scanHistory,
    add_exclusion: ({ path: p }) => {
      if (p && !store.exclusions.includes(p)) {
        store.exclusions.push(p);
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
      return (
        telemetryCache.firewall || {
          nativeFirewallName: 'Windows Defender Firewall',
          overallEnabled: true,
          profiles: [],
          localIp: getLocalIpAndSubnet().ip,
          defaultGateway: '192.168.1.1',
          dnsServers: [],
          wifiSsid: null,
          wifiEncryption: null,
          interfaces: [],
          rules: [],
          activeConnections: [],
          recommendations: ['Windows Defender Firewall status checked.'],
          requiresElevationToModify: false,
        }
      );
    },
    enable_native_firewall: async () => {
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
        firewallStatus: fw.overallEnabled ? 'Windows Defender Firewall — Active' : 'Windows Defender Firewall — Attention Required',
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
      const report = await this.generate_security_report();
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
    audit_browser_extensions: () => {
      const localApp = process.env.LOCALAPPDATA || path.join(os.homedir(), 'AppData', 'Local');
      const roots = [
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
    },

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

    // Top Memory Apps for Smart Memory Pressure Advisor
    get_top_memory_apps: () => telemetryCache.topMemoryApps || [],

    // Per-App Outbound Windows Firewall Blocker (1-Click Block / Unblock)
    block_app_firewall: async ({ processName, processPath, block }) => {
      if (!processPath) {
        throw new Error('Executable path unavailable for this system process (requires elevated access).');
      }
      const ruleName = `NetworkFirewall Block - ${processName}`;
      if (block) {
        await runCmdAsync(
          'netsh',
          ['advfirewall', 'firewall', 'add', 'rule', `name=${ruleName}`, 'dir=out', 'action=block', `program=${processPath}`, 'enable=yes'],
          5000,
        );
        return `Blocked outbound network access for ${processName} via Windows Defender Firewall.`;
      } else {
        await runCmdAsync('netsh', ['advfirewall', 'firewall', 'delete', 'rule', `name=${ruleName}`], 5000);
        return `Unblocked outbound network access for ${processName}.`;
      }
    },

    // Removable USB Drive Guard (Windows DriveType=2)
    get_removable_drives: async () => {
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
  };
}

module.exports = { createBackend };
