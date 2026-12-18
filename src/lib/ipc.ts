import { invoke } from '@tauri-apps/api/core';
import type {
  AntivirusScanResult,
  AntivirusStatus,
  AppSettings,
  BrandingConfig,
  BrowserExtensionAudit,
  CleanupHistoryEntry,
  CleanupResult,
  CleanupScanSummary,
  FirewallOverview,
  LicenseInfo,
  LicensePlanType,
  ManualDeviceInput,
  NetworkDevice,
  NetworkTopologySummary,
  NotificationItem,
  OptimizationActionOptions,
  OptimizationActionResult,
  PerformanceOverview,
  PerformanceSnapshot,
  PlatformCapabilities,
  QuarantineItem,
  ScanHistoryEntry,
  ScheduledNotification,
  SecurityReport,
  SmartScanIssue,
  SmartScanResult,
  SystemOverview,
  VaultEntry,
  VaultStatus,
} from '@/types';

declare global {
  interface Window {
    networkFirewallDesktop?: {
      invoke: <T>(cmd: string, args?: Record<string, unknown>) => Promise<T>;
      windowControl?: (action: 'minimize' | 'maximize' | 'close') => Promise<void>;
      onSmartScanProgress?: (cb: (payload: import('@/types').SmartScanProgress) => void) => () => void;
      onAvScanProgress?: (
        cb: (payload: {
          scanType: string;
          filesScanned: number;
          threatsFound: number;
          currentFile: string;
          percent: number;
          paused: boolean;
          cancelled: boolean;
          completed: boolean;
        }) => void,
      ) => () => void;
      onTelemetryUpdated?: (cb: () => void) => () => void;
      onNavigate?: (cb: (section: import('@/types').NavSection) => void) => () => void;
    };
  }
}

export function isTauriRuntime(): boolean {
  return (
    typeof window !== 'undefined' &&
    ('__TAURI_INTERNALS__' in window || Boolean(window.networkFirewallDesktop))
  );
}

// Browser preview state (strictly labeled Demo/Preview when outside native Tauri desktop runtime)
let previewSettings: AppSettings = {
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
  demoMode: true,
  autoCheckUpdates: true,
  telemetryOptIn: false,
};

let previewBranding: BrandingConfig = {
  companyName: 'Network Firewall Security',
  logoDataUrl: null,
  supportPhone: '+1 (800) 555-0199',
  supportEmail: 'support@networkfirewall.example',
  website: 'https://networkfirewall.example',
  supportHours: 'Mon–Fri 8:00 AM – 8:00 PM EST (24/7 Critical Security Desk)',
};

let previewLicense: LicenseInfo = {
  customerName: 'Evaluation User',
  licenseKey: 'NF-TR-TRIAL001-PREVIEW',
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
  registeredHostname: 'Preview-Workstation',
  machineFingerprint: 'PREVIEW-HOST-FP01',
  offlineVerified: true,
  osSecurityNote:
    'Important: Application subscription expiration never disables Microsoft Defender, Windows Defender Firewall, or macOS native security.',
};

let previewDevices: NetworkDevice[] = [
  {
    id: 'demo-router',
    name: 'Home Wi-Fi 6E Gateway [Demo]',
    category: 'router',
    manufacturer: 'ASUS',
    modelNumber: 'RT-AXE7800',
    ipAddress: '192.168.1.1',
    macAddress: 'AC:9E:17:10:22:01',
    connectionStatus: 'connected',
    protectionStatus: 'demo_protected',
    discoveryMethod: 'demo',
    isManual: false,
    notes: 'Primary Wi-Fi router',
    lastDetectedAt: new Date().toISOString(),
    isDemo: true,
  },
  {
    id: 'demo-win',
    name: 'Workstation-Win11 [Demo]',
    category: 'windows_pc',
    manufacturer: 'Dell Technologies',
    modelNumber: 'XPS 15',
    ipAddress: '192.168.1.14',
    macAddress: '18:03:73:4A:91:BC',
    connectionStatus: 'connected',
    protectionStatus: 'demo_protected',
    discoveryMethod: 'demo',
    isManual: false,
    notes: '',
    lastDetectedAt: new Date().toISOString(),
    isDemo: true,
  },
  {
    id: 'demo-mac',
    name: 'MacBook Pro M4 [Demo]',
    category: 'mac',
    manufacturer: 'Apple Inc.',
    modelNumber: 'MacBookPro16,1',
    ipAddress: '192.168.1.18',
    macAddress: 'A4:83:E7:55:19:04',
    connectionStatus: 'connected',
    protectionStatus: 'demo_protected',
    discoveryMethod: 'demo',
    isManual: false,
    notes: '',
    lastDetectedAt: new Date().toISOString(),
    isDemo: true,
  },
  {
    id: 'demo-iphone',
    name: "Sarah's iPhone 16 [Demo]",
    category: 'iphone',
    manufacturer: 'Apple Inc.',
    modelNumber: 'iPhone 16 Pro',
    ipAddress: '192.168.1.23',
    macAddress: 'F0:18:98:88:12:A0',
    connectionStatus: 'connected',
    protectionStatus: 'demo_protected',
    discoveryMethod: 'demo',
    isManual: false,
    notes: '',
    lastDetectedAt: new Date().toISOString(),
    isDemo: true,
  },
  {
    id: 'demo-printer',
    name: 'Office LaserJet Printer [Demo]',
    category: 'printer',
    manufacturer: 'HP Inc.',
    modelNumber: 'M404dn',
    ipAddress: '192.168.1.45',
    macAddress: '3C:D9:2B:77:09:4F',
    connectionStatus: 'connected',
    protectionStatus: 'demo_protected',
    discoveryMethod: 'demo',
    isManual: true,
    notes: 'Manually registered demonstration printer',
    lastDetectedAt: new Date().toISOString(),
    isDemo: true,
  },
];

let previewQuarantine: QuarantineItem[] = [];
let previewExclusions: string[] = [];

async function call<T>(cmd: string, args?: Record<string, unknown>, fallback?: () => T): Promise<T> {
  if (typeof window !== 'undefined' && window.networkFirewallDesktop) {
    return window.networkFirewallDesktop.invoke<T>(cmd, args);
  }
  if (typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window) {
    return invoke<T>(cmd, args);
  }
  if (fallback) {
    return fallback();
  }
  throw new Error(`Command '${cmd}' requires the native desktop runtime.`);
}

export const api = {
  getPlatformCapabilities: () =>
    call<PlatformCapabilities>('get_platform_capabilities', undefined, () => ({
      os: 'Web Preview (Native Tauri Backend Required)',
      osVersion: 'Browser Preview Mode',
      arch: 'x86_64',
      hostname: 'Preview-Workstation',
      isElevated: false,
      antivirusEngine: 'Preview Mode (Run via Tauri Desktop for Microsoft Defender / ClamAV)',
      antivirusAvailable: true,
      firewallSupported: true,
      realtimeWatcherSupported: true,
      notes: ['Running in browser preview mode. Launch the Tauri desktop binary for live OS diagnostics.'],
    })),

  getSettings: () => call<AppSettings>('get_settings', undefined, () => ({ ...previewSettings })),

  saveSettings: (settings: AppSettings) =>
    call<AppSettings>('save_settings', { settings }, () => {
      previewSettings = { ...settings };
      return previewSettings;
    }),

  getSystemOverview: () =>
    call<SystemOverview>('get_system_overview', undefined, () => ({
      securityStatus: 'protected',
      securityScore: 94,
      antivirusStatus: 'Active & Monitoring [Demo]',
      antivirusEngine: 'Microsoft Defender + Network Firewall Engine',
      realtimeProtectionEnabled: true,
      firewallEnabled: true,
      firewallStatusLabel: 'Active',
      lastScanDate: new Date(Date.now() - 3600000).toISOString(),
      lastCleanupDate: new Date(Date.now() - 86400000).toISOString(),
      lastCleanupRecoveredBytes: 842_000_000,
      cpuUsagePercent: 14.2,
      cpuCores: 8,
      ramUsedBytes: 6_400_000_000,
      ramTotalBytes: 16_000_000_000,
      ramUsagePercent: 40.0,
      storageAvailableBytes: 312_000_000_000,
      storageTotalBytes: 512_000_000_000,
      disks: [
        {
          name: 'System SSD',
          mountPoint: 'C:\\',
          fileSystem: 'NTFS',
          totalBytes: 512_000_000_000,
          availableBytes: 312_000_000_000,
          usedBytes: 200_000_000_000,
          usagePercent: 39.1,
        },
      ],
      osName: 'Windows',
      osVersion: 'Windows 11 Pro (Preview)',
      arch: 'x86_64',
      hostname: 'Preview-Workstation',
      uptimeSeconds: 18420,
      isElevated: true,
      connectedDevicesCount: previewDevices.filter((d) => d.connectionStatus === 'connected').length,
      totalDevicesCount: previewDevices.length,
      licenseStatus: previewLicense.status,
      licensePlan: previewLicense.planLabel,
      securityUpdatesStatus: 'System security updates current',
      pendingUpdatesCount: 0,
      demoMode: previewSettings.demoMode,
    })),

  runSmartScan: () =>
    call<SmartScanResult>('run_smart_scan', undefined, () => ({
      scanId: 'demo-smart-1',
      startedAt: new Date(Date.now() - 4200).toISOString(),
      completedAt: new Date().toISOString(),
      durationMs: 4200,
      categoriesChecked: [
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
      ],
      totalItemsChecked: 14280,
      issues: [
        {
          id: 'cleanup-user_temp',
          category: 'Temporary Files',
          severity: 'low',
          title: 'User Temporary Files (214 files)',
          description: 'Safe temporary files created by applications.',
          recommendedAction: 'Clean safe temporary files',
          fixable: true,
          fixType: 'cleanup',
          targetPath: 'user_temp',
          recoverableBytes: 340_000_000,
          selected: true,
        },
        {
          id: 'cleanup-browser_cache',
          category: 'Browser Cache',
          severity: 'low',
          title: 'Browser Cache (1,042 files)',
          description: 'Cached web assets (bookmarks and passwords untouched).',
          recommendedAction: 'Clear cached web assets',
          fixable: true,
          fixType: 'cleanup',
          targetPath: 'browser_cache',
          recoverableBytes: 512_000_000,
          selected: true,
        },
      ],
      totalRecoverableBytes: 852_000_000,
      threatsFound: 0,
      isDemo: true,
    })),

  toggleScanPause: () => call<boolean>('toggle_scan_pause', undefined, () => false),
  cancelActiveScan: () => call<void>('cancel_active_scan', undefined, () => undefined),
  applySmartScanFixes: (issues: SmartScanIssue[]) =>
    call<string[]>('apply_smart_scan_fixes', { issues }, () => [
      `Applied ${issues.filter((i) => i.selected && i.fixable).length} selected fix(es) in preview mode.`,
    ]),

  scanCleanup: () =>
    call<CleanupScanSummary>('scan_cleanup', undefined, () => ({
      categories: [
        {
          id: 'user_temp',
          name: 'User Temporary Files',
          description: 'Safe temporary files created by applications.',
          safetyLevel: 'safe',
          fileCount: 214,
          totalBytes: 340_000_000,
          selectedByDefault: true,
          sampleFiles: [
            { path: 'C:\\Users\\User\\AppData\\Local\\Temp\\setup_log.tmp', sizeBytes: 1_240_000, modifiedAt: new Date().toISOString(), categoryId: 'user_temp' },
          ],
        },
        {
          id: 'browser_cache',
          name: 'Browser Cache',
          description: 'Cached web assets for Chrome, Edge, and Firefox.',
          safetyLevel: 'safe',
          fileCount: 1042,
          totalBytes: 512_000_000,
          selectedByDefault: true,
          sampleFiles: [],
        },
      ],
      totalRecoverableBytes: 852_000_000,
      largeFiles: [],
      duplicateGroups: [],
      unusedApps: [],
      scannedAt: new Date().toISOString(),
    })),

  runCleanup: (categoryIds: string[], includeRecycleBin: boolean) =>
    call<CleanupResult>('run_cleanup', { categoryIds, includeRecycleBin }, () => ({
      id: 'cleanup-preview-1',
      executedAt: new Date().toISOString(),
      categoriesCleaned: categoryIds,
      filesRemoved: 1256,
      filesSkipped: 4,
      bytesRecovered: 852_000_000,
      errors: [],
    })),

  getCleanupHistory: () => call<CleanupHistoryEntry[]>('get_cleanup_history', undefined, () => []),

  getPerformanceOverview: () =>
    call<PerformanceOverview>('get_performance_overview', undefined, () => ({
      cpuPercent: 14.2,
      ramUsedBytes: 6_400_000_000,
      ramTotalBytes: 16_000_000_000,
      ramPercent: 40.0,
      disks: [
        {
          name: 'System SSD',
          mountPoint: 'C:\\',
          fileSystem: 'NTFS',
          totalBytes: 512_000_000_000,
          availableBytes: 312_000_000_000,
          usedBytes: 200_000_000_000,
          usagePercent: 39.1,
        },
      ],
      topProcesses: [
        { pid: 4120, name: 'chrome.exe', cpuPercent: 4.8, memoryBytes: 1_120_000_000, status: 'Running' },
        { pid: 1840, name: 'explorer.exe', cpuPercent: 1.2, memoryBytes: 185_000_000, status: 'Running' },
      ],
      startupItems: [
        { id: 'HKCU Run::OneDrive', name: 'OneDrive', command: 'OneDrive.exe /background', location: 'HKCU Run', enabled: true, impact: 'medium' },
      ],
      battery: { present: false, chargePercent: null, status: 'Desktop / AC Power' },
      uptimeSeconds: 18420,
      recommendations: ['System CPU, memory, and storage utilization are within healthy operating ranges.'],
      lastBeforeSnapshot: null,
      lastAfterSnapshot: null,
    })),

  capturePerformanceSnapshot: (kind: string) =>
    call<PerformanceSnapshot>('capture_performance_snapshot', { kind }, () => ({
      id: `snap-${Date.now()}`,
      capturedAt: new Date().toISOString(),
      cpuPercent: 13.5,
      ramUsedBytes: 6_200_000_000,
      ramTotalBytes: 16_000_000_000,
      diskAvailableBytes: 312_000_000_000,
      processCount: 142,
      startupEnabledCount: 4,
    })),

  toggleStartupItem: (id: string, enabled: boolean) =>
    call<string>('toggle_startup_item', { id, enabled }, () => `Updated startup item ${id}`),

  optimizeHighImpactStartups: () =>
    call<{ disabledCount: number; disabledNames: string[]; message: string }>(
      'optimize_high_impact_startups',
      undefined,
      () => ({ disabledCount: 0, disabledNames: [], message: 'No high-impact user startup apps to disable.' }),
    ),

  flushDnsCache: () =>
    call<string>('flush_dns_cache', undefined, () => 'Windows DNS Resolver Cache flushed successfully (Demo).'),

  setPowerPlan: (guid: string) =>
    call<string>('set_power_plan', { guid }, () => `Switched Windows Power Plan (${guid}).`),

  terminateProcess: (pid: number, name: string) =>
    call<string>('terminate_process', { pid, name }, () => `Terminated process "${name}" (PID ${pid}).`),

  runPerformanceOptimization: (options: OptimizationActionOptions) =>
    call<OptimizationActionResult>('run_performance_optimization', { options }, () => {
      const now = new Date().toISOString();
      const snap: PerformanceSnapshot = {
        id: `snap-${Date.now()}`,
        capturedAt: now,
        cpuPercent: 12.1,
        ramUsedBytes: 6_050_000_000,
        ramTotalBytes: 16_000_000_000,
        diskAvailableBytes: 312_500_000_000,
        processCount: 140,
        startupEnabledCount: 3,
      };
      return {
        executedAt: now,
        actionsCompleted: ['Flushed DNS Resolver Cache', 'Cleaned User Temp Files'],
        filesRemoved: 42,
        bytesRecovered: 18_500_000,
        dnsFlushed: Boolean(options.flushDns),
        activePowerPlan: 'Balanced',
        beforeSnapshot: snap,
        afterSnapshot: snap,
      };
    }),

  getAntivirusStatus: () =>
    call<AntivirusStatus>('get_antivirus_status', undefined, () => ({
      engineName: 'Microsoft Defender + Network Firewall Heuristic Engine',
      engineAvailable: true,
      engineVersion: '4.18.2602.1',
      signatureVersion: '1.425.118.0',
      lastSignatureUpdate: new Date().toISOString(),
      realtimeFileMonitorActive: true,
      watchedDirectories: ['Downloads', 'Desktop'],
      exclusions: [...previewExclusions],
      recentAlerts: [],
      limitations: [
        'Real-time file monitoring uses OS event-driven filesystem watchers (user-space). Kernel-mode minifilters require commercial signing certificates.',
      ],
    })),

  runAntivirusScan: (scanType: string, customPath?: string) =>
    call<AntivirusScanResult>('run_antivirus_scan', { scanType, customPath: customPath ?? null }, () => ({
      scanId: `scan-${Date.now()}`,
      scanType,
      engineUsed: 'Microsoft Defender + Network Firewall Engine',
      startedAt: new Date(Date.now() - 2000).toISOString(),
      completedAt: new Date().toISOString(),
      durationMs: 2000,
      filesScanned: scanType === 'full' ? 42150 : 3280,
      threatsFound: [],
      status: 'clean',
      isDemo: true,
    })),

  runEicarSelfTest: () =>
    call<AntivirusScanResult>('run_eicar_self_test', undefined, () => ({
      scanId: `eicar-${Date.now()}`,
      scanType: 'file',
      engineUsed: 'Network Firewall Signature Engine',
      startedAt: new Date().toISOString(),
      completedAt: new Date().toISOString(),
      durationMs: 42,
      filesScanned: 1,
      threatsFound: [
        {
          id: `eicar-threat-${Date.now()}`,
          filePath: 'C:\\Temp\\network-firewall-eicar-test.txt',
          threatName: 'EICAR-Test-File (Standard AV Verification)',
          category: 'test',
          severity: 'high',
          engine: 'Network Firewall Signature Engine',
          sha256: '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f',
          detectedAt: new Date().toISOString(),
          status: 'detected',
        },
      ],
      status: 'threats_detected',
      isDemo: true,
    })),

  updateAvSignatures: () =>
    call<string>('update_av_signatures', undefined, () => 'Signatures verified up to date.'),

  toggleRealtimeProtection: (enabled: boolean) =>
    call<boolean>('toggle_realtime_protection', { enabled }, () => enabled),

  getScanHistory: () => call<ScanHistoryEntry[]>('get_scan_history', undefined, () => []),

  addExclusion: (path: string) =>
    call<string[]>('add_exclusion', { path }, () => {
      if (!previewExclusions.includes(path)) previewExclusions.push(path);
      return [...previewExclusions];
    }),

  removeExclusion: (path: string) =>
    call<string[]>('remove_exclusion', { path }, () => {
      previewExclusions = previewExclusions.filter((p) => p !== path);
      return [...previewExclusions];
    }),

  quarantineThreat: (filePath: string, threatName: string, category: string, severity: string) =>
    call<QuarantineItem>('quarantine_threat', { filePath, threatName, category, severity }, () => {
      const item: QuarantineItem = {
        id: `q-${Date.now()}`,
        originalPath: filePath,
        vaultPath: `vault/${Date.now()}.qvault`,
        threatName,
        category,
        severity,
        sha256: 'e3b0c44298fc1c149afbf4c8996fb924',
        fileSize: 68,
        quarantinedAt: new Date().toISOString(),
        restored: false,
      };
      previewQuarantine.unshift(item);
      return item;
    }),

  listQuarantine: () => call<QuarantineItem[]>('list_quarantine', undefined, () => [...previewQuarantine]),

  restoreQuarantine: (id: string) =>
    call<string>('restore_quarantine', { id }, () => {
      previewQuarantine = previewQuarantine.map((q) => (q.id === id ? { ...q, restored: true } : q));
      return 'Restored';
    }),

  deleteQuarantine: (id: string) =>
    call<void>('delete_quarantine', { id }, () => {
      previewQuarantine = previewQuarantine.filter((q) => q.id !== id);
    }),

  getFirewallOverview: () =>
    call<FirewallOverview>('get_firewall_overview', undefined, () => ({
      nativeFirewallName: 'Windows Defender Firewall',
      overallEnabled: true,
      profiles: [
        { name: 'Domain', enabled: true, inboundAction: 'Block', outboundAction: 'Allow' },
        { name: 'Private', enabled: true, inboundAction: 'Block', outboundAction: 'Allow' },
        { name: 'Public', enabled: true, inboundAction: 'Block', outboundAction: 'Allow' },
      ],
      localIp: '192.168.1.14',
      defaultGateway: '192.168.1.1',
      dnsServers: ['192.168.1.1', '1.1.1.1'],
      wifiSsid: 'Home-WiFi-6E',
      wifiEncryption: 'WPA3-Personal',
      interfaces: [{ name: 'Wi-Fi', ipAddress: '192.168.1.14', macAddress: '18-03-73-4A-91-BC', status: 'Up' }],
      rules: [
        { name: 'Core Networking - DNS (UDP-Out)', direction: 'Outbound', action: 'Allow', enabled: true, program: 'Windows Policy' },
      ],
      activeConnections: [
        { protocol: 'TCP', localAddress: '192.168.1.14:51204', remoteAddress: '142.250.190.78:443', state: 'ESTABLISHED', pid: 4120 },
      ],
      recommendations: ['All Windows Defender Firewall profiles are active and enforcing default inbound blocking.'],
      requiresElevationToModify: false,
    })),

  enableNativeFirewall: () =>
    call<string>('enable_native_firewall', undefined, () => 'Native firewall enabled across all profiles.'),

  discoverNetworkDevices: () =>
    call<NetworkTopologySummary>('discover_network_devices', undefined, () => ({
      routerIp: '192.168.1.1',
      routerName: 'Home Wi-Fi 6E Gateway [Demo]',
      totalRegistered: previewDevices.length,
      autoDiscovered: previewDevices.filter((d) => !d.isManual).length,
      manuallyRegistered: previewDevices.filter((d) => d.isManual).length,
      currentlyConnected: previewDevices.filter((d) => d.connectionStatus === 'connected').length,
      verifiedProtected: previewDevices.filter((d) =>
        ['protection_verified', 'protected_by_local_engine', 'router_protection_verified', 'demo_protected'].includes(
          d.protectionStatus,
        ),
      ).length,
      requiringVerification: previewDevices.filter((d) =>
        ['protection_not_verified', 'attention_required'].includes(d.protectionStatus),
      ).length,
      offline: previewDevices.filter((d) => d.connectionStatus === 'offline').length,
      devices: [...previewDevices],
      lastRefreshedAt: new Date().toISOString(),
      isDemo: previewSettings.demoMode,
    })),

  saveManualDevice: (input: ManualDeviceInput) =>
    call<NetworkDevice>('save_manual_device', { input }, () => {
      const dev: NetworkDevice = {
        id: input.id || `manual-${Date.now()}`,
        name: input.name,
        category: input.category,
        manufacturer: input.manufacturer || 'Unspecified',
        modelNumber: input.modelNumber,
        ipAddress: input.ipAddress,
        macAddress: input.macAddress.toUpperCase(),
        connectionStatus: input.ipAddress ? 'connection_not_verified' : 'manually_registered',
        protectionStatus: 'protection_not_verified',
        discoveryMethod: 'manual',
        isManual: true,
        customIcon: input.customIcon,
        notes: input.notes,
        lastDetectedAt: new Date().toISOString(),
        isDemo: false,
      };
      const idx = previewDevices.findIndex((d) => d.id === dev.id);
      if (idx >= 0) previewDevices[idx] = dev;
      else previewDevices.push(dev);
      return dev;
    }),

  deleteNetworkDevice: (id: string) =>
    call<void>('delete_network_device', { id }, () => {
      previewDevices = previewDevices.filter((d) => d.id !== id);
    }),

  verifyDeviceProtection: (id: string) =>
    call<NetworkDevice | null>('verify_device_protection', { id }, () => {
      previewDevices = previewDevices.map((d) =>
        d.id === id ? { ...d, protectionStatus: 'protection_verified' } : d,
      );
      return previewDevices.find((d) => d.id === id) ?? null;
    }),

  getLicenseInfo: () => call<LicenseInfo>('get_license_info', undefined, () => ({ ...previewLicense })),

  activateLicense: (customerName: string, licenseKey: string) =>
    call<LicenseInfo>('activate_license', { customerName, licenseKey }, () => {
      if (!licenseKey.toUpperCase().startsWith('NF-')) {
        throw new Error('Invalid license key format. Expected NF-<PLAN>-<SERIAL>-<CHECKSUM>.');
      }
      previewLicense = {
        ...previewLicense,
        customerName: customerName || 'Licensed Customer',
        licenseKey: licenseKey.toUpperCase(),
        status: 'active',
        planLabel: '3-Year Protection Plan',
        daysRemaining: 1095,
      };
      return { ...previewLicense };
    }),

  listNotifications: () => call<NotificationItem[]>('list_notifications', undefined, () => []),
  dismissNotification: (id: string) => call<void>('dismiss_notification', { id }, () => undefined),

  generateSecurityReport: () =>
    call<SecurityReport>('generate_security_report', undefined, () => ({
      reportId: 'NF-PREVIEW01',
      generatedAt: new Date().toISOString(),
      customerName: previewLicense.customerName,
      hostname: 'Preview-Workstation',
      osInfo: 'Windows 11 Pro (x86_64)',
      lastScanDate: new Date().toISOString(),
      totalFilesScanned: 48320,
      threatsDetected: 0,
      threatsQuarantined: previewQuarantine.length,
      threatsRemoved: 0,
      totalStorageRecoveredBytes: 852_000_000,
      performanceRecommendations: ['All firewall profiles active.', 'System memory usage healthy.'],
      firewallStatus: 'Windows Defender Firewall — Active',
      devicesAutoDiscovered: previewDevices.filter((d) => !d.isManual).length,
      devicesManual: previewDevices.filter((d) => d.isManual).length,
      devicesVerifiedProtected: previewDevices.filter((d) => d.protectionStatus === 'demo_protected').length,
      licenseSummary: `${previewLicense.planLabel} (${previewLicense.status})`,
      branding: { ...previewBranding },
      isDemo: previewSettings.demoMode,
    })),

  exportSecurityReportFile: (destinationPath: string) =>
    call<string>('export_security_report_file', { destinationPath }, () => destinationPath),

  getBranding: () => call<BrandingConfig>('get_branding', undefined, () => ({ ...previewBranding })),

  saveBranding: (branding: BrandingConfig) =>
    call<BrandingConfig>('save_branding', { branding }, () => {
      previewBranding = { ...branding };
      return { ...previewBranding };
    }),

  vaultStatus: () =>
    call<VaultStatus>('vault_status', undefined, () => ({
      initialized: false,
      unlocked: false,
      entryCount: 0,
      encryption: 'AES-256-GCM + scrypt (Zero-Knowledge Local Vault)',
    })),
  vaultSetup: (masterPassword: string) =>
    call<VaultStatus>('vault_setup', { masterPassword }, () => ({
      initialized: true,
      unlocked: true,
      entryCount: 0,
      encryption: 'AES-256-GCM + scrypt (Zero-Knowledge Local Vault)',
    })),
  vaultUnlock: (masterPassword: string) =>
    call<VaultStatus>('vault_unlock', { masterPassword }, () => ({
      initialized: true,
      unlocked: true,
      entryCount: 0,
      encryption: 'AES-256-GCM + scrypt (Zero-Knowledge Local Vault)',
    })),
  vaultLock: () =>
    call<VaultStatus>('vault_lock', undefined, () => ({
      initialized: true,
      unlocked: false,
      entryCount: 0,
      encryption: 'AES-256-GCM + scrypt (Zero-Knowledge Local Vault)',
    })),
  vaultList: () => call<VaultEntry[]>('vault_list', undefined, () => []),
  vaultSave: (entry: Partial<VaultEntry>) => call<VaultEntry[]>('vault_save', { entry }, () => []),
  vaultDelete: (id: string) => call<VaultEntry[]>('vault_delete', { id }, () => []),
  vaultGeneratePassword: (length = 18, includeSymbols = true) =>
    call<string>('vault_generate_password', { length, includeSymbols }, () => 'K9#mP2$vL8@qR4!xW7'),

  auditBrowserExtensions: () => call<BrowserExtensionAudit[]>('audit_browser_extensions', undefined, () => []),
  getRemovableDrives: () =>
    call<{ mountPoint: string; label: string; totalBytes: number; freeBytes: number }[]>(
      'get_removable_drives',
      undefined,
      () => [],
    ),
  getTopMemoryApps: () =>
    call<{ pid: number; name: string; memoryBytes: number }[]>(
      'get_top_memory_apps',
      undefined,
      () => [],
    ),
  getNetworkBandwidth: () =>
    call<{
      downloadBytesPerSec: number;
      uploadBytesPerSec: number;
      sessionDownloadBytes: number;
      sessionUploadBytes: number;
    }>('get_network_bandwidth', undefined, () => ({
      downloadBytesPerSec: 0,
      uploadBytesPerSec: 0,
      sessionDownloadBytes: 0,
      sessionUploadBytes: 0,
    })),
  blockAppFirewall: (processName: string, processPath: string, block: boolean) =>
    call<string>('block_app_firewall', { processName, processPath, block }, () =>
      block ? `Blocked ${processName}` : `Unblocked ${processName}`,
    ),
  checkForUpdates: () =>
    call<{
      currentVersion: string;
      latestVersion: string;
      updateAvailable: boolean;
      message: string;
      downloadUrl: string | null;
    }>('check_for_updates', undefined, () => ({
      currentVersion: '1.0.0',
      latestVersion: '1.0.0',
      updateAvailable: false,
      message: 'You are running Network Firewall v1.0.0 (up to date).',
      downloadUrl: null,
    })),
  applySecureDns: (provider: 'cloudflare' | 'quad9' | 'dhcp') =>
    call<string>('apply_secure_dns', { provider }, () => `Applied ${provider} DNS configuration.`),

  listScheduledNotifications: () =>
    call<ScheduledNotification[]>('list_scheduled_notifications', undefined, () => []),
  saveScheduledNotification: (item: Partial<ScheduledNotification>) =>
    call<ScheduledNotification>('save_scheduled_notification', { item }, () => ({
      id: item.id || `sched-${Date.now()}`,
      title: item.title || 'Monthly Reminder',
      message: item.message || '',
      repeat: item.repeat || 'monthly',
      dayOfMonth: item.dayOfMonth || 1,
      dayOfWeek: item.dayOfWeek ?? 1,
      onceDate: item.onceDate || null,
      time: item.time || '10:00',
      repeatIntervalMins: item.repeatIntervalMins || 5,
      enabled: item.enabled !== false,
      endDate: item.endDate || null,
      activeCycleKey: null,
      completedCycleKey: null,
      snoozeUntil: null,
      lastNotifiedAt: null,
      lastTriggeredAt: null,
      createdAt: new Date().toISOString(),
    })),
  completeScheduledNotification: (id: string) =>
    call<ScheduledNotification[]>('complete_scheduled_notification', { id }, () => []),
  snoozeScheduledNotification: (id: string, minutes = 30) =>
    call<ScheduledNotification[]>('snooze_scheduled_notification', { id, minutes }, () => []),
  toggleScheduledNotification: (id: string, enabled: boolean) =>
    call<ScheduledNotification[]>('toggle_scheduled_notification', { id, enabled }, () => []),
  deleteScheduledNotification: (id: string) =>
    call<ScheduledNotification[]>('delete_scheduled_notification', { id }, () => []),
  testScheduledNotification: (id: string) =>
    call<string>('test_scheduled_notification', { id }, () => 'Test notification sent.'),

  getSettingsLockStatus: () =>
    call<{ enabled: boolean; unlocked: boolean }>('get_settings_lock_status', undefined, () => ({
      enabled: false,
      unlocked: true,
    })),
  setSettingsLockPassword: (newPassword: string, currentPassword?: string) =>
    call<{ enabled: boolean; unlocked: boolean }>('set_settings_lock_password', {
      newPassword,
      currentPassword: currentPassword || null,
    }, () => ({ enabled: true, unlocked: true })),
  unlockSettingsLock: (password: string) =>
    call<{ enabled: boolean; unlocked: boolean }>('unlock_settings_lock', { password }, () => ({
      enabled: true,
      unlocked: true,
    })),
  lockSettingsNow: () =>
    call<{ enabled: boolean; unlocked: boolean }>('lock_settings_now', undefined, () => ({
      enabled: true,
      unlocked: false,
    })),
  disableSettingsLock: (currentPassword: string) =>
    call<{ enabled: boolean; unlocked: boolean }>('disable_settings_lock', { currentPassword }, () => ({
      enabled: false,
      unlocked: true,
    })),

  dismissRealtimeAlert: (id: string) =>
    call<import('@/types').ThreatDetection[]>('dismiss_realtime_alert', { id }, () => []),

  cleanDuplicateFiles: (filePaths: string[]) =>
    call<{ filesRemoved: number; bytesRecovered: number; errors: string[] }>(
      'clean_duplicate_files',
      { filePaths },
      () => ({ filesRemoved: filePaths.length, bytesRecovered: 0, errors: [] }),
    ),
  trashSingleFile: (filePath: string) =>
    call<{ removed: boolean; bytesRecovered: number }>('trash_single_file', { filePath }, () => ({
      removed: true,
      bytesRecovered: 0,
    })),
  revealInExplorer: (filePath: string) =>
    call<boolean>('reveal_in_explorer', { filePath }, () => true),

  pingNetworkDevice: (ip: string) =>
    call<{ ip: string; reachable: boolean; avgMs: number | null; summary: string }>(
      'ping_network_device',
      { ip },
      () => ({ ip, reachable: true, avgMs: 4, summary: 'Online — responded in 4 ms (Demo)' }),
    ),
  scanDevicePorts: (ip: string) =>
    call<{
      ip: string;
      scannedCount: number;
      openPorts: { port: number; service: string; risky: boolean; open: boolean }[];
      riskyCount: number;
    }>('scan_device_ports', { ip }, () => ({
      ip,
      scannedCount: 12,
      openPorts: [{ port: 80, service: 'HTTP Web UI', risky: false, open: true }],
      riskyCount: 0,
    })),
};
