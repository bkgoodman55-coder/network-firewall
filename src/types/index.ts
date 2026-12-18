export type NavSection =
  | 'dashboard'
  | 'smart-scan'
  | 'antivirus'
  | 'cleanup'
  | 'performance'
  | 'firewall'
  | 'devices'
  | 'vault'
  | 'quarantine'
  | 'reports'
  | 'license'
  | 'settings'
  | 'support';

export interface PlatformCapabilities {
  os: string;
  osVersion: string;
  arch: string;
  hostname: string;
  isElevated: boolean;
  antivirusEngine: string;
  antivirusAvailable: boolean;
  firewallSupported: boolean;
  realtimeWatcherSupported: boolean;
  fullDiskAccessGranted?: boolean | null;
  sipEnabled?: boolean | null;
  notes: string[];
}

export interface DiskUsageInfo {
  name: string;
  mountPoint: string;
  fileSystem: string;
  totalBytes: number;
  availableBytes: number;
  usedBytes: number;
  usagePercent: number;
}

export interface SystemOverview {
  securityStatus: 'protected' | 'attention' | 'critical';
  securityScore: number;
  antivirusStatus: string;
  antivirusEngine: string;
  realtimeProtectionEnabled: boolean;
  firewallEnabled: boolean;
  firewallStatusLabel: string;
  lastScanDate?: string | null;
  lastCleanupDate?: string | null;
  lastCleanupRecoveredBytes: number;
  cpuUsagePercent: number;
  cpuCores: number;
  ramUsedBytes: number;
  ramTotalBytes: number;
  ramUsagePercent: number;
  storageAvailableBytes: number;
  storageTotalBytes: number;
  disks: DiskUsageInfo[];
  osName: string;
  osVersion: string;
  arch: string;
  hostname: string;
  uptimeSeconds: number;
  isElevated: boolean;
  connectedDevicesCount: number;
  totalDevicesCount: number;
  licenseStatus: string;
  licensePlan: string;
  securityUpdatesStatus: string;
  pendingUpdatesCount: number;
  demoMode: boolean;
}

export interface SmartScanIssue {
  id: string;
  category: string;
  severity: 'low' | 'medium' | 'high' | 'critical';
  title: string;
  description: string;
  recommendedAction: string;
  fixable: boolean;
  fixType: string;
  targetPath?: string | null;
  recoverableBytes: number;
  selected: boolean;
}

export interface SmartScanProgress {
  scanId: string;
  percent: number;
  currentCategory: string;
  categoryIndex: number;
  totalCategories: number;
  itemsChecked: number;
  issuesFound: number;
  paused: boolean;
  cancelled: boolean;
  completed: boolean;
}

export interface SmartScanResult {
  scanId: string;
  startedAt: string;
  completedAt: string;
  durationMs: number;
  categoriesChecked: string[];
  totalItemsChecked: number;
  issues: SmartScanIssue[];
  totalRecoverableBytes: number;
  threatsFound: number;
  isDemo: boolean;
}

export interface CleanupFileEntry {
  path: string;
  sizeBytes: number;
  modifiedAt: string;
  categoryId: string;
}

export interface CleanupCategory {
  id: string;
  name: string;
  description: string;
  safetyLevel: 'safe' | 'moderate' | 'review';
  fileCount: number;
  totalBytes: number;
  selectedByDefault: boolean;
  sampleFiles: CleanupFileEntry[];
}

export interface DuplicateGroup {
  sha256: string;
  sizeBytes: number;
  files: string[];
}

export interface CleanupScanSummary {
  categories: CleanupCategory[];
  totalRecoverableBytes: number;
  recycleBinBytes?: number;
  recycleBinCount?: number;
  duplicateSavingsBytes?: number;
  largeFiles: CleanupFileEntry[];
  duplicateGroups: DuplicateGroup[];
  unusedApps: string[];
  scannedAt: string;
}

export interface CleanupResult {
  id: string;
  executedAt: string;
  categoriesCleaned: string[];
  filesRemoved: number;
  filesSkipped: number;
  bytesRecovered: number;
  errors: string[];
}

export interface CleanupHistoryEntry {
  id: string;
  executedAt: string;
  categories: string;
  filesRemoved: number;
  bytesRecovered: number;
}

export interface ProcessInfo {
  pid: number;
  name: string;
  cpuPercent: number;
  memoryBytes: number;
  status: string;
}

export interface StartupItem {
  id: string;
  name: string;
  command: string;
  location: string;
  enabled: boolean;
  impact: 'low' | 'medium' | 'high';
}

export interface BatteryInfo {
  present: boolean;
  chargePercent?: number | null;
  status: string;
}

export interface PerformanceSnapshot {
  id: string;
  capturedAt: string;
  cpuPercent: number;
  ramUsedBytes: number;
  ramTotalBytes: number;
  diskAvailableBytes: number;
  processCount: number;
  startupEnabledCount: number;
}

export interface PowerPlanInfo {
  guid: string;
  name: string;
  active: boolean;
}

export interface OptimizationActionOptions {
  flushDns: boolean;
  cleanUserTemp: boolean;
  cleanBrowserCache: boolean;
  cleanThumbnailCache?: boolean;
  emptyRecycleBin: boolean;
  powerPlanGuid?: string | null;
}

export interface OptimizationActionResult {
  executedAt: string;
  actionsCompleted: string[];
  filesRemoved: number;
  bytesRecovered: number;
  dnsFlushed: boolean;
  activePowerPlan: string | null;
  beforeSnapshot: PerformanceSnapshot;
  afterSnapshot: PerformanceSnapshot;
}

export interface PerformanceOverview {
  cpuPercent: number;
  ramUsedBytes: number;
  ramTotalBytes: number;
  ramPercent: number;
  disks: DiskUsageInfo[];
  topProcesses: ProcessInfo[];
  startupItems: StartupItem[];
  battery: BatteryInfo;
  uptimeSeconds: number;
  recommendations: string[];
  performanceScore?: number;
  powerPlans?: PowerPlanInfo[];
  activePowerPlan?: string | null;
  lastBeforeSnapshot?: PerformanceSnapshot | null;
  lastAfterSnapshot?: PerformanceSnapshot | null;
}

export interface ThreatDetection {
  id: string;
  filePath: string;
  threatName: string;
  category: string;
  severity: 'low' | 'medium' | 'high' | 'critical';
  engine: string;
  sha256: string;
  detectedAt: string;
  status: string;
}

export interface AntivirusScanResult {
  scanId: string;
  scanType: string;
  engineUsed: string;
  startedAt: string;
  completedAt: string;
  durationMs: number;
  filesScanned: number;
  threatsFound: ThreatDetection[];
  status: string;
  notes?: string | null;
  isDemo: boolean;
}

export interface QuarantineItem {
  id: string;
  originalPath: string;
  vaultPath: string;
  threatName: string;
  category: string;
  severity: string;
  sha256: string;
  fileSize: number;
  quarantinedAt: string;
  restored: boolean;
}

export interface ScanHistoryEntry {
  id: string;
  scanType: string;
  engine: string;
  startedAt: string;
  completedAt: string;
  filesScanned: number;
  threatsFound: number;
  status: string;
}

export interface AntivirusStatus {
  engineName: string;
  engineAvailable: boolean;
  engineVersion: string;
  signatureVersion: string;
  lastSignatureUpdate?: string | null;
  realtimeFileMonitorActive: boolean;
  watchedDirectories: string[];
  exclusions: string[];
  recentAlerts: ThreatDetection[];
  limitations: string[];
}

export interface FirewallProfileStatus {
  name: string;
  enabled: boolean;
  inboundAction: string;
  outboundAction: string;
}

export interface NetworkInterfaceInfo {
  name: string;
  ipAddress: string;
  macAddress: string;
  status: string;
}

export interface FirewallRule {
  name: string;
  direction: string;
  action: string;
  enabled: boolean;
  program: string;
}

export interface NetworkConnection {
  protocol: string;
  localAddress: string;
  remoteAddress: string;
  state: string;
  pid?: number | null;
  processName?: string;
  processPath?: string;
}

export interface FirewallOverview {
  nativeFirewallName: string;
  overallEnabled: boolean;
  profiles: FirewallProfileStatus[];
  localIp: string;
  defaultGateway: string;
  dnsServers: string[];
  wifiSsid?: string | null;
  wifiEncryption?: string | null;
  interfaces: NetworkInterfaceInfo[];
  rules: FirewallRule[];
  activeConnections: NetworkConnection[];
  recommendations: string[];
  requiresElevationToModify: boolean;
  blockedApps?: { processName: string; processPath: string; blockedAt: string }[];
}

export type DeviceCategory =
  | 'windows_pc'
  | 'mac'
  | 'iphone'
  | 'android_phone'
  | 'ipad'
  | 'tablet'
  | 'printer'
  | 'smart_tv'
  | 'router'
  | 'security_camera'
  | 'smart_speaker'
  | 'smart_home'
  | 'iot_other';

export type ConnectionStatus =
  | 'connected'
  | 'offline'
  | 'manually_registered'
  | 'connection_not_verified';

export type ProtectionStatus =
  | 'protection_verified'
  | 'protected_by_local_engine'
  | 'router_protection_verified'
  | 'protection_not_verified'
  | 'attention_required'
  | 'demo_protected';

export interface NetworkDevice {
  id: string;
  name: string;
  category: DeviceCategory;
  manufacturer: string;
  modelNumber: string;
  ipAddress: string;
  macAddress: string;
  connectionStatus: ConnectionStatus;
  protectionStatus: ProtectionStatus;
  discoveryMethod: string;
  isManual: boolean;
  customIcon?: string | null;
  notes: string;
  lastDetectedAt: string;
  isDemo: boolean;
}

export interface ManualDeviceInput {
  id?: string | null;
  name: string;
  category: DeviceCategory;
  manufacturer: string;
  modelNumber: string;
  ipAddress: string;
  macAddress: string;
  customIcon?: string | null;
  notes: string;
}

export interface NetworkTopologySummary {
  routerIp: string;
  routerName: string;
  totalRegistered: number;
  autoDiscovered: number;
  manuallyRegistered: number;
  currentlyConnected: number;
  verifiedProtected: number;
  requiringVerification: number;
  offline: number;
  devices: NetworkDevice[];
  lastRefreshedAt: string;
  isDemo: boolean;
}

export type LicensePlanType =
  | 'trial'
  | 'one_year'
  | 'two_year'
  | 'three_year'
  | 'five_year'
  | 'lifetime';

export interface LicenseInfo {
  customerName: string;
  licenseKey: string;
  planType: LicensePlanType;
  planLabel: string;
  activationDate: string;
  expirationDate?: string | null;
  daysRemaining?: number | null;
  status: 'active' | 'expiring_soon' | 'expired' | 'trial';
  coveredFeatures: string[];
  registeredHostname: string;
  machineFingerprint: string;
  offlineVerified: boolean;
  osSecurityNote: string;
}

export interface NotificationItem {
  id: string;
  severity: 'info' | 'warning' | 'critical' | 'success';
  title: string;
  message: string;
  createdAt: string;
  dismissed: boolean;
  actionRoute?: string | null;
  isDemo: boolean;
}

export interface BrandingConfig {
  companyName: string;
  logoDataUrl?: string | null;
  supportPhone: string;
  supportEmail: string;
  website: string;
  supportHours: string;
}

export interface AppSettings {
  autoStart: boolean;
  scheduledScanEnabled: boolean;
  scheduledScanFrequency: 'daily' | 'weekly' | 'monthly';
  scheduledScanTime: string;
  autoSignatureUpdates: boolean;
  notificationsEnabled: boolean;
  cleanupConfirmBeforeDelete: boolean;
  cleanupIncludeRecycleBin: boolean;
  networkDiscoveryEnabled: boolean;
  networkDiscoveryIntervalMins: number;
  theme: 'dark' | 'light';
  language: string;
  maxScanThreads: number;
  scanPriority: 'low' | 'normal' | 'high';
  demoMode: boolean;
  autoCheckUpdates: boolean;
  telemetryOptIn: boolean;
}

export interface SecurityReport {
  reportId: string;
  generatedAt: string;
  customerName: string;
  hostname: string;
  osInfo: string;
  lastScanDate?: string | null;
  totalFilesScanned: number;
  threatsDetected: number;
  threatsQuarantined: number;
  threatsRemoved: number;
  totalStorageRecoveredBytes: number;
  performanceRecommendations: string[];
  firewallStatus: string;
  devicesAutoDiscovered: number;
  devicesManual: number;
  devicesVerifiedProtected: number;
  licenseSummary: string;
  branding: BrandingConfig;
  isDemo: boolean;
}

export interface VaultStatus {
  initialized: boolean;
  unlocked: boolean;
  entryCount: number;
  encryption: string;
}

export interface VaultEntry {
  id: string;
  title: string;
  username: string;
  password: string;
  url: string;
  category: string;
  notes: string;
  updatedAt: string;
  strength?: { score: number; label: string; entropyBits: number };
  reused?: boolean;
}

export interface BrowserExtensionAudit {
  id: string;
  name: string;
  browser: string;
  version: string;
  riskLevel: 'low' | 'medium' | 'high';
  flaggedPermissions: string[];
  totalPermissions: number;
}

export interface ScheduledNotification {
  id: string;
  title: string;
  message: string;
  repeat: 'monthly' | 'weekly' | 'daily' | 'once';
  dayOfMonth: number;
  dayOfWeek: number;
  onceDate?: string | null;
  time: string;
  repeatIntervalMins: number;
  enabled: boolean;
  endDate?: string | null;
  activeCycleKey?: string | null;
  completedCycleKey?: string | null;
  snoozeUntil?: string | null;
  lastNotifiedAt?: string | null;
  lastTriggeredAt?: string | null;
  createdAt: string;
}
