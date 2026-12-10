use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlatformCapabilities {
    pub os: String,
    pub os_version: String,
    pub arch: String,
    pub hostname: String,
    pub is_elevated: bool,
    pub antivirus_engine: String,
    pub antivirus_available: bool,
    pub firewall_supported: bool,
    pub realtime_watcher_supported: bool,
    pub full_disk_access_granted: Option<bool>,
    pub sip_enabled: Option<bool>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiskUsageInfo {
    pub name: String,
    pub mount_point: String,
    pub file_system: String,
    pub total_bytes: u64,
    pub available_bytes: u64,
    pub used_bytes: u64,
    pub usage_percent: f32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemOverview {
    pub security_status: String, // "protected" | "attention" | "critical"
    pub security_score: u8,
    pub antivirus_status: String,
    pub antivirus_engine: String,
    pub realtime_protection_enabled: bool,
    pub firewall_enabled: bool,
    pub firewall_status_label: String,
    pub last_scan_date: Option<String>,
    pub last_cleanup_date: Option<String>,
    pub last_cleanup_recovered_bytes: u64,
    pub cpu_usage_percent: f32,
    pub cpu_cores: usize,
    pub ram_used_bytes: u64,
    pub ram_total_bytes: u64,
    pub ram_usage_percent: f32,
    pub storage_available_bytes: u64,
    pub storage_total_bytes: u64,
    pub disks: Vec<DiskUsageInfo>,
    pub os_name: String,
    pub os_version: String,
    pub arch: String,
    pub hostname: String,
    pub uptime_seconds: u64,
    pub is_elevated: bool,
    pub connected_devices_count: usize,
    pub total_devices_count: usize,
    pub license_status: String,
    pub license_plan: String,
    pub security_updates_status: String,
    pub pending_updates_count: u32,
    pub demo_mode: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SmartScanIssue {
    pub id: String,
    pub category: String,
    pub severity: String, // "low" | "medium" | "high" | "critical"
    pub title: String,
    pub description: String,
    pub recommended_action: String,
    pub fixable: bool,
    pub fix_type: String, // "cleanup" | "quarantine" | "enable_firewall" | "disable_startup" | "advisory"
    pub target_path: Option<String>,
    pub recoverable_bytes: u64,
    pub selected: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SmartScanProgress {
    pub scan_id: String,
    pub percent: u8,
    pub current_category: String,
    pub category_index: usize,
    pub total_categories: usize,
    pub items_checked: u64,
    pub issues_found: usize,
    pub paused: bool,
    pub cancelled: bool,
    pub completed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SmartScanResult {
    pub scan_id: String,
    pub started_at: String,
    pub completed_at: String,
    pub duration_ms: u64,
    pub categories_checked: Vec<String>,
    pub total_items_checked: u64,
    pub issues: Vec<SmartScanIssue>,
    pub total_recoverable_bytes: u64,
    pub threats_found: usize,
    pub is_demo: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CleanupFileEntry {
    pub path: String,
    pub size_bytes: u64,
    pub modified_at: String,
    pub category_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CleanupCategory {
    pub id: String,
    pub name: String,
    pub description: String,
    pub safety_level: String, // "safe" | "moderate" | "review"
    pub file_count: usize,
    pub total_bytes: u64,
    pub selected_by_default: bool,
    pub sample_files: Vec<CleanupFileEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DuplicateGroup {
    pub sha256: String,
    pub size_bytes: u64,
    pub files: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CleanupScanSummary {
    pub categories: Vec<CleanupCategory>,
    pub total_recoverable_bytes: u64,
    pub large_files: Vec<CleanupFileEntry>,
    pub duplicate_groups: Vec<DuplicateGroup>,
    pub unused_apps: Vec<String>,
    pub scanned_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CleanupResult {
    pub id: String,
    pub executed_at: String,
    pub categories_cleaned: Vec<String>,
    pub files_removed: usize,
    pub files_skipped: usize,
    pub bytes_recovered: u64,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CleanupHistoryEntry {
    pub id: String,
    pub executed_at: String,
    pub categories: String,
    pub files_removed: usize,
    pub bytes_recovered: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessInfo {
    pub pid: u32,
    pub name: String,
    pub cpu_percent: f32,
    pub memory_bytes: u64,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StartupItem {
    pub id: String,
    pub name: String,
    pub command: String,
    pub location: String,
    pub enabled: bool,
    pub impact: String, // "low" | "medium" | "high"
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BatteryInfo {
    pub present: bool,
    pub charge_percent: Option<f32>,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PerformanceSnapshot {
    pub id: String,
    pub captured_at: String,
    pub cpu_percent: f32,
    pub ram_used_bytes: u64,
    pub ram_total_bytes: u64,
    pub disk_available_bytes: u64,
    pub process_count: usize,
    pub startup_enabled_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PerformanceOverview {
    pub cpu_percent: f32,
    pub ram_used_bytes: u64,
    pub ram_total_bytes: u64,
    pub ram_percent: f32,
    pub disks: Vec<DiskUsageInfo>,
    pub top_processes: Vec<ProcessInfo>,
    pub startup_items: Vec<StartupItem>,
    pub battery: BatteryInfo,
    pub uptime_seconds: u64,
    pub recommendations: Vec<String>,
    pub last_before_snapshot: Option<PerformanceSnapshot>,
    pub last_after_snapshot: Option<PerformanceSnapshot>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ThreatDetection {
    pub id: String,
    pub file_path: String,
    pub threat_name: String,
    pub category: String, // "virus" | "trojan" | "adware" | "spyware" | "pua" | "script" | "ransomware" | "test"
    pub severity: String, // "low" | "medium" | "high" | "critical"
    pub engine: String,
    pub sha256: String,
    pub detected_at: String,
    pub status: String, // "detected" | "quarantined" | "removed" | "restored" | "excluded"
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AntivirusScanResult {
    pub scan_id: String,
    pub scan_type: String, // "quick" | "full" | "custom" | "file" | "scheduled"
    pub engine_used: String,
    pub started_at: String,
    pub completed_at: String,
    pub duration_ms: u64,
    pub files_scanned: u64,
    pub threats_found: Vec<ThreatDetection>,
    pub status: String, // "clean" | "threats_detected" | "cancelled" | "error"
    pub notes: Option<String>,
    pub is_demo: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QuarantineItem {
    pub id: String,
    pub original_path: String,
    pub vault_path: String,
    pub threat_name: String,
    pub category: String,
    pub severity: String,
    pub sha256: String,
    pub file_size: u64,
    pub quarantined_at: String,
    pub restored: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanHistoryEntry {
    pub id: String,
    pub scan_type: String,
    pub engine: String,
    pub started_at: String,
    pub completed_at: String,
    pub files_scanned: u64,
    pub threats_found: usize,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AntivirusStatus {
    pub engine_name: String,
    pub engine_available: bool,
    pub engine_version: String,
    pub signature_version: String,
    pub last_signature_update: Option<String>,
    pub realtime_file_monitor_active: bool,
    pub watched_directories: Vec<String>,
    pub exclusions: Vec<String>,
    pub recent_alerts: Vec<ThreatDetection>,
    pub limitations: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FirewallProfileStatus {
    pub name: String,
    pub enabled: bool,
    pub inbound_action: String,
    pub outbound_action: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkInterfaceInfo {
    pub name: String,
    pub ip_address: String,
    pub mac_address: String,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FirewallRule {
    pub name: String,
    pub direction: String,
    pub action: String,
    pub enabled: bool,
    pub program: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkConnection {
    pub protocol: String,
    pub local_address: String,
    pub remote_address: String,
    pub state: String,
    pub pid: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FirewallOverview {
    pub native_firewall_name: String,
    pub overall_enabled: bool,
    pub profiles: Vec<FirewallProfileStatus>,
    pub local_ip: String,
    pub default_gateway: String,
    pub dns_servers: Vec<String>,
    pub wifi_ssid: Option<String>,
    pub wifi_encryption: Option<String>,
    pub interfaces: Vec<NetworkInterfaceInfo>,
    pub rules: Vec<FirewallRule>,
    pub active_connections: Vec<NetworkConnection>,
    pub recommendations: Vec<String>,
    pub requires_elevation_to_modify: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DeviceCategory {
    WindowsPc,
    Mac,
    Iphone,
    AndroidPhone,
    Ipad,
    Tablet,
    Printer,
    SmartTv,
    Router,
    SecurityCamera,
    SmartSpeaker,
    SmartHome,
    IotOther,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionStatus {
    Connected,
    Offline,
    ManuallyRegistered,
    ConnectionNotVerified,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ProtectionStatus {
    ProtectionVerified,
    ProtectedByLocalEngine,
    RouterProtectionVerified,
    ProtectionNotVerified,
    AttentionRequired,
    DemoProtected,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkDevice {
    pub id: String,
    pub name: String,
    pub category: DeviceCategory,
    pub manufacturer: String,
    pub model_number: String,
    pub ip_address: String,
    pub mac_address: String,
    pub connection_status: ConnectionStatus,
    pub protection_status: ProtectionStatus,
    pub discovery_method: String, // "arp" | "mdns" | "local_host" | "gateway" | "manual" | "manual+arp" | "demo"
    pub is_manual: bool,
    pub custom_icon: Option<String>,
    pub notes: String,
    pub last_detected_at: String,
    pub is_demo: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ManualDeviceInput {
    pub id: Option<String>,
    pub name: String,
    pub category: DeviceCategory,
    pub manufacturer: String,
    pub model_number: String,
    pub ip_address: String,
    pub mac_address: String,
    pub custom_icon: Option<String>,
    pub notes: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkTopologySummary {
    pub router_ip: String,
    pub router_name: String,
    pub total_registered: usize,
    pub auto_discovered: usize,
    pub manually_registered: usize,
    pub currently_connected: usize,
    pub verified_protected: usize,
    pub requiring_verification: usize,
    pub offline: usize,
    pub devices: Vec<NetworkDevice>,
    pub last_refreshed_at: String,
    pub is_demo: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LicensePlanType {
    Trial,
    OneYear,
    TwoYear,
    ThreeYear,
    FiveYear,
    Lifetime,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LicenseInfo {
    pub customer_name: String,
    pub license_key: String,
    pub plan_type: LicensePlanType,
    pub plan_label: String,
    pub activation_date: String,
    pub expiration_date: Option<String>,
    pub days_remaining: Option<i64>,
    pub status: String, // "active" | "expiring_soon" | "expired" | "trial"
    pub covered_features: Vec<String>,
    pub registered_hostname: String,
    pub machine_fingerprint: String,
    pub offline_verified: bool,
    pub os_security_note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NotificationItem {
    pub id: String,
    pub severity: String, // "info" | "warning" | "critical" | "success"
    pub title: String,
    pub message: String,
    pub created_at: String,
    pub dismissed: bool,
    pub action_route: Option<String>,
    pub is_demo: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BrandingConfig {
    pub company_name: String,
    pub logo_data_url: Option<String>,
    pub support_phone: String,
    pub support_email: String,
    pub website: String,
    pub support_hours: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppSettings {
    pub auto_start: bool,
    pub scheduled_scan_enabled: bool,
    pub scheduled_scan_frequency: String, // "daily" | "weekly" | "monthly"
    pub scheduled_scan_time: String,
    pub auto_signature_updates: bool,
    pub notifications_enabled: bool,
    pub cleanup_confirm_before_delete: bool,
    pub cleanup_include_recycle_bin: bool,
    pub network_discovery_enabled: bool,
    pub network_discovery_interval_mins: u32,
    pub theme: String, // "dark" | "light"
    pub language: String,
    pub max_scan_threads: u8,
    pub scan_priority: String, // "low" | "normal" | "high"
    pub demo_mode: bool,
    pub auto_check_updates: bool,
    pub telemetry_opt_in: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecurityReport {
    pub report_id: String,
    pub generated_at: String,
    pub customer_name: String,
    pub hostname: String,
    pub os_info: String,
    pub last_scan_date: Option<String>,
    pub total_files_scanned: u64,
    pub threats_detected: usize,
    pub threats_quarantined: usize,
    pub threats_removed: usize,
    pub total_storage_recovered_bytes: u64,
    pub performance_recommendations: Vec<String>,
    pub firewall_status: String,
    pub devices_auto_discovered: usize,
    pub devices_manual: usize,
    pub devices_verified_protected: usize,
    pub license_summary: String,
    pub branding: BrandingConfig,
    pub is_demo: bool,
}
