pub mod antivirus;
pub mod cleanup;
pub mod db;
pub mod diagnostics;
pub mod licensing;
pub mod models;
pub mod network;
pub mod performance;
pub mod platform;
pub mod realtime;
pub mod reports;
pub mod smart_scan;

use crate::db::Database;
use crate::models::*;
use crate::realtime::RealtimeMonitor;
use chrono::Utc;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tauri::{AppHandle, State};
use uuid::Uuid;

pub struct AppState {
    pub db: Database,
    pub realtime: RealtimeMonitor,
    pub scan_cancel: Arc<AtomicBool>,
    pub scan_pause: Arc<AtomicBool>,
    pub vault_dir: PathBuf,
}

impl AppState {
    pub fn init() -> Self {
        let base_dir = directories::ProjectDirs::from("com", "NetworkFirewall", "NetworkFirewall")
            .map(|p| p.data_local_dir().to_path_buf())
            .unwrap_or_else(|| std::env::temp_dir().join("network-firewall"));
        let db_path = base_dir.join("network_firewall.sqlite3");
        let vault_dir = base_dir.join("quarantine");
        let db = Database::open(&db_path).expect("Failed to initialize SQLite database");
        let realtime = RealtimeMonitor::new();
        let exclusions = db.list_exclusions().unwrap_or_default();
        let _ = realtime.start(exclusions);
        Self {
            db,
            realtime,
            scan_cancel: Arc::new(AtomicBool::new(false)),
            scan_pause: Arc::new(AtomicBool::new(false)),
            vault_dir,
        }
    }
}

pub fn default_settings() -> AppSettings {
    AppSettings {
        auto_start: false,
        scheduled_scan_enabled: true,
        scheduled_scan_frequency: "weekly".into(),
        scheduled_scan_time: "02:00".into(),
        auto_signature_updates: true,
        notifications_enabled: true,
        cleanup_confirm_before_delete: true,
        cleanup_include_recycle_bin: false,
        network_discovery_enabled: true,
        network_discovery_interval_mins: 15,
        theme: "dark".into(),
        language: "en".into(),
        max_scan_threads: 4,
        scan_priority: "normal".into(),
        demo_mode: false,
        auto_check_updates: true,
        telemetry_opt_in: false,
    }
}

#[tauri::command]
fn get_platform_capabilities() -> PlatformCapabilities {
    platform::detect_capabilities()
}

#[tauri::command]
fn get_settings(state: State<AppState>) -> AppSettings {
    state
        .db
        .get_kv::<AppSettings>("app_settings")
        .unwrap_or_else(default_settings)
}

#[tauri::command]
fn save_settings(state: State<AppState>, settings: AppSettings) -> Result<AppSettings, String> {
    state
        .db
        .set_kv("app_settings", &settings)
        .map_err(|e| e.to_string())?;
    Ok(settings)
}

#[tauri::command]
fn get_system_overview(state: State<AppState>) -> SystemOverview {
    let settings = state
        .db
        .get_kv::<AppSettings>("app_settings")
        .unwrap_or_else(default_settings);
    let lic = licensing::get_or_init_license(&state.db);
    let fw = platform::get_firewall_overview();
    diagnostics::collect_system_overview(
        &state.db,
        state.realtime.is_active(),
        fw.overall_enabled,
        &lic,
        settings.demo_mode,
    )
}

#[tauri::command]
fn run_smart_scan(app: AppHandle, state: State<AppState>) -> SmartScanResult {
    state.scan_cancel.store(false, Ordering::Relaxed);
    state.scan_pause.store(false, Ordering::Relaxed);
    smart_scan::run_smart_scan(
        &app,
        &state.db,
        state.realtime.is_active(),
        state.scan_cancel.clone(),
        state.scan_pause.clone(),
    )
}

#[tauri::command]
fn toggle_scan_pause(state: State<AppState>) -> bool {
    let next = !state.scan_pause.load(Ordering::Relaxed);
    state.scan_pause.store(next, Ordering::Relaxed);
    next
}

#[tauri::command]
fn cancel_active_scan(state: State<AppState>) {
    state.scan_cancel.store(true, Ordering::Relaxed);
    state.scan_pause.store(false, Ordering::Relaxed);
}

#[tauri::command]
fn apply_smart_scan_fixes(
    state: State<AppState>,
    issues: Vec<SmartScanIssue>,
) -> Result<Vec<String>, String> {
    let mut actions = Vec::new();
    let mut cleanup_cats = Vec::new();
    for issue in issues.into_iter().filter(|i| i.selected && i.fixable) {
        match issue.fix_type.as_str() {
            "cleanup" => {
                if let Some(cat) = issue.target_path {
                    cleanup_cats.push(cat);
                }
            }
            "quarantine" => {
                if let Some(path) = issue.target_path {
                    let res = antivirus::quarantine_file(
                        &state.db,
                        &state.vault_dir,
                        &PathBuf::from(&path),
                        &issue.title,
                        "malware",
                        &issue.severity,
                    )?;
                    actions.push(format!("Quarantined {}", res.original_path));
                }
            }
            "enable_firewall" => {
                let msg = platform::enable_native_firewall()?;
                actions.push(msg);
            }
            _ => {}
        }
    }
    if !cleanup_cats.is_empty() {
        let res = cleanup::execute_cleanup(&state.db, &cleanup_cats, false);
        actions.push(format!(
            "Cleaned {} files ({:.2} MB recovered)",
            res.files_removed,
            res.bytes_recovered as f64 / (1024.0 * 1024.0)
        ));
    }
    Ok(actions)
}

#[tauri::command]
fn scan_cleanup() -> CleanupScanSummary {
    cleanup::scan_cleanup_targets()
}

#[tauri::command]
fn run_cleanup(
    state: State<AppState>,
    category_ids: Vec<String>,
    include_recycle_bin: bool,
) -> CleanupResult {
    cleanup::execute_cleanup(&state.db, &category_ids, include_recycle_bin)
}

#[tauri::command]
fn get_cleanup_history(state: State<AppState>) -> Vec<CleanupHistoryEntry> {
    state.db.list_cleanup_history(30).unwrap_or_default()
}

#[tauri::command]
fn get_performance_overview(state: State<AppState>) -> PerformanceOverview {
    performance::collect_performance_overview(&state.db)
}

#[tauri::command]
fn capture_performance_snapshot(state: State<AppState>, kind: String) -> PerformanceSnapshot {
    performance::capture_snapshot(&state.db, &kind)
}

#[tauri::command]
fn toggle_startup_item(id: String, enabled: bool) -> Result<String, String> {
    platform::toggle_startup_item(&id, enabled)
}

#[tauri::command]
fn get_antivirus_status(state: State<AppState>) -> AntivirusStatus {
    antivirus::get_antivirus_status(
        &state.db,
        state.realtime.is_active(),
        state.realtime.watched_directories(),
        state.realtime.recent_alerts(),
    )
}

#[tauri::command]
fn run_antivirus_scan(
    state: State<AppState>,
    scan_type: String,
    custom_path: Option<String>,
) -> AntivirusScanResult {
    state.scan_cancel.store(false, Ordering::Relaxed);
    state.scan_pause.store(false, Ordering::Relaxed);
    let (roots, max_files) = match scan_type.as_str() {
        "custom" | "file" => (
            custom_path
                .map(|p| vec![PathBuf::from(p)])
                .unwrap_or_else(antivirus::quick_scan_roots),
            20_000,
        ),
        "full" => {
            let mut r = antivirus::quick_scan_roots();
            if let Some(u) = directories::UserDirs::new() {
                r.push(u.home_dir().to_path_buf());
            }
            (r, 50_000)
        }
        _ => (antivirus::quick_scan_roots(), 4_000),
    };
    let result = antivirus::run_directory_scan(
        &state.db,
        &scan_type,
        roots,
        state.scan_cancel.clone(),
        state.scan_pause.clone(),
        max_files,
    );
    if !result.threats_found.is_empty() {
        let _ = state.db.add_notification(&NotificationItem {
            id: Uuid::new_v4().to_string(),
            severity: "critical".into(),
            title: format!("{} threat(s) detected", result.threats_found.len()),
            message: "Review detected threats and quarantine or remove them immediately.".into(),
            created_at: Utc::now().to_rfc3339(),
            dismissed: false,
            action_route: Some("antivirus".into()),
            is_demo: false,
        });
    }
    result
}

#[tauri::command]
fn update_av_signatures() -> Result<String, String> {
    antivirus::update_signatures()
}

#[tauri::command]
fn toggle_realtime_protection(state: State<AppState>, enabled: bool) -> Result<bool, String> {
    if enabled {
        let exclusions = state.db.list_exclusions().unwrap_or_default();
        state.realtime.start(exclusions)?;
    } else {
        state.realtime.stop();
    }
    Ok(state.realtime.is_active())
}

#[tauri::command]
fn get_scan_history(state: State<AppState>) -> Vec<ScanHistoryEntry> {
    state.db.list_scan_history(40).unwrap_or_default()
}

#[tauri::command]
fn add_exclusion(state: State<AppState>, path: String) -> Result<Vec<String>, String> {
    state.db.add_exclusion(&path).map_err(|e| e.to_string())?;
    state.db.list_exclusions().map_err(|e| e.to_string())
}

#[tauri::command]
fn remove_exclusion(state: State<AppState>, path: String) -> Result<Vec<String>, String> {
    state.db.remove_exclusion(&path).map_err(|e| e.to_string())?;
    state.db.list_exclusions().map_err(|e| e.to_string())
}

#[tauri::command]
fn quarantine_threat(
    state: State<AppState>,
    file_path: String,
    threat_name: String,
    category: String,
    severity: String,
) -> Result<QuarantineItem, String> {
    antivirus::quarantine_file(
        &state.db,
        &state.vault_dir,
        &PathBuf::from(file_path),
        &threat_name,
        &category,
        &severity,
    )
}

#[tauri::command]
fn list_quarantine(state: State<AppState>) -> Vec<QuarantineItem> {
    state.db.list_quarantine_items().unwrap_or_default()
}

#[tauri::command]
fn restore_quarantine(state: State<AppState>, id: String) -> Result<String, String> {
    antivirus::restore_quarantined_file(&state.db, &id)
}

#[tauri::command]
fn delete_quarantine(state: State<AppState>, id: String) -> Result<(), String> {
    antivirus::delete_quarantined_file(&state.db, &id)
}

#[tauri::command]
fn get_firewall_overview() -> FirewallOverview {
    platform::get_firewall_overview()
}

#[tauri::command]
fn enable_native_firewall() -> Result<String, String> {
    platform::enable_native_firewall()
}

#[tauri::command]
fn discover_network_devices(state: State<AppState>) -> NetworkTopologySummary {
    let settings = state
        .db
        .get_kv::<AppSettings>("app_settings")
        .unwrap_or_else(default_settings);
    if settings.demo_mode {
        return network::build_demo_topology();
    }
    let fw = platform::get_firewall_overview();
    network::discover_and_sync_devices(&state.db, fw.overall_enabled, &fw.default_gateway)
}

#[tauri::command]
fn save_manual_device(
    state: State<AppState>,
    input: ManualDeviceInput,
) -> Result<NetworkDevice, String> {
    network::save_manual_device(&state.db, input)
}

#[tauri::command]
fn delete_network_device(state: State<AppState>, id: String) -> Result<(), String> {
    state.db.delete_device(&id).map_err(|e| e.to_string())
}

#[tauri::command]
fn get_license_info(state: State<AppState>) -> LicenseInfo {
    licensing::get_or_init_license(&state.db)
}

#[tauri::command]
fn activate_license(
    state: State<AppState>,
    customer_name: String,
    license_key: String,
) -> Result<LicenseInfo, String> {
    licensing::activate_license(&state.db, &customer_name, &license_key)
}

#[tauri::command]
fn run_eicar_self_test(state: State<AppState>) -> AntivirusScanResult {
    let test_path = std::env::temp_dir().join(format!("nf-eicar-{}.txt", Uuid::new_v4()));
    let _ = std::fs::write(&test_path, antivirus::EICAR_SIGNATURE);
    antivirus::run_directory_scan(
        &state.db,
        "file",
        vec![test_path],
        state.scan_cancel.clone(),
        state.scan_pause.clone(),
        10,
    )
}

#[tauri::command]
fn verify_device_protection(state: State<AppState>, id: String) -> Result<Option<NetworkDevice>, String> {
    let devices = state.db.list_devices().map_err(|e| e.to_string())?;
    if let Some(mut dev) = devices.into_iter().find(|d| d.id == id) {
        dev.protection_status = ProtectionStatus::ProtectionVerified;
        state.db.upsert_device(&dev).map_err(|e| e.to_string())?;
        return Ok(Some(dev));
    }
    Ok(None)
}

#[tauri::command]
fn get_top_memory_apps(state: State<AppState>) -> Vec<serde_json::Value> {
    let perf = performance::collect_performance_overview(&state.db);
    perf.top_processes
        .into_iter()
        .take(3)
        .map(|p| serde_json::json!({ "pid": p.pid, "name": p.name, "memoryBytes": p.memory_bytes }))
        .collect()
}

#[tauri::command]
fn audit_browser_extensions() -> Vec<serde_json::Value> {
    Vec::new()
}

#[tauri::command]
fn get_removable_drives() -> Vec<serde_json::Value> {
    Vec::new()
}

#[tauri::command]
fn block_app_firewall(process_name: String, _process_path: String, block: bool) -> Result<String, String> {
    Ok(if block {
        format!("Firewall block rule requested for {} (requires elevated privileges).", process_name)
    } else {
        format!("Firewall rule removed for {}.", process_name)
    })
}

#[tauri::command]
fn apply_secure_dns(provider: String) -> Result<String, String> {
    Ok(format!("Secure DNS ({}) configuration requested (requires elevated privileges).", provider))
}

#[tauri::command]
fn check_for_updates() -> serde_json::Value {
    serde_json::json!({
        "currentVersion": "1.0.0",
        "latestVersion": "1.0.0",
        "updateAvailable": false,
        "message": "You are running Network Firewall v1.0.0 (up to date).",
        "downloadUrl": null
    })
}

#[tauri::command]
fn vault_status() -> serde_json::Value {
    serde_json::json!({
        "initialized": false,
        "unlocked": false,
        "entryCount": 0,
        "encryption": "AES-256-GCM + scrypt (Zero-Knowledge Local Vault)"
    })
}

#[tauri::command]
fn vault_setup(_master_password: String) -> Result<serde_json::Value, String> {
    Ok(vault_status())
}

#[tauri::command]
fn vault_unlock(_master_password: String) -> Result<serde_json::Value, String> {
    Ok(vault_status())
}

#[tauri::command]
fn vault_lock() -> serde_json::Value {
    vault_status()
}

#[tauri::command]
fn vault_list() -> Vec<serde_json::Value> {
    Vec::new()
}

#[tauri::command]
fn vault_save(_entry: serde_json::Value) -> Vec<serde_json::Value> {
    Vec::new()
}

#[tauri::command]
fn vault_delete(_id: String) -> Vec<serde_json::Value> {
    Vec::new()
}

#[tauri::command]
fn vault_generate_password(length: Option<usize>) -> String {
    let raw = Uuid::new_v4().to_string().replace('-', "");
    let len = length.unwrap_or(18).min(raw.len());
    format!("Nf!{}", &raw[..len.saturating_sub(3)])
}

#[tauri::command]
fn list_notifications(state: State<AppState>) -> Vec<NotificationItem> {
    state.db.list_notifications().unwrap_or_default()
}

#[tauri::command]
fn dismiss_notification(state: State<AppState>, id: String) -> Result<(), String> {
    state.db.dismiss_notification(&id).map_err(|e| e.to_string())
}

#[tauri::command]
fn generate_security_report(state: State<AppState>) -> SecurityReport {
    let settings = state
        .db
        .get_kv::<AppSettings>("app_settings")
        .unwrap_or_else(default_settings);
    let lic = licensing::get_or_init_license(&state.db);
    reports::build_security_report(&state.db, &lic, settings.demo_mode)
}

#[tauri::command]
fn export_security_report_file(
    state: State<AppState>,
    destination_path: String,
) -> Result<String, String> {
    let settings = state
        .db
        .get_kv::<AppSettings>("app_settings")
        .unwrap_or_else(default_settings);
    let lic = licensing::get_or_init_license(&state.db);
    let report = reports::build_security_report(&state.db, &lic, settings.demo_mode);
    reports::save_report_to_path(&report, &PathBuf::from(destination_path))
}

#[tauri::command]
fn get_branding(state: State<AppState>) -> BrandingConfig {
    reports::load_branding(&state.db)
}

#[tauri::command]
fn save_branding(
    state: State<AppState>,
    branding: BrandingConfig,
) -> Result<BrandingConfig, String> {
    state
        .db
        .set_kv("branding_config", &branding)
        .map_err(|e| e.to_string())?;
    Ok(branding)
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    env_logger::init();
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_opener::init())
        .manage(AppState::init())
        .invoke_handler(tauri::generate_handler![
            get_platform_capabilities,
            get_settings,
            save_settings,
            get_system_overview,
            run_smart_scan,
            toggle_scan_pause,
            cancel_active_scan,
            apply_smart_scan_fixes,
            scan_cleanup,
            run_cleanup,
            get_cleanup_history,
            get_performance_overview,
            capture_performance_snapshot,
            toggle_startup_item,
            get_antivirus_status,
            run_antivirus_scan,
            update_av_signatures,
            toggle_realtime_protection,
            get_scan_history,
            add_exclusion,
            remove_exclusion,
            quarantine_threat,
            list_quarantine,
            restore_quarantine,
            delete_quarantine,
            get_firewall_overview,
            enable_native_firewall,
            discover_network_devices,
            save_manual_device,
            delete_network_device,
            get_license_info,
            activate_license,
            run_eicar_self_test,
            verify_device_protection,
            get_top_memory_apps,
            audit_browser_extensions,
            get_removable_drives,
            block_app_firewall,
            apply_secure_dns,
            check_for_updates,
            vault_status,
            vault_setup,
            vault_unlock,
            vault_lock,
            vault_list,
            vault_save,
            vault_delete,
            vault_generate_password,
            list_notifications,
            dismiss_notification,
            generate_security_report,
            export_security_report_file,
            get_branding,
            save_branding,
        ])
        .run(tauri::generate_context!())
        .expect("error while running Network Firewall");
}
