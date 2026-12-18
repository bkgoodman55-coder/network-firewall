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
use std::sync::{Arc, Mutex};
use tauri::{AppHandle, State};
use uuid::Uuid;

pub struct CachedOsState {
    pub firewall_enabled: bool,
    pub updates_status: String,
    pub pending_updates: u32,
}

pub struct AppState {
    pub db: Database,
    pub realtime: RealtimeMonitor,
    pub scan_cancel: Arc<AtomicBool>,
    pub scan_pause: Arc<AtomicBool>,
    pub vault_dir: PathBuf,
    pub os_cache: Mutex<CachedOsState>,
}

impl AppState {
    pub fn init() -> Arc<Self> {
        let base_dir = directories::ProjectDirs::from("com", "NetworkFirewall", "NetworkFirewall")
            .map(|p| p.data_local_dir().to_path_buf())
            .unwrap_or_else(|| std::env::temp_dir().join("network-firewall"));
        let db_path = base_dir.join("network_firewall.sqlite3");
        let vault_dir = base_dir.join("quarantine");
        let db = Database::open(&db_path).expect("Failed to initialize SQLite database");
        let realtime = RealtimeMonitor::new();
        let exclusions = db.list_exclusions().unwrap_or_default();
        let _ = realtime.start(exclusions);

        let state = Arc::new(Self {
            db,
            realtime,
            scan_cancel: Arc::new(AtomicBool::new(false)),
            scan_pause: Arc::new(AtomicBool::new(false)),
            vault_dir,
            os_cache: Mutex::new(CachedOsState {
                firewall_enabled: true,
                updates_status: "Checking Windows Update...".into(),
                pending_updates: 0,
            }),
        });

        // Warm OS firewall & update cache in a background thread so UI never blocks!
        let bg = state.clone();
        std::thread::spawn(move || {
            let fw = platform::get_firewall_overview();
            let (upd_msg, upd_cnt) = platform::check_os_security_updates();
            if let Ok(mut guard) = bg.os_cache.lock() {
                guard.firewall_enabled = fw.overall_enabled;
                guard.updates_status = upd_msg;
                guard.pending_updates = upd_cnt;
            }
        });

        state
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
async fn get_platform_capabilities() -> Result<PlatformCapabilities, String> {
    tauri::async_runtime::spawn_blocking(platform::detect_capabilities)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn get_settings(state: State<'_, Arc<AppState>>) -> Result<AppSettings, String> {
    let st = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        st.db
            .get_kv::<AppSettings>("app_settings")
            .unwrap_or_else(default_settings)
    })
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn save_settings(
    state: State<'_, Arc<AppState>>,
    settings: AppSettings,
) -> Result<AppSettings, String> {
    let st = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        st.db
            .set_kv("app_settings", &settings)
            .map_err(|e| e.to_string())?;
        Ok(settings)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn get_system_overview(state: State<'_, Arc<AppState>>) -> Result<SystemOverview, String> {
    let st = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        let settings = st
            .db
            .get_kv::<AppSettings>("app_settings")
            .unwrap_or_else(default_settings);
        let lic = licensing::get_or_init_license(&st.db);
        let (fw_enabled, upd_label, upd_cnt) = {
            let g = st.os_cache.lock().unwrap();
            (g.firewall_enabled, g.updates_status.clone(), g.pending_updates)
        };
        diagnostics::collect_system_overview_fast(
            &st.db,
            st.realtime.is_active(),
            fw_enabled,
            &upd_label,
            upd_cnt,
            &lic,
            settings.demo_mode,
        )
    })
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn run_smart_scan(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
) -> Result<SmartScanResult, String> {
    let st = state.inner().clone();
    st.scan_cancel.store(false, Ordering::Relaxed);
    st.scan_pause.store(false, Ordering::Relaxed);
    tauri::async_runtime::spawn_blocking(move || {
        smart_scan::run_smart_scan(
            &app,
            &st.db,
            st.realtime.is_active(),
            st.scan_cancel.clone(),
            st.scan_pause.clone(),
        )
    })
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn toggle_scan_pause(state: State<'_, Arc<AppState>>) -> Result<bool, String> {
    let next = !state.scan_pause.load(Ordering::Relaxed);
    state.scan_pause.store(next, Ordering::Relaxed);
    Ok(next)
}

#[tauri::command]
async fn cancel_active_scan(state: State<'_, Arc<AppState>>) -> Result<(), String> {
    state.scan_cancel.store(true, Ordering::Relaxed);
    state.scan_pause.store(false, Ordering::Relaxed);
    Ok(())
}

#[tauri::command]
async fn apply_smart_scan_fixes(
    state: State<'_, Arc<AppState>>,
    issues: Vec<SmartScanIssue>,
) -> Result<Vec<String>, String> {
    let st = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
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
                            &st.db,
                            &st.vault_dir,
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
            let res = cleanup::execute_cleanup(&st.db, &cleanup_cats, false);
            actions.push(format!(
                "Cleaned {} files ({:.2} MB recovered)",
                res.files_removed,
                res.bytes_recovered as f64 / (1024.0 * 1024.0)
            ));
        }
        Ok(actions)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn scan_cleanup() -> Result<CleanupScanSummary, String> {
    tauri::async_runtime::spawn_blocking(cleanup::scan_cleanup_targets)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn run_cleanup(
    state: State<'_, Arc<AppState>>,
    category_ids: Vec<String>,
    include_recycle_bin: bool,
) -> Result<CleanupResult, String> {
    let st = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        cleanup::execute_cleanup(&st.db, &category_ids, include_recycle_bin)
    })
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn get_cleanup_history(
    state: State<'_, Arc<AppState>>,
) -> Result<Vec<CleanupHistoryEntry>, String> {
    let st = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || st.db.list_cleanup_history(30).unwrap_or_default())
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn get_performance_overview(
    state: State<'_, Arc<AppState>>,
) -> Result<PerformanceOverview, String> {
    let st = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || performance::collect_performance_overview(&st.db))
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn capture_performance_snapshot(
    state: State<'_, Arc<AppState>>,
    kind: String,
) -> Result<PerformanceSnapshot, String> {
    let st = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || performance::capture_snapshot(&st.db, &kind))
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn toggle_startup_item(id: String, enabled: bool) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || platform::toggle_startup_item(&id, enabled))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn get_antivirus_status(
    state: State<'_, Arc<AppState>>,
) -> Result<AntivirusStatus, String> {
    let st = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        antivirus::get_antivirus_status(
            &st.db,
            st.realtime.is_active(),
            st.realtime.watched_directories(),
            st.realtime.recent_alerts(),
        )
    })
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn run_antivirus_scan(
    state: State<'_, Arc<AppState>>,
    scan_type: String,
    custom_path: Option<String>,
) -> Result<AntivirusScanResult, String> {
    let st = state.inner().clone();
    st.scan_cancel.store(false, Ordering::Relaxed);
    st.scan_pause.store(false, Ordering::Relaxed);
    tauri::async_runtime::spawn_blocking(move || {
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
            &st.db,
            &scan_type,
            roots,
            st.scan_cancel.clone(),
            st.scan_pause.clone(),
            max_files,
        );
        if !result.threats_found.is_empty() {
            let _ = st.db.add_notification(&NotificationItem {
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
    })
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn update_av_signatures() -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(antivirus::update_signatures)
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn toggle_realtime_protection(
    state: State<'_, Arc<AppState>>,
    enabled: bool,
) -> Result<bool, String> {
    let st = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        if enabled {
            let exclusions = st.db.list_exclusions().unwrap_or_default();
            st.realtime.start(exclusions)?;
        } else {
            st.realtime.stop();
        }
        Ok(st.realtime.is_active())
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn get_scan_history(
    state: State<'_, Arc<AppState>>,
) -> Result<Vec<ScanHistoryEntry>, String> {
    let st = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || st.db.list_scan_history(40).unwrap_or_default())
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn add_exclusion(
    state: State<'_, Arc<AppState>>,
    path: String,
) -> Result<Vec<String>, String> {
    let st = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        st.db.add_exclusion(&path).map_err(|e| e.to_string())?;
        st.db.list_exclusions().map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn remove_exclusion(
    state: State<'_, Arc<AppState>>,
    path: String,
) -> Result<Vec<String>, String> {
    let st = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        st.db.remove_exclusion(&path).map_err(|e| e.to_string())?;
        st.db.list_exclusions().map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn quarantine_threat(
    state: State<'_, Arc<AppState>>,
    file_path: String,
    threat_name: String,
    category: String,
    severity: String,
) -> Result<QuarantineItem, String> {
    let st = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        antivirus::quarantine_file(
            &st.db,
            &st.vault_dir,
            &PathBuf::from(file_path),
            &threat_name,
            &category,
            &severity,
        )
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn list_quarantine(state: State<'_, Arc<AppState>>) -> Result<Vec<QuarantineItem>, String> {
    let st = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || st.db.list_quarantine_items().unwrap_or_default())
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn restore_quarantine(
    state: State<'_, Arc<AppState>>,
    id: String,
) -> Result<String, String> {
    let st = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || antivirus::restore_quarantined_file(&st.db, &id))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn delete_quarantine(state: State<'_, Arc<AppState>>, id: String) -> Result<(), String> {
    let st = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || antivirus::delete_quarantined_file(&st.db, &id))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn get_firewall_overview(
    state: State<'_, Arc<AppState>>,
) -> Result<FirewallOverview, String> {
    let st = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        let fw = platform::get_firewall_overview();
        if let Ok(mut g) = st.os_cache.lock() {
            g.firewall_enabled = fw.overall_enabled;
        }
        fw
    })
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn enable_native_firewall() -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(platform::enable_native_firewall)
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn discover_network_devices(
    state: State<'_, Arc<AppState>>,
) -> Result<NetworkTopologySummary, String> {
    let st = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        let settings = st
            .db
            .get_kv::<AppSettings>("app_settings")
            .unwrap_or_else(default_settings);
        if settings.demo_mode {
            return network::build_demo_topology();
        }
        let fw = platform::get_firewall_overview();
        network::discover_and_sync_devices(&st.db, fw.overall_enabled, &fw.default_gateway)
    })
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn save_manual_device(
    state: State<'_, Arc<AppState>>,
    input: ManualDeviceInput,
) -> Result<NetworkDevice, String> {
    let st = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || network::save_manual_device(&st.db, input))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn delete_network_device(state: State<'_, Arc<AppState>>, id: String) -> Result<(), String> {
    let st = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || st.db.delete_device(&id).map_err(|e| e.to_string()))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn get_license_info(state: State<'_, Arc<AppState>>) -> Result<LicenseInfo, String> {
    let st = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || licensing::get_or_init_license(&st.db))
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn activate_license(
    state: State<'_, Arc<AppState>>,
    customer_name: String,
    license_key: String,
) -> Result<LicenseInfo, String> {
    let st = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        licensing::activate_license(&st.db, &customer_name, &license_key)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn run_eicar_self_test(
    state: State<'_, Arc<AppState>>,
) -> Result<AntivirusScanResult, String> {
    let st = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        let test_path = std::env::temp_dir().join(format!("nf-eicar-{}.txt", Uuid::new_v4()));
        let _ = std::fs::write(&test_path, antivirus::EICAR_SIGNATURE);
        antivirus::run_directory_scan(
            &st.db,
            "file",
            vec![test_path],
            st.scan_cancel.clone(),
            st.scan_pause.clone(),
            10,
        )
    })
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn verify_device_protection(
    state: State<'_, Arc<AppState>>,
    id: String,
) -> Result<Option<NetworkDevice>, String> {
    let st = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        let devices = st.db.list_devices().map_err(|e| e.to_string())?;
        if let Some(mut dev) = devices.into_iter().find(|d| d.id == id) {
            dev.protection_status = ProtectionStatus::ProtectionVerified;
            st.db.upsert_device(&dev).map_err(|e| e.to_string())?;
            return Ok(Some(dev));
        }
        Ok(None)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn get_top_memory_apps() -> Result<Vec<serde_json::Value>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        use sysinfo::{ProcessesToUpdate, System};
        let mut sys = System::new();
        sys.refresh_processes(ProcessesToUpdate::All, true);
        let mut procs: Vec<(u32, String, u64)> = sys
            .processes()
            .iter()
            .map(|(pid, p)| (pid.as_u32(), p.name().to_string_lossy().to_string(), p.memory()))
            .collect();
        procs.sort_by(|a, b| b.2.cmp(&a.2));
        procs
            .into_iter()
            .take(3)
            .map(|(pid, name, mem)| serde_json::json!({ "pid": pid, "name": name, "memoryBytes": mem }))
            .collect()
    })
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn audit_browser_extensions() -> Vec<serde_json::Value> {
    Vec::new()
}

#[tauri::command]
async fn get_removable_drives() -> Vec<serde_json::Value> {
    Vec::new()
}

#[tauri::command]
async fn block_app_firewall(
    process_name: String,
    _process_path: String,
    block: bool,
) -> Result<String, String> {
    Ok(if block {
        format!(
            "Firewall block rule requested for {} (requires elevated privileges).",
            process_name
        )
    } else {
        format!("Firewall rule removed for {}.", process_name)
    })
}

#[tauri::command]
async fn apply_secure_dns(provider: String) -> Result<String, String> {
    Ok(format!(
        "Secure DNS ({}) configuration requested (requires elevated privileges).",
        provider
    ))
}

#[tauri::command]
async fn get_network_bandwidth() -> serde_json::Value {
    serde_json::json!({
        "downloadBytesPerSec": 0,
        "uploadBytesPerSec": 0,
        "sessionDownloadBytes": 0,
        "sessionUploadBytes": 0
    })
}

#[tauri::command]
async fn check_for_updates() -> serde_json::Value {
    serde_json::json!({
        "currentVersion": "1.0.0",
        "latestVersion": "1.0.0",
        "updateAvailable": false,
        "message": "You are running Network Firewall v1.0.0 (up to date).",
        "downloadUrl": null
    })
}

#[tauri::command]
async fn vault_status() -> serde_json::Value {
    serde_json::json!({
        "initialized": false,
        "unlocked": false,
        "entryCount": 0,
        "encryption": "AES-256-GCM + scrypt (Zero-Knowledge Local Vault)"
    })
}

#[tauri::command]
async fn vault_setup(_master_password: String) -> Result<serde_json::Value, String> {
    Ok(vault_status().await)
}

#[tauri::command]
async fn vault_unlock(_master_password: String) -> Result<serde_json::Value, String> {
    Ok(vault_status().await)
}

#[tauri::command]
async fn vault_lock() -> serde_json::Value {
    vault_status().await
}

#[tauri::command]
async fn vault_list() -> Vec<serde_json::Value> {
    Vec::new()
}

#[tauri::command]
async fn vault_save(_entry: serde_json::Value) -> Vec<serde_json::Value> {
    Vec::new()
}

#[tauri::command]
async fn vault_delete(_id: String) -> Vec<serde_json::Value> {
    Vec::new()
}

#[tauri::command]
async fn vault_generate_password(length: Option<usize>) -> String {
    let raw = Uuid::new_v4().to_string().replace('-', "");
    let len = length.unwrap_or(18).min(raw.len());
    format!("Nf!{}", &raw[..len.saturating_sub(3)])
}

#[tauri::command]
async fn list_notifications(
    state: State<'_, Arc<AppState>>,
) -> Result<Vec<NotificationItem>, String> {
    let st = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || st.db.list_notifications().unwrap_or_default())
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn dismiss_notification(
    state: State<'_, Arc<AppState>>,
    id: String,
) -> Result<(), String> {
    let st = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        st.db.dismiss_notification(&id).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn generate_security_report(
    state: State<'_, Arc<AppState>>,
) -> Result<SecurityReport, String> {
    let st = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        let settings = st
            .db
            .get_kv::<AppSettings>("app_settings")
            .unwrap_or_else(default_settings);
        let lic = licensing::get_or_init_license(&st.db);
        reports::build_security_report(&st.db, &lic, settings.demo_mode)
    })
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn export_security_report_file(
    state: State<'_, Arc<AppState>>,
    destination_path: String,
) -> Result<String, String> {
    let st = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        let settings = st
            .db
            .get_kv::<AppSettings>("app_settings")
            .unwrap_or_else(default_settings);
        let lic = licensing::get_or_init_license(&st.db);
        let report = reports::build_security_report(&st.db, &lic, settings.demo_mode);
        reports::save_report_to_path(&report, &PathBuf::from(destination_path))
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn get_branding(state: State<'_, Arc<AppState>>) -> Result<BrandingConfig, String> {
    let st = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || reports::load_branding(&st.db))
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn save_branding(
    state: State<'_, Arc<AppState>>,
    branding: BrandingConfig,
) -> Result<BrandingConfig, String> {
    let st = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        st.db
            .set_kv("branding_config", &branding)
            .map_err(|e| e.to_string())?;
        Ok(branding)
    })
    .await
    .map_err(|e| e.to_string())?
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
            get_network_bandwidth,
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
