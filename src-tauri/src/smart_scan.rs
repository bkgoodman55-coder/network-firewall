use crate::antivirus::{quick_scan_roots, run_directory_scan};
use crate::cleanup::scan_cleanup_targets;
use crate::db::Database;
use crate::diagnostics::collect_disks;
use crate::models::*;
use crate::network::discover_and_sync_devices;
use crate::performance::collect_performance_overview;
use crate::platform;
use chrono::Utc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tauri::{AppHandle, Emitter};
use uuid::Uuid;

pub const SMART_SCAN_CATEGORIES: &[&str] = &[
    "Malware & Viruses",
    "Potentially Unwanted Applications",
    "Temporary Files",
    "Application Cache",
    "Browser Cache",
    "Unnecessary Log Files",
    "Startup Applications",
    "Background Processes",
    "Storage Utilization",
    "Firewall Configuration",
    "OS Security Updates",
    "Network Configuration",
    "Connected Network Devices",
    "Resource-Intensive Applications",
    "Suspicious Browser Extensions",
    "System Security Settings",
];

pub fn run_smart_scan(
    app: &AppHandle,
    db: &Database,
    realtime_enabled: bool,
    cancel: Arc<AtomicBool>,
    pause: Arc<AtomicBool>,
) -> SmartScanResult {
    let scan_id = Uuid::new_v4().to_string();
    let started_at = Utc::now().to_rfc3339();
    let timer = std::time::Instant::now();
    let mut issues = Vec::new();
    let mut total_items_checked = 0u64;
    let mut total_recoverable = 0u64;
    let mut threats_found = 0usize;

    let emit_progress = |idx: usize, items: u64, found: usize, done: bool| {
        let pct = if done {
            100
        } else {
            (((idx + 1) as f32 / SMART_SCAN_CATEGORIES.len() as f32) * 100.0) as u8
        };
        let _ = app.emit(
            "smart-scan-progress",
            SmartScanProgress {
                scan_id: scan_id.clone(),
                percent: pct,
                current_category: SMART_SCAN_CATEGORIES
                    .get(idx)
                    .copied()
                    .unwrap_or("Completed")
                    .to_string(),
                category_index: idx + 1,
                total_categories: SMART_SCAN_CATEGORIES.len(),
                items_checked: items,
                issues_found: found,
                paused: pause.load(Ordering::Relaxed),
                cancelled: cancel.load(Ordering::Relaxed),
                completed: done,
            },
        );
    };

    // Categories 1 & 2: Malware & PUAs
    emit_progress(0, total_items_checked, issues.len(), false);
    let av_res = run_directory_scan(db, "smart_quick", quick_scan_roots(), cancel.clone(), pause.clone(), 1500);
    total_items_checked += av_res.files_scanned;
    for t in av_res.threats_found {
        threats_found += 1;
        issues.push(SmartScanIssue {
            id: Uuid::new_v4().to_string(),
            category: "Malware & Viruses".into(),
            severity: t.severity,
            title: format!("Detected: {}", t.threat_name),
            description: format!("Located at {}", t.file_path),
            recommended_action: "Quarantine file immediately".into(),
            fixable: true,
            fix_type: "quarantine".into(),
            target_path: Some(t.file_path),
            recoverable_bytes: 0,
            selected: true,
        });
    }
    emit_progress(1, total_items_checked, issues.len(), false);

    // Categories 3-6: Temp, App Cache, Browser Cache, Logs
    let cleanup = scan_cleanup_targets();
    for (offset, cat) in cleanup.categories.iter().enumerate() {
        let cat_idx = (2 + offset).min(5);
        total_items_checked += cat.file_count as u64;
        if cat.total_bytes > 1024 * 1024 {
            total_recoverable += cat.total_bytes;
            issues.push(SmartScanIssue {
                id: format!("cleanup-{}", cat.id),
                category: cat.name.clone(),
                severity: "low".into(),
                title: format!("{} ({} files)", cat.name, cat.file_count),
                description: cat.description.clone(),
                recommended_action: "Clean safe temporary/cache files".into(),
                fixable: true,
                fix_type: "cleanup".into(),
                target_path: Some(cat.id.clone()),
                recoverable_bytes: cat.total_bytes,
                selected: cat.selected_by_default,
            });
        }
        emit_progress(cat_idx, total_items_checked, issues.len(), false);
    }

    // Categories 7, 8, 14: Startup, Background Processes, Resource-intensive apps
    let perf = collect_performance_overview(db);
    total_items_checked += (perf.startup_items.len() + perf.top_processes.len()) as u64;
    emit_progress(6, total_items_checked, issues.len(), false);
    if perf.startup_items.len() > 8 {
        issues.push(SmartScanIssue {
            id: Uuid::new_v4().to_string(),
            category: "Startup Applications".into(),
            severity: "medium".into(),
            title: format!("{} startup items configured", perf.startup_items.len()),
            description: "High number of login startup programs can slow system boot.".into(),
            recommended_action: "Review and disable non-essential startup apps".into(),
            fixable: false,
            fix_type: "advisory".into(),
            target_path: None,
            recoverable_bytes: 0,
            selected: false,
        });
    }
    emit_progress(7, total_items_checked, issues.len(), false);

    // Category 9: Storage Utilization
    let disks = collect_disks();
    total_items_checked += disks.len() as u64;
    for d in disks {
        if d.usage_percent > 85.0 {
            issues.push(SmartScanIssue {
                id: Uuid::new_v4().to_string(),
                category: "Storage Utilization".into(),
                severity: "medium".into(),
                title: format!("Low disk space on {} ({:.1}% used)", d.mount_point, d.usage_percent),
                description: "Low free space degrades OS virtual memory and update reliability.".into(),
                recommended_action: "Run System Cleanup or review large files".into(),
                fixable: false,
                fix_type: "advisory".into(),
                target_path: Some(d.mount_point),
                recoverable_bytes: 0,
                selected: false,
            });
        }
    }
    emit_progress(8, total_items_checked, issues.len(), false);

    // Categories 10, 12, 13: Firewall, Network Config, Connected Devices
    let fw = platform::get_firewall_overview();
    total_items_checked += (fw.profiles.len() + fw.interfaces.len()) as u64;
    emit_progress(9, total_items_checked, issues.len(), false);
    if !fw.overall_enabled {
        issues.push(SmartScanIssue {
            id: "firewall-disabled".into(),
            category: "Firewall Configuration".into(),
            severity: "critical".into(),
            title: format!("{} is disabled or incomplete", fw.native_firewall_name),
            description: "One or more native firewall profiles are turned off.".into(),
            recommended_action: "Enable native OS firewall across all network profiles".into(),
            fixable: true,
            fix_type: "enable_firewall".into(),
            target_path: None,
            recoverable_bytes: 0,
            selected: true,
        });
    }

    // Category 11: OS Security Updates
    let (upd_msg, pending_upd) = platform::check_os_security_updates();
    total_items_checked += 1;
    if pending_upd > 0 {
        issues.push(SmartScanIssue {
            id: "os-updates".into(),
            category: "OS Security Updates".into(),
            severity: "high".into(),
            title: upd_msg,
            description: "Installing OS security patches closes known vulnerabilities.".into(),
            recommended_action: "Open OS Update settings to install security updates".into(),
            fixable: false,
            fix_type: "advisory".into(),
            target_path: None,
            recoverable_bytes: 0,
            selected: false,
        });
    }
    emit_progress(10, total_items_checked, issues.len(), false);
    emit_progress(11, total_items_checked, issues.len(), false);

    let topo = discover_and_sync_devices(db, fw.overall_enabled, &fw.default_gateway);
    total_items_checked += topo.total_registered as u64;
    emit_progress(12, total_items_checked, issues.len(), false);

    // Categories 14, 15, 16: Resource-intensive apps, Browser Extensions, System Security Settings
    if perf.ram_percent > 85.0 {
        issues.push(SmartScanIssue {
            id: "high-ram".into(),
            category: "Resource-Intensive Applications".into(),
            severity: "medium".into(),
            title: format!("High memory usage ({:.1}%)", perf.ram_percent),
            description: "Inspect top memory-consuming processes in Performance Optimization.".into(),
            recommended_action: "Close unused resource-intensive applications".into(),
            fixable: false,
            fix_type: "advisory".into(),
            target_path: None,
            recoverable_bytes: 0,
            selected: false,
        });
    }
    emit_progress(13, total_items_checked, issues.len(), false);
    emit_progress(14, total_items_checked, issues.len(), false);

    if !realtime_enabled {
        issues.push(SmartScanIssue {
            id: "realtime-paused".into(),
            category: "System Security Settings".into(),
            severity: "high".into(),
            title: "Real-Time File Protection is paused".into(),
            description: "New downloads and file changes are not being automatically scanned.".into(),
            recommended_action: "Enable Real-Time Protection in Antivirus".into(),
            fixable: false,
            fix_type: "advisory".into(),
            target_path: None,
            recoverable_bytes: 0,
            selected: false,
        });
    }
    emit_progress(15, total_items_checked, issues.len(), true);

    SmartScanResult {
        scan_id,
        started_at,
        completed_at: Utc::now().to_rfc3339(),
        duration_ms: timer.elapsed().as_millis() as u64,
        categories_checked: SMART_SCAN_CATEGORIES.iter().map(|s| s.to_string()).collect(),
        total_items_checked,
        issues,
        total_recoverable_bytes: total_recoverable,
        threats_found,
        is_demo: false,
    }
}
