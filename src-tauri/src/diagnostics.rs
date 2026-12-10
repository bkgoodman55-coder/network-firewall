use crate::db::Database;
use crate::models::*;
use crate::platform;
use sysinfo::{Disks, System};

pub fn collect_disks() -> Vec<DiskUsageInfo> {
    let disks = Disks::new_with_refreshed_list();
    disks
        .iter()
        .map(|d| {
            let total = d.total_space();
            let avail = d.available_space();
            let used = total.saturating_sub(avail);
            let pct = if total > 0 {
                (used as f64 / total as f64 * 100.0) as f32
            } else {
                0.0
            };
            DiskUsageInfo {
                name: d.name().to_string_lossy().to_string(),
                mount_point: d.mount_point().to_string_lossy().to_string(),
                file_system: d.file_system().to_string_lossy().to_string(),
                total_bytes: total,
                available_bytes: avail,
                used_bytes: used,
                usage_percent: pct,
            }
        })
        .collect()
}

pub fn collect_system_overview_fast(
    db: &Database,
    realtime_enabled: bool,
    firewall_enabled: bool,
    updates_label: &str,
    pending_updates: u32,
    license: &LicenseInfo,
    demo_mode: bool,
) -> SystemOverview {
    let mut sys = System::new();
    sys.refresh_cpu_usage();
    sys.refresh_memory();

    let cpu_usage = sys.global_cpu_usage();
    let cpu_cores = sys.cpus().len();
    let ram_total = sys.total_memory();
    let ram_used = sys.used_memory();
    let ram_pct = if ram_total > 0 {
        (ram_used as f64 / ram_total as f64 * 100.0) as f32
    } else {
        0.0
    };

    let disks = collect_disks();
    let storage_total: u64 = disks.iter().map(|d| d.total_bytes).sum();
    let storage_avail: u64 = disks.iter().map(|d| d.available_bytes).sum();

    let hostname = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "Endpoint-PC".into());
    let os_ver = System::long_os_version().unwrap_or_else(|| "Windows 10/11".into());
    let os_name = if cfg!(target_os = "macos") { "macOS" } else { "Windows" }.to_string();

    let last_scan = db
        .list_scan_history(1)
        .ok()
        .and_then(|v| v.into_iter().next())
        .map(|s| s.completed_at);

    let last_cleanup = db.list_cleanup_history(1).ok().and_then(|v| v.into_iter().next());
    let (last_cleanup_date, last_cleanup_bytes) = match last_cleanup {
        Some(c) => (Some(c.executed_at), c.bytes_recovered),
        None => (None, 0),
    };

    let devices = db.list_devices().unwrap_or_default();
    let connected_devices = devices
        .iter()
        .filter(|d| d.connection_status == ConnectionStatus::Connected)
        .count();

    let mut score: i32 = 100;
    if !firewall_enabled {
        score -= 25;
    }
    if !realtime_enabled {
        score -= 15;
    }
    if last_scan.is_none() {
        score -= 5;
    }
    if pending_updates > 0 {
        score -= 10;
    }
    let security_score = score.clamp(0, 100) as u8;
    let security_status = if security_score >= 85 {
        "protected"
    } else if security_score >= 60 {
        "attention"
    } else {
        "critical"
    }
    .to_string();

    SystemOverview {
        security_status,
        security_score,
        antivirus_status: if realtime_enabled {
            "Active & Monitoring".into()
        } else {
            "On-Demand Only (Real-Time Paused)".into()
        },
        antivirus_engine: if cfg!(target_os = "macos") {
            "ClamAV + Built-in Heuristic Engine".into()
        } else {
            "Microsoft Defender + Built-in Heuristic Engine".into()
        },
        realtime_protection_enabled: realtime_enabled,
        firewall_enabled,
        firewall_status_label: if firewall_enabled {
            "Active".into()
        } else {
            "Attention Required".into()
        },
        last_scan_date: last_scan,
        last_cleanup_date,
        last_cleanup_recovered_bytes: last_cleanup_bytes,
        cpu_usage_percent: cpu_usage,
        cpu_cores,
        ram_used_bytes: ram_used,
        ram_total_bytes: ram_total,
        ram_usage_percent: ram_pct,
        storage_available_bytes: storage_avail,
        storage_total_bytes: storage_total,
        disks,
        os_name,
        os_version: os_ver,
        arch: std::env::consts::ARCH.into(),
        hostname,
        uptime_seconds: System::uptime(),
        is_elevated: true,
        connected_devices_count: connected_devices,
        total_devices_count: devices.len(),
        license_status: license.status.clone(),
        license_plan: license.plan_label.clone(),
        security_updates_status: updates_label.to_string(),
        pending_updates_count: pending_updates,
        demo_mode,
    }
}

pub fn collect_system_overview(
    db: &Database,
    realtime_enabled: bool,
    firewall_enabled: bool,
    license: &LicenseInfo,
    demo_mode: bool,
) -> SystemOverview {
    let mut sys = System::new_all();
    sys.refresh_cpu_usage();
    std::thread::sleep(std::time::Duration::from_millis(120));
    sys.refresh_cpu_usage();
    sys.refresh_memory();

    let cpu_usage = sys.global_cpu_usage();
    let cpu_cores = sys.cpus().len();
    let ram_total = sys.total_memory();
    let ram_used = sys.used_memory();
    let ram_pct = if ram_total > 0 {
        (ram_used as f64 / ram_total as f64 * 100.0) as f32
    } else {
        0.0
    };

    let disks = collect_disks();
    let storage_total: u64 = disks.iter().map(|d| d.total_bytes).sum();
    let storage_avail: u64 = disks.iter().map(|d| d.available_bytes).sum();

    let caps = platform::detect_capabilities();
    let (updates_label, pending_updates) = platform::check_os_security_updates();

    let last_scan = db
        .list_scan_history(1)
        .ok()
        .and_then(|v| v.into_iter().next())
        .map(|s| s.completed_at);

    let last_cleanup = db.list_cleanup_history(1).ok().and_then(|v| v.into_iter().next());
    let (last_cleanup_date, last_cleanup_bytes) = match last_cleanup {
        Some(c) => (Some(c.executed_at), c.bytes_recovered),
        None => (None, 0),
    };

    let devices = db.list_devices().unwrap_or_default();
    let connected_devices = devices
        .iter()
        .filter(|d| d.connection_status == ConnectionStatus::Connected)
        .count();

    let mut score: i32 = 100;
    if !firewall_enabled {
        score -= 25;
    }
    if !realtime_enabled {
        score -= 15;
    }
    if last_scan.is_none() {
        score -= 10;
    }
    if pending_updates > 0 {
        score -= 10;
    }
    let security_score = score.clamp(0, 100) as u8;
    let security_status = if security_score >= 85 {
        "protected"
    } else if security_score >= 60 {
        "attention"
    } else {
        "critical"
    }
    .to_string();

    SystemOverview {
        security_status,
        security_score,
        antivirus_status: if realtime_enabled {
            "Active & Monitoring".into()
        } else {
            "On-Demand Only (Real-Time Paused)".into()
        },
        antivirus_engine: caps.antivirus_engine,
        realtime_protection_enabled: realtime_enabled,
        firewall_enabled,
        firewall_status_label: if firewall_enabled {
            "Active".into()
        } else {
            "Attention Required".into()
        },
        last_scan_date: last_scan,
        last_cleanup_date,
        last_cleanup_recovered_bytes: last_cleanup_bytes,
        cpu_usage_percent: cpu_usage,
        cpu_cores,
        ram_used_bytes: ram_used,
        ram_total_bytes: ram_total,
        ram_usage_percent: ram_pct,
        storage_available_bytes: storage_avail,
        storage_total_bytes: storage_total,
        disks,
        os_name: caps.os,
        os_version: caps.os_version,
        arch: caps.arch,
        hostname: caps.hostname,
        uptime_seconds: System::uptime(),
        is_elevated: caps.is_elevated,
        connected_devices_count: connected_devices,
        total_devices_count: devices.len(),
        license_status: license.status.clone(),
        license_plan: license.plan_label.clone(),
        security_updates_status: updates_label,
        pending_updates_count: pending_updates,
        demo_mode,
    }
}
