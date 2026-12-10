use crate::db::Database;
use crate::diagnostics::collect_disks;
use crate::models::*;
use crate::platform;
use chrono::Utc;
use sysinfo::System;
use uuid::Uuid;

pub fn collect_performance_overview(db: &Database) -> PerformanceOverview {
    let mut sys = System::new_all();
    sys.refresh_all();
    std::thread::sleep(std::time::Duration::from_millis(120));
    sys.refresh_cpu_usage();
    sys.refresh_processes(sysinfo::ProcessesToUpdate::All, true);

    let cpu_pct = sys.global_cpu_usage();
    let ram_used = sys.used_memory();
    let ram_total = sys.total_memory();
    let ram_pct = if ram_total > 0 {
        (ram_used as f64 / ram_total as f64 * 100.0) as f32
    } else {
        0.0
    };

    let mut procs: Vec<ProcessInfo> = sys
        .processes()
        .iter()
        .map(|(pid, proc_)| ProcessInfo {
            pid: pid.as_u32(),
            name: proc_.name().to_string_lossy().to_string(),
            cpu_percent: proc_.cpu_usage(),
            memory_bytes: proc_.memory(),
            status: format!("{:?}", proc_.status()),
        })
        .collect();
    procs.sort_by(|a, b| b.memory_bytes.cmp(&a.memory_bytes));
    procs.truncate(20);

    let startup_items = platform::get_startup_items();
    let disks = collect_disks();
    let battery = platform::get_battery_info();

    let mut recommendations = Vec::new();
    if ram_pct > 80.0 {
        recommendations.push("Memory utilization exceeds 80%. Review high-memory applications below and close unused browser tabs.".into());
    }
    if startup_items.iter().filter(|s| s.enabled).count() > 8 {
        recommendations.push("More than 8 applications launch automatically at login. Disabling non-essential startup items can improve boot time.".into());
    }
    if disks.iter().any(|d| d.usage_percent > 85.0) {
        recommendations.push("Primary storage is over 85% full. Run System Cleanup to reclaim temporary and cache space.".into());
    }
    if recommendations.is_empty() {
        recommendations.push("System CPU, memory, and storage utilization are within healthy operating ranges.".into());
    }

    PerformanceOverview {
        cpu_percent: cpu_pct,
        ram_used_bytes: ram_used,
        ram_total_bytes: ram_total,
        ram_percent: ram_pct,
        disks,
        top_processes: procs,
        startup_items,
        battery,
        uptime_seconds: System::uptime(),
        recommendations,
        last_before_snapshot: db.latest_perf_snapshot("before"),
        last_after_snapshot: db.latest_perf_snapshot("after"),
    }
}

pub fn capture_snapshot(db: &Database, kind: &str) -> PerformanceSnapshot {
    let mut sys = System::new_all();
    sys.refresh_all();
    std::thread::sleep(std::time::Duration::from_millis(100));
    sys.refresh_cpu_usage();

    let disks = collect_disks();
    let disk_avail: u64 = disks.iter().map(|d| d.available_bytes).sum();
    let startup_enabled = platform::get_startup_items()
        .iter()
        .filter(|s| s.enabled)
        .count();

    let snap = PerformanceSnapshot {
        id: Uuid::new_v4().to_string(),
        captured_at: Utc::now().to_rfc3339(),
        cpu_percent: sys.global_cpu_usage(),
        ram_used_bytes: sys.used_memory(),
        ram_total_bytes: sys.total_memory(),
        disk_available_bytes: disk_avail,
        process_count: sys.processes().len(),
        startup_enabled_count: startup_enabled,
    };
    let _ = db.save_perf_snapshot(kind, &snap);
    snap
}
