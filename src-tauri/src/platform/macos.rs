use crate::models::*;
use std::path::PathBuf;
use std::process::Command;

pub fn run_cmd(program: &str, args: &[&str]) -> Result<String, String> {
    let output = Command::new(program)
        .args(args)
        .output()
        .map_err(|e| format!("Failed to execute {}: {}", program, e))?;
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
    } else {
        Err(String::from_utf8_lossy(&output.stderr).trim().to_string())
    }
}

pub fn clamscan_path() -> Option<PathBuf> {
    for candidate in [
        "/opt/homebrew/bin/clamscan",
        "/usr/local/bin/clamscan",
        "/usr/bin/clamscan",
    ] {
        let p = PathBuf::from(candidate);
        if p.exists() {
            return Some(p);
        }
    }
    None
}

pub fn detect_capabilities() -> PlatformCapabilities {
    let is_root = run_cmd("id", &["-u"]).map(|s| s == "0").unwrap_or(false);
    let hostname = run_cmd("scutil", &["--get", "ComputerName"]).unwrap_or_else(|_| "Mac".into());
    let os_ver = run_cmd("sw_vers", &["-productVersion"])
        .map(|v| format!("macOS {}", v))
        .unwrap_or_else(|_| "macOS 14+".into());
    let sip_enabled = run_cmd("csrutil", &["status"])
        .map(|s| s.contains("enabled"))
        .ok();
    let fda_granted = std::fs::read_dir(
        dirs_home().join("Library/Safari"),
    )
    .is_ok();
    let clam = clamscan_path().is_some();

    let mut notes = Vec::new();
    if !fda_granted {
        notes.push("Grant Full Disk Access in System Settings > Privacy & Security for complete cache and malware scanning.".into());
    }
    if !clam {
        notes.push("ClamAV not installed (brew install clamav). Built-in signature and heuristic engine remains active.".into());
    }
    notes.push("Respects System Integrity Protection (SIP) and Gatekeeper; never modifies protected system volumes.".into());

    PlatformCapabilities {
        os: "macOS".into(),
        os_version: os_ver,
        arch: std::env::consts::ARCH.into(),
        hostname,
        is_elevated: is_root,
        antivirus_engine: if clam {
            "ClamAV + Built-in Heuristic Engine".into()
        } else {
            "Built-in Signature & Heuristic Engine".into()
        },
        antivirus_available: true,
        firewall_supported: true,
        realtime_watcher_supported: true,
        full_disk_access_granted: Some(fda_granted),
        sip_enabled,
        notes,
    }
}

fn dirs_home() -> PathBuf {
    std::env::var("HOME").map(PathBuf::from).unwrap_or_default()
}

pub fn get_startup_items() -> Vec<StartupItem> {
    let mut items = Vec::new();
    let agents_dir = dirs_home().join("Library/LaunchAgents");
    if let Ok(entries) = std::fs::read_dir(&agents_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) == Some("plist") {
                let name = path.file_stem().and_then(|s| s.to_str()).unwrap_or("Agent").to_string();
                items.push(StartupItem {
                    id: format!("LaunchAgent::{}", name),
                    name,
                    command: path.to_string_lossy().to_string(),
                    location: "~/Library/LaunchAgents".into(),
                    enabled: true,
                    impact: "medium".into(),
                });
            }
        }
    }
    items
}

pub fn toggle_startup_item(id: &str, enabled: bool) -> Result<String, String> {
    let name = id.strip_prefix("LaunchAgent::").ok_or("Invalid LaunchAgent ID")?;
    let plist = dirs_home().join("Library/LaunchAgents").join(format!("{}.plist", name));
    if !plist.exists() {
        return Err("LaunchAgent plist not found".into());
    }
    let action = if enabled { "load" } else { "unload" };
    run_cmd("launchctl", &[action, &plist.to_string_lossy()])?;
    Ok(format!("{}ed LaunchAgent '{}'", action, name))
}

pub fn get_battery_info() -> BatteryInfo {
    if let Ok(out) = run_cmd("pmset", &["-g", "batt"]) {
        if out.contains("InternalBattery") {
            let pct = out
                .split_whitespace()
                .find(|t| t.ends_with("%;"))
                .and_then(|t| t.trim_end_matches("%;").parse::<f32>().ok());
            let status = if out.contains("charging") {
                "Charging"
            } else if out.contains("charged") {
                "Fully Charged"
            } else {
                "On Battery"
            };
            return BatteryInfo {
                present: true,
                charge_percent: pct,
                status: status.into(),
            };
        }
    }
    BatteryInfo {
        present: false,
        charge_percent: None,
        status: "Desktop / AC Power".into(),
    }
}

pub fn check_os_security_updates() -> (String, u32) {
    match run_cmd("softwareupdate", &["-l", "--no-scan"]) {
        Ok(out) if out.contains("No new software available") => ("macOS is up to date".into(), 0),
        Ok(out) => {
            let count = out.lines().filter(|l| l.trim_start().starts_with('*')).count() as u32;
            (format!("{} macOS update(s) available", count), count)
        }
        Err(_) => ("Check System Settings > Software Update".into(), 0),
    }
}

pub fn get_firewall_overview() -> FirewallOverview {
    let fw_out = run_cmd(
        "/usr/libexec/ApplicationFirewall/socketfilterfw",
        &["--getglobalstate"],
    )
    .unwrap_or_default();
    let enabled = fw_out.contains("enabled");

    let local_ip = local_ip_address::local_ip()
        .map(|ip| ip.to_string())
        .unwrap_or_else(|_| "127.0.0.1".into());
    let gateway = run_cmd("route", &["-n", "get", "default"])
        .ok()
        .and_then(|o| {
            o.lines()
                .find(|l| l.trim_start().starts_with("gateway:"))
                .map(|l| l.trim().trim_start_matches("gateway:").trim().to_string())
        })
        .unwrap_or_else(|| "Unknown".into());

    let dns_servers: Vec<String> = run_cmd("scutil", &["--dns"])
        .unwrap_or_default()
        .lines()
        .filter(|l| l.contains("nameserver["))
        .filter_map(|l| l.split(':').nth(1).map(|s| s.trim().to_string()))
        .take(4)
        .collect();

    FirewallOverview {
        native_firewall_name: "macOS Application Firewall".into(),
        overall_enabled: enabled,
        profiles: vec![FirewallProfileStatus {
            name: "Application Firewall".into(),
            enabled,
            inbound_action: if enabled { "Filter Signed Apps".into() } else { "Allow".into() },
            outbound_action: "Allow".into(),
        }],
        local_ip,
        default_gateway: gateway,
        dns_servers,
        wifi_ssid: None,
        wifi_encryption: None,
        interfaces: vec![],
        rules: vec![],
        active_connections: vec![],
        recommendations: if enabled {
            vec!["macOS Application Firewall is enabled.".into()]
        } else {
            vec!["Enable macOS Application Firewall in System Settings > Network > Firewall.".into()]
        },
        requires_elevation_to_modify: true,
    }
}

pub fn enable_native_firewall() -> Result<String, String> {
    run_cmd(
        "/usr/libexec/ApplicationFirewall/socketfilterfw",
        &["--setglobalstate", "on"],
    )
    .map(|_| "macOS Application Firewall enabled.".into())
    .map_err(|e| format!("Administrator authorization required to enable macOS Firewall: {}", e))
}

pub fn empty_trash() -> Result<u64, String> {
    let trash = dirs_home().join(".Trash");
    let mut recovered = 0u64;
    if let Ok(entries) = std::fs::read_dir(&trash) {
        for entry in entries.flatten() {
            let p = entry.path();
            if let Ok(meta) = std::fs::metadata(&p) {
                recovered += meta.len();
            }
            if p.is_dir() {
                let _ = std::fs::remove_dir_all(&p);
            } else {
                let _ = std::fs::remove_file(&p);
            }
        }
    }
    Ok(recovered)
}

pub fn cleanup_target_paths() -> Vec<(String, String, String, String, bool, Vec<PathBuf>)> {
    let home = dirs_home();
    vec![
        (
            "user_caches".into(),
            "User Application Caches".into(),
            "Safe cache files inside ~/Library/Caches.".into(),
            "safe".into(),
            true,
            vec![home.join("Library/Caches")],
        ),
        (
            "app_logs".into(),
            "Application Logs".into(),
            "Diagnostic log files inside ~/Library/Logs.".into(),
            "safe".into(),
            true,
            vec![home.join("Library/Logs")],
        ),
        (
            "browser_cache".into(),
            "Browser Cache".into(),
            "Cached web data for Safari, Chrome, and Firefox.".into(),
            "safe".into(),
            true,
            vec![
                home.join("Library/Caches/Google/Chrome"),
                home.join("Library/Caches/Firefox"),
            ],
        ),
        (
            "old_dmgs".into(),
            "Old DMG & PKG Installers".into(),
            "Disk images (.dmg) and packages (.pkg) in ~/Downloads.".into(),
            "review".into(),
            false,
            vec![home.join("Downloads")],
        ),
    ]
}

pub fn list_unused_app_candidates() -> Vec<String> {
    std::fs::read_dir("/Applications")
        .map(|entries| {
            entries
                .flatten()
                .filter_map(|e| e.file_name().into_string().ok())
                .filter(|n| n.ends_with(".app"))
                .take(12)
                .collect()
        })
        .unwrap_or_default()
}
