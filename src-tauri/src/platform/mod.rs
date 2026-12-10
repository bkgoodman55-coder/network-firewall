#[cfg(target_os = "windows")]
pub mod windows;
#[cfg(target_os = "macos")]
pub mod macos;

use crate::models::*;
use std::path::PathBuf;

pub fn detect_capabilities() -> PlatformCapabilities {
    #[cfg(target_os = "windows")]
    {
        windows::detect_capabilities()
    }
    #[cfg(target_os = "macos")]
    {
        macos::detect_capabilities()
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        PlatformCapabilities {
            os: std::env::consts::OS.to_string(),
            os_version: "Unsupported".to_string(),
            arch: std::env::consts::ARCH.to_string(),
            hostname: "localhost".to_string(),
            is_elevated: false,
            antivirus_engine: "Built-in Heuristic + Signature Engine".to_string(),
            antivirus_available: true,
            firewall_supported: false,
            realtime_watcher_supported: true,
            full_disk_access_granted: None,
            sip_enabled: None,
            notes: vec!["Running on non-primary OS; generic backend active.".to_string()],
        }
    }
}

pub fn get_startup_items() -> Vec<StartupItem> {
    #[cfg(target_os = "windows")]
    {
        windows::get_startup_items()
    }
    #[cfg(target_os = "macos")]
    {
        macos::get_startup_items()
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        Vec::new()
    }
}

pub fn toggle_startup_item(id: &str, enabled: bool) -> Result<String, String> {
    #[cfg(target_os = "windows")]
    {
        windows::toggle_startup_item(id, enabled)
    }
    #[cfg(target_os = "macos")]
    {
        macos::toggle_startup_item(id, enabled)
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        let _ = (id, enabled);
        Err("Startup item management is only supported on Windows and macOS.".into())
    }
}

pub fn get_battery_info() -> BatteryInfo {
    #[cfg(target_os = "windows")]
    {
        windows::get_battery_info()
    }
    #[cfg(target_os = "macos")]
    {
        macos::get_battery_info()
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        BatteryInfo {
            present: false,
            charge_percent: None,
            status: "Desktop / AC Power".into(),
        }
    }
}

pub fn check_os_security_updates() -> (String, u32) {
    #[cfg(target_os = "windows")]
    {
        windows::check_os_security_updates()
    }
    #[cfg(target_os = "macos")]
    {
        macos::check_os_security_updates()
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        ("Check OS package manager".into(), 0)
    }
}

pub fn get_firewall_overview() -> FirewallOverview {
    #[cfg(target_os = "windows")]
    {
        windows::get_firewall_overview()
    }
    #[cfg(target_os = "macos")]
    {
        macos::get_firewall_overview()
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        FirewallOverview {
            native_firewall_name: "System Firewall".into(),
            overall_enabled: false,
            profiles: vec![],
            local_ip: "127.0.0.1".into(),
            default_gateway: "Unknown".into(),
            dns_servers: vec![],
            wifi_ssid: None,
            wifi_encryption: None,
            interfaces: vec![],
            rules: vec![],
            active_connections: vec![],
            recommendations: vec!["Firewall management requires Windows or macOS.".into()],
            requires_elevation_to_modify: true,
        }
    }
}

pub fn enable_native_firewall() -> Result<String, String> {
    #[cfg(target_os = "windows")]
    {
        windows::enable_native_firewall()
    }
    #[cfg(target_os = "macos")]
    {
        macos::enable_native_firewall()
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        Err("Native firewall activation is supported on Windows and macOS.".into())
    }
}

pub fn empty_trash_or_recycle_bin() -> Result<u64, String> {
    #[cfg(target_os = "windows")]
    {
        windows::empty_recycle_bin()
    }
    #[cfg(target_os = "macos")]
    {
        macos::empty_trash()
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        Ok(0)
    }
}

pub fn cleanup_target_paths() -> Vec<(String, String, String, String, bool, Vec<PathBuf>)> {
    #[cfg(target_os = "windows")]
    {
        windows::cleanup_target_paths()
    }
    #[cfg(target_os = "macos")]
    {
        macos::cleanup_target_paths()
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        Vec::new()
    }
}

pub fn list_installed_apps_for_unused_check() -> Vec<String> {
    #[cfg(target_os = "windows")]
    {
        windows::list_unused_app_candidates()
    }
    #[cfg(target_os = "macos")]
    {
        macos::list_unused_app_candidates()
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        Vec::new()
    }
}
