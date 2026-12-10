use crate::db::Database;
use crate::models::*;
use chrono::Utc;
use std::net::{SocketAddr, TcpStream};
use std::process::Command;
use std::time::Duration;
use uuid::Uuid;

/// OUI MAC prefix table for local offline manufacturer identification
pub fn lookup_manufacturer(mac: &str) -> String {
    let norm = mac.to_uppercase().replace('-', ":");
    let prefix = if norm.len() >= 8 { &norm[..8] } else { "" };
    match prefix {
        "00:1C:B3" | "3C:07:54" | "A4:83:E7" | "F0:18:98" | "AC:BC:32" | "28:CF:E9" => "Apple Inc.",
        "00:1A:11" | "3C:5A:B4" | "54:60:09" | "F4:F5:D8" => "Google LLC",
        "00:15:5D" | "28:18:78" | "7C:1E:52" => "Microsoft Corp.",
        "B8:27:EB" | "DC:A6:32" | "E4:5F:01" => "Raspberry Pi Foundation",
        "00:17:C8" | "3C:D9:2B" | "D8:9D:67" | "A0:D3:C1" => "HP Inc.",
        "00:14:22" | "18:03:73" | "D4:BE:D9" => "Dell Technologies",
        "00:21:CC" | "54:EE:75" | "C8:5B:76" => "Lenovo",
        "00:1E:7D" | "50:01:BB" | "8C:F5:A3" | "D0:22:BE" => "Samsung Electronics",
        "00:1F:33" | "20:E5:2A" | "A4:2B:8C" => "NETGEAR",
        "50:C7:BF" | "98:DA:C4" | "C0:25:E9" | "EC:08:6B" => "TP-Link",
        "04:D4:C4" | "2C:FD:A1" | "AC:9E:17" => "ASUSTek",
        "00:0C:29" | "00:50:56" => "VMware Virtual",
        "00:1B:63" | "18:B4:30" => "Nest / Smart Home",
        "44:65:0D" | "68:54:FD" | "FC:65:DE" => "Amazon Technologies",
        "00:0E:58" | "5C:AA:FD" => "Sonos Inc.",
        "B0:A7:37" | "D8:31:34" => "Roku Inc.",
        "00:1E:C9" | "78:45:C4" => "LG Electronics",
        _ => "Unknown Manufacturer",
    }
    .to_string()
}

pub fn guess_category(manufacturer: &str, name: &str, is_gateway: bool) -> DeviceCategory {
    if is_gateway {
        return DeviceCategory::Router;
    }
    let m = manufacturer.to_lowercase();
    let n = name.to_lowercase();
    if n.contains("iphone") {
        DeviceCategory::Iphone
    } else if n.contains("ipad") {
        DeviceCategory::Ipad
    } else if n.contains("mac") || n.contains("imac") {
        DeviceCategory::Mac
    } else if n.contains("printer") || m.contains("hp") || n.contains("epson") || n.contains("canon") {
        DeviceCategory::Printer
    } else if n.contains("tv") || m.contains("roku") || m.contains("lg") {
        DeviceCategory::SmartTv
    } else if n.contains("cam") || n.contains("ring") {
        DeviceCategory::SecurityCamera
    } else if m.contains("sonos") || m.contains("amazon") || n.contains("echo") || n.contains("homepod") {
        DeviceCategory::SmartSpeaker
    } else if m.contains("netgear") || m.contains("tp-link") || m.contains("asus") {
        DeviceCategory::Router
    } else if m.contains("samsung") || m.contains("google") {
        DeviceCategory::AndroidPhone
    } else if m.contains("apple") {
        DeviceCategory::Mac
    } else if m.contains("dell") || m.contains("lenovo") || m.contains("microsoft") {
        DeviceCategory::WindowsPc
    } else {
        DeviceCategory::IotOther
    }
}

/// Parses `arp -a` output on both Windows and macOS into (ip, mac) tuples
pub fn parse_arp_output(output: &str) -> Vec<(String, String)> {
    let mut results = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        // Windows format: 192.168.1.1   aa-bb-cc-dd-ee-ff   dynamic
        // macOS format:   ? (192.168.1.1) at aa:bb:cc:dd:ee:ff on en0 ...
        let mut found_ip: Option<String> = None;
        let mut found_mac: Option<String> = None;
        for token in trimmed.split_whitespace() {
            let clean = token.trim_matches(|c| c == '(' || c == ')');
            if found_ip.is_none() && clean.parse::<std::net::Ipv4Addr>().is_ok() {
                if !clean.starts_with("224.")
                    && !clean.starts_with("239.")
                    && !clean.ends_with(".255")
                    && clean != "255.255.255.255"
                {
                    found_ip = Some(clean.to_string());
                }
            } else if found_mac.is_none() && is_mac_token(clean) {
                let norm = clean.replace('-', ":").to_uppercase();
                if norm != "FF:FF:FF:FF:FF:FF" {
                    found_mac = Some(norm);
                }
            }
        }
        if let (Some(ip), Some(mac)) = (found_ip, found_mac) {
            results.push((ip, mac));
        }
    }
    results
}

fn is_mac_token(tok: &str) -> bool {
    let sep = if tok.contains(':') {
        ':'
    } else if tok.contains('-') {
        '-'
    } else {
        return false;
    };
    let parts: Vec<&str> = tok.split(sep).collect();
    parts.len() == 6 && parts.iter().all(|p| !p.is_empty() && p.len() <= 2 && p.chars().all(|c| c.is_ascii_hexdigit()))
}

pub fn verify_host_connectivity(ip: &str) -> bool {
    if ip.trim().is_empty() {
        return false;
    }
    // Try common local ports quickly (non-intrusive TCP connect check)
    for port in [80u16, 443, 445, 53, 8080, 5353] {
        if let Ok(addr) = format!("{}:{}", ip, port).parse::<SocketAddr>() {
            if TcpStream::connect_timeout(&addr, Duration::from_millis(120)).is_ok() {
                return true;
            }
        }
    }
    // Fallback: single ICMP ping
    #[cfg(target_os = "windows")]
    let ping = {
        use std::os::windows::process::CommandExt;
        Command::new("ping")
            .args(["-n", "1", "-w", "250", ip])
            .creation_flags(0x08000000)
            .output()
    };
    #[cfg(not(target_os = "windows"))]
    let ping = Command::new("ping").args(["-c", "1", "-W", "1", ip]).output();
    ping.map(|o| o.status.success()).unwrap_or(false)
}

pub fn discover_and_sync_devices(
    db: &Database,
    firewall_enabled: bool,
    gateway_ip: &str,
) -> NetworkTopologySummary {
    let now = Utc::now().to_rfc3339();
    let mut existing = db.list_devices().unwrap_or_default();

    // Mark previously auto-discovered devices as Offline until confirmed in this sweep
    for d in &mut existing {
        if !d.is_manual {
            d.connection_status = ConnectionStatus::Offline;
        }
    }

    let mut arp_cmd = Command::new("arp");
    arp_cmd.arg("-a");
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        arp_cmd.creation_flags(0x08000000);
    }
    let arp_out = arp_cmd
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
        .unwrap_or_default();
    let discovered_pairs = parse_arp_output(&arp_out);

    // Ensure local computer is always represented with verified local engine status
    let local_ip = local_ip_address::local_ip()
        .map(|i| i.to_string())
        .unwrap_or_else(|_| "127.0.0.1".into());
    let local_hostname = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "This Computer".into());

    let local_category = if cfg!(target_os = "macos") {
        DeviceCategory::Mac
    } else {
        DeviceCategory::WindowsPc
    };

    upsert_or_merge(
        &mut existing,
        &local_hostname,
        local_category,
        "Local System",
        &local_ip,
        "",
        ConnectionStatus::Connected,
        if firewall_enabled {
            ProtectionStatus::ProtectedByLocalEngine
        } else {
            ProtectionStatus::AttentionRequired
        },
        "local_host",
        &now,
    );

    for (ip, mac) in discovered_pairs {
        let is_gw = !gateway_ip.is_empty() && ip == gateway_ip;
        let mfg = lookup_manufacturer(&mac);
        let default_name = if is_gw {
            format!("Wi-Fi Router ({})", ip)
        } else if mfg != "Unknown Manufacturer" {
            format!("{} Device ({})", mfg.split_whitespace().next().unwrap_or("Network"), ip)
        } else {
            format!("Network Device ({})", ip)
        };
        let cat = guess_category(&mfg, &default_name, is_gw);
        upsert_or_merge(
            &mut existing,
            &default_name,
            cat,
            &mfg,
            &ip,
            &mac,
            ConnectionStatus::Connected,
            ProtectionStatus::ProtectionNotVerified,
            if is_gw { "gateway" } else { "arp" },
            &now,
        );
    }

    // Persist merged device list
    for d in &existing {
        let _ = db.upsert_device(d);
    }

    build_topology_summary(gateway_ip, existing, false)
}

#[allow(clippy::too_many_arguments)]
fn upsert_or_merge(
    devices: &mut Vec<NetworkDevice>,
    name: &str,
    category: DeviceCategory,
    manufacturer: &str,
    ip: &str,
    mac: &str,
    conn_status: ConnectionStatus,
    prot_status: ProtectionStatus,
    method: &str,
    now: &str,
) {
    // Merge by MAC (preferred) or IP
    let matched = devices.iter_mut().find(|d| {
        (!mac.is_empty() && !d.mac_address.is_empty() && d.mac_address.eq_ignore_ascii_case(mac))
            || (!ip.is_empty() && d.ip_address == ip)
    });

    if let Some(dev) = matched {
        dev.ip_address = ip.to_string();
        if !mac.is_empty() {
            dev.mac_address = mac.to_string();
        }
        dev.connection_status = conn_status;
        dev.last_detected_at = now.to_string();
        if dev.is_manual {
            if !dev.discovery_method.contains(method) {
                dev.discovery_method = format!("manual+{}", method);
            }
        } else {
            dev.protection_status = prot_status;
            dev.discovery_method = method.to_string();
        }
    } else {
        devices.push(NetworkDevice {
            id: Uuid::new_v4().to_string(),
            name: name.to_string(),
            category,
            manufacturer: manufacturer.to_string(),
            model_number: String::new(),
            ip_address: ip.to_string(),
            mac_address: mac.to_string(),
            connection_status: conn_status,
            protection_status: prot_status,
            discovery_method: method.to_string(),
            is_manual: false,
            custom_icon: None,
            notes: String::new(),
            last_detected_at: now.to_string(),
            is_demo: false,
        });
    }
}

pub fn save_manual_device(db: &Database, input: ManualDeviceInput) -> Result<NetworkDevice, String> {
    if input.name.trim().is_empty() {
        return Err("Device name is required.".into());
    }
    let now = Utc::now().to_rfc3339();
    let existing = db.list_devices().unwrap_or_default();

    // Check if editing existing device or merging with auto-discovered device
    let matched = if let Some(ref id) = input.id {
        existing.into_iter().find(|d| &d.id == id)
    } else {
        existing.into_iter().find(|d| {
            (!input.mac_address.is_empty()
                && d.mac_address.eq_ignore_ascii_case(&input.mac_address))
                || (!input.ip_address.is_empty() && d.ip_address == input.ip_address)
        })
    };

    // Only mark Connected if connectivity is actually confirmed
    let confirmed_connected = if !input.ip_address.trim().is_empty() {
        verify_host_connectivity(&input.ip_address)
    } else {
        false
    };

    let connection_status = if confirmed_connected {
        ConnectionStatus::Connected
    } else if !input.ip_address.trim().is_empty() {
        ConnectionStatus::ConnectionNotVerified
    } else {
        ConnectionStatus::ManuallyRegistered
    };

    let device = NetworkDevice {
        id: matched
            .as_ref()
            .map(|m| m.id.clone())
            .or(input.id)
            .unwrap_or_else(|| Uuid::new_v4().to_string()),
        name: input.name.trim().to_string(),
        category: input.category,
        manufacturer: if input.manufacturer.trim().is_empty() && !input.mac_address.is_empty() {
            lookup_manufacturer(&input.mac_address)
        } else {
            input.manufacturer.trim().to_string()
        },
        model_number: input.model_number.trim().to_string(),
        ip_address: input.ip_address.trim().to_string(),
        mac_address: input.mac_address.trim().to_uppercase(),
        connection_status,
        // Never claim manual registration automatically protects a device!
        protection_status: matched
            .as_ref()
            .map(|m| m.protection_status.clone())
            .unwrap_or(ProtectionStatus::ProtectionNotVerified),
        discovery_method: if matched.as_ref().map(|m| !m.is_manual).unwrap_or(false) {
            "manual+arp".into()
        } else {
            "manual".into()
        },
        is_manual: true,
        custom_icon: input.custom_icon,
        notes: input.notes,
        last_detected_at: now,
        is_demo: false,
    };

    db.upsert_device(&device).map_err(|e| e.to_string())?;
    Ok(device)
}

pub fn build_topology_summary(
    router_ip: &str,
    devices: Vec<NetworkDevice>,
    is_demo: bool,
) -> NetworkTopologySummary {
    let total_registered = devices.len();
    let auto_discovered = devices.iter().filter(|d| !d.is_manual).count();
    let manually_registered = devices.iter().filter(|d| d.is_manual).count();
    let currently_connected = devices
        .iter()
        .filter(|d| d.connection_status == ConnectionStatus::Connected)
        .count();
    let verified_protected = devices
        .iter()
        .filter(|d| {
            matches!(
                d.protection_status,
                ProtectionStatus::ProtectionVerified
                    | ProtectionStatus::ProtectedByLocalEngine
                    | ProtectionStatus::RouterProtectionVerified
                    | ProtectionStatus::DemoProtected
            )
        })
        .count();
    let requiring_verification = devices
        .iter()
        .filter(|d| {
            matches!(
                d.protection_status,
                ProtectionStatus::ProtectionNotVerified | ProtectionStatus::AttentionRequired
            )
        })
        .count();
    let offline = devices
        .iter()
        .filter(|d| d.connection_status == ConnectionStatus::Offline)
        .count();

    let router_name = devices
        .iter()
        .find(|d| d.category == DeviceCategory::Router)
        .map(|d| d.name.clone())
        .unwrap_or_else(|| "Primary Wi-Fi Router".into());

    NetworkTopologySummary {
        router_ip: if router_ip.is_empty() { "192.168.1.1".into() } else { router_ip.into() },
        router_name,
        total_registered,
        auto_discovered,
        manually_registered,
        currently_connected,
        verified_protected,
        requiring_verification,
        offline,
        devices,
        last_refreshed_at: Utc::now().to_rfc3339(),
        is_demo,
    }
}

/// Strictly isolated Demonstration Mode topology (never persisted to customer SQLite DB)
pub fn build_demo_topology() -> NetworkTopologySummary {
    let now = Utc::now().to_rfc3339();
    let demo_devices = vec![
        NetworkDevice {
            id: "demo-router".into(),
            name: "Home Wi-Fi 6E Gateway [Demo]".into(),
            category: DeviceCategory::Router,
            manufacturer: "ASUS".into(),
            model_number: "RT-AXE7800".into(),
            ip_address: "192.168.1.1".into(),
            mac_address: "AC:9E:17:10:22:01".into(),
            connection_status: ConnectionStatus::Connected,
            protection_status: ProtectionStatus::DemoProtected,
            discovery_method: "demo".into(),
            is_manual: false,
            custom_icon: None,
            notes: "Simulated demonstration gateway".into(),
            last_detected_at: now.clone(),
            is_demo: true,
        },
        NetworkDevice {
            id: "demo-win".into(),
            name: "Workstation-Win11 [Demo]".into(),
            category: DeviceCategory::WindowsPc,
            manufacturer: "Dell Technologies".into(),
            model_number: "XPS 15".into(),
            ip_address: "192.168.1.14".into(),
            mac_address: "18:03:73:4A:91:BC".into(),
            connection_status: ConnectionStatus::Connected,
            protection_status: ProtectionStatus::DemoProtected,
            discovery_method: "demo".into(),
            is_manual: false,
            custom_icon: None,
            notes: "Simulated Windows 11 endpoint".into(),
            last_detected_at: now.clone(),
            is_demo: true,
        },
        NetworkDevice {
            id: "demo-mac".into(),
            name: "MacBook Pro M4 [Demo]".into(),
            category: DeviceCategory::Mac,
            manufacturer: "Apple Inc.".into(),
            model_number: "MacBookPro16,1".into(),
            ip_address: "192.168.1.18".into(),
            mac_address: "A4:83:E7:55:19:04".into(),
            connection_status: ConnectionStatus::Connected,
            protection_status: ProtectionStatus::DemoProtected,
            discovery_method: "demo".into(),
            is_manual: false,
            custom_icon: None,
            notes: "Simulated macOS Sequoia endpoint".into(),
            last_detected_at: now.clone(),
            is_demo: true,
        },
        NetworkDevice {
            id: "demo-iphone".into(),
            name: "Sarah's iPhone 16 [Demo]".into(),
            category: DeviceCategory::Iphone,
            manufacturer: "Apple Inc.".into(),
            model_number: "iPhone 16 Pro".into(),
            ip_address: "192.168.1.23".into(),
            mac_address: "F0:18:98:88:12:A0".into(),
            connection_status: ConnectionStatus::Connected,
            protection_status: ProtectionStatus::DemoProtected,
            discovery_method: "demo".into(),
            is_manual: false,
            custom_icon: None,
            notes: "".into(),
            last_detected_at: now.clone(),
            is_demo: true,
        },
        NetworkDevice {
            id: "demo-tv".into(),
            name: "Living Room OLED TV [Demo]".into(),
            category: DeviceCategory::SmartTv,
            manufacturer: "LG Electronics".into(),
            model_number: "OLED65C4".into(),
            ip_address: "192.168.1.32".into(),
            mac_address: "78:45:C4:30:11:E2".into(),
            connection_status: ConnectionStatus::Connected,
            protection_status: ProtectionStatus::DemoProtected,
            discovery_method: "demo".into(),
            is_manual: false,
            custom_icon: None,
            notes: "".into(),
            last_detected_at: now.clone(),
            is_demo: true,
        },
        NetworkDevice {
            id: "demo-printer".into(),
            name: "Office LaserJet Printer [Demo]".into(),
            category: DeviceCategory::Printer,
            manufacturer: "HP Inc.".into(),
            model_number: "M404dn".into(),
            ip_address: "192.168.1.45".into(),
            mac_address: "3C:D9:2B:77:09:4F".into(),
            connection_status: ConnectionStatus::Connected,
            protection_status: ProtectionStatus::DemoProtected,
            discovery_method: "demo".into(),
            is_manual: true,
            custom_icon: None,
            notes: "Manually registered demonstration printer".into(),
            last_detected_at: now.clone(),
            is_demo: true,
        },
        NetworkDevice {
            id: "demo-cam".into(),
            name: "Front Porch Camera [Demo]".into(),
            category: DeviceCategory::SecurityCamera,
            manufacturer: "Nest / Smart Home".into(),
            model_number: "Cam Floodlight".into(),
            ip_address: "192.168.1.61".into(),
            mac_address: "18:B4:30:92:4C:10".into(),
            connection_status: ConnectionStatus::Connected,
            protection_status: ProtectionStatus::DemoProtected,
            discovery_method: "demo".into(),
            is_manual: true,
            custom_icon: None,
            notes: "".into(),
            last_detected_at: now,
            is_demo: true,
        },
    ];
    build_topology_summary("192.168.1.1", demo_devices, true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_arp_parser_windows_and_macos() {
        let win_arp = "
Interface: 192.168.1.10 --- 0xc
  Internet Address      Physical Address      Type
  192.168.1.1           ac-9e-17-10-22-01     dynamic
  192.168.1.255         ff-ff-ff-ff-ff-ff     static
  224.0.0.22            01-00-5e-00-00-16     static
";
        let parsed = parse_arp_output(win_arp);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].0, "192.168.1.1");
        assert_eq!(parsed[0].1, "AC:9E:17:10:22:01");

        let mac_arp = "? (192.168.1.23) at f0:18:98:88:12:a0 on en0 ifscope [ethernet]";
        let parsed_mac = parse_arp_output(mac_arp);
        assert_eq!(parsed_mac.len(), 1);
        assert_eq!(parsed_mac[0].0, "192.168.1.23");
        assert_eq!(lookup_manufacturer(&parsed_mac[0].1), "Apple Inc.");
    }

    #[test]
    fn test_manual_device_never_claims_automatic_protection() {
        let db = Database::open_in_memory().unwrap();
        let dev = save_manual_device(
            &db,
            ManualDeviceInput {
                id: None,
                name: "Guest Tablet".into(),
                category: DeviceCategory::Tablet,
                manufacturer: "Samsung".into(),
                model_number: "Galaxy Tab S9".into(),
                ip_address: "".into(),
                mac_address: "".into(),
                custom_icon: None,
                notes: "".into(),
            },
        )
        .unwrap();
        assert_eq!(dev.connection_status, ConnectionStatus::ManuallyRegistered);
        assert_eq!(dev.protection_status, ProtectionStatus::ProtectionNotVerified);
    }
}
