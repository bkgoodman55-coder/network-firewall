use crate::models::*;
use std::path::PathBuf;
use std::process::Command;

#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;

const CREATE_NO_WINDOW: u32 = 0x08000000;

pub fn run_hidden(program: &str, args: &[&str]) -> Result<String, String> {
    let mut cmd = Command::new(program);
    cmd.args(args);
    #[cfg(target_os = "windows")]
    cmd.creation_flags(CREATE_NO_WINDOW);
    let output = cmd.output().map_err(|e| format!("Failed to execute {}: {}", program, e))?;
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        Err(if stderr.is_empty() { stdout } else { stderr })
    }
}

pub fn is_elevated() -> bool {
    run_hidden(
        "powershell.exe",
        &[
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)",
        ],
    )
    .map(|out| out.eq_ignore_ascii_case("True"))
    .unwrap_or(false)
}

pub fn defender_cli_path() -> Option<PathBuf> {
    let candidates = [
        PathBuf::from(r"C:\Program Files\Windows Defender\MpCmdRun.exe"),
        PathBuf::from(r"C:\ProgramData\Microsoft\Windows Defender\Platform"),
    ];
    if candidates[0].exists() {
        return Some(candidates[0].clone());
    }
    if let Ok(entries) = std::fs::read_dir(&candidates[1]) {
        let mut versions: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path().join("MpCmdRun.exe"))
            .filter(|p| p.exists())
            .collect();
        versions.sort();
        if let Some(latest) = versions.pop() {
            return Some(latest);
        }
    }
    None
}

pub fn detect_capabilities() -> PlatformCapabilities {
    let elevated = is_elevated();
    let defender_available = defender_cli_path().is_some();
    let hostname = std::env::var("COMPUTERNAME").unwrap_or_else(|_| "Windows-PC".into());
    let os_ver = sysinfo::System::long_os_version().unwrap_or_else(|| "Windows 10/11 (64-bit)".into());
    let mut notes = Vec::new();
    if !elevated {
        notes.push("Running as standard user. Enabling Windows Defender Firewall or cleaning system-wide temporary files requires Administrator elevation.".into());
    }
    if !defender_available {
        notes.push("Microsoft Defender CLI not detected; built-in signature and heuristic engine remains active.".into());
    }
    PlatformCapabilities {
        os: "Windows".into(),
        os_version: os_ver,
        arch: std::env::consts::ARCH.into(),
        hostname,
        is_elevated: elevated,
        antivirus_engine: if defender_available {
            "Microsoft Defender + Built-in Heuristic Engine".into()
        } else {
            "Built-in Signature & Heuristic Engine".into()
        },
        antivirus_available: true,
        firewall_supported: true,
        realtime_watcher_supported: true,
        full_disk_access_granted: None,
        sip_enabled: None,
        notes,
    }
}

pub fn get_startup_items() -> Vec<StartupItem> {
    let ps = r#"
$items = @()
$paths = @(
  @{ Path='HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'; Loc='HKCU Run' },
  @{ Path='HKLM:\Software\Microsoft\Windows\CurrentVersion\Run'; Loc='HKLM Run' }
)
foreach ($p in $paths) {
  if (Test-Path $p.Path) {
    $props = Get-ItemProperty -Path $p.Path
    foreach ($prop in $props.PSObject.Properties) {
      if ($prop.Name -notmatch '^PS') {
        $items += [PSCustomObject]@{
          id = "$($p.Loc)::$($prop.Name)"
          name = $prop.Name
          command = [string]$prop.Value
          location = $p.Loc
          enabled = $true
          impact = 'medium'
        }
      }
    }
  }
}
$items | ConvertTo-Json -Compress
"#;
    match run_hidden("powershell.exe", &["-NoProfile", "-NonInteractive", "-Command", ps]) {
        Ok(json) if !json.is_empty() => {
            if let Ok(list) = serde_json::from_str::<Vec<StartupItem>>(&json) {
                return list;
            }
            if let Ok(single) = serde_json::from_str::<StartupItem>(&json) {
                return vec![single];
            }
            Vec::new()
        }
        _ => Vec::new(),
    }
}

pub fn toggle_startup_item(id: &str, enabled: bool) -> Result<String, String> {
    let parts: Vec<&str> = id.split("::").collect();
    if parts.len() != 2 {
        return Err("Invalid startup item identifier".into());
    }
    let (loc, name) = (parts[0], parts[1]);
    if loc != "HKCU Run" {
        return Err("Modifying machine-wide HKLM startup entries requires Administrator privileges and manual confirmation.".into());
    }
    let safe_name = name.replace('\'', "''");
    if !enabled {
        let cmd = format!(
            "if (Test-Path 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run') {{ $v = (Get-ItemProperty 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run' -Name '{n}' -ErrorAction SilentlyContinue).'{n}'; if ($v) {{ New-Item -Path 'HKCU:\\Software\\NetworkFirewall\\DisabledStartup' -Force | Out-Null; Set-ItemProperty -Path 'HKCU:\\Software\\NetworkFirewall\\DisabledStartup' -Name '{n}' -Value $v; Remove-ItemProperty -Path 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run' -Name '{n}' -ErrorAction SilentlyContinue }} }}",
            n = safe_name
        );
        run_hidden("powershell.exe", &["-NoProfile", "-NonInteractive", "-Command", &cmd])?;
        Ok(format!("Disabled startup item '{}'", name))
    } else {
        let cmd = format!(
            "if (Test-Path 'HKCU:\\Software\\NetworkFirewall\\DisabledStartup') {{ $v = (Get-ItemProperty 'HKCU:\\Software\\NetworkFirewall\\DisabledStartup' -Name '{n}' -ErrorAction SilentlyContinue).'{n}'; if ($v) {{ Set-ItemProperty -Path 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run' -Name '{n}' -Value $v; Remove-ItemProperty -Path 'HKCU:\\Software\\NetworkFirewall\\DisabledStartup' -Name '{n}' -ErrorAction SilentlyContinue }} }}",
            n = safe_name
        );
        run_hidden("powershell.exe", &["-NoProfile", "-NonInteractive", "-Command", &cmd])?;
        Ok(format!("Re-enabled startup item '{}'", name))
    }
}

pub fn get_battery_info() -> BatteryInfo {
    let ps = "Get-CimInstance -ClassName Win32_Battery -ErrorAction SilentlyContinue | Select-Object -First 1 EstimatedChargeRemaining, BatteryStatus | ConvertTo-Json -Compress";
    if let Ok(out) = run_hidden("powershell.exe", &["-NoProfile", "-NonInteractive", "-Command", ps]) {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(&out) {
            if let Some(pct) = val.get("EstimatedChargeRemaining").and_then(|v| v.as_f64()) {
                let st_code = val.get("BatteryStatus").and_then(|v| v.as_u64()).unwrap_or(0);
                let status = match st_code {
                    1 => "Discharging",
                    2 => "AC Connected / Charging",
                    3 => "Fully Charged",
                    _ => "Battery Active",
                };
                return BatteryInfo {
                    present: true,
                    charge_percent: Some(pct as f32),
                    status: status.into(),
                };
            }
        }
    }
    BatteryInfo {
        present: false,
        charge_percent: None,
        status: "Desktop / AC Power".into(),
    }
}

pub fn check_os_security_updates() -> (String, u32) {
    let ps = r#"
try {
  $hotfix = Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 1
  if ($hotfix) { Write-Output "Last patch $($hotfix.HotFixID) installed $($hotfix.InstalledOn)" }
  else { Write-Output "Windows Update active" }
} catch { Write-Output "Windows Update status unavailable" }
"#;
    let status = run_hidden("powershell.exe", &["-NoProfile", "-NonInteractive", "-Command", ps])
        .unwrap_or_else(|_| "Windows Update check requires elevation".into());
    (status, 0)
}

pub fn get_firewall_overview() -> FirewallOverview {
    let ps_profiles = "Get-NetFirewallProfile -ErrorAction SilentlyContinue | Select-Object Name, Enabled, DefaultInboundAction, DefaultOutboundAction | ConvertTo-Json -Compress";
    let mut profiles = Vec::new();
    if let Ok(out) = run_hidden("powershell.exe", &["-NoProfile", "-NonInteractive", "-Command", ps_profiles]) {
        if let Ok(arr) = serde_json::from_str::<Vec<serde_json::Value>>(&out) {
            for item in arr {
                let name = item.get("Name").and_then(|v| v.as_str()).unwrap_or("Profile").to_string();
                let enabled = item
                    .get("Enabled")
                    .map(|v| v.as_bool().unwrap_or(false) || v.as_i64() == Some(1))
                    .unwrap_or(false);
                let inbound = match item.get("DefaultInboundAction").and_then(|v| v.as_i64()) {
                    Some(4) => "Block",
                    Some(2) => "Allow",
                    _ => "Default",
                };
                let outbound = match item.get("DefaultOutboundAction").and_then(|v| v.as_i64()) {
                    Some(4) => "Block",
                    Some(2) => "Allow",
                    _ => "Default",
                };
                profiles.push(FirewallProfileStatus {
                    name,
                    enabled,
                    inbound_action: inbound.into(),
                    outbound_action: outbound.into(),
                });
            }
        }
    }

    if profiles.is_empty() {
        for (name, key) in [
            ("Domain", r"HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile"),
            ("Private", r"HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile"),
            ("Public", r"HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile"),
        ] {
            if let Ok(out) = run_hidden("reg", &["query", key, "/v", "EnableFirewall"]) {
                let enabled = out.contains("0x1");
                profiles.push(FirewallProfileStatus {
                    name: name.into(),
                    enabled,
                    inbound_action: if enabled { "Block".into() } else { "Allow".into() },
                    outbound_action: "Allow".into(),
                });
            }
        }
    }

    let overall_enabled = !profiles.is_empty() && profiles.iter().all(|p| p.enabled);

    let local_ip = local_ip_address::local_ip()
        .map(|ip| ip.to_string())
        .unwrap_or_else(|_| "127.0.0.1".into());

    let gateway = run_hidden(
        "powershell.exe",
        &[
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Sort-Object RouteMetric | Select-Object -First 1).NextHop",
        ],
    )
    .unwrap_or_else(|_| "Unknown".into());

    let dns_raw = run_hidden(
        "powershell.exe",
        &[
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "(Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -ExpandProperty ServerAddresses | Select-Object -Unique) -join ','",
        ],
    )
    .unwrap_or_default();
    let dns_servers: Vec<String> = dns_raw
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();

    let (wifi_ssid, wifi_encryption) = get_wifi_details();

    let mut rules = Vec::new();
    let ps_rules = "Get-NetFirewallRule -Enabled True -ErrorAction SilentlyContinue | Select-Object -First 25 DisplayName, Direction, Action, Enabled | ConvertTo-Json -Compress";
    if let Ok(out) = run_hidden("powershell.exe", &["-NoProfile", "-NonInteractive", "-Command", ps_rules]) {
        if let Ok(arr) = serde_json::from_str::<Vec<serde_json::Value>>(&out) {
            for r in arr {
                rules.push(FirewallRule {
                    name: r.get("DisplayName").and_then(|v| v.as_str()).unwrap_or("Rule").into(),
                    direction: match r.get("Direction").and_then(|v| v.as_i64()) {
                        Some(1) => "Inbound".into(),
                        Some(2) => "Outbound".into(),
                        _ => "Both".into(),
                    },
                    action: match r.get("Action").and_then(|v| v.as_i64()) {
                        Some(2) => "Allow".into(),
                        Some(4) => "Block".into(),
                        _ => "Other".into(),
                    },
                    enabled: true,
                    program: "Windows Policy".into(),
                });
            }
        }
    }

    let mut active_connections = Vec::new();
    let ps_conns = "Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue | Select-Object -First 25 LocalAddress, LocalPort, RemoteAddress, RemotePort, State, OwningProcess | ConvertTo-Json -Compress";
    if let Ok(out) = run_hidden("powershell.exe", &["-NoProfile", "-NonInteractive", "-Command", ps_conns]) {
        if let Ok(arr) = serde_json::from_str::<Vec<serde_json::Value>>(&out) {
            for c in arr {
                let la = c.get("LocalAddress").and_then(|v| v.as_str()).unwrap_or("");
                let lp = c.get("LocalPort").and_then(|v| v.as_u64()).unwrap_or(0);
                let ra = c.get("RemoteAddress").and_then(|v| v.as_str()).unwrap_or("");
                let rp = c.get("RemotePort").and_then(|v| v.as_u64()).unwrap_or(0);
                let pid = c.get("OwningProcess").and_then(|v| v.as_u64()).map(|p| p as u32);
                active_connections.push(NetworkConnection {
                    protocol: "TCP".into(),
                    local_address: format!("{}:{}", la, lp),
                    remote_address: format!("{}:{}", ra, rp),
                    state: "ESTABLISHED".into(),
                    pid,
                });
            }
        }
    }

    let mut recommendations = Vec::new();
    if !overall_enabled {
        recommendations.push("One or more Windows Defender Firewall profiles are disabled. Enable all profiles (Domain, Private, Public).".into());
    } else {
        recommendations.push("All Windows Defender Firewall profiles are active and enforcing default inbound blocking.".into());
    }
    if let Some(ref enc) = wifi_encryption {
        if enc.contains("WEP") || enc.contains("Open") {
            recommendations.push("Current Wi-Fi network uses weak or no encryption. Switch to WPA2-AES or WPA3.".into());
        }
    }

    FirewallOverview {
        native_firewall_name: "Windows Defender Firewall".into(),
        overall_enabled,
        profiles,
        local_ip,
        default_gateway: if gateway.is_empty() { "Unknown".into() } else { gateway },
        dns_servers,
        wifi_ssid,
        wifi_encryption,
        interfaces: get_network_interfaces(),
        rules,
        active_connections,
        recommendations,
        requires_elevation_to_modify: !is_elevated(),
    }
}

fn get_wifi_details() -> (Option<String>, Option<String>) {
    if let Ok(out) = run_hidden("netsh", &["wlan", "show", "interfaces"]) {
        let mut ssid = None;
        let mut auth = None;
        for line in out.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("SSID") && !trimmed.starts_with("BSSID") {
                if let Some((_, val)) = trimmed.split_once(':') {
                    ssid = Some(val.trim().to_string());
                }
            } else if trimmed.starts_with("Authentication") {
                if let Some((_, val)) = trimmed.split_once(':') {
                    auth = Some(val.trim().to_string());
                }
            }
        }
        return (ssid, auth);
    }
    (None, None)
}

fn get_network_interfaces() -> Vec<NetworkInterfaceInfo> {
    let ps = "Get-NetAdapter -ErrorAction SilentlyContinue | Select-Object Name, Status, MacAddress | ConvertTo-Json -Compress";
    let mut list = Vec::new();
    if let Ok(out) = run_hidden("powershell.exe", &["-NoProfile", "-NonInteractive", "-Command", ps]) {
        if let Ok(arr) = serde_json::from_str::<Vec<serde_json::Value>>(&out) {
            for item in arr {
                list.push(NetworkInterfaceInfo {
                    name: item.get("Name").and_then(|v| v.as_str()).unwrap_or("Adapter").into(),
                    ip_address: String::new(),
                    mac_address: item.get("MacAddress").and_then(|v| v.as_str()).unwrap_or("").into(),
                    status: item.get("Status").and_then(|v| v.as_str()).unwrap_or("Unknown").into(),
                });
            }
        }
    }
    list
}

pub fn enable_native_firewall() -> Result<String, String> {
    run_hidden("netsh", &["advfirewall", "set", "allprofiles", "state", "on"])
        .map(|_| "Windows Defender Firewall enabled across Domain, Private, and Public profiles.".into())
        .map_err(|e| format!("Could not enable Windows Defender Firewall (Administrator privileges required): {}", e))
}

pub fn empty_recycle_bin() -> Result<u64, String> {
    run_hidden(
        "powershell.exe",
        &["-NoProfile", "-NonInteractive", "-Command", "Clear-RecycleBin -Force -ErrorAction SilentlyContinue"],
    )?;
    Ok(0)
}

pub fn cleanup_target_paths() -> Vec<(String, String, String, String, bool, Vec<PathBuf>)> {
    let user_profile = std::env::var("USERPROFILE").map(PathBuf::from).unwrap_or_default();
    let local_app_data = std::env::var("LOCALAPPDATA").map(PathBuf::from).unwrap_or_default();
    let temp_dir = std::env::temp_dir();

    vec![
        (
            "user_temp".into(),
            "User Temporary Files".into(),
            "Safe temporary files created by applications in your user profile.".into(),
            "safe".into(),
            true,
            vec![temp_dir],
        ),
        (
            "win_temp".into(),
            "Windows Temporary Files".into(),
            "Non-locked temporary files in C:\\Windows\\Temp.".into(),
            "safe".into(),
            true,
            vec![PathBuf::from(r"C:\Windows\Temp")],
        ),
        (
            "browser_cache".into(),
            "Browser Cache".into(),
            "Cached web assets for Chrome, Edge, and Firefox (bookmarks and passwords untouched).".into(),
            "safe".into(),
            true,
            vec![
                local_app_data.join(r"Google\Chrome\User Data\Default\Cache\Cache_Data"),
                local_app_data.join(r"Microsoft\Edge\User Data\Default\Cache\Cache_Data"),
                local_app_data.join(r"Mozilla\Firefox\Profiles"),
            ],
        ),
        (
            "app_cache".into(),
            "Application Cache".into(),
            "Temporary cache folders generated by desktop applications.".into(),
            "safe".into(),
            true,
            vec![
                local_app_data.join("Temp"),
                local_app_data.join(r"Microsoft\Windows\INetCache"),
            ],
        ),
        (
            "thumbnail_cache".into(),
            "Thumbnail Cache".into(),
            "Windows Explorer image thumbnail cache files (rebuilt automatically).".into(),
            "safe".into(),
            false,
            vec![local_app_data.join(r"Microsoft\Windows\Explorer")],
        ),
        (
            "crash_dumps".into(),
            "Crash Dumps & Logs".into(),
            "Application crash dumps and diagnostic logs.".into(),
            "moderate".into(),
            false,
            vec![
                local_app_data.join("CrashDumps"),
                local_app_data.join(r"Microsoft\Windows\WER\ReportArchive"),
            ],
        ),
        (
            "old_installers".into(),
            "Old Installer Files".into(),
            "Downloaded .exe and .msi installer files in Downloads older than 30 days.".into(),
            "review".into(),
            false,
            vec![user_profile.join("Downloads")],
        ),
    ]
}

pub fn list_unused_app_candidates() -> Vec<String> {
    let ps = "Get-ItemProperty HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*, HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\* -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName } | Select-Object -First 12 -ExpandProperty DisplayName";
    run_hidden("powershell.exe", &["-NoProfile", "-NonInteractive", "-Command", ps])
        .map(|o| o.lines().map(|l| l.trim().to_string()).filter(|l| !l.is_empty()).collect())
        .unwrap_or_default()
}
