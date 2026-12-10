use crate::db::Database;
use crate::models::*;
use crate::network::build_demo_topology;
use crate::platform;
use chrono::Utc;
use std::path::Path;
use uuid::Uuid;

pub fn default_branding() -> BrandingConfig {
    BrandingConfig {
        company_name: "Network Firewall Security".into(),
        logo_data_url: None,
        support_phone: "+1 (800) 555-0199".into(),
        support_email: "support@networkfirewall.example".into(),
        website: "https://networkfirewall.example".into(),
        support_hours: "Mon–Fri 8:00 AM – 8:00 PM EST (24/7 Critical Security Desk)".into(),
    }
}

pub fn load_branding(db: &Database) -> BrandingConfig {
    if let Some(cfg) = db.get_kv::<BrandingConfig>("branding_config") {
        return cfg;
    }
    // Also check external branding.json next to executable for white-label deployments
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let ext_path = dir.join("branding.json");
            if let Ok(text) = std::fs::read_to_string(ext_path) {
                if let Ok(cfg) = serde_json::from_str::<BrandingConfig>(&text) {
                    return cfg;
                }
            }
        }
    }
    default_branding()
}

pub fn build_security_report(
    db: &Database,
    license: &LicenseInfo,
    demo_mode: bool,
) -> SecurityReport {
    let branding = load_branding(db);
    let caps = platform::detect_capabilities();

    if demo_mode {
        let demo_topo = build_demo_topology();
        return SecurityReport {
            report_id: format!("DEMO-{}", &Uuid::new_v4().to_string()[..8].to_uppercase()),
            generated_at: Utc::now().to_rfc3339(),
            customer_name: format!("{} [DEMO MODE]", license.customer_name),
            hostname: "Workstation-Demo".into(),
            os_info: format!("{} ({})", caps.os_version, caps.arch),
            last_scan_date: Some(Utc::now().to_rfc3339()),
            total_files_scanned: 48_320,
            threats_detected: 0,
            threats_quarantined: 0,
            threats_removed: 0,
            total_storage_recovered_bytes: 1_840_000_000,
            performance_recommendations: vec![
                "[Demo] Startup items optimized for fast boot.".into(),
                "[Demo] System caches within normal limits.".into(),
            ],
            firewall_status: "Active (Simulated Demo Mode)".into(),
            devices_auto_discovered: demo_topo.auto_discovered,
            devices_manual: demo_topo.manually_registered,
            devices_verified_protected: demo_topo.verified_protected,
            license_summary: format!("{} ({})", license.plan_label, license.status),
            branding,
            is_demo: true,
        };
    }

    let scans = db.list_scan_history(50).unwrap_or_default();
    let total_files_scanned: u64 = scans.iter().map(|s| s.files_scanned).sum();
    let threats_detected: usize = scans.iter().map(|s| s.threats_found).sum();
    let last_scan_date = scans.first().map(|s| s.completed_at.clone());

    let quarantine = db.list_quarantine_items().unwrap_or_default();
    let threats_quarantined = quarantine.iter().filter(|q| !q.restored).count();

    let cleanups = db.list_cleanup_history(50).unwrap_or_default();
    let total_storage_recovered_bytes: u64 = cleanups.iter().map(|c| c.bytes_recovered).sum();

    let fw = platform::get_firewall_overview();
    let devices = db.list_devices().unwrap_or_default();
    let auto_disc = devices.iter().filter(|d| !d.is_manual).count();
    let manual = devices.iter().filter(|d| d.is_manual).count();
    let verified = devices
        .iter()
        .filter(|d| {
            matches!(
                d.protection_status,
                ProtectionStatus::ProtectionVerified
                    | ProtectionStatus::ProtectedByLocalEngine
                    | ProtectionStatus::RouterProtectionVerified
            )
        })
        .count();

    SecurityReport {
        report_id: format!("NF-{}", &Uuid::new_v4().to_string()[..8].to_uppercase()),
        generated_at: Utc::now().to_rfc3339(),
        customer_name: license.customer_name.clone(),
        hostname: caps.hostname,
        os_info: format!("{} ({})", caps.os_version, caps.arch),
        last_scan_date,
        total_files_scanned,
        threats_detected,
        threats_quarantined,
        threats_removed: 0,
        total_storage_recovered_bytes,
        performance_recommendations: fw.recommendations,
        firewall_status: if fw.overall_enabled {
            format!("{} — Active", fw.native_firewall_name)
        } else {
            format!("{} — Attention Required", fw.native_firewall_name)
        },
        devices_auto_discovered: auto_disc,
        devices_manual: manual,
        devices_verified_protected: verified,
        license_summary: format!("{} ({})", license.plan_label, license.status),
        branding,
        is_demo: false,
    }
}

pub fn render_report_html(report: &SecurityReport) -> String {
    let demo_banner = if report.is_demo {
        "<div style='background:#f59e0b;color:#0b1221;padding:10px 16px;font-weight:700;border-radius:6px;margin-bottom:16px;'>DEMONSTRATION MODE REPORT — SIMULATED DATA FOR PRESENTATION ONLY</div>"
    } else {
        ""
    };
    let mb = report.total_storage_recovered_bytes as f64 / (1024.0 * 1024.0);
    format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>Security Report — {id}</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; color: #0f172a; margin: 36px; line-height: 1.5; }}
  .header {{ display: flex; justify-content: space-between; border-bottom: 3px solid #10b981; padding-bottom: 16px; margin-bottom: 24px; }}
  .grid {{ display: grid; grid-template-columns: repeat(3, 1fr); gap: 14px; margin-bottom: 24px; }}
  .card {{ border: 1px solid #cbd5e1; border-radius: 8px; padding: 14px; background: #f8fafc; }}
  .label {{ font-size: 12px; color: #475569; text-transform: uppercase; letter-spacing: 0.05em; }}
  .value {{ font-size: 20px; font-weight: 700; color: #0b1221; margin-top: 4px; }}
  h2 {{ font-size: 16px; border-bottom: 1px solid #e2e8f0; padding-bottom: 6px; margin-top: 24px; }}
  .footer {{ margin-top: 32px; font-size: 12px; color: #64748b; border-top: 1px solid #e2e8f0; padding-top: 12px; }}
</style>
</head>
<body>
{demo_banner}
<div class="header">
  <div>
    <h1 style="margin:0;color:#0b1221;">{company}</h1>
    <div style="color:#475569;">System Security &amp; Maintenance Report</div>
  </div>
  <div style="text-align:right;font-size:13px;">
    <div><strong>Report ID:</strong> {id}</div>
    <div><strong>Generated:</strong> {generated}</div>
  </div>
</div>
<div class="grid">
  <div class="card"><div class="label">Customer</div><div class="value">{customer}</div></div>
  <div class="card"><div class="label">Computer</div><div class="value">{host}</div></div>
  <div class="card"><div class="label">Operating System</div><div class="value" style="font-size:15px;">{os}</div></div>
  <div class="card"><div class="label">Files Scanned</div><div class="value">{files}</div></div>
  <div class="card"><div class="label">Threats Detected / Quarantined</div><div class="value">{threats} / {quar}</div></div>
  <div class="card"><div class="label">Storage Recovered</div><div class="value">{mb:.2} MB</div></div>
</div>
<h2>Firewall &amp; Network Summary</h2>
<p><strong>Firewall Status:</strong> {fw}</p>
<p><strong>Network Devices:</strong> {auto} auto-discovered, {manual} manually registered, {verified} verified protected.</p>
<h2>License Information</h2>
<p>{lic}</p>
<div class="footer">
  Support: {phone} | {email} | {web} ({hours})
</div>
</body>
</html>"#,
        demo_banner = demo_banner,
        company = report.branding.company_name,
        id = report.report_id,
        generated = report.generated_at,
        customer = report.customer_name,
        host = report.hostname,
        os = report.os_info,
        files = report.total_files_scanned,
        threats = report.threats_detected,
        quar = report.threats_quarantined,
        mb = mb,
        fw = report.firewall_status,
        auto = report.devices_auto_discovered,
        manual = report.devices_manual,
        verified = report.devices_verified_protected,
        lic = report.license_summary,
        phone = report.branding.support_phone,
        email = report.branding.support_email,
        web = report.branding.website,
        hours = report.branding.support_hours
    )
}

pub fn save_report_to_path(report: &SecurityReport, path: &Path) -> Result<String, String> {
    let html = render_report_html(report);
    std::fs::write(path, html).map_err(|e| format!("Failed saving report: {}", e))?;
    Ok(path.to_string_lossy().to_string())
}
