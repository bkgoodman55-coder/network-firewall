use crate::db::Database;
use crate::models::*;
use chrono::{DateTime, Duration, Utc};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

/// Offline verification secret (in production commercial builds, verify with Ed25519 public key)
const LICENSE_SIGNING_SECRET: &[u8] = b"NETWORK-FIREWALL-OFFLINE-VERIFY-KEY-2026-V1";

const OS_SECURITY_NOTE: &str = "Important: Your Network Firewall license covers application updates, automated reporting, and support. License expiration never disables Microsoft Defender, Windows Defender Firewall, or macOS built-in security.";

pub fn machine_fingerprint() -> String {
    let host = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "unknown-host".into());
    let raw = format!("{}|{}|{}", host, std::env::consts::OS, std::env::consts::ARCH);
    let mut hasher = Sha256::new();
    hasher.update(raw.as_bytes());
    hex::encode(hasher.finalize())[..16].to_uppercase()
}

pub fn plan_code(plan: &LicensePlanType) -> &'static str {
    match plan {
        LicensePlanType::Trial => "TR",
        LicensePlanType::OneYear => "1Y",
        LicensePlanType::TwoYear => "2Y",
        LicensePlanType::ThreeYear => "3Y",
        LicensePlanType::FiveYear => "5Y",
        LicensePlanType::Lifetime => "LT",
    }
}

pub fn plan_label(plan: &LicensePlanType) -> &'static str {
    match plan {
        LicensePlanType::Trial => "14-Day Evaluation Trial",
        LicensePlanType::OneYear => "1-Year Protection Plan",
        LicensePlanType::TwoYear => "2-Year Protection Plan",
        LicensePlanType::ThreeYear => "3-Year Protection Plan",
        LicensePlanType::FiveYear => "5-Year Protection Plan",
        LicensePlanType::Lifetime => "Lifetime Protection License",
    }
}

pub fn plan_duration_days(plan: &LicensePlanType) -> Option<i64> {
    match plan {
        LicensePlanType::Trial => Some(14),
        LicensePlanType::OneYear => Some(365),
        LicensePlanType::TwoYear => Some(730),
        LicensePlanType::ThreeYear => Some(1095),
        LicensePlanType::FiveYear => Some(1825),
        LicensePlanType::Lifetime => None,
    }
}

pub fn sign_license_key(plan: &LicensePlanType, serial: &str) -> String {
    let code = plan_code(plan);
    let clean_serial: String = serial
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .take(8)
        .collect::<String>()
        .to_uppercase();
    let padded = format!("{:0<8}", clean_serial);
    let payload = format!("NF-{}-{}", code, padded);
    let mut mac = HmacSha256::new_from_slice(LICENSE_SIGNING_SECRET).unwrap();
    mac.update(payload.as_bytes());
    let sig = hex::encode(mac.finalize().into_bytes())[..8].to_uppercase();
    format!("{}-{}", payload, sig)
}

pub fn verify_license_key(key: &str) -> Result<LicensePlanType, String> {
    let norm = key.trim().to_uppercase();
    let parts: Vec<&str> = norm.split('-').collect();
    if parts.len() != 4 || parts[0] != "NF" {
        return Err("Invalid license key format. Expected NF-<PLAN>-<SERIAL>-<CHECKSUM>.".into());
    }
    let plan = match parts[1] {
        "TR" => LicensePlanType::Trial,
        "1Y" => LicensePlanType::OneYear,
        "2Y" => LicensePlanType::TwoYear,
        "3Y" => LicensePlanType::ThreeYear,
        "5Y" => LicensePlanType::FiveYear,
        "LT" => LicensePlanType::Lifetime,
        _ => return Err("Unrecognized protection plan code in license key.".into()),
    };
    let payload = format!("{}-{}-{}", parts[0], parts[1], parts[2]);
    let mut mac = HmacSha256::new_from_slice(LICENSE_SIGNING_SECRET).unwrap();
    mac.update(payload.as_bytes());
    let expected = hex::encode(mac.finalize().into_bytes())[..8].to_uppercase();
    if parts[3] != expected {
        return Err("License key signature verification failed. Please check the key and try again.".into());
    }
    Ok(plan)
}

pub fn default_trial_license() -> LicenseInfo {
    let now = Utc::now();
    let exp = now + Duration::days(14);
    let host = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "This Computer".into());

    LicenseInfo {
        customer_name: "Evaluation User".into(),
        license_key: sign_license_key(&LicensePlanType::Trial, "TRIAL001"),
        plan_type: LicensePlanType::Trial,
        plan_label: plan_label(&LicensePlanType::Trial).into(),
        activation_date: now.to_rfc3339(),
        expiration_date: Some(exp.to_rfc3339()),
        days_remaining: Some(14),
        status: "trial".into(),
        covered_features: covered_features_for_plan(&LicensePlanType::Trial),
        registered_hostname: host,
        machine_fingerprint: machine_fingerprint(),
        offline_verified: true,
        os_security_note: OS_SECURITY_NOTE.into(),
    }
}

pub fn covered_features_for_plan(plan: &LicensePlanType) -> Vec<String> {
    let mut base = vec![
        "One-Click 16-Point Smart Scan".into(),
        "Windows & macOS Safe System Cleanup".into(),
        "Native Antivirus Engine Integration & Quarantine".into(),
        "Real-Time Event-Driven File Monitoring".into(),
        "Native Firewall & Network Topology Dashboard".into(),
        "Unlimited Manual & Auto-Discovered Device Tracking".into(),
        "PDF & Printable Security Reports".into(),
    ];
    if matches!(
        plan,
        LicensePlanType::ThreeYear | LicensePlanType::FiveYear | LicensePlanType::Lifetime
    ) {
        base.push("Priority Technical Support & Custom Branding".into());
    }
    if matches!(plan, LicensePlanType::Lifetime) {
        base.push("Lifetime Coverage for Major v1.x & v2.x Releases".into());
    }
    base
}

pub fn get_or_init_license(db: &Database) -> LicenseInfo {
    let mut lic = db
        .get_kv::<LicenseInfo>("license_info")
        .unwrap_or_else(|| {
            let trial = default_trial_license();
            let _ = db.set_kv("license_info", &trial);
            trial
        });

    // Recompute remaining days dynamically
    if let Some(ref exp_str) = lic.expiration_date {
        if let Ok(exp_dt) = DateTime::parse_from_rfc3339(exp_str) {
            let days = (exp_dt.with_timezone(&Utc) - Utc::now()).num_days();
            lic.days_remaining = Some(days.max(0));
            if days < 0 {
                lic.status = "expired".into();
            } else if days <= 15 && lic.plan_type != LicensePlanType::Trial {
                lic.status = "expiring_soon".into();
            }
        }
    }
    lic
}

pub fn activate_license(
    db: &Database,
    customer_name: &str,
    license_key: &str,
) -> Result<LicenseInfo, String> {
    let plan = verify_license_key(license_key)?;
    let now = Utc::now();
    let exp = plan_duration_days(&plan).map(|d| (now + Duration::days(d)).to_rfc3339());
    let days = plan_duration_days(&plan);
    let host = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "This Computer".into());

    let info = LicenseInfo {
        customer_name: if customer_name.trim().is_empty() {
            "Licensed Customer".into()
        } else {
            customer_name.trim().to_string()
        },
        license_key: license_key.trim().to_uppercase(),
        plan_type: plan.clone(),
        plan_label: plan_label(&plan).into(),
        activation_date: now.to_rfc3339(),
        expiration_date: exp,
        days_remaining: days,
        status: if plan == LicensePlanType::Trial {
            "trial".into()
        } else {
            "active".into()
        },
        covered_features: covered_features_for_plan(&plan),
        registered_hostname: host,
        machine_fingerprint: machine_fingerprint(),
        offline_verified: true,
        os_security_note: OS_SECURITY_NOTE.into(),
    };
    db.set_kv("license_info", &info).map_err(|e| e.to_string())?;
    Ok(info)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_license_sign_verify_and_reject_tampered() {
        let key = sign_license_key(&LicensePlanType::ThreeYear, "CUST2026");
        assert_eq!(verify_license_key(&key).unwrap(), LicensePlanType::ThreeYear);

        let tampered = format!("{}X", &key[..key.len() - 1]);
        assert!(verify_license_key(&tampered).is_err());

        let db = Database::open_in_memory().unwrap();
        let activated = activate_license(&db, "Jane Doe", &key).unwrap();
        assert_eq!(activated.customer_name, "Jane Doe");
        assert_eq!(activated.days_remaining, Some(1095));
        assert_eq!(activated.status, "active");
    }
}
