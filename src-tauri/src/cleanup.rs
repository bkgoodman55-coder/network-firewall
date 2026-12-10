use crate::db::Database;
use crate::models::*;
use crate::platform;
use chrono::{DateTime, Utc};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use uuid::Uuid;
use walkdir::WalkDir;

const PROTECTED_SEGMENTS: &[&str] = &[
    "system32",
    "syswow64",
    "winsxs",
    "program files",
    "program files (x86)",
    "/system/",
    "/usr/",
    "/bin/",
    "/sbin/",
    "documents",
    "desktop",
    "pictures",
    "photos",
    "videos",
    "movies",
    "music",
    ".ssh",
    ".gnupg",
    "login data",
    "bookmarks",
    "key4.db",
    "logins.json",
    "cookies",
    "ntuser.dat",
];

/// Strict safety guardrail: guarantees personal documents, credentials, and OS core files are NEVER deleted.
pub fn is_path_safe_for_cleanup(path: &Path, category_id: &str) -> bool {
    let lower = path.to_string_lossy().to_lowercase();
    for seg in PROTECTED_SEGMENTS {
        if lower.contains(seg) {
            return false;
        }
    }
    // For old installers in Downloads, only allow .exe, .msi, .dmg, .pkg older than 30 days
    if category_id == "old_installers" || category_id == "old_dmgs" {
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .map(|s| s.to_lowercase())
            .unwrap_or_default();
        if !matches!(ext.as_str(), "exe" | "msi" | "dmg" | "pkg") {
            return false;
        }
        if let Ok(meta) = fs::metadata(path) {
            if let Ok(modified) = meta.modified() {
                let age = std::time::SystemTime::now()
                    .duration_since(modified)
                    .unwrap_or_default();
                if age.as_secs() < 30 * 86400 {
                    return false;
                }
            }
        }
    }
    true
}

pub fn scan_cleanup_targets() -> CleanupScanSummary {
    let defs = platform::cleanup_target_paths();
    let mut categories = Vec::new();
    let mut total_recoverable = 0u64;

    for (id, name, desc, safety, default_selected, roots) in defs {
        let mut file_count = 0usize;
        let mut cat_bytes = 0u64;
        let mut sample_files = Vec::new();

        for root in roots {
            if !root.exists() {
                continue;
            }
            for entry in WalkDir::new(&root)
                .max_depth(4)
                .follow_links(false)
                .into_iter()
                .flatten()
            {
                if !entry.file_type().is_file() {
                    continue;
                }
                let p = entry.path();
                if !is_path_safe_for_cleanup(p, &id) {
                    continue;
                }
                if let Ok(meta) = entry.metadata() {
                    let sz = meta.len();
                    file_count += 1;
                    cat_bytes += sz;
                    if sample_files.len() < 15 {
                        let modified = meta
                            .modified()
                            .ok()
                            .map(|t| DateTime::<Utc>::from(t).to_rfc3339())
                            .unwrap_or_default();
                        sample_files.push(CleanupFileEntry {
                            path: p.to_string_lossy().to_string(),
                            size_bytes: sz,
                            modified_at: modified,
                            category_id: id.clone(),
                        });
                    }
                }
                if file_count >= 5000 {
                    break;
                }
            }
        }

        total_recoverable += cat_bytes;
        categories.push(CleanupCategory {
            id,
            name,
            description: desc,
            safety_level: safety,
            file_count,
            total_bytes: cat_bytes,
            selected_by_default: default_selected,
            sample_files,
        });
    }

    let large_files = find_large_files(100 * 1024 * 1024, 15);
    let duplicate_groups = find_duplicate_files(1024 * 1024, 10);
    let unused_apps = platform::list_installed_apps_for_unused_check();

    CleanupScanSummary {
        categories,
        total_recoverable_bytes: total_recoverable,
        large_files,
        duplicate_groups,
        unused_apps,
        scanned_at: Utc::now().to_rfc3339(),
    }
}

pub fn find_large_files(min_bytes: u64, limit: usize) -> Vec<CleanupFileEntry> {
    let mut results = Vec::new();
    let scan_root = directories::UserDirs::new()
        .and_then(|u| u.download_dir().map(|p| p.to_path_buf()))
        .unwrap_or_else(std::env::temp_dir);

    if !scan_root.exists() {
        return results;
    }

    for entry in WalkDir::new(&scan_root).max_depth(3).into_iter().flatten() {
        if !entry.file_type().is_file() {
            continue;
        }
        if let Ok(meta) = entry.metadata() {
            if meta.len() >= min_bytes {
                let modified = meta
                    .modified()
                    .ok()
                    .map(|t| DateTime::<Utc>::from(t).to_rfc3339())
                    .unwrap_or_default();
                results.push(CleanupFileEntry {
                    path: entry.path().to_string_lossy().to_string(),
                    size_bytes: meta.len(),
                    modified_at: modified,
                    category_id: "large_files".into(),
                });
            }
        }
    }
    results.sort_by(|a, b| b.size_bytes.cmp(&a.size_bytes));
    results.truncate(limit);
    results
}

pub fn find_duplicate_files(min_bytes: u64, limit: usize) -> Vec<DuplicateGroup> {
    let scan_root = directories::UserDirs::new()
        .and_then(|u| u.download_dir().map(|p| p.to_path_buf()))
        .unwrap_or_else(std::env::temp_dir);
    if !scan_root.exists() {
        return Vec::new();
    }

    // Group by size first for fast O(N) filtering
    let mut by_size: HashMap<u64, Vec<PathBuf>> = HashMap::new();
    for entry in WalkDir::new(&scan_root).max_depth(2).into_iter().flatten() {
        if entry.file_type().is_file() {
            if let Ok(meta) = entry.metadata() {
                if meta.len() >= min_bytes && meta.len() <= 250 * 1024 * 1024 {
                    by_size.entry(meta.len()).or_default().push(entry.path().to_path_buf());
                }
            }
        }
    }

    let mut groups = Vec::new();
    for (size, paths) in by_size {
        if paths.len() < 2 {
            continue;
        }
        let mut by_hash: HashMap<String, Vec<String>> = HashMap::new();
        for p in paths {
            if let Ok(hash) = sha256_file(&p) {
                by_hash.entry(hash).or_default().push(p.to_string_lossy().to_string());
            }
        }
        for (hash, files) in by_hash {
            if files.len() >= 2 {
                groups.push(DuplicateGroup {
                    sha256: hash,
                    size_bytes: size,
                    files,
                });
                if groups.len() >= limit {
                    return groups;
                }
            }
        }
    }
    groups
}

pub fn sha256_file(path: &Path) -> Result<String, String> {
    let mut file = fs::File::open(path).map_err(|e| e.to_string())?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 16384];
    loop {
        let n = file.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

pub fn execute_cleanup(
    db: &Database,
    selected_category_ids: &[String],
    include_recycle_bin: bool,
) -> CleanupResult {
    let defs = platform::cleanup_target_paths();
    let mut files_removed = 0usize;
    let mut files_skipped = 0usize;
    let mut bytes_recovered = 0u64;
    let mut errors = Vec::new();
    let mut cleaned_names = Vec::new();

    for (id, name, _desc, _safety, _default_sel, roots) in defs {
        if !selected_category_ids.contains(&id) {
            continue;
        }
        cleaned_names.push(name);
        for root in roots {
            if !root.exists() {
                continue;
            }
            for entry in WalkDir::new(&root)
                .max_depth(4)
                .follow_links(false)
                .into_iter()
                .flatten()
            {
                if !entry.file_type().is_file() {
                    continue;
                }
                let p = entry.path();
                if !is_path_safe_for_cleanup(p, &id) {
                    files_skipped += 1;
                    continue;
                }
                let sz = entry.metadata().map(|m| m.len()).unwrap_or(0);
                match fs::remove_file(p) {
                    Ok(_) => {
                        files_removed += 1;
                        bytes_recovered += sz;
                    }
                    Err(_) => {
                        // Locked or in-use files are safely skipped without crashing
                        files_skipped += 1;
                    }
                }
            }
        }
    }

    if include_recycle_bin {
        match platform::empty_trash_or_recycle_bin() {
            Ok(b) => {
                bytes_recovered += b;
                cleaned_names.push("Recycle Bin / Trash".into());
            }
            Err(e) => errors.push(e),
        }
    }

    let id = Uuid::new_v4().to_string();
    let now = Utc::now().to_rfc3339();
    let _ = db.insert_cleanup_history(&CleanupHistoryEntry {
        id: id.clone(),
        executed_at: now.clone(),
        categories: cleaned_names.join(", "),
        files_removed,
        bytes_recovered,
    });

    CleanupResult {
        id,
        executed_at: now,
        categories_cleaned: cleaned_names,
        files_removed,
        files_skipped,
        bytes_recovered,
        errors,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn test_cleanup_safety_guardrails() {
        assert!(!is_path_safe_for_cleanup(
            Path::new(r"C:\Windows\System32\kernel32.dll"),
            "win_temp"
        ));
        assert!(!is_path_safe_for_cleanup(
            Path::new(r"C:\Users\Alice\Documents\taxes.pdf"),
            "user_temp"
        ));
        assert!(!is_path_safe_for_cleanup(
            Path::new(r"C:\Users\Alice\AppData\Local\Google\Chrome\User Data\Default\Login Data"),
            "browser_cache"
        ));
        assert!(!is_path_safe_for_cleanup(
            Path::new("/System/Library/CoreServices/Finder.app"),
            "user_caches"
        ));
        assert!(is_path_safe_for_cleanup(
            Path::new(r"C:\Users\Alice\AppData\Local\Temp\cache_1234.tmp"),
            "user_temp"
        ));
    }
}
