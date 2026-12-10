use crate::models::*;
use chrono::Utc;
use rusqlite::{params, Connection, Result as SqlResult};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

pub struct Database {
    conn: Mutex<Connection>,
    pub db_path: PathBuf,
}

impl Database {
    pub fn open(db_path: &Path) -> SqlResult<Self> {
        if let Some(parent) = db_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let conn = Connection::open(db_path)?;
        conn.execute_batch("PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;")?;
        let db = Self {
            conn: Mutex::new(conn),
            db_path: db_path.to_path_buf(),
        };
        db.migrate()?;
        Ok(db)
    }

    pub fn open_in_memory() -> SqlResult<Self> {
        let conn = Connection::open_in_memory()?;
        let db = Self {
            conn: Mutex::new(conn),
            db_path: PathBuf::from(":memory:"),
        };
        db.migrate()?;
        Ok(db)
    }

    fn migrate(&self) -> SqlResult<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute_batch(
            "
            CREATE TABLE IF NOT EXISTS scan_history (
                id TEXT PRIMARY KEY,
                scan_type TEXT NOT NULL,
                engine TEXT NOT NULL,
                started_at TEXT NOT NULL,
                completed_at TEXT NOT NULL,
                files_scanned INTEGER NOT NULL,
                threats_found INTEGER NOT NULL,
                status TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS quarantine_items (
                id TEXT PRIMARY KEY,
                original_path TEXT NOT NULL,
                vault_path TEXT NOT NULL,
                threat_name TEXT NOT NULL,
                category TEXT NOT NULL,
                severity TEXT NOT NULL,
                sha256 TEXT NOT NULL,
                file_size INTEGER NOT NULL,
                quarantined_at TEXT NOT NULL,
                restored INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS cleanup_history (
                id TEXT PRIMARY KEY,
                executed_at TEXT NOT NULL,
                categories TEXT NOT NULL,
                files_removed INTEGER NOT NULL,
                bytes_recovered INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS network_devices (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                category TEXT NOT NULL,
                manufacturer TEXT NOT NULL,
                model_number TEXT NOT NULL,
                ip_address TEXT NOT NULL,
                mac_address TEXT NOT NULL,
                connection_status TEXT NOT NULL,
                protection_status TEXT NOT NULL,
                discovery_method TEXT NOT NULL,
                is_manual INTEGER NOT NULL DEFAULT 0,
                custom_icon TEXT,
                notes TEXT NOT NULL DEFAULT '',
                last_detected_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS exclusions (
                path TEXT PRIMARY KEY,
                added_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS kv_store (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS notifications (
                id TEXT PRIMARY KEY,
                severity TEXT NOT NULL,
                title TEXT NOT NULL,
                message TEXT NOT NULL,
                created_at TEXT NOT NULL,
                dismissed INTEGER NOT NULL DEFAULT 0,
                action_route TEXT
            );

            CREATE TABLE IF NOT EXISTS perf_snapshots (
                id TEXT PRIMARY KEY,
                kind TEXT NOT NULL,
                payload TEXT NOT NULL,
                captured_at TEXT NOT NULL
            );
            ",
        )?;
        Ok(())
    }

    pub fn get_kv<T: serde::de::DeserializeOwned>(&self, key: &str) -> Option<T> {
        let conn = self.conn.lock().unwrap();
        let val: SqlResult<String> = conn.query_row(
            "SELECT value FROM kv_store WHERE key = ?1",
            params![key],
            |row| row.get(0),
        );
        val.ok().and_then(|s| serde_json::from_str(&s).ok())
    }

    pub fn set_kv<T: serde::Serialize>(&self, key: &str, value: &T) -> SqlResult<()> {
        let conn = self.conn.lock().unwrap();
        let json = serde_json::to_string(value).unwrap_or_default();
        let now = Utc::now().to_rfc3339();
        conn.execute(
            "INSERT INTO kv_store (key, value, updated_at) VALUES (?1, ?2, ?3)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
            params![key, json, now],
        )?;
        Ok(())
    }

    pub fn insert_scan_history(&self, entry: &ScanHistoryEntry) -> SqlResult<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO scan_history
             (id, scan_type, engine, started_at, completed_at, files_scanned, threats_found, status)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                entry.id,
                entry.scan_type,
                entry.engine,
                entry.started_at,
                entry.completed_at,
                entry.files_scanned as i64,
                entry.threats_found as i64,
                entry.status
            ],
        )?;
        Ok(())
    }

    pub fn list_scan_history(&self, limit: usize) -> SqlResult<Vec<ScanHistoryEntry>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, scan_type, engine, started_at, completed_at, files_scanned, threats_found, status
             FROM scan_history ORDER BY completed_at DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], |r| {
            Ok(ScanHistoryEntry {
                id: r.get(0)?,
                scan_type: r.get(1)?,
                engine: r.get(2)?,
                started_at: r.get(3)?,
                completed_at: r.get(4)?,
                files_scanned: r.get::<_, i64>(5)? as u64,
                threats_found: r.get::<_, i64>(6)? as usize,
                status: r.get(7)?,
            })
        })?;
        rows.collect()
    }

    pub fn insert_quarantine_item(&self, item: &QuarantineItem) -> SqlResult<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO quarantine_items
             (id, original_path, vault_path, threat_name, category, severity, sha256, file_size, quarantined_at, restored)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                item.id,
                item.original_path,
                item.vault_path,
                item.threat_name,
                item.category,
                item.severity,
                item.sha256,
                item.file_size as i64,
                item.quarantined_at,
                if item.restored { 1 } else { 0 }
            ],
        )?;
        Ok(())
    }

    pub fn list_quarantine_items(&self) -> SqlResult<Vec<QuarantineItem>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, original_path, vault_path, threat_name, category, severity, sha256, file_size, quarantined_at, restored
             FROM quarantine_items ORDER BY quarantined_at DESC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(QuarantineItem {
                id: r.get(0)?,
                original_path: r.get(1)?,
                vault_path: r.get(2)?,
                threat_name: r.get(3)?,
                category: r.get(4)?,
                severity: r.get(5)?,
                sha256: r.get(6)?,
                file_size: r.get::<_, i64>(7)? as u64,
                quarantined_at: r.get(8)?,
                restored: r.get::<_, i64>(9)? != 0,
            })
        })?;
        rows.collect()
    }

    pub fn get_quarantine_item(&self, id: &str) -> SqlResult<Option<QuarantineItem>> {
        let items = self.list_quarantine_items()?;
        Ok(items.into_iter().find(|i| i.id == id))
    }

    pub fn mark_quarantine_restored(&self, id: &str) -> SqlResult<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute("UPDATE quarantine_items SET restored = 1 WHERE id = ?1", params![id])?;
        Ok(())
    }

    pub fn delete_quarantine_item(&self, id: &str) -> SqlResult<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM quarantine_items WHERE id = ?1", params![id])?;
        Ok(())
    }

    pub fn insert_cleanup_history(&self, entry: &CleanupHistoryEntry) -> SqlResult<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO cleanup_history (id, executed_at, categories, files_removed, bytes_recovered)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                entry.id,
                entry.executed_at,
                entry.categories,
                entry.files_removed as i64,
                entry.bytes_recovered as i64
            ],
        )?;
        Ok(())
    }

    pub fn list_cleanup_history(&self, limit: usize) -> SqlResult<Vec<CleanupHistoryEntry>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, executed_at, categories, files_removed, bytes_recovered
             FROM cleanup_history ORDER BY executed_at DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], |r| {
            Ok(CleanupHistoryEntry {
                id: r.get(0)?,
                executed_at: r.get(1)?,
                categories: r.get(2)?,
                files_removed: r.get::<_, i64>(3)? as usize,
                bytes_recovered: r.get::<_, i64>(4)? as u64,
            })
        })?;
        rows.collect()
    }

    pub fn upsert_device(&self, dev: &NetworkDevice) -> SqlResult<()> {
        let conn = self.conn.lock().unwrap();
        let cat = serde_json::to_string(&dev.category).unwrap_or_else(|_| "\"iot_other\"".into());
        let conn_st = serde_json::to_string(&dev.connection_status).unwrap_or_else(|_| "\"connection_not_verified\"".into());
        let prot_st = serde_json::to_string(&dev.protection_status).unwrap_or_else(|_| "\"protection_not_verified\"".into());
        conn.execute(
            "INSERT INTO network_devices
             (id, name, category, manufacturer, model_number, ip_address, mac_address,
              connection_status, protection_status, discovery_method, is_manual, custom_icon, notes, last_detected_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)
             ON CONFLICT(id) DO UPDATE SET
               name = excluded.name,
               category = excluded.category,
               manufacturer = excluded.manufacturer,
               model_number = excluded.model_number,
               ip_address = excluded.ip_address,
               mac_address = excluded.mac_address,
               connection_status = excluded.connection_status,
               protection_status = excluded.protection_status,
               discovery_method = excluded.discovery_method,
               is_manual = excluded.is_manual,
               custom_icon = excluded.custom_icon,
               notes = excluded.notes,
               last_detected_at = excluded.last_detected_at",
            params![
                dev.id,
                dev.name,
                cat,
                dev.manufacturer,
                dev.model_number,
                dev.ip_address,
                dev.mac_address,
                conn_st,
                prot_st,
                dev.discovery_method,
                if dev.is_manual { 1 } else { 0 },
                dev.custom_icon,
                dev.notes,
                dev.last_detected_at
            ],
        )?;
        Ok(())
    }

    pub fn list_devices(&self) -> SqlResult<Vec<NetworkDevice>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, name, category, manufacturer, model_number, ip_address, mac_address,
                    connection_status, protection_status, discovery_method, is_manual, custom_icon, notes, last_detected_at
             FROM network_devices ORDER BY is_manual ASC, name ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            let cat_s: String = r.get(2)?;
            let conn_s: String = r.get(7)?;
            let prot_s: String = r.get(8)?;
            Ok(NetworkDevice {
                id: r.get(0)?,
                name: r.get(1)?,
                category: serde_json::from_str(&cat_s).unwrap_or(DeviceCategory::IotOther),
                manufacturer: r.get(3)?,
                model_number: r.get(4)?,
                ip_address: r.get(5)?,
                mac_address: r.get(6)?,
                connection_status: serde_json::from_str(&conn_s).unwrap_or(ConnectionStatus::ConnectionNotVerified),
                protection_status: serde_json::from_str(&prot_s).unwrap_or(ProtectionStatus::ProtectionNotVerified),
                discovery_method: r.get(9)?,
                is_manual: r.get::<_, i64>(10)? != 0,
                custom_icon: r.get(11)?,
                notes: r.get(12)?,
                last_detected_at: r.get(13)?,
                is_demo: false,
            })
        })?;
        rows.collect()
    }

    pub fn delete_device(&self, id: &str) -> SqlResult<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM network_devices WHERE id = ?1", params![id])?;
        Ok(())
    }

    pub fn list_exclusions(&self) -> SqlResult<Vec<String>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare("SELECT path FROM exclusions ORDER BY added_at DESC")?;
        let rows = stmt.query_map([], |r| r.get(0))?;
        rows.collect()
    }

    pub fn add_exclusion(&self, path: &str) -> SqlResult<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT OR IGNORE INTO exclusions (path, added_at) VALUES (?1, ?2)",
            params![path, Utc::now().to_rfc3339()],
        )?;
        Ok(())
    }

    pub fn remove_exclusion(&self, path: &str) -> SqlResult<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM exclusions WHERE path = ?1", params![path])?;
        Ok(())
    }

    pub fn add_notification(&self, item: &NotificationItem) -> SqlResult<()> {
        if item.is_demo {
            return Ok(());
        }
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO notifications (id, severity, title, message, created_at, dismissed, action_route)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                item.id,
                item.severity,
                item.title,
                item.message,
                item.created_at,
                if item.dismissed { 1 } else { 0 },
                item.action_route
            ],
        )?;
        Ok(())
    }

    pub fn list_notifications(&self) -> SqlResult<Vec<NotificationItem>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, severity, title, message, created_at, dismissed, action_route
             FROM notifications WHERE dismissed = 0 ORDER BY created_at DESC LIMIT 50",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(NotificationItem {
                id: r.get(0)?,
                severity: r.get(1)?,
                title: r.get(2)?,
                message: r.get(3)?,
                created_at: r.get(4)?,
                dismissed: r.get::<_, i64>(5)? != 0,
                action_route: r.get(6)?,
                is_demo: false,
            })
        })?;
        rows.collect()
    }

    pub fn dismiss_notification(&self, id: &str) -> SqlResult<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute("UPDATE notifications SET dismissed = 1 WHERE id = ?1", params![id])?;
        Ok(())
    }

    pub fn save_perf_snapshot(&self, kind: &str, snap: &PerformanceSnapshot) -> SqlResult<()> {
        let conn = self.conn.lock().unwrap();
        let payload = serde_json::to_string(snap).unwrap_or_default();
        conn.execute(
            "INSERT INTO perf_snapshots (id, kind, payload, captured_at) VALUES (?1, ?2, ?3, ?4)",
            params![snap.id, kind, payload, snap.captured_at],
        )?;
        Ok(())
    }

    pub fn latest_perf_snapshot(&self, kind: &str) -> Option<PerformanceSnapshot> {
        let conn = self.conn.lock().unwrap();
        let payload: SqlResult<String> = conn.query_row(
            "SELECT payload FROM perf_snapshots WHERE kind = ?1 ORDER BY captured_at DESC LIMIT 1",
            params![kind],
            |r| r.get(0),
        );
        payload.ok().and_then(|s| serde_json::from_str(&s).ok())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_database_persistence_devices_and_history() {
        let db = Database::open_in_memory().unwrap();
        let dev = NetworkDevice {
            id: "dev-1".into(),
            name: "Office Printer".into(),
            category: DeviceCategory::Printer,
            manufacturer: "HP".into(),
            model_number: "LaserJet Pro".into(),
            ip_address: "192.168.1.45".into(),
            mac_address: "AA:BB:CC:DD:EE:FF".into(),
            connection_status: ConnectionStatus::ManuallyRegistered,
            protection_status: ProtectionStatus::ProtectionNotVerified,
            discovery_method: "manual".into(),
            is_manual: true,
            custom_icon: None,
            notes: "Front desk".into(),
            last_detected_at: Utc::now().to_rfc3339(),
            is_demo: false,
        };
        db.upsert_device(&dev).unwrap();
        let devices = db.list_devices().unwrap();
        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0].name, "Office Printer");
        assert!(devices[0].is_manual);

        db.delete_device("dev-1").unwrap();
        assert!(db.list_devices().unwrap().is_empty());
    }
}
