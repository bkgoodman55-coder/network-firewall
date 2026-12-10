use crate::antivirus::scan_single_file;
use crate::models::ThreatDetection;
use notify::{Config, Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

pub struct RealtimeMonitor {
    active: Arc<AtomicBool>,
    watched_dirs: Arc<Mutex<Vec<String>>>,
    recent_alerts: Arc<Mutex<Vec<ThreatDetection>>>,
    watcher: Mutex<Option<RecommendedWatcher>>,
}

impl RealtimeMonitor {
    pub fn new() -> Self {
        Self {
            active: Arc::new(AtomicBool::new(false)),
            watched_dirs: Arc::new(Mutex::new(Vec::new())),
            recent_alerts: Arc::new(Mutex::new(Vec::new())),
            watcher: Mutex::new(None),
        }
    }

    pub fn is_active(&self) -> bool {
        self.active.load(Ordering::Relaxed)
    }

    pub fn watched_directories(&self) -> Vec<String> {
        self.watched_dirs.lock().unwrap().clone()
    }

    pub fn recent_alerts(&self) -> Vec<ThreatDetection> {
        self.recent_alerts.lock().unwrap().clone()
    }

    pub fn start(&self, exclusions: Vec<String>) -> Result<Vec<String>, String> {
        if self.is_active() {
            return Ok(self.watched_directories());
        }

        let alerts_clone = self.recent_alerts.clone();
        let active_clone = self.active.clone();

        let mut watcher = RecommendedWatcher::new(
            move |res: Result<Event, notify::Error>| {
                if !active_clone.load(Ordering::Relaxed) {
                    return;
                }
                if let Ok(event) = res {
                    if matches!(event.kind, EventKind::Create(_) | EventKind::Modify(_)) {
                        for path in event.paths {
                            if path.is_file() {
                                if let Some(detection) = scan_single_file(&path, &exclusions) {
                                    let mut guard = alerts_clone.lock().unwrap();
                                    guard.insert(0, detection);
                                    guard.truncate(50);
                                }
                            }
                        }
                    }
                }
            },
            Config::default(),
        )
        .map_err(|e| format!("Failed to initialize filesystem watcher: {}", e))?;

        let mut dirs_to_watch: Vec<PathBuf> = Vec::new();
        if let Some(u) = directories::UserDirs::new() {
            if let Some(dl) = u.download_dir() {
                dirs_to_watch.push(dl.to_path_buf());
            }
            if let Some(dt) = u.desktop_dir() {
                dirs_to_watch.push(dt.to_path_buf());
            }
        }

        let mut watched_names = Vec::new();
        for dir in dirs_to_watch {
            if dir.exists() && watcher.watch(&dir, RecursiveMode::NonRecursive).is_ok() {
                watched_names.push(dir.to_string_lossy().to_string());
            }
        }

        *self.watcher.lock().unwrap() = Some(watcher);
        *self.watched_dirs.lock().unwrap() = watched_names.clone();
        self.active.store(true, Ordering::Relaxed);
        Ok(watched_names)
    }

    pub fn stop(&self) {
        self.active.store(false, Ordering::Relaxed);
        *self.watcher.lock().unwrap() = None;
    }
}
