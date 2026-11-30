//! 可选外部内核配置热重载（`%ProgramData%\Filebell\kernel-config.json`）。
//!
//! - 文件不存在时使用默认空配置，不强制生成；
//! - 用户修改并保存该文件后，后台监听线程自动热加载并同步到内核驱动，无需重启服务或重编驱动。

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};

use crate::db::{Database, RuntimeSnapshot};
use crate::dispatch::format_local_date;
use crate::driver_client::DriverBridge;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtraKernelRule {
    pub path: String,
    #[serde(default)]
    pub file_patterns: String,
    #[serde(default = "default_protect")]
    pub mode: String,
    #[serde(default)]
    pub op_mask: Vec<String>,
}

fn default_protect() -> String {
    "protect".to_string()
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct KernelFileConfig {
    #[serde(default)]
    pub exclude_dirs: Vec<String>,
    #[serde(default)]
    pub extra_rules: Vec<ExtraKernelRule>,
    #[serde(default)]
    pub intercept_truncate: Option<bool>,
    #[serde(default)]
    pub enable_fast_cache: Option<bool>,
    #[serde(default)]
    pub fast_cache_ttl_secs: Option<u32>,
    #[serde(default)]
    pub fail_open_no_service: Option<bool>,
    #[serde(default)]
    pub request_timeout_ms: Option<u32>,
    #[serde(default)]
    pub skip_network_volumes: Option<bool>,
}

impl KernelFileConfig {
    pub fn load_or_default(path: &Path) -> Self {
        let Ok(text) = fs::read_to_string(path) else {
            return Self::default();
        };
        let clean = text.strip_prefix('\u{feff}').unwrap_or(&text);
        match serde_json::from_str::<Self>(clean) {
            Ok(cfg) => cfg,
            Err(e) => {
                eprintln!("[内核配置] 解析 {} 失败，已忽略：{e}", path.display());
                Self::default()
            }
        }
    }
}

pub fn default_kernel_config_path(data_dir: &Path) -> PathBuf {
    data_dir.join("kernel-config.json")
}

pub fn start_watcher(
    path: PathBuf,
    shared_cfg: Arc<RwLock<KernelFileConfig>>,
    db: Arc<Mutex<Database>>,
    snapshot: Arc<RwLock<RuntimeSnapshot>>,
    driver: Option<Arc<DriverBridge>>,
    stop_event: isize,
) {
    std::thread::Builder::new()
        .name("filebell-kcfg".to_string())
        .stack_size(128 * 1024)
        .spawn(move || {
            let mut last_mtime: Option<SystemTime> = file_mtime(&path);
            loop {
                if is_stopped(stop_event) {
                    return;
                }
                std::thread::sleep(Duration::from_secs(2));
                if is_stopped(stop_event) {
                    return;
                }
                let cur_mtime = file_mtime(&path);
                if cur_mtime == last_mtime {
                    continue;
                }
                last_mtime = cur_mtime;

                let new_cfg = KernelFileConfig::load_or_default(&path);
                if let Ok(mut guard) = shared_cfg.write() {
                    *guard = new_cfg.clone();
                }

                let today = format_local_date();
                let maybe_snap = {
                    let db_guard = db.lock().unwrap_or_else(|p| p.into_inner());
                    db_guard.snapshot(&today).ok()
                };
                if let Some(new_snap) = maybe_snap {
                    if let Some(ref bridge) = driver {
                        let _ = bridge.sync_config(&new_snap, &new_cfg);
                    }
                    if let Ok(mut w) = snapshot.write() {
                        *w = new_snap;
                    }
                }
                println!("[内核配置] 检测到 {} 变更并已热重载", path.display());
            }
        })
        .ok();
}

fn file_mtime(path: &Path) -> Option<SystemTime> {
    fs::metadata(path).ok()?.modified().ok()
}

#[link(name = "kernel32")]
extern "system" {
    fn WaitForSingleObject(handle: isize, milliseconds: u32) -> u32;
}

fn is_stopped(handle: isize) -> bool {
    if handle == 0 {
        return false;
    }
    (unsafe { WaitForSingleObject(handle, 0) }) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_kernel_config_json() {
        let raw = r#"{
            "exclude_dirs": ["D:\\Work\\node_modules", "D:\\Work\\.git"],
            "extra_rules": [
                {
                    "path": "D:\\Work\\Secrets",
                    "file_patterns": "*.env;*.pem",
                    "mode": "protect",
                    "op_mask": ["read", "write", "delete", "rename", "truncate"]
                }
            ],
            "enable_fast_cache": true,
            "fast_cache_ttl_secs": 45
        }"#;
        let cfg: KernelFileConfig = serde_json::from_str(raw).unwrap();
        assert_eq!(cfg.exclude_dirs.len(), 2);
        assert_eq!(cfg.extra_rules.len(), 1);
        assert_eq!(cfg.extra_rules[0].file_patterns, "*.env;*.pem");
        assert_eq!(cfg.fast_cache_ttl_secs, Some(45));
    }
}
