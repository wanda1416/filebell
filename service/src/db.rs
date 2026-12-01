//! SQLite 规则、设置与行为审计存储。
//!
//! 位置：`%ProgramData%\Filebell\filebell.db`（WAL + 低内存页缓存 2MB）。
//! 首次启动自动迁移旧 `config.ini` 中的受保护目录与忽略进程。

use std::ffi::c_void;
use std::fs;
use std::iter::once;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr::null_mut;

use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};

use crate::actor::{basename, ActorType, ResolvedActor, DEFAULT_INTERPRETERS};
use crate::config::{self, Config, DEFAULT_PROTECT};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProtectedDir {
    pub id: i64,
    pub path: String,
    pub path_lower: String,
    #[serde(default)]
    pub file_patterns: String,
    pub mode: String,
    pub enabled: bool,
    pub note: String,
    pub rule_count: i64,
    pub today_hits: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActorRule {
    pub id: i64,
    pub dir_id: i64,
    pub actor_type: String,
    pub exe_path: String,
    pub exe_name: String,
    pub script_path: String,
    pub chain_hint: String,
    pub read_policy: String,
    pub write_policy: String,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEvent {
    pub id: i64,
    pub ts: String,
    pub mode: String,
    pub dir_id: Option<i64>,
    pub dir_path: String,
    pub file_path: String,
    pub action: String,
    pub decision: String,
    pub source: String,
    pub pid: u32,
    pub actor_type: String,
    pub exe_path: String,
    pub exe_name: String,
    pub command_line: String,
    pub script_target: String,
    pub ancestor_chain: Vec<String>,
    pub desired_access: u32,
    pub create_options: u32,
    pub hit_count: i64,
}

fn default_true() -> bool {
    true
}

fn default_ttl_secs() -> u32 {
    30
}

fn default_timeout_ms() -> u32 {
    35_000
}

const WINDOWS_SHELL_PROCESSES: &[&str] = &[
    "explorer.exe",
    "searchindexer.exe",
    "searchprotocolhost.exe",
    "shellexperiencehost.exe",
    "startmenuexperiencehost.exe",
    "dllhost.exe",
];

const WINDOWS_SHELL_PROBE_FILES: &[&str] = &[
    "desktop.ini",
    "thumbs.db",
    "folder.jpg",
    "folder.jpeg",
    "folder.gif",
    "folder.png",
    "folder.ico",
    "albumartsmall.jpg",
    "albumart.jpg",
    "autorun.inf",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GlobalSettings {
    pub interpreters: Vec<String>,
    pub ignore_processes: Vec<String>,
    pub retention_days: i64,
    pub max_db_mb: i64,
    pub block_inline_always: bool,
    #[serde(default = "default_true")]
    pub ignore_windows_shell_noise: bool,
    #[serde(default)]
    pub exclude_dirs: Vec<String>,
    #[serde(default = "default_true")]
    pub kernel_intercept_truncate: bool,
    #[serde(default = "default_true")]
    pub kernel_enable_fast_cache: bool,
    #[serde(default = "default_ttl_secs")]
    pub kernel_fast_cache_ttl_secs: u32,
    #[serde(default)]
    pub kernel_fail_open_no_service: bool,
    #[serde(default = "default_timeout_ms")]
    pub kernel_request_timeout_ms: u32,
}

impl Default for GlobalSettings {
    fn default() -> Self {
        Self {
            interpreters: DEFAULT_INTERPRETERS.iter().map(|s| s.to_string()).collect(),
            ignore_processes: vec![
                "filebell.exe".to_string(),
                "filebell-service.exe".to_string(),
                "filebell-ui.exe".to_string(),
                "filebell-window.exe".to_string(),
            ],
            retention_days: 30,
            max_db_mb: 100,
            block_inline_always: true,
            ignore_windows_shell_noise: true,
            exclude_dirs: Vec::new(),
            kernel_intercept_truncate: true,
            kernel_enable_fast_cache: true,
            kernel_fast_cache_ttl_secs: 30,
            kernel_fail_open_no_service: false,
            kernel_request_timeout_ms: 35_000,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OverviewStats {
    pub mode: String,
    #[serde(default)]
    pub driver_connected: bool,
    #[serde(default)]
    pub fast_cache_hits: u64,
    pub total_dirs: i64,
    pub enabled_dirs: i64,
    pub today_hits: i64,
    pub today_date: String,
    pub high_risk_count: i64,
    pub recent: Vec<AuditEvent>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct AuditFilter {
    pub dir_id: Option<i64>,
    pub action: Option<String>,
    pub decision: Option<String>,
    pub query: Option<String>,
    pub limit: Option<usize>,
}

/// 供 ETW 热路径无锁（RwLock 读锁）使用的内存快照，控制面变更后即时刷新。
#[derive(Debug, Clone)]
pub struct RuntimeSnapshot {
    pub dirs: Vec<ProtectedDir>,
    pub rules: Vec<ActorRule>,
    pub settings: GlobalSettings,
}

impl RuntimeSnapshot {
    /// 无分配快速预筛：先大小写不敏感地看路径是否落在任一受保护目录下。
    /// 绝大多数系统事件在这里直接返回，不再分配小写路径。
    pub fn any_dir_prefix_ci(&self, dos_path: &str) -> bool {
        self.dirs
            .iter()
            .filter(|d| d.enabled)
            .any(|d| config::path_matches_ci(dos_path, &d.path_lower))
    }

    pub fn match_dir(&self, dos_path_lower: &str) -> Option<&ProtectedDir> {
        let best_exclude_len = self
            .settings
            .exclude_dirs
            .iter()
            .filter_map(|raw| normalize_dir_prefix_lower(raw))
            .filter(|ex| config::path_matches(dos_path_lower, ex))
            .map(|ex| ex.len())
            .max();

        let best_dir = self
            .dirs
            .iter()
            .filter(|d| d.enabled)
            .filter(|d| config::path_matches(dos_path_lower, &d.path_lower))
            .filter(|d| config::matches_file_patterns(dos_path_lower, &d.file_patterns))
            .max_by_key(|d| d.path_lower.len())?;

        if let Some(ex_len) = best_exclude_len {
            if ex_len >= best_dir.path_lower.len() {
                return None;
            }
        }
        Some(best_dir)
    }

    pub fn is_ignored_process(&self, exe_name: &str) -> bool {
        let lower = exe_name.to_lowercase();
        self.settings
            .ignore_processes
            .iter()
            .any(|p| p.eq_ignore_ascii_case(&lower))
    }

    /// 识别 Windows 外壳常规元数据探测（如 explorer.exe 探测 folder.gif / folder.jpg / desktop.ini / thumbs.db）。
    pub fn is_windows_shell_noise(&self, exe_name: &str, file_path: &str) -> bool {
        if !self.settings.ignore_windows_shell_noise {
            return false;
        }
        let proc_match = WINDOWS_SHELL_PROCESSES
            .iter()
            .any(|p| p.eq_ignore_ascii_case(exe_name));
        if !proc_match {
            return false;
        }
        let file_name = basename(file_path);
        WINDOWS_SHELL_PROBE_FILES
            .iter()
            .any(|f| f.eq_ignore_ascii_case(file_name))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtectEval {
    Allow(&'static str),
    Deny(&'static str),
    Ask(&'static str),
}

fn rule_matches_actor(rule: &ActorRule, actor: &ResolvedActor) -> bool {
    let exe_lower = actor.exe_name.to_lowercase();
    let path_lower = actor.exe_path.replace('/', "\\").to_lowercase();
    let script_lower = actor.script_target.replace('/', "\\").to_lowercase();

    match (actor.actor_type, rule.actor_type.as_str()) {
        (ActorType::Exe, "exe") => rule.exe_path.replace('/', "\\").to_lowercase() == path_lower,
        (ActorType::Script, "script") | (ActorType::Module, "module") => {
            rule.exe_name.to_lowercase() == exe_lower
                && !script_lower.is_empty()
                && rule.script_path.replace('/', "\\").to_lowercase() == script_lower
        }
        (ActorType::Inline, "inline") => rule.exe_name.to_lowercase() == exe_lower,
        _ => false,
    }
}

impl RuntimeSnapshot {
    /// PROTECT 内核模式评估：按读 / 写删分别匹配主体规则（拒绝优先）。
    pub fn evaluate_protect(
        &self,
        dir_id: i64,
        action: &str,
        actor: &ResolvedActor,
    ) -> ProtectEval {
        let mut has_allow = false;
        let mut has_ask = false;
        let mut inline_guarded = false;

        for rule in self
            .rules
            .iter()
            .filter(|r| r.dir_id == dir_id && rule_matches_actor(r, actor))
        {
            let policy = if action == "read" {
                rule.read_policy.as_str()
            } else {
                rule.write_policy.as_str()
            };
            if policy == "deny" {
                return ProtectEval::Deny("rule_deny");
            }
            if actor.actor_type == ActorType::Inline && self.settings.block_inline_always {
                inline_guarded = true;
                continue;
            }
            match policy {
                "allow" => has_allow = true,
                _ => has_ask = true,
            }
        }

        if inline_guarded {
            return ProtectEval::Ask("inline_ask");
        }
        if has_allow {
            return ProtectEval::Allow("rule_allow");
        }
        if has_ask {
            return ProtectEval::Ask("rule_ask");
        }

        // 未命中任何规则：走实时审批弹窗（无托盘连接时由调用方按 fail-closed 拒绝）
        ProtectEval::Ask("default_ask")
    }

    /// 评估某目录对该执行者的策略；返回 `(decision, source, should_notify_tray)`（拒绝/询问优先）。
    pub fn evaluate_observe(&self, dir_id: i64, actor: &ResolvedActor) -> (&'static str, &'static str, bool) {
        let mut matched_any = false;
        let mut has_allow = false;

        for rule in self
            .rules
            .iter()
            .filter(|r| r.dir_id == dir_id && rule_matches_actor(r, actor))
        {
            matched_any = true;
            if actor.actor_type == ActorType::Inline && self.settings.block_inline_always {
                return ("observed", "inline_guard", true);
            }
            if rule.read_policy == "deny" {
                return ("observed", "rule_deny", true);
            }
            if rule.read_policy == "allow" {
                has_allow = true;
            } else {
                return ("observed", "rule_ask", true);
            }
        }

        if matched_any && has_allow {
            return ("allowed", "rule_allow", false);
        }

        ("observed", "default", true)
    }
}

pub struct Database {
    conn: Connection,
    writes_since_prune: u64,
}

impl Database {
    pub fn open(db_path: &Path, legacy_config_path: Option<&Path>) -> Result<Self, String> {
        if let Some(parent) = db_path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("无法创建数据目录 {}：{e}", parent.display()))?;
            harden_data_dir(parent)?;
        }

        let conn = Connection::open(db_path)
            .map_err(|e| format!("无法打开 SQLite 数据库 {}：{e}", db_path.display()))?;
        Self::init_connection(conn, legacy_config_path)
    }

    #[cfg(test)]
    pub fn open_in_memory() -> Result<Self, String> {
        let conn = Connection::open_in_memory().map_err(|e| e.to_string())?;
        Self::init_connection(conn, None)
    }

    fn init_connection(conn: Connection, legacy_config_path: Option<&Path>) -> Result<Self, String> {
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA cache_size = -2000;
             PRAGMA foreign_keys = ON;

             CREATE TABLE IF NOT EXISTS protected_dirs (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 path TEXT NOT NULL UNIQUE,
                 path_lower TEXT NOT NULL UNIQUE,
                 file_patterns TEXT NOT NULL DEFAULT '',
                 mode TEXT NOT NULL DEFAULT 'observe',
                 enabled INTEGER NOT NULL DEFAULT 1,
                 note TEXT NOT NULL DEFAULT '',
                 created_at TEXT NOT NULL,
                 updated_at TEXT NOT NULL
             );

             CREATE TABLE IF NOT EXISTS actor_rules (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 dir_id INTEGER NOT NULL REFERENCES protected_dirs(id) ON DELETE CASCADE,
                 actor_type TEXT NOT NULL,
                 exe_path TEXT NOT NULL,
                 exe_name TEXT NOT NULL,
                 script_path TEXT NOT NULL DEFAULT '',
                 chain_hint TEXT NOT NULL DEFAULT '',
                 read_policy TEXT NOT NULL DEFAULT 'ask',
                 write_policy TEXT NOT NULL DEFAULT 'ask',
                 note TEXT NOT NULL DEFAULT '',
                 created_at TEXT NOT NULL
             );

             CREATE TABLE IF NOT EXISTS audit_events (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 ts TEXT NOT NULL,
                 mode TEXT NOT NULL,
                 dir_id INTEGER,
                 file_path TEXT NOT NULL,
                 action TEXT NOT NULL,
                 decision TEXT NOT NULL,
                 source TEXT NOT NULL,
                 pid INTEGER NOT NULL,
                 actor_type TEXT NOT NULL,
                 exe_path TEXT NOT NULL,
                 exe_name TEXT NOT NULL,
                 command_line TEXT NOT NULL DEFAULT '',
                 script_target TEXT NOT NULL DEFAULT '',
                 ancestor_chain_json TEXT NOT NULL DEFAULT '[]',
                 desired_access INTEGER NOT NULL DEFAULT 0,
                 create_options INTEGER NOT NULL DEFAULT 0,
                 hit_count INTEGER NOT NULL DEFAULT 1
             );

             CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_events(ts DESC);
             CREATE INDEX IF NOT EXISTS idx_audit_dir ON audit_events(dir_id, ts DESC);

             CREATE TABLE IF NOT EXISTS settings (
                 key TEXT PRIMARY KEY,
                 value TEXT NOT NULL
             );",
        )
        .map_err(|e| format!("初始化 SQLite 表结构失败：{e}"))?;

        let mut db = Self {
            conn,
            writes_since_prune: 0,
        };
        db.migrate_schema()?;
        db.seed_or_migrate(legacy_config_path)?;
        Ok(db)
    }

    fn migrate_schema(&self) -> Result<(), String> {
        let mut stmt = self
            .conn
            .prepare("PRAGMA table_info(protected_dirs)")
            .map_err(|e| e.to_string())?;
        let cols = stmt
            .query_map([], |r| r.get::<_, String>(1))
            .map_err(|e| e.to_string())?;
        let has_patterns = cols
            .flatten()
            .any(|name| name.eq_ignore_ascii_case("file_patterns"));
        if !has_patterns {
            self.conn
                .execute(
                    "ALTER TABLE protected_dirs ADD COLUMN file_patterns TEXT NOT NULL DEFAULT ''",
                    [],
                )
                .map_err(|e| format!("迁移 protected_dirs.file_patterns 失败：{e}"))?;
        }
        Ok(())
    }

    fn seed_or_migrate(&mut self, legacy_config_path: Option<&Path>) -> Result<(), String> {
        let dir_count: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM protected_dirs", [], |r| r.get(0))
            .map_err(|e| e.to_string())?;

        if dir_count == 0 {
            if let Some(cfg_path) = legacy_config_path {
                if cfg_path.exists() {
                    if let Ok(text) = fs::read_to_string(cfg_path) {
                        if let Ok(parsed) = Config::parse(&text) {
                            for raw in &parsed.protect {
                                let _ = self.add_dir(raw, "observe", "从 config.ini 自动迁移");
                            }
                            let mut settings = GlobalSettings::default();
                            if !parsed.ignore_processes.is_empty() {
                                settings.ignore_processes = parsed.ignore_processes;
                            }
                            let _ = self.update_settings(&settings);
                            let backup = cfg_path.with_extension("ini.bak");
                            if !backup.exists() {
                                let _ = fs::copy(cfg_path, backup);
                            }
                            return Ok(());
                        }
                    }
                }
            }
            let _ = self.add_dir(DEFAULT_PROTECT, "observe", "默认验证目录");
        }

        // 确保默认 settings 存在。
        let settings_count: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM settings", [], |r| r.get(0))
            .map_err(|e| e.to_string())?;
        if settings_count == 0 {
            self.update_settings(&GlobalSettings::default())?;
        }
        Ok(())
    }

    pub fn snapshot(&self, today: &str) -> Result<RuntimeSnapshot, String> {
        let dirs = self.list_dirs(today)?;
        let rules = self.list_all_rules()?;
        let settings = self.get_settings()?;
        Ok(RuntimeSnapshot {
            dirs,
            rules,
            settings,
        })
    }

    pub fn list_dirs(&self, today: &str) -> Result<Vec<ProtectedDir>, String> {
        let day_prefix = format!("{today}%");
        let mut stmt = self
            .conn
            .prepare(
                "SELECT d.id, d.path, d.path_lower, d.file_patterns, d.mode, d.enabled, d.note,
                        (SELECT COUNT(*) FROM actor_rules r WHERE r.dir_id = d.id) AS rule_count,
                        (SELECT COALESCE(SUM(a.hit_count), 0) FROM audit_events a WHERE a.dir_id = d.id AND a.ts LIKE ?1) AS today_hits
                 FROM protected_dirs d
                 ORDER BY d.id DESC",
            )
            .map_err(|e| e.to_string())?;

        let rows = stmt
            .query_map([day_prefix], |row| {
                Ok(ProtectedDir {
                    id: row.get(0)?,
                    path: row.get(1)?,
                    path_lower: row.get(2)?,
                    file_patterns: row.get(3)?,
                    mode: row.get(4)?,
                    enabled: row.get::<_, i64>(5)? != 0,
                    note: row.get(6)?,
                    rule_count: row.get(7)?,
                    today_hits: row.get(8)?,
                })
            })
            .map_err(|e| e.to_string())?;

        let mut list = Vec::new();
        for item in rows {
            list.push(item.map_err(|e| e.to_string())?);
        }
        Ok(list)
    }

    pub fn add_dir(&self, raw_path: &str, mode: &str, note: &str) -> Result<ProtectedDir, String> {
        self.add_dir_with_patterns(raw_path, "", mode, note)
    }

    pub fn add_dir_with_patterns(
        &self,
        raw_path: &str,
        file_patterns: &str,
        mode: &str,
        note: &str,
    ) -> Result<ProtectedDir, String> {
        let (display_path, path_lower) = normalize_display_and_lower(raw_path)?;
        let mode = normalize_mode(mode);
        let patterns = normalize_patterns(file_patterns);
        self.conn
            .execute(
                "INSERT INTO protected_dirs (path, path_lower, file_patterns, mode, enabled, note, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, 1, ?5, datetime('now','localtime'), datetime('now','localtime'))",
                params![display_path, path_lower, patterns, mode, note.trim()],
            )
            .map_err(|e| format!("添加目录失败（可能已存在）：{e}"))?;

        let id = self.conn.last_insert_rowid();
        Ok(ProtectedDir {
            id,
            path: display_path,
            path_lower,
            file_patterns: patterns,
            mode: mode.to_string(),
            enabled: true,
            note: note.trim().to_string(),
            rule_count: 0,
            today_hits: 0,
        })
    }

    pub fn update_dir(
        &self,
        id: i64,
        raw_path: &str,
        file_patterns: &str,
        mode: &str,
        enabled: bool,
        note: &str,
    ) -> Result<(), String> {
        let (display_path, path_lower) = normalize_display_and_lower(raw_path)?;
        let mode = normalize_mode(mode);
        let patterns = normalize_patterns(file_patterns);
        self.conn
            .execute(
                "UPDATE protected_dirs
                 SET path = ?1, path_lower = ?2, file_patterns = ?3, mode = ?4, enabled = ?5, note = ?6,
                     updated_at = datetime('now','localtime')
                 WHERE id = ?7",
                params![display_path, path_lower, patterns, mode, enabled as i64, note.trim(), id],
            )
            .map_err(|e| format!("更新目录失败：{e}"))?;
        Ok(())
    }

    pub fn delete_dir(&self, id: i64) -> Result<(), String> {
        self.conn
            .execute("DELETE FROM protected_dirs WHERE id = ?1", [id])
            .map_err(|e| format!("删除目录失败：{e}"))?;
        Ok(())
    }

    pub fn list_rules(&self, dir_id: i64) -> Result<Vec<ActorRule>, String> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, dir_id, actor_type, exe_path, exe_name, script_path, chain_hint, read_policy, write_policy, note
                 FROM actor_rules WHERE dir_id = ?1 ORDER BY id DESC",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([dir_id], map_rule_row)
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| e.to_string())?);
        }
        Ok(out)
    }

    fn list_all_rules(&self) -> Result<Vec<ActorRule>, String> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, dir_id, actor_type, exe_path, exe_name, script_path, chain_hint, read_policy, write_policy, note
                 FROM actor_rules ORDER BY id DESC",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt.query_map([], map_rule_row).map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| e.to_string())?);
        }
        Ok(out)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn upsert_rule(
        &self,
        id: Option<i64>,
        dir_id: i64,
        actor_type: &str,
        exe_path: &str,
        script_path: &str,
        chain_hint: &str,
        read_policy: &str,
        write_policy: &str,
        note: &str,
    ) -> Result<i64, String> {
        let settings = self.get_settings()?;
        let actor_type = normalize_actor_type(actor_type);
        let read_policy = normalize_policy(read_policy);
        let write_policy = normalize_policy(write_policy);

        if actor_type == "inline"
            && settings.block_inline_always
            && (read_policy == "allow" || write_policy == "allow")
        {
            return Err("安全限制：内联脚本 (-c / 交互式) 禁止设为永久允许，请选择询问或禁止".to_string());
        }

        let exe_path = exe_path.trim();
        if exe_path.is_empty() {
            return Err("主程序路径不能为空".to_string());
        }
        let exe_name = basename(exe_path).to_string();
        let script_path = if actor_type == "exe" {
            String::new()
        } else {
            script_path.trim().to_string()
        };

        if let Some(rule_id) = id {
            self.conn
                .execute(
                    "UPDATE actor_rules
                     SET actor_type = ?1, exe_path = ?2, exe_name = ?3, script_path = ?4,
                         chain_hint = ?5, read_policy = ?6, write_policy = ?7, note = ?8
                     WHERE id = ?9 AND dir_id = ?10",
                    params![
                        actor_type,
                        exe_path,
                        exe_name,
                        script_path,
                        chain_hint.trim(),
                        read_policy,
                        write_policy,
                        note.trim(),
                        rule_id,
                        dir_id
                    ],
                )
                .map_err(|e| format!("更新规则失败：{e}"))?;
            Ok(rule_id)
        } else {
            self.conn
                .execute(
                    "INSERT INTO actor_rules
                     (dir_id, actor_type, exe_path, exe_name, script_path, chain_hint, read_policy, write_policy, note, created_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, datetime('now','localtime'))",
                    params![
                        dir_id,
                        actor_type,
                        exe_path,
                        exe_name,
                        script_path,
                        chain_hint.trim(),
                        read_policy,
                        write_policy,
                        note.trim()
                    ],
                )
                .map_err(|e| format!("新增规则失败：{e}"))?;
            Ok(self.conn.last_insert_rowid())
        }
    }

    pub fn delete_rule(&self, id: i64) -> Result<(), String> {
        self.conn
            .execute("DELETE FROM actor_rules WHERE id = ?1", [id])
            .map_err(|e| format!("删除规则失败：{e}"))?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_audit(
        &mut self,
        ts: &str,
        mode: &str,
        dir_id: Option<i64>,
        file_path: &str,
        action: &str,
        decision: &str,
        source: &str,
        pid: u32,
        actor: &ResolvedActor,
        desired_access: u32,
        create_options: u32,
    ) {
        let chain_json = serde_json::to_string(&actor.ancestor_chain).unwrap_or_else(|_| "[]".to_string());
        let _ = self.conn.execute(
            "INSERT INTO audit_events
             (ts, mode, dir_id, file_path, action, decision, source, pid, actor_type, exe_path, exe_name,
              command_line, script_target, ancestor_chain_json, desired_access, create_options, hit_count)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, 1)",
            params![
                ts,
                mode,
                dir_id,
                file_path,
                action,
                decision,
                source,
                pid as i64,
                actor.actor_type.as_str(),
                actor.exe_path,
                actor.exe_name,
                actor.command_line,
                actor.script_target,
                chain_json,
                desired_access as i64,
                create_options as i64
            ],
        );

        self.writes_since_prune += 1;
        if self.writes_since_prune % 200 == 0 {
            let _ = self.prune_old_audits();
        }
    }

    pub fn query_audits(&self, filter: &AuditFilter) -> Result<Vec<AuditEvent>, String> {
        let limit = filter.limit.unwrap_or(200).min(1000) as i64;
        let q = filter
            .query
            .as_deref()
            .unwrap_or("")
            .trim()
            .to_lowercase();
        let like_pattern = if q.is_empty() {
            String::new()
        } else {
            format!("%{q}%")
        };

        let mut stmt = self
            .conn
            .prepare(
                "SELECT a.id, a.ts, a.mode, a.dir_id, COALESCE(d.path, ''), a.file_path, a.action,
                        a.decision, a.source, a.pid, a.actor_type, a.exe_path, a.exe_name,
                        a.command_line, a.script_target, a.ancestor_chain_json,
                        a.desired_access, a.create_options, a.hit_count
                 FROM audit_events a
                 LEFT JOIN protected_dirs d ON d.id = a.dir_id
                 WHERE (?1 IS NULL OR a.dir_id = ?1)
                   AND (?2 IS NULL OR ?2 = '' OR ?2 = 'all' OR a.action = ?2)
                   AND (?3 IS NULL OR ?3 = '' OR ?3 = 'all' OR a.decision = ?3)
                   AND (?4 = '' OR LOWER(a.file_path) LIKE ?4 OR LOWER(a.exe_name) LIKE ?4
                        OR LOWER(a.script_target) LIKE ?4 OR LOWER(a.command_line) LIKE ?4)
                 ORDER BY a.id DESC
                 LIMIT ?5",
            )
            .map_err(|e| e.to_string())?;

        let rows = stmt
            .query_map(
                params![
                    filter.dir_id,
                    filter.action.as_deref(),
                    filter.decision.as_deref(),
                    like_pattern,
                    limit
                ],
                map_audit_row,
            )
            .map_err(|e| e.to_string())?;

        let mut list = Vec::new();
        for item in rows {
            list.push(item.map_err(|e| e.to_string())?);
        }
        Ok(list)
    }

    pub fn get_overview(&self, today: &str) -> Result<OverviewStats, String> {
        let dirs = self.list_dirs(today)?;
        let total_dirs = dirs.len() as i64;
        let enabled_dirs = dirs.iter().filter(|d| d.enabled).count() as i64;
        let day_prefix = format!("{today}%");

        let today_hits: i64 = self
            .conn
            .query_row(
                "SELECT COALESCE(SUM(hit_count), 0) FROM audit_events WHERE ts LIKE ?1",
                [&day_prefix],
                |r| r.get(0),
            )
            .unwrap_or(0);

        let high_risk_count: i64 = self
            .conn
            .query_row(
                "SELECT COUNT(*) FROM audit_events WHERE ts LIKE ?1 AND (decision = 'denied' OR actor_type = 'inline')",
                [&day_prefix],
                |r| r.get(0),
            )
            .unwrap_or(0);

        let recent = self.query_audits(&AuditFilter {
            limit: Some(5),
            ..Default::default()
        })?;

        Ok(OverviewStats {
            mode: "observe".to_string(),
            driver_connected: false,
            fast_cache_hits: 0,
            total_dirs,
            enabled_dirs,
            today_hits,
            today_date: today.to_string(),
            high_risk_count,
            recent,
        })
    }

    pub fn get_settings(&self) -> Result<GlobalSettings, String> {
        let mut settings = GlobalSettings::default();
        let mut stmt = self
            .conn
            .prepare("SELECT key, value FROM settings")
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
            .map_err(|e| e.to_string())?;

        for pair in rows.flatten() {
            match pair.0.as_str() {
                "interpreters" => {
                    if let Ok(v) = serde_json::from_str(&pair.1) {
                        settings.interpreters = v;
                    }
                }
                "ignore_processes" => {
                    if let Ok(v) = serde_json::from_str(&pair.1) {
                        settings.ignore_processes = v;
                    }
                }
                "retention_days" => {
                    if let Ok(v) = pair.1.parse() {
                        settings.retention_days = v;
                    }
                }
                "max_db_mb" => {
                    if let Ok(v) = pair.1.parse() {
                        settings.max_db_mb = v;
                    }
                }
                "block_inline_always" => {
                    settings.block_inline_always = pair.1 != "false" && pair.1 != "0";
                }
                "ignore_windows_shell_noise" => {
                    settings.ignore_windows_shell_noise = pair.1 != "false" && pair.1 != "0";
                }
                "exclude_dirs" => {
                    if let Ok(v) = serde_json::from_str(&pair.1) {
                        settings.exclude_dirs = v;
                    }
                }
                "kernel_intercept_truncate" => {
                    settings.kernel_intercept_truncate = pair.1 != "false" && pair.1 != "0";
                }
                "kernel_enable_fast_cache" => {
                    settings.kernel_enable_fast_cache = pair.1 != "false" && pair.1 != "0";
                }
                "kernel_fast_cache_ttl_secs" => {
                    if let Ok(v) = pair.1.parse() {
                        settings.kernel_fast_cache_ttl_secs = v;
                    }
                }
                "kernel_fail_open_no_service" => {
                    settings.kernel_fail_open_no_service = pair.1 == "true" || pair.1 == "1";
                }
                "kernel_request_timeout_ms" => {
                    if let Ok(v) = pair.1.parse() {
                        settings.kernel_request_timeout_ms = v;
                    }
                }
                _ => {}
            }
        }
        Ok(settings)
    }

    pub fn update_settings(&self, settings: &GlobalSettings) -> Result<(), String> {
        let pairs = [
            (
                "interpreters",
                serde_json::to_string(&settings.interpreters).unwrap_or_else(|_| "[]".to_string()),
            ),
            (
                "ignore_processes",
                serde_json::to_string(&settings.ignore_processes)
                    .unwrap_or_else(|_| "[]".to_string()),
            ),
            ("retention_days", settings.retention_days.clamp(1, 365).to_string()),
            ("max_db_mb", settings.max_db_mb.clamp(10, 1024).to_string()),
            (
                "block_inline_always",
                if settings.block_inline_always { "true" } else { "false" }.to_string(),
            ),
            (
                "ignore_windows_shell_noise",
                if settings.ignore_windows_shell_noise { "true" } else { "false" }.to_string(),
            ),
            (
                "exclude_dirs",
                serde_json::to_string(&settings.exclude_dirs).unwrap_or_else(|_| "[]".to_string()),
            ),
            (
                "kernel_intercept_truncate",
                if settings.kernel_intercept_truncate { "true" } else { "false" }.to_string(),
            ),
            (
                "kernel_enable_fast_cache",
                if settings.kernel_enable_fast_cache { "true" } else { "false" }.to_string(),
            ),
            (
                "kernel_fast_cache_ttl_secs",
                settings.kernel_fast_cache_ttl_secs.clamp(5, 300).to_string(),
            ),
            (
                "kernel_fail_open_no_service",
                if settings.kernel_fail_open_no_service { "true" } else { "false" }.to_string(),
            ),
            (
                "kernel_request_timeout_ms",
                settings.kernel_request_timeout_ms.clamp(5000, 60000).to_string(),
            ),
        ];

        for (k, v) in pairs {
            self.conn
                .execute(
                    "INSERT INTO settings (key, value) VALUES (?1, ?2)
                     ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    params![k, v],
                )
                .map_err(|e| format!("保存设置失败：{e}"))?;
        }
        Ok(())
    }

    pub fn export_audits_csv(&self, filter: &AuditFilter) -> Result<String, String> {
        let rows = self.query_audits(&AuditFilter {
            limit: Some(filter.limit.unwrap_or(1000)),
            ..filter.clone()
        })?;
        let mut out = String::from("时间,目录,文件,动作,结果,PID,主体类型,程序,真实脚本,调用链,命令行\r\n");
        for r in rows {
            let chain = r.ancestor_chain.join(" -> ");
            out.push_str(&format!(
                "{},{},{},{},{},{},{},{},{},{},{}\r\n",
                csv_field(&r.ts),
                csv_field(&r.dir_path),
                csv_field(&r.file_path),
                csv_field(&r.action),
                csv_field(&r.decision),
                r.pid,
                csv_field(&r.actor_type),
                csv_field(&r.exe_path),
                csv_field(&r.script_target),
                csv_field(&chain),
                csv_field(&r.command_line),
            ));
        }
        Ok(out)
    }

    pub fn prune_old_audits(&self) -> Result<(), String> {
        let settings = self.get_settings()?;
        let modifier = format!("-{} days", settings.retention_days.clamp(1, 365));
        let _ = self.conn.execute(
            "DELETE FROM audit_events WHERE ts < datetime('now', 'localtime', ?1)",
            [modifier],
        );

        let max_bytes = (settings.max_db_mb.clamp(10, 1024) as u64) * 1024 * 1024;
        let page_count: u64 = self
            .conn
            .query_row("PRAGMA page_count", [], |r| r.get::<_, i64>(0))
            .unwrap_or(0)
            .max(0) as u64;
        let page_size: u64 = self
            .conn
            .query_row("PRAGMA page_size", [], |r| r.get::<_, i64>(0))
            .unwrap_or(4096)
            .max(0) as u64;
        if page_count * page_size > max_bytes {
            let total: i64 = self
                .conn
                .query_row("SELECT COUNT(*) FROM audit_events", [], |r| r.get(0))
                .unwrap_or(0);
            let batch = (total / 5).max(100);
            let _ = self.conn.execute(
                "DELETE FROM audit_events WHERE id IN (SELECT id FROM audit_events ORDER BY id ASC LIMIT ?1)",
                [batch],
            );
            let _ = self.conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
        }
        Ok(())
    }
}

fn map_rule_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<ActorRule> {
    Ok(ActorRule {
        id: row.get(0)?,
        dir_id: row.get(1)?,
        actor_type: row.get(2)?,
        exe_path: row.get(3)?,
        exe_name: row.get(4)?,
        script_path: row.get(5)?,
        chain_hint: row.get(6)?,
        read_policy: row.get(7)?,
        write_policy: row.get(8)?,
        note: row.get(9)?,
    })
}

fn map_audit_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<AuditEvent> {
    let chain_str: String = row.get(15)?;
    let ancestor_chain: Vec<String> = serde_json::from_str(&chain_str).unwrap_or_default();
    Ok(AuditEvent {
        id: row.get(0)?,
        ts: row.get(1)?,
        mode: row.get(2)?,
        dir_id: row.get(3)?,
        dir_path: row.get(4)?,
        file_path: row.get(5)?,
        action: row.get(6)?,
        decision: row.get(7)?,
        source: row.get(8)?,
        pid: row.get::<_, i64>(9)? as u32,
        actor_type: row.get(10)?,
        exe_path: row.get(11)?,
        exe_name: row.get(12)?,
        command_line: row.get(13)?,
        script_target: row.get(14)?,
        ancestor_chain,
        desired_access: row.get::<_, i64>(16)? as u32,
        create_options: row.get::<_, i64>(17)? as u32,
        hit_count: row.get(18)?,
    })
}

fn normalize_dir_prefix_lower(raw: &str) -> Option<String> {
    normalize_display_and_lower(raw).ok().map(|(_, lower)| lower)
}

fn normalize_patterns(raw: &str) -> String {
    raw.split([';', ','])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(";")
}

fn normalize_display_and_lower(raw: &str) -> Result<(String, String), String> {
    let value = raw.trim().trim_matches('"').trim();
    if value.is_empty() {
        return Err("目录路径不能为空".to_string());
    }
    let mut path = value.replace('/', "\\");
    if path.starts_with("\\\\") {
        return Err("暂不支持网络共享路径 (UNC)，请选择本地磁盘目录（如 D:\\Work）".to_string());
    }
    let is_local_abs = path.len() >= 3
        && path.as_bytes()[0].is_ascii_alphabetic()
        && path.as_bytes()[1] == b':'
        && path.as_bytes()[2] == b'\\';
    if !is_local_abs {
        return Err("受保护目录必须是本机盘符绝对路径，例如 C:\\FileBellTest".to_string());
    }
    if path.split('\\').any(|seg| seg == "..") {
        return Err("受保护目录路径不能包含相对跳转段 \"..\"".to_string());
    }
    while path.len() > 3 && path.ends_with('\\') {
        path.pop();
    }
    let lower = path.to_lowercase();
    Ok((path, lower))
}

const INVALID_FILE_ATTRIBUTES: u32 = u32::MAX;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
const SE_FILE_OBJECT: u32 = 1;
const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
const PROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x8000_0000;

/// 数据目录安全加固：拒绝重解析点（符号链接/联接点），并将目录写权限收敛为 SYSTEM + Administrators。
const DATA_DIR_SDDL: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FR;;;AU)";

#[link(name = "kernel32")]
extern "system" {
    fn GetFileAttributesW(file_name: *const u16) -> u32;
    fn LocalFree(memory: *mut c_void) -> *mut c_void;
}

#[link(name = "advapi32")]
extern "system" {
    fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        string_sddl: *const u16,
        revision: u32,
        descriptor: *mut *mut c_void,
        descriptor_size: *mut u32,
    ) -> i32;
    fn GetSecurityDescriptorDacl(
        sd: *mut c_void,
        dacl_present: *mut i32,
        dacl: *mut *mut c_void,
        dacl_defaulted: *mut i32,
    ) -> i32;
    fn SetNamedSecurityInfoW(
        object_name: *mut u16,
        object_type: u32,
        security_info: u32,
        owner: *mut c_void,
        group: *mut c_void,
        dacl: *mut c_void,
        sacl: *mut c_void,
    ) -> u32;
}

fn harden_data_dir(dir: &Path) -> Result<(), String> {
    let mut wide_path: Vec<u16> = dir.as_os_str().encode_wide().chain(once(0)).collect();
    let attrs = unsafe { GetFileAttributesW(wide_path.as_ptr()) };
    if attrs == INVALID_FILE_ATTRIBUTES {
        return Err(format!("无法校验数据目录属性：{}", dir.display()));
    }
    if (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(format!(
            "安全拒绝：数据目录 {} 是符号链接或重解析点，拒绝加载数据库",
            dir.display()
        ));
    }

    let db_file = dir.join("filebell.db");
    if db_file.exists() {
        let wide_db: Vec<u16> = db_file.as_os_str().encode_wide().chain(once(0)).collect();
        let db_attrs = unsafe { GetFileAttributesW(wide_db.as_ptr()) };
        if db_attrs != INVALID_FILE_ATTRIBUTES && (db_attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(format!(
                "安全拒绝：数据库文件 {} 是重解析点，拒绝加载",
                db_file.display()
            ));
        }
    }

    let sddl: Vec<u16> = std::ffi::OsStr::new(DATA_DIR_SDDL)
        .encode_wide()
        .chain(once(0))
        .collect();
    let mut sd: *mut c_void = null_mut();
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            1,
            &mut sd,
            null_mut(),
        )
    };
    if ok != 0 && !sd.is_null() {
        let mut present = 0i32;
        let mut defaulted = 0i32;
        let mut dacl: *mut c_void = null_mut();
        if unsafe { GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted) } != 0
            && present != 0
        {
            let rc = unsafe {
                SetNamedSecurityInfoW(
                    wide_path.as_mut_ptr(),
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                    null_mut(),
                    null_mut(),
                    dacl,
                    null_mut(),
                )
            };
            if rc != 0 {
                eprintln!("警告：加固数据目录 {} ACL 失败（错误 {rc}）", dir.display());
            }
        }
        unsafe { LocalFree(sd) };
    }
    Ok(())
}

fn normalize_mode(mode: &str) -> &'static str {
    if mode.eq_ignore_ascii_case("protect") {
        "protect"
    } else {
        "observe"
    }
}

fn normalize_actor_type(t: &str) -> &'static str {
    match t.to_lowercase().as_str() {
        "script" => "script",
        "module" => "module",
        "inline" => "inline",
        _ => "exe",
    }
}

fn normalize_policy(p: &str) -> &'static str {
    match p.to_lowercase().as_str() {
        "allow" => "allow",
        "deny" => "deny",
        _ => "ask",
    }
}

fn csv_field(value: &str) -> String {
    let safe = match value.as_bytes().first().copied() {
        Some(b'=' | b'+' | b'-' | b'@' | b'\t' | b'\r') => format!("'{value}"),
        _ => value.to_string(),
    };
    if safe.contains([',', '"', '\r', '\n']) {
        format!("\"{}\"", safe.replace('"', "\"\""))
    } else {
        safe
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crud_dirs_rules_and_inline_guard() {
        let db = Database::open_in_memory().expect("内存库应初始化成功");
        let dir = db
            .add_dir(r"D:\Work\Secrets\", "protect", "核心目录")
            .expect("应可添加目录");
        assert_eq!(dir.path, r"D:\Work\Secrets");

        let rule_id = db
            .upsert_rule(
                None,
                dir.id,
                "script",
                r"C:\Python312\python.exe",
                r"D:\tools\backup.py",
                "TaskScheduler -> python.exe",
                "allow",
                "deny",
                "只读备份",
            )
            .expect("脚本规则应可保存");
        assert!(rule_id > 0);

        // 内联脚本禁止永久允许
        let inline_err = db.upsert_rule(
            None,
            dir.id,
            "inline",
            r"C:\Python312\python.exe",
            "-c",
            "",
            "allow",
            "deny",
            "",
        );
        assert!(inline_err.is_err());

        let snap = db.snapshot("2026-11-30").unwrap();
        let actor = ResolvedActor {
            actor_type: ActorType::Script,
            exe_path: r"C:\Python312\python.exe".to_string(),
            exe_name: "python.exe".to_string(),
            script_target: r"D:\tools\backup.py".to_string(),
            command_line: r"python.exe D:\tools\backup.py".to_string(),
            ancestor_chain: vec!["python.exe (PID 10)".to_string()],
        };
        let (decision, source, notify) = snap.evaluate_observe(dir.id, &actor);
        assert_eq!(decision, "allowed");
        assert_eq!(source, "rule_allow");
        assert!(!notify);
    }

    #[test]
    fn record_and_query_audits() {
        let mut db = Database::open_in_memory().unwrap();
        let dirs = db.list_dirs("2026-11-30").unwrap();
        let dir_id = dirs[0].id;
        let actor = ResolvedActor {
            actor_type: ActorType::Script,
            exe_path: r"C:\Python312\python.exe".to_string(),
            exe_name: "python.exe".to_string(),
            script_target: r"D:\scripts\sync.py".to_string(),
            command_line: r"python.exe D:\scripts\sync.py".to_string(),
            ancestor_chain: vec!["Code.exe (PID 1)".to_string(), "python.exe (PID 2)".to_string()],
        };
        db.record_audit(
            "2026-11-30 02:40:00",
            "observe",
            Some(dir_id),
            r"C:\FileBellTest\secret.txt",
            "read",
            "observed",
            "default",
            2,
            &actor,
            0,
            0,
        );

        let ov = db.get_overview("2026-11-30").unwrap();
        assert_eq!(ov.today_hits, 1);
        let events = db
            .query_audits(&AuditFilter {
                query: Some("sync.py".to_string()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].ancestor_chain.len(), 2);
    }

    #[test]
    fn longest_prefix_patterns_exclude_and_deny_first() {
        let db = Database::open_in_memory().unwrap();
        let parent = db
            .add_dir_with_patterns(r"D:\Projects", "", "observe", "父目录")
            .unwrap();
        let child = db
            .add_dir_with_patterns(r"D:\Projects\Secrets", "*.env;*.pem", "protect", "密钥")
            .unwrap();

        let mut settings = db.get_settings().unwrap();
        settings.exclude_dirs = vec![r"D:\Projects\Secrets\cache".to_string()];
        db.update_settings(&settings).unwrap();

        // 同目录同时配了 allow 与 deny 规则：拒绝必须优先
        db.upsert_rule(
            None,
            child.id,
            "exe",
            r"C:\Windows\System32\notepad.exe",
            "",
            "",
            "allow",
            "allow",
            "允许",
        )
        .unwrap();
        db.upsert_rule(
            None,
            child.id,
            "exe",
            r"C:/Windows/System32/notepad.exe",
            "",
            "",
            "deny",
            "deny",
            "禁止",
        )
        .unwrap();

        let snap = db.snapshot("2026-11-30").unwrap();
        // 最长前缀 + file_patterns 匹配
        assert_eq!(
            snap.match_dir(r"d:\projects\secrets\prod.env").map(|d| d.id),
            Some(child.id)
        );
        // 不符合 child 的 *.env;*.pem，回退命中父目录
        assert_eq!(
            snap.match_dir(r"d:\projects\secrets\readme.txt").map(|d| d.id),
            Some(parent.id)
        );
        // 命中 exclude_dirs，直接排除
        assert!(snap.match_dir(r"d:\projects\secrets\cache\prod.env").is_none());

        let actor = ResolvedActor {
            actor_type: ActorType::Exe,
            exe_path: r"C:\Windows\System32\notepad.exe".to_string(),
            exe_name: "notepad.exe".to_string(),
            script_target: String::new(),
            command_line: String::new(),
            ancestor_chain: vec![],
        };
        assert_eq!(
            snap.evaluate_protect(child.id, "read", &actor),
            ProtectEval::Deny("rule_deny")
        );
    }
}
