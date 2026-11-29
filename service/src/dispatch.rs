//! 事件分发：进程链跟踪 → 路径匹配 → 真正执行者识别 → 去重 → SQLite 审计 → 托盘提示。
//!
//! 全程只读，不接触被监控文件，也不影响发起访问的进程。

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, RwLock};
use std::time::{Duration, Instant};

use crate::actor::ProcessTable;
use crate::db::{Database, RuntimeSnapshot};
use crate::etw::{self, EventRecord};
use crate::log::AlertLog;
use crate::notify::Notifier;
use crate::paths::PathMapper;

const DEDUPE_WINDOW: Duration = Duration::from_secs(10);

#[repr(C)]
struct WinSystemTime {
    year: u16,
    month: u16,
    day_of_week: u16,
    day: u16,
    hour: u16,
    minute: u16,
    second: u16,
    milliseconds: u16,
}

#[link(name = "kernel32")]
extern "system" {
    fn GetLocalTime(time: *mut WinSystemTime);
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[derive(Default)]
pub struct Stats {
    pub received: AtomicU64,
    pub creates: AtomicU64,
    pub process_events: AtomicU64,
    pub decode_failures: AtomicU64,
    pub unmapped: AtomicU64,
    pub ignored: AtomicU64,
    pub suppressed: AtomicU64,
    pub alerts: AtomicU64,
}

impl Stats {
    pub fn summary(&self) -> String {
        format!(
            "收到 {}，Create {}，进程事件 {}，提示 {}，去重抑制 {}，忽略进程 {}，解码失败 {}，未映射路径 {}",
            self.received.load(Ordering::Relaxed),
            self.creates.load(Ordering::Relaxed),
            self.process_events.load(Ordering::Relaxed),
            self.alerts.load(Ordering::Relaxed),
            self.suppressed.load(Ordering::Relaxed),
            self.ignored.load(Ordering::Relaxed),
            self.decode_failures.load(Ordering::Relaxed),
            self.unmapped.load(Ordering::Relaxed),
        )
    }
}

struct Dedupe {
    seen: HashMap<(u32, String), Instant>,
    last_prune: Instant,
}

impl Dedupe {
    fn new() -> Self {
        Self {
            seen: HashMap::new(),
            last_prune: Instant::now(),
        }
    }

    fn should_alert(&mut self, pid: u32, path_lower: &str) -> bool {
        let now = Instant::now();
        if now.duration_since(self.last_prune).as_secs() >= 60 || self.seen.len() > 1024 {
            self.seen
                .retain(|_, seen| now.duration_since(*seen) < DEDUPE_WINDOW);
            self.last_prune = now;
        }

        let key = (pid, path_lower.to_string());
        match self.seen.get(&key) {
            Some(seen) if now.duration_since(*seen) < DEDUPE_WINDOW => false,
            _ => {
                self.seen.insert(key, now);
                true
            }
        }
    }
}

pub struct AlertSink {
    snapshot: Arc<RwLock<RuntimeSnapshot>>,
    db: Arc<Mutex<Database>>,
    mapper: Mutex<PathMapper>,
    dedupe: Mutex<Dedupe>,
    log: Mutex<AlertLog>,
    processes: Mutex<ProcessTable>,
    notifier: Arc<Notifier>,
    console: bool,
    verbose: bool,
    pub stats: Stats,
}

impl AlertSink {
    pub fn new(
        snapshot: Arc<RwLock<RuntimeSnapshot>>,
        db: Arc<Mutex<Database>>,
        notifier: Arc<Notifier>,
        log_dir: PathBuf,
        console: bool,
        verbose: bool,
    ) -> Self {
        Self {
            snapshot,
            db,
            mapper: Mutex::new(PathMapper::new()),
            dedupe: Mutex::new(Dedupe::new()),
            log: Mutex::new(AlertLog::new(log_dir)),
            processes: Mutex::new(ProcessTable::new()),
            notifier,
            console,
            verbose,
            stats: Stats::default(),
        }
    }

    pub fn on_event(&self, record: *mut EventRecord) {
        let seen = self.stats.received.fetch_add(1, Ordering::Relaxed);

        if self.verbose && seen < 20 {
            let (id, keyword) = etw::event_identity(record);
            println!(
                "[ETW] 事件 id={id} keyword=0x{keyword:X} pid={}",
                etw::event_process_id(record)
            );
        }

        // 1. 维护实时进程表（Kernel-Process）
        if etw::is_process_start_event(record) {
            self.stats.process_events.fetch_add(1, Ordering::Relaxed);
            let pid = etw::property_u32(record, "ProcessID")
                .unwrap_or_else(|| etw::event_process_id(record));
            let ppid = etw::property_u32(record, "ParentProcessID").unwrap_or(0);
            let image = etw::property_unicode(record, "ImageName").unwrap_or_default();
            let cmdline = etw::property_unicode(record, "CommandLine").unwrap_or_default();
            lock(&self.processes).on_process_start(pid, ppid, image, cmdline);
            return;
        }
        if etw::is_process_stop_event(record) {
            self.stats.process_events.fetch_add(1, Ordering::Relaxed);
            let pid = etw::property_u32(record, "ProcessID")
                .unwrap_or_else(|| etw::event_process_id(record));
            lock(&self.processes).on_process_stop(pid);
            return;
        }

        // 2. 处理文件 Create 事件（Kernel-File）
        if !etw::is_create_event(record) {
            return;
        }
        self.stats.creates.fetch_add(1, Ordering::Relaxed);

        let Some(nt_path) = etw::property_unicode(record, "FileName") else {
            self.stats.decode_failures.fetch_add(1, Ordering::Relaxed);
            if self.verbose {
                println!("[ETW] FileName 解码失败");
            }
            return;
        };

        let create_options = etw::property_u32(record, "CreateOptions").unwrap_or(0);
        if create_options & etw::FILE_DIRECTORY_FILE != 0 {
            return;
        }

        let Some(dos_path) = lock(&self.mapper).to_dos_or_refresh(&nt_path) else {
            self.stats.unmapped.fetch_add(1, Ordering::Relaxed);
            if self.verbose {
                println!("[ETW] 未映射路径：{nt_path}");
            }
            return;
        };

        let lower = dos_path.to_lowercase();
        let snap = self.snapshot.read().unwrap_or_else(|p| p.into_inner());
        let Some(matched_dir) = snap.match_dir(&lower).cloned() else {
            return;
        };
        let interpreters = snap.settings.interpreters.clone();
        drop(snap);

        if self.verbose {
            println!("[ETW] 命中 {dos_path}（CreateOptions=0x{create_options:X}）");
        }

        let pid = etw::event_process_id(record);
        let actor = lock(&self.processes).resolve(pid, &interpreters);

        let snap = self.snapshot.read().unwrap_or_else(|p| p.into_inner());
        if snap.is_ignored_process(&actor.exe_name) {
            self.stats.ignored.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let (decision, source, should_notify) = snap.evaluate_observe(matched_dir.id, &actor);
        drop(snap);

        if !lock(&self.dedupe).should_alert(pid, &lower) {
            self.stats.suppressed.fetch_add(1, Ordering::Relaxed);
            return;
        }

        self.stats.alerts.fetch_add(1, Ordering::Relaxed);

        let time = format_local_time();

        // 写入 SQLite 主审计库
        lock(&self.db).record_audit(
            &time,
            "observe",
            Some(matched_dir.id),
            &dos_path,
            "read",
            decision,
            source,
            pid,
            &actor,
            0,
            create_options,
        );

        let display_actor = if actor.script_target.is_empty() {
            actor.exe_path.clone()
        } else {
            format!("{} ({})", actor.exe_name, actor.script_target)
        };

        // 兼容写入按天 CSV 镜像
        lock(&self.log).write_row(&time, pid, &display_actor, &dos_path, create_options);

        if self.console {
            println!(
                "[提示] {time} {display_actor}（PID {pid}）打开 {dos_path} [{}]",
                if should_notify { "仅提示，未阻止" } else { "规则静默放行" }
            );
        }

        if should_notify {
            let message =
                format!("v1\t{time}\t{pid}\t{display_actor}\t{dos_path}\t{create_options:#x}");
            self.notifier.send(&message);
        }
    }
}

pub fn format_local_time() -> String {
    let mut time = WinSystemTime {
        year: 0,
        month: 0,
        day_of_week: 0,
        day: 0,
        hour: 0,
        minute: 0,
        second: 0,
        milliseconds: 0,
    };
    unsafe { GetLocalTime(&mut time) };
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        time.year, time.month, time.day, time.hour, time.minute, time.second
    )
}

pub fn format_local_date() -> String {
    format_local_time()[..10].to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dedupe_suppresses_repeats() {
        let mut dedupe = Dedupe::new();
        assert!(dedupe.should_alert(1, "c:\\a\\b.txt"));
        assert!(!dedupe.should_alert(1, "c:\\a\\b.txt"));
        assert!(dedupe.should_alert(2, "c:\\a\\b.txt"));
    }

    #[test]
    fn time_format_is_date_first() {
        let text = format_local_time();
        assert_eq!(text.len(), 19, "格式应为 YYYY-MM-DD HH:MM:SS：{text}");
        assert_eq!(&text[4..5], "-");
        assert_eq!(&text[10..11], " ");
    }
}
