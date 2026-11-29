//! 事件分发：路径匹配 → 去重 → 进程识别 → 日志 → 托盘提示。
//!
//! 全程只读，不接触被监控文件，也不影响发起访问的进程。

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use crate::config::{self, Config};
use crate::etw::{self, EventRecord};
use crate::log::AlertLog;
use crate::notify::Notifier;
use crate::paths::PathMapper;

const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
const DEDUPE_WINDOW: Duration = Duration::from_secs(10);
const PROCESS_CACHE_TTL: Duration = Duration::from_secs(30);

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
    fn OpenProcess(desired_access: u32, inherit_handle: i32, process_id: u32) -> isize;
    fn QueryFullProcessImageNameW(
        process: isize,
        flags: u32,
        buffer: *mut u16,
        size: *mut u32,
    ) -> i32;
    fn CloseHandle(handle: isize) -> i32;
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[derive(Default)]
pub struct Stats {
    pub received: AtomicU64,
    pub creates: AtomicU64,
    pub decode_failures: AtomicU64,
    pub unmapped: AtomicU64,
    pub ignored: AtomicU64,
    pub suppressed: AtomicU64,
    pub alerts: AtomicU64,
}

impl Stats {
    pub fn summary(&self) -> String {
        format!(
            "收到 {}，Create {}，提示 {}，去重抑制 {}，忽略进程 {}，解码失败 {}，未映射路径 {}",
            self.received.load(Ordering::Relaxed),
            self.creates.load(Ordering::Relaxed),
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
            self.seen.retain(|_, seen| now.duration_since(*seen) < DEDUPE_WINDOW);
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
    config: Config,
    mapper: Mutex<PathMapper>,
    dedupe: Mutex<Dedupe>,
    log: Mutex<AlertLog>,
    processes: Mutex<HashMap<u32, (String, Instant)>>,
    notifier: Arc<Notifier>,
    console: bool,
    verbose: bool,
    pub stats: Stats,
}

impl AlertSink {
    pub fn new(
        config: Config,
        notifier: Arc<Notifier>,
        log_dir: PathBuf,
        console: bool,
        verbose: bool,
    ) -> Self {
        Self {
            config,
            mapper: Mutex::new(PathMapper::new()),
            dedupe: Mutex::new(Dedupe::new()),
            log: Mutex::new(AlertLog::new(log_dir)),
            processes: Mutex::new(HashMap::new()),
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

        let Some(dos_path) = lock(&self.mapper).to_dos(&nt_path) else {
            self.stats.unmapped.fetch_add(1, Ordering::Relaxed);
            if self.verbose {
                println!("[ETW] 未映射路径：{nt_path}");
            }
            return;
        };

        let lower = dos_path.to_lowercase();
        if !self
            .config
            .protect
            .iter()
            .any(|prefix| config::path_matches(&lower, prefix))
        {
            return;
        }

        if self.verbose {
            println!("[ETW] 命中 {dos_path}（CreateOptions=0x{create_options:X}）");
        }

        let pid = etw::event_process_id(record);
        let process = self.process_path(pid);

        if self.config.is_ignored_process(&process) {
            self.stats.ignored.fetch_add(1, Ordering::Relaxed);
            return;
        }

        if !lock(&self.dedupe).should_alert(pid, &lower) {
            self.stats.suppressed.fetch_add(1, Ordering::Relaxed);
            return;
        }

        self.stats.alerts.fetch_add(1, Ordering::Relaxed);

        let time = format_local_time();
        lock(&self.log).write_row(&time, pid, &process, &dos_path, create_options);

        if self.console {
            println!("[提示] {time} {process}（PID {pid}）打开 {dos_path}（仅提示，未阻止）");
        }

        let message = format!("v1\t{time}\t{pid}\t{process}\t{dos_path}\t{create_options:#x}");
        self.notifier.send(&message);
    }

    fn process_path(&self, pid: u32) -> String {
        if let Some((path, cached_at)) = lock(&self.processes).get(&pid) {
            if cached_at.elapsed() < PROCESS_CACHE_TTL {
                return path.clone();
            }
        }

        let path = query_process_path(pid).unwrap_or_else(|| format!("PID {pid}"));

        let mut cache = lock(&self.processes);
        if cache.len() > 256 {
            let now = Instant::now();
            cache.retain(|_, (_, at)| now.duration_since(*at) < PROCESS_CACHE_TTL);
        }
        cache.insert(pid, (path.clone(), Instant::now()));
        path
    }
}

fn query_process_path(pid: u32) -> Option<String> {
    if pid == 0 {
        return None;
    }

    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle == 0 {
        return None;
    }

    let mut buffer = vec![0u16; 1024];
    let mut size = buffer.len() as u32;
    let ok = unsafe { QueryFullProcessImageNameW(handle, 0, buffer.as_mut_ptr(), &mut size) };
    unsafe { CloseHandle(handle) };

    if ok == 0 || size == 0 {
        return None;
    }

    Some(String::from_utf16_lossy(&buffer[..size as usize]))
}

fn format_local_time() -> String {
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
