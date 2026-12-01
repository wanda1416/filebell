//! 托盘与前台窗口共用的路径、配置与日志读取逻辑。
//! 两个二进制各自包含本模块，未用到的函数在其中一个里属于正常情况。

#![allow(dead_code)]

use std::iter::once;
use std::os::windows::ffi::OsStrExt;
use std::path::PathBuf;

use windows::core::PCWSTR;
use windows::Win32::UI::Shell::ShellExecuteW;
use windows::Win32::UI::WindowsAndMessaging::SW_HIDE;
const PIPE_NAME: &str = r"\\.\pipe\filebell-alerts";
const CONTROL_PIPE_NAME: &str = r"\\.\pipe\filebell-control";
const ERROR_PIPE_BUSY: u32 = 231;
const INVALID_HANDLE_VALUE: isize = -1;
const GENERIC_READ: u32 = 0x8000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const OPEN_EXISTING: u32 = 3;

#[link(name = "kernel32")]
extern "system" {
    fn WaitNamedPipeW(name: *const u16, timeout: u32) -> i32;
    fn GetLastError() -> u32;
    fn CreateFileW(
        file_name: *const u16,
        desired_access: u32,
        share_mode: u32,
        security_attributes: *mut std::ffi::c_void,
        creation_disposition: u32,
        flags_and_attributes: u32,
        template_file: isize,
    ) -> isize;
    fn WriteFile(
        file: isize,
        buffer: *const u8,
        bytes_to_write: u32,
        bytes_written: *mut u32,
        overlapped: *mut std::ffi::c_void,
    ) -> i32;
    fn ReadFile(
        file: isize,
        buffer: *mut std::ffi::c_void,
        bytes_to_read: u32,
        bytes_read: *mut u32,
        overlapped: *mut std::ffi::c_void,
    ) -> i32;
    fn CloseHandle(handle: isize) -> i32;
}

pub fn data_dir() -> PathBuf {
    let root = std::env::var("ProgramData").unwrap_or_else(|_| "C:\\ProgramData".to_string());
    PathBuf::from(root).join("Filebell")
}

pub fn config_path() -> PathBuf {
    data_dir().join("config.ini")
}

pub fn logs_dir() -> PathBuf {
    data_dir().join("logs")
}

pub fn open_log_dir() -> std::io::Result<()> {
    let dir = logs_dir();
    std::fs::create_dir_all(&dir)?;
    std::process::Command::new("explorer.exe").arg(dir).spawn()?;
    Ok(())
}

/// 服务是否在运行：只探测命名管道是否存在，不占用实例。
pub fn service_running() -> bool {
    let name: Vec<u16> = std::ffi::OsStr::new(PIPE_NAME)
        .encode_wide()
        .chain(once(0))
        .collect();

    if unsafe { WaitNamedPipeW(name.as_ptr(), 0) } != 0 {
        return true;
    }
    // 实例被托盘占用时 WaitNamedPipe 立即返回 ERROR_PIPE_BUSY，同样说明服务在运行。
    if (unsafe { GetLastError() }) == ERROR_PIPE_BUSY {
        return true;
    }

    let ctrl: Vec<u16> = std::ffi::OsStr::new(CONTROL_PIPE_NAME)
        .encode_wide()
        .chain(once(0))
        .collect();
    if unsafe { WaitNamedPipeW(ctrl.as_ptr(), 0) } != 0 {
        return true;
    }
    (unsafe { GetLastError() }) == ERROR_PIPE_BUSY
}

/// 定位 `filebell-service.exe`：优先同目录（如 `dist\`），其次兼容开发目录 `service\target\release\`。
pub fn locate_service_exe() -> Option<PathBuf> {
    let current = std::env::current_exe().ok()?;
    let dir = current.parent()?;
    let sibling = dir.join("filebell-service.exe");
    if sibling.exists() {
        return Some(sibling);
    }
    // 兼容从 ui\target\release\ 直接运行
    let dev_release = dir
        .parent()?
        .parent()?
        .parent()?
        .join("service")
        .join("target")
        .join("release")
        .join("filebell-service.exe");
    if dev_release.exists() {
        return Some(dev_release);
    }
    let dev_debug = dir
        .parent()?
        .parent()?
        .parent()?
        .join("service")
        .join("target")
        .join("debug")
        .join("filebell-service.exe");
    if dev_debug.exists() {
        return Some(dev_debug);
    }
    None
}

/// 若后台服务尚未运行，通过 UAC 提权以无黑框 `--background` 模式一步拉起服务。
/// 返回 `Ok(true)` 表示已在运行，`Ok(false)` 表示已触发启动请求。
pub fn ensure_service_running() -> Result<bool, String> {
    if service_running() {
        return Ok(true);
    }
    let Some(exe) = locate_service_exe() else {
        return Err("未找到 filebell-service.exe，请先运行 build.ps1 或将其放在同目录".to_string());
    };
    let dir = exe
        .parent()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_default();

    let op: Vec<u16> = std::ffi::OsStr::new("runas")
        .encode_wide()
        .chain(once(0))
        .collect();
    let file: Vec<u16> = std::ffi::OsStr::new(&exe)
        .encode_wide()
        .chain(once(0))
        .collect();
    let params: Vec<u16> = std::ffi::OsStr::new("--background")
        .encode_wide()
        .chain(once(0))
        .collect();
    let workdir: Vec<u16> = std::ffi::OsStr::new(&dir)
        .encode_wide()
        .chain(once(0))
        .collect();

    let hinst = unsafe {
        ShellExecuteW(
            None,
            PCWSTR(op.as_ptr()),
            PCWSTR(file.as_ptr()),
            PCWSTR(params.as_ptr()),
            PCWSTR(workdir.as_ptr()),
            SW_HIDE,
        )
    };
    if (hinst.0 as isize) <= 32 {
        return Err("已取消或未能启动后台服务（需要管理员权限以启用 ETW 采集）".to_string());
    }
    Ok(false)
}

/// 通知后台服务优雅退出；托盘退出时会先调用它，再等待服务真正停止。
/// 控制管道可能正被主窗口占用，因此最多重试 2 秒。
pub fn request_service_shutdown() {
    for _ in 0..20 {
        if send_shutdown_request() {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

fn send_shutdown_request() -> bool {
    let ctrl: Vec<u16> = std::ffi::OsStr::new(CONTROL_PIPE_NAME)
        .encode_wide()
        .chain(once(0))
        .collect();
    if unsafe { WaitNamedPipeW(ctrl.as_ptr(), 300) } == 0
        && (unsafe { GetLastError() }) != ERROR_PIPE_BUSY
    {
        return false;
    }
    let handle = unsafe {
        CreateFileW(
            ctrl.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            0,
            std::ptr::null_mut(),
            OPEN_EXISTING,
            0,
            0,
        )
    };
    if handle == INVALID_HANDLE_VALUE || handle == 0 {
        return false;
    }
    let payload = br#"{"cmd":"shutdown"}"#;
    let mut written = 0u32;
    let wrote = unsafe {
        WriteFile(
            handle,
            payload.as_ptr(),
            payload.len() as u32,
            &mut written,
            std::ptr::null_mut(),
        )
    } != 0
        && written as usize == payload.len();
    if wrote {
        let mut buf = [0u8; 256];
        let mut read = 0u32;
        let _ = unsafe {
            ReadFile(
                handle,
                buf.as_mut_ptr() as *mut std::ffi::c_void,
                buf.len() as u32,
                &mut read,
                std::ptr::null_mut(),
            )
        };
    }
    unsafe { CloseHandle(handle) };
    wrote
}

/// 等待后台服务停止；返回 `true` 表示在超时前已停止。
pub fn wait_for_service_stop(timeout_ms: u64) -> bool {
    let start = std::time::Instant::now();
    while start.elapsed().as_millis() < timeout_ms as u128 {
        if !service_running() {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    !service_running()
}

pub fn default_config_text() -> String {
    "; Filebell 配置文件（UTF-8，保存后重启服务生效）
mode = observe

[protect]
C:\\FileBellTest

[ignore_process]
filebell.exe
filebell-service.exe
filebell-ui.exe
"
    .to_string()
}

pub fn read_config() -> String {
    std::fs::read_to_string(config_path()).unwrap_or_else(|_| default_config_text())
}

pub fn protected_dirs() -> Vec<String> {
    let Ok(text) = std::fs::read_to_string(config_path()) else {
        return Vec::new();
    };

    let mut in_protect = false;
    let mut dirs = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.starts_with('[') && line.ends_with(']') {
            in_protect = line[1..line.len() - 1].trim().eq_ignore_ascii_case("protect");
            continue;
        }
        if in_protect && !line.is_empty() && !line.starts_with(';') && !line.starts_with('#') {
            dirs.push(line.to_string());
        }
    }
    dirs
}

pub fn latest_log_file() -> Option<PathBuf> {
    let entries = std::fs::read_dir(logs_dir()).ok()?;

    entries
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .map(|name| name.starts_with("alerts-") && name.ends_with(".csv"))
                .unwrap_or(false)
        })
        .max_by(|a, b| a.file_name().cmp(&b.file_name()))
}

pub struct AlertRow {
    pub time: String,
    pub process: String,
    pub file: String,
}

/// 最近的提示，新的在前。
pub fn read_history(limit: usize) -> Vec<AlertRow> {
    let Some(path) = latest_log_file() else {
        return Vec::new();
    };

    let text = std::fs::read_to_string(path).unwrap_or_default();
    let mut rows: Vec<AlertRow> = text
        .lines()
        .skip(1)
        .filter(|line| !line.trim().is_empty())
        .filter_map(|line| {
            let fields = split_csv(line);
            if fields.len() < 5 {
                return None;
            }
            Some(AlertRow {
                time: fields[0].clone(),
                process: process_label(&fields[2], &fields[1]),
                file: fields[4].clone(),
            })
        })
        .collect();

    rows.reverse();
    rows.truncate(limit);
    rows
}

/// 返回（文件名，条数，最近一条的多行文本）。
pub fn summary() -> (Option<String>, usize, String) {
    let Some(path) = latest_log_file() else {
        return (None, 0, String::new());
    };

    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("")
        .to_string();

    let text = std::fs::read_to_string(&path).unwrap_or_default();
    let mut lines: Vec<&str> = text.lines().filter(|line| !line.trim().is_empty()).collect();
    if !lines.is_empty() {
        lines.remove(0);
    }

    let latest = match lines.last() {
        Some(line) => {
            let fields = split_csv(line);
            if fields.len() >= 5 {
                format!(
                    "{}  {}\n{}",
                    fields[0],
                    process_label(&fields[2], &fields[1]),
                    fields[4]
                )
            } else {
                line.to_string()
            }
        }
        None => "—".to_string(),
    };

    (Some(name), lines.len(), latest)
}

pub fn process_label(process: &str, pid: &str) -> String {
    if process.starts_with("PID ") {
        process.to_string()
    } else {
        format!("{}（PID {}）", basename(process), pid)
    }
}

pub fn basename(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

pub fn split_csv(line: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut chars = line.chars().peekable();

    while let Some(ch) = chars.next() {
        match ch {
            '"' if in_quotes && chars.peek() == Some(&'"') => {
                current.push('"');
                chars.next();
            }
            '"' => in_quotes = !in_quotes,
            ',' if !in_quotes => fields.push(std::mem::take(&mut current)),
            _ => current.push(ch),
        }
    }
    fields.push(current);
    fields
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_csv_handles_quotes() {
        let fields = split_csv("2026-11-29 10:00:00,12,\"C:\\a,b.exe\",打开,C:\\x.txt,0x1");
        assert_eq!(fields.len(), 6);
        assert_eq!(fields[2], "C:\\a,b.exe");
        assert_eq!(fields[4], "C:\\x.txt");
    }

    #[test]
    fn process_label_avoids_duplicate_pid() {
        assert_eq!(process_label("PID 43024", "43024"), "PID 43024");
        assert_eq!(process_label("C:\\Windows\\notepad.exe", "42"), "notepad.exe（PID 42）");
    }
}
