//! 命名管道客户端：接收服务端推送的「文件被打开」提示。
//!
//! 只读、单向；服务未运行或管道断开时安静地等待服务端重新出现，
//! 不做轮询（`WaitNamedPipeW` 会阻塞到实例可用）。

use std::collections::VecDeque;
use std::ffi::c_void;
use std::iter::once;
use std::os::windows::ffi::OsStrExt;
use std::ptr::null_mut;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

const PIPE_NAME: &str = r"\\.\pipe\filebell-alerts";
const INVALID_HANDLE_VALUE: isize = -1;
const GENERIC_READ: u32 = 0x8000_0000;
const OPEN_EXISTING: u32 = 3;
const PIPE_READMODE_MESSAGE: u32 = 0x0000_0002;
const NMPWAIT_WAIT_FOREVER: u32 = 0xFFFF_FFFF;

/// 与主窗口约定：收到该消息时从队列取提示。
pub const WM_FILEBELL_ALERT: u32 = 0x8000 + 2;

#[link(name = "kernel32")]
extern "system" {
    fn CreateFileW(
        file_name: *const u16,
        desired_access: u32,
        share_mode: u32,
        security_attributes: *mut c_void,
        creation_disposition: u32,
        flags_and_attributes: u32,
        template_file: isize,
    ) -> isize;
    fn ReadFile(
        file: isize,
        buffer: *mut c_void,
        bytes_to_read: u32,
        bytes_read: *mut u32,
        overlapped: *mut c_void,
    ) -> i32;
    fn WaitNamedPipeW(name: *const u16, timeout: u32) -> i32;
    fn SetNamedPipeHandleState(
        pipe: isize,
        mode: *mut u32,
        max_collection_count: *mut u32,
        collect_data_timeout: *mut u32,
    ) -> i32;
    fn CloseHandle(handle: isize) -> i32;
    fn PostMessageW(hwnd: isize, message: u32, wparam: usize, lparam: isize) -> i32;
}

#[derive(Debug, Clone)]
pub struct Alert {
    #[allow(dead_code)]
    pub time: String,
    pub pid: u32,
    pub process: String,
    pub file: String,
    #[allow(dead_code)]
    pub create_options: String,
}

static QUEUE: OnceLock<Mutex<VecDeque<Alert>>> = OnceLock::new();

fn queue() -> &'static Mutex<VecDeque<Alert>> {
    QUEUE.get_or_init(|| Mutex::new(VecDeque::new()))
}

pub fn take_alerts() -> Vec<Alert> {
    let mut queue = queue()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    queue.drain(..).collect()
}

pub fn spawn(hwnd: isize) {
    std::thread::Builder::new()
        .name("filebell-pipe-client".to_string())
        .stack_size(128 * 1024)
        .spawn(move || run(hwnd))
        .ok();
}

fn run(hwnd: isize) {
    let name = wide(PIPE_NAME);
    let mut buffer = vec![0u8; 8192];

    loop {
        unsafe { WaitNamedPipeW(name.as_ptr(), NMPWAIT_WAIT_FOREVER) };

        let handle = unsafe {
            CreateFileW(
                name.as_ptr(),
                GENERIC_READ,
                0,
                null_mut(),
                OPEN_EXISTING,
                0,
                0,
            )
        };
        if handle == INVALID_HANDLE_VALUE || handle == 0 {
            std::thread::sleep(Duration::from_millis(500));
            continue;
        }

        let mut mode = PIPE_READMODE_MESSAGE;
        unsafe { SetNamedPipeHandleState(handle, &mut mode, null_mut(), null_mut()) };

        loop {
            let mut read = 0u32;
            let ok = unsafe {
                ReadFile(
                    handle,
                    buffer.as_mut_ptr() as *mut c_void,
                    buffer.len() as u32,
                    &mut read,
                    null_mut(),
                )
            };
            if ok == 0 || read == 0 {
                break;
            }

            let text = match std::str::from_utf8(&buffer[..read as usize]) {
                Ok(text) => text,
                Err(_) => continue,
            };
            let Some(alert) = parse(text) else {
                continue;
            };

            queue()
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .push_back(alert);
            unsafe { PostMessageW(hwnd, WM_FILEBELL_ALERT, 0, 0) };
        }

        unsafe { CloseHandle(handle) };
    }
}

/// 协议：`v1\t时间\tPID\t进程\t文件\tCreateOptions`。
fn parse(text: &str) -> Option<Alert> {
    let text = text.trim_end_matches('\0');
    let mut parts = text.split('\t');

    if parts.next()? != "v1" {
        return None;
    }

    Some(Alert {
        time: parts.next()?.to_string(),
        pid: parts.next()?.parse().ok()?,
        process: parts.next()?.to_string(),
        file: parts.next()?.to_string(),
        create_options: parts.next().unwrap_or("").to_string(),
    })
}

fn wide(value: &str) -> Vec<u16> {
    std::ffi::OsStr::new(value).encode_wide().chain(once(0)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_message() {
        let alert = parse("v1\t2026-11-29 10:00:00\t1234\tC:\\Windows\\notepad.exe\tC:\\FileBellTest\\a.txt\t0x1").unwrap();
        assert_eq!(alert.pid, 1234);
        assert_eq!(alert.file, "C:\\FileBellTest\\a.txt");
    }

    #[test]
    fn ignore_wrong_version() {
        assert!(parse("v2\ta\tb").is_none());
    }
}
