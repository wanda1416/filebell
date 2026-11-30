//! 命名管道服务端：把提示推给托盘程序。
//!
//! 单向、非阻塞投递：
//! - ETW 回调线程只做 `try_send` 写入有界内存通道，绝不阻塞在 `WriteFile` 上；
//! - 后台管道线程独占 `pipe` 句柄，彻底消除句柄并发关闭竞态。

use std::ffi::c_void;
use std::iter::once;
use std::os::windows::ffi::OsStrExt;
use std::ptr::null_mut;
use std::sync::mpsc::{self, RecvTimeoutError, SyncSender};
use std::sync::Arc;
use std::time::Duration;

pub const PIPE_NAME: &str = r"\\.\pipe\filebell-alerts";
const INVALID_HANDLE_VALUE: isize = -1;
const PIPE_ACCESS_OUTBOUND: u32 = 0x0000_0002;
const FILE_FLAG_FIRST_PIPE_INSTANCE: u32 = 0x0008_0000;
const PIPE_TYPE_MESSAGE: u32 = 0x0000_0004;
const PIPE_READMODE_MESSAGE: u32 = 0x0000_0002;
const PIPE_WAIT: u32 = 0x0000_0000;
const ERROR_PIPE_CONNECTED: u32 = 535;
const QUEUE_CAPACITY: usize = 256;

/// SYSTEM/管理员全权，已登录用户仅授予只读（GR），且启用首实例标志防管道抢占。
const PIPE_SDDL: &str = "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GR;;;AU)";
#[repr(C)]
#[allow(dead_code)]
struct SecurityAttributes {
    length: u32,
    descriptor: *mut c_void,
    inherit_handle: i32,
}

#[link(name = "kernel32")]
extern "system" {
    fn CreateNamedPipeW(
        name: *const u16,
        open_mode: u32,
        pipe_mode: u32,
        max_instances: u32,
        out_buffer_size: u32,
        in_buffer_size: u32,
        default_timeout: u32,
        security_attributes: *mut c_void,
    ) -> isize;
    fn ConnectNamedPipe(pipe: isize, overlapped: *mut c_void) -> i32;
    fn WriteFile(
        file: isize,
        buffer: *const u8,
        bytes_to_write: u32,
        bytes_written: *mut u32,
        overlapped: *mut c_void,
    ) -> i32;
    fn WaitForSingleObject(handle: isize, milliseconds: u32) -> u32;
    fn CloseHandle(handle: isize) -> i32;
    fn GetLastError() -> u32;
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
}

fn wide(value: &str) -> Vec<u16> {
    std::ffi::OsStr::new(value)
        .encode_wide()
        .chain(once(0))
        .collect()
}

pub struct Notifier {
    tx: SyncSender<String>,
}

impl Notifier {
    pub fn start(stop_event: isize) -> Arc<Self> {
        let (tx, rx) = mpsc::sync_channel::<String>(QUEUE_CAPACITY);

        std::thread::Builder::new()
            .name("filebell-pipe".to_string())
            .stack_size(128 * 1024)
            .spawn(move || serve(rx, stop_event))
            .ok();

        Arc::new(Self { tx })
    }

    /// 非阻塞入队；队列满时静默丢弃，绝不反压 ETW 消费线程。
    pub fn send(&self, text: &str) {
        let _ = self.tx.try_send(text.to_string());
    }
}

fn serve(rx: mpsc::Receiver<String>, stop_event: isize) {
    loop {
        if is_stopped(stop_event) {
            return;
        }

        let pipe = create_pipe();
        if pipe == INVALID_HANDLE_VALUE || pipe == 0 {
            std::thread::sleep(Duration::from_secs(5));
            continue;
        }

        let connected = unsafe { ConnectNamedPipe(pipe, null_mut()) } != 0
            || unsafe { GetLastError() } == ERROR_PIPE_CONNECTED;

        if connected {
            // 连接建立后先清掉积压的旧消息，避免托盘重连时被历史气泡淹没。
            while rx.try_recv().is_ok() {}

            loop {
                if is_stopped(stop_event) {
                    unsafe { CloseHandle(pipe) };
                    return;
                }
                match rx.recv_timeout(Duration::from_millis(500)) {
                    Ok(text) => {
                        if !write_message(pipe, &text) {
                            break;
                        }
                    }
                    Err(RecvTimeoutError::Timeout) => continue,
                    Err(RecvTimeoutError::Disconnected) => {
                        unsafe { CloseHandle(pipe) };
                        return;
                    }
                }
            }
        }

        unsafe { CloseHandle(pipe) };
    }
}

fn create_pipe() -> isize {
    let name = wide(PIPE_NAME);
    let sddl = wide(PIPE_SDDL);

    let mut descriptor: *mut c_void = null_mut();
    let mut attributes = SecurityAttributes {
        length: std::mem::size_of::<SecurityAttributes>() as u32,
        descriptor: null_mut(),
        inherit_handle: 0,
    };

    let converted = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            1,
            &mut descriptor,
            null_mut(),
        )
    } != 0;

    if converted {
        attributes.descriptor = descriptor;
    }

    let pipe = unsafe {
        CreateNamedPipeW(
            name.as_ptr(),
            PIPE_ACCESS_OUTBOUND | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
            1,
            8192,
            0,
            0,
            if converted {
                (&mut attributes as *mut SecurityAttributes).cast::<c_void>()
            } else {
                null_mut()
            },
        )
    };

    if converted {
        unsafe { LocalFree(descriptor) };
    }

    pipe
}

fn write_message(handle: isize, text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut end = bytes.len().min(8192);
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    let length = end as u32;
    let mut written = 0u32;
    unsafe { WriteFile(handle, bytes.as_ptr(), length, &mut written, null_mut()) != 0 }
}

fn is_stopped(handle: isize) -> bool {
    if handle == 0 {
        return false;
    }
    (unsafe { WaitForSingleObject(handle, 0) }) == 0
}

#[cfg(test)]
mod tests {
    #[test]
    fn pipe_name_is_local() {
        assert!(super::PIPE_NAME.starts_with(r"\\.\pipe\"));
    }
}
