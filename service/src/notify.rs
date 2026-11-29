//! 命名管道服务端：把提示推给托盘程序。
//!
//! 单向、尽力而为：UI 没运行或读得慢，都不影响观察模式；
//! 管道断开只意味着少一个提示渠道，日志照常写。

use std::ffi::c_void;
use std::iter::once;
use std::os::windows::ffi::OsStrExt;
use std::ptr::{null, null_mut};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub const PIPE_NAME: &str = r"\\.\pipe\filebell-alerts";

const INVALID_HANDLE_VALUE: isize = -1;
const PIPE_ACCESS_DUPLEX: u32 = 0x0000_0003;
const PIPE_TYPE_MESSAGE: u32 = 0x0000_0004;
const PIPE_READMODE_MESSAGE: u32 = 0x0000_0002;
const PIPE_WAIT: u32 = 0x0000_0000;
const ERROR_PIPE_CONNECTED: u32 = 535;
const INFINITE: u32 = 0xFFFF_FFFF;

/// 允许本机已登录用户连接；观察模式不涉及决策，权限只影响提示可见性。
const PIPE_SDDL: &str = "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;AU)";

#[repr(C)]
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
        security_attributes: *mut SecurityAttributes,
    ) -> isize;
    fn ConnectNamedPipe(pipe: isize, overlapped: *mut c_void) -> i32;
    fn WriteFile(
        file: isize,
        buffer: *const u8,
        bytes_to_write: u32,
        bytes_written: *mut u32,
        overlapped: *mut c_void,
    ) -> i32;
    fn WaitForMultipleObjects(
        count: u32,
        handles: *const isize,
        wait_all: i32,
        milliseconds: u32,
    ) -> u32;
    fn CreateEventW(
        attributes: *mut c_void,
        manual_reset: i32,
        initial_state: i32,
        name: *const u16,
    ) -> isize;
    fn SetEvent(handle: isize) -> i32;
    fn ResetEvent(handle: isize) -> i32;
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
    std::ffi::OsStr::new(value).encode_wide().chain(once(0)).collect()
}

pub struct Notifier {
    connected: Mutex<isize>,
    disconnect_event: isize,
    stop_event: isize,
}

impl Notifier {
    pub fn start(stop_event: isize) -> Arc<Self> {
        let disconnect_event = unsafe { CreateEventW(null_mut(), 1, 0, null()) };
        let notifier = Arc::new(Self {
            connected: Mutex::new(0),
            disconnect_event,
            stop_event,
        });

        let worker = Arc::clone(&notifier);
        std::thread::Builder::new()
            .name("filebell-pipe".to_string())
            .stack_size(128 * 1024)
            .spawn(move || worker.serve())
            .ok();

        notifier
    }

    fn serve(&self) {
        if self.disconnect_event == 0 {
            return;
        }

        loop {
            if wait_signaled(self.stop_event, 0) {
                return;
            }

            let pipe = self.create_pipe();
            if pipe == INVALID_HANDLE_VALUE || pipe == 0 {
                // 无法创建实例时不要空转。
                std::thread::sleep(Duration::from_secs(5));
                continue;
            }

            let connected = unsafe { ConnectNamedPipe(pipe, null_mut()) } != 0
                || unsafe { GetLastError() } == ERROR_PIPE_CONNECTED;

            if connected {
                *self.connected.lock().unwrap() = pipe;

                let handles = [self.disconnect_event, self.stop_event];
                unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, INFINITE) };

                *self.connected.lock().unwrap() = 0;
                unsafe { CloseHandle(pipe) };
                unsafe { ResetEvent(self.disconnect_event) };
            } else {
                unsafe { CloseHandle(pipe) };
            }

            if wait_signaled(self.stop_event, 0) {
                return;
            }
        }
    }

    fn create_pipe(&self) -> isize {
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
                PIPE_ACCESS_DUPLEX,
                PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
                1,
                8192,
                8192,
                0,
                if converted { &mut attributes } else { null_mut() },
            )
        };

        if converted {
            unsafe { LocalFree(descriptor) };
        }

        pipe
    }

    /// 发送一条提示。失败只会丢失这次气泡，不影响日志与后续事件。
    pub fn send(&self, text: &str) {
        let handle = *self.connected.lock().unwrap();
        if handle == 0 || handle == INVALID_HANDLE_VALUE {
            return;
        }

        let bytes = text.as_bytes();
        // 截断到 UTF-8 字符边界，避免 UI 收到半截字符后整条丢弃。
        let mut end = bytes.len().min(8192);
        while end > 0 && !text.is_char_boundary(end) {
            end -= 1;
        }
        let length = end as u32;
        let mut written = 0u32;
        let ok = unsafe { WriteFile(handle, bytes.as_ptr(), length, &mut written, null_mut()) };
        if ok == 0 {
            unsafe { SetEvent(self.disconnect_event) };
        }
    }
}

fn wait_signaled(handle: isize, milliseconds: u32) -> bool {
    if handle == 0 {
        return false;
    }
    (unsafe { WaitForMultipleObjects(1, &handle, 0, milliseconds) }) == 0
}

#[cfg(test)]
mod tests {
    #[test]
    fn pipe_name_is_local() {
        assert!(super::PIPE_NAME.starts_with(r"\\.\pipe\"));
    }
}
