//! 实时审批通道（`\\.\pipe\filebell-approval`）。
//!
//! 当内核拦截到未命中永久放行/禁止规则的访问时，由 `driver_client.rs` 通过本模块向
//! 常驻托盘进程（`filebell.exe`）发送审批请求，等待用户在交互桌面点击：
//! - `allow_once`（本次允许，同进程短时缓存免重复弹窗）
//! - `allow_always`（写入永久允许规则；内联脚本禁用）
//! - `deny_once`（本次拒绝）
//! - `deny_always`（写入永久禁止规则）
//!
//! 若无托盘连接（如无头控制台回归测试），`ask` 立即返回 `None`，由调用方按 fail-closed 秒拒。

use std::ffi::c_void;
use std::iter::once;
use std::os::windows::ffi::OsStrExt;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, SyncSender};
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};

pub const APPROVAL_PIPE_NAME: &str = r"\\.\pipe\filebell-approval";

const INVALID_HANDLE_VALUE: isize = -1;
const PIPE_ACCESS_DUPLEX: u32 = 0x0000_0003;
const FILE_FLAG_OVERLAPPED: u32 = 0x4000_0000;
const FILE_FLAG_FIRST_PIPE_INSTANCE: u32 = 0x0008_0000;
const PIPE_TYPE_MESSAGE: u32 = 0x0000_0004;
const PIPE_READMODE_MESSAGE: u32 = 0x0000_0002;
const PIPE_WAIT: u32 = 0x0000_0000;
const ERROR_PIPE_CONNECTED: u32 = 535;
const ERROR_IO_PENDING: u32 = 997;
const WAIT_OBJECT_0: u32 = 0;

/// 允许本机已登录用户（AU）与 SYSTEM / Administrators 连接审批管道，确保普通权限托盘可正常弹窗审批（保留首实例防抢占）。
const APPROVAL_SDDL: &str = "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;AU)";

#[repr(C)]
#[allow(dead_code)]
struct SecurityAttributes {
    length: u32,
    descriptor: *mut c_void,
    inherit_handle: i32,
}

#[repr(C)]
struct Overlapped {
    internal: usize,
    internal_high: usize,
    offset: u32,
    offset_high: u32,
    h_event: isize,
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
    fn DisconnectNamedPipe(pipe: isize) -> i32;
    fn PeekNamedPipe(
        pipe: isize,
        buffer: *mut c_void,
        buffer_size: u32,
        bytes_read: *mut u32,
        total_bytes_avail: *mut u32,
        bytes_left_this_message: *mut u32,
    ) -> i32;
    fn WriteFile(
        file: isize,
        buffer: *const u8,
        bytes_to_write: u32,
        bytes_written: *mut u32,
        overlapped: *mut c_void,
    ) -> i32;
    fn ReadFile(
        file: isize,
        buffer: *mut u8,
        bytes_to_read: u32,
        bytes_read: *mut u32,
        overlapped: *mut c_void,
    ) -> i32;
    fn GetOverlappedResult(
        file: isize,
        overlapped: *mut c_void,
        bytes_transferred: *mut u32,
        wait: i32,
    ) -> i32;
    fn CancelIoEx(file: isize, overlapped: *mut c_void) -> i32;
    fn CreateEventW(
        attributes: *mut c_void,
        manual_reset: i32,
        initial_state: i32,
        name: *const u16,
    ) -> isize;
    fn ResetEvent(handle: isize) -> i32;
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalPrompt {
    pub request_id: u64,
    pub pid: u32,
    pub action: String,
    pub dir_path: String,
    pub file_path: String,
    pub actor_type: String,
    pub exe_name: String,
    pub exe_path: String,
    pub script_target: String,
    pub chain_text: String,
    pub is_inline: bool,
    pub timeout_secs: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalChoice {
    AllowOnce,
    AllowAlways,
    DenyOnce,
    DenyAlways,
}

#[derive(Debug, Deserialize)]
struct ApprovalReply {
    request_id: u64,
    choice: ApprovalChoice,
}

struct PendingAsk {
    prompt: ApprovalPrompt,
    reply_tx: SyncSender<ApprovalChoice>,
}

pub struct ApprovalBroker {
    tx: SyncSender<PendingAsk>,
    connected: Arc<AtomicBool>,
}

impl ApprovalBroker {
    pub fn start(stop_event: isize) -> Arc<Self> {
        let (tx, rx) = mpsc::sync_channel::<PendingAsk>(4);
        let connected = Arc::new(AtomicBool::new(false));
        let worker_connected = Arc::clone(&connected);

        std::thread::Builder::new()
            .name("filebell-approval".to_string())
            .stack_size(256 * 1024)
            .spawn(move || pipe_loop(rx, worker_connected, stop_event))
            .ok();

        Arc::new(Self { tx, connected })
    }

    pub fn is_connected(&self) -> bool {
        self.connected.load(Ordering::Acquire)
    }

    /// 向托盘发起同步审批请求；无托盘在线时立即返回 `None`，超时返回 `Some(DenyOnce)`。
    pub fn ask(&self, prompt: ApprovalPrompt) -> Option<ApprovalChoice> {
        if !self.is_connected() {
            return None;
        }
        let timeout_secs = prompt.timeout_secs.clamp(5, 30);
        let (reply_tx, reply_rx) = mpsc::sync_channel::<ApprovalChoice>(1);
        if self.tx.try_send(PendingAsk { prompt, reply_tx }).is_err() {
            return Some(ApprovalChoice::DenyOnce);
        }
        match reply_rx.recv_timeout(Duration::from_secs(timeout_secs as u64 + 2)) {
            Ok(choice) => Some(choice),
            Err(_) => Some(ApprovalChoice::DenyOnce),
        }
    }
}

fn pipe_loop(
    rx: mpsc::Receiver<PendingAsk>,
    connected: Arc<AtomicBool>,
    stop_event: isize,
) {
    let event = unsafe { CreateEventW(null_mut(), 1, 0, null()) };
    if event == 0 {
        return;
    }

    loop {
        if is_stopped(stop_event) {
            break;
        }

        let pipe = create_approval_pipe();
        if pipe == INVALID_HANDLE_VALUE || pipe == 0 {
            std::thread::sleep(Duration::from_secs(2));
            continue;
        }

        if !wait_connect(pipe, event, stop_event) {
            unsafe { CloseHandle(pipe) };
            continue;
        }

        connected.store(true, Ordering::Release);
        let mut read_buf = vec![0u8; 16 * 1024];

        loop {
            if is_stopped(stop_event) {
                break;
            }
            match rx.recv_timeout(Duration::from_millis(400)) {
                Ok(pending) => {
                    let req_id = pending.prompt.request_id;
                    let timeout_ms = pending.prompt.timeout_secs.clamp(5, 30) * 1000;
                    let Ok(payload) = serde_json::to_vec(&pending.prompt) else {
                        let _ = pending.reply_tx.send(ApprovalChoice::DenyOnce);
                        continue;
                    };

                    if !write_overlapped(pipe, &payload, event, 3000) {
                        let _ = pending.reply_tx.send(ApprovalChoice::DenyOnce);
                        break;
                    }

                    match read_overlapped(pipe, &mut read_buf, event, timeout_ms) {
                        Some(n) if n > 0 => {
                            let choice = serde_json::from_slice::<ApprovalReply>(&read_buf[..n])
                                .ok()
                                .filter(|r| r.request_id == req_id)
                                .map(|r| r.choice)
                                .unwrap_or(ApprovalChoice::DenyOnce);
                            let _ = pending.reply_tx.send(choice);
                        }
                        _ => {
                            let _ = pending.reply_tx.send(ApprovalChoice::DenyOnce);
                            break;
                        }
                    }
                }
                Err(RecvTimeoutError::Timeout) => {
                    // 用 PeekNamedPipe 探测客户端是否已断开，避免托盘退出后假在线。
                    let mut avail = 0u32;
                    let alive = unsafe {
                        PeekNamedPipe(pipe, null_mut(), 0, null_mut(), &mut avail, null_mut())
                    };
                    if alive == 0 {
                        break;
                    }
                }
                Err(RecvTimeoutError::Disconnected) => {
                    connected.store(false, Ordering::Release);
                    unsafe {
                        DisconnectNamedPipe(pipe);
                        CloseHandle(pipe);
                        CloseHandle(event);
                    }
                    return;
                }
            }
        }

        connected.store(false, Ordering::Release);
        unsafe {
            DisconnectNamedPipe(pipe);
            CloseHandle(pipe);
        }
    }

    unsafe { CloseHandle(event) };
}

fn create_approval_pipe() -> isize {
    let name: Vec<u16> = std::ffi::OsStr::new(APPROVAL_PIPE_NAME)
        .encode_wide()
        .chain(once(0))
        .collect();
    let sddl: Vec<u16> = std::ffi::OsStr::new(APPROVAL_SDDL)
        .encode_wide()
        .chain(once(0))
        .collect();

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
    } else {
        return INVALID_HANDLE_VALUE;
    }

    let pipe = unsafe {
        CreateNamedPipeW(
            name.as_ptr(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
            1,
            16 * 1024,
            16 * 1024,
            0,
            (&mut attributes as *mut SecurityAttributes).cast::<c_void>(),
        )
    };

    if converted {
        unsafe { LocalFree(descriptor) };
    }
    pipe
}

fn wait_connect(pipe: isize, event: isize, stop_event: isize) -> bool {
    unsafe { ResetEvent(event) };
    let mut ov = Overlapped {
        internal: 0,
        internal_high: 0,
        offset: 0,
        offset_high: 0,
        h_event: event,
    };
    let ov_ptr = (&mut ov as *mut Overlapped).cast::<c_void>();
    let ok = unsafe { ConnectNamedPipe(pipe, ov_ptr) };
    if ok != 0 {
        return true;
    }
    let err = unsafe { GetLastError() };
    if err == ERROR_PIPE_CONNECTED {
        return true;
    }
    if err != ERROR_IO_PENDING {
        return false;
    }

    loop {
        if is_stopped(stop_event) {
            unsafe {
                CancelIoEx(pipe, ov_ptr);
                let mut dummy = 0u32;
                let _ = GetOverlappedResult(pipe, ov_ptr, &mut dummy, 1);
            }
            return false;
        }
        let w = unsafe { WaitForSingleObject(event, 400) };
        if w == WAIT_OBJECT_0 {
            let mut transferred = 0u32;
            return unsafe { GetOverlappedResult(pipe, ov_ptr, &mut transferred, 0) } != 0;
        }
    }
}

fn write_overlapped(pipe: isize, data: &[u8], event: isize, timeout_ms: u32) -> bool {
    unsafe { ResetEvent(event) };
    let mut ov = Overlapped {
        internal: 0,
        internal_high: 0,
        offset: 0,
        offset_high: 0,
        h_event: event,
    };
    let ov_ptr = (&mut ov as *mut Overlapped).cast::<c_void>();
    let mut written = 0u32;
    let ok = unsafe { WriteFile(pipe, data.as_ptr(), data.len() as u32, &mut written, ov_ptr) };
    if ok != 0 {
        return true;
    }
    if unsafe { GetLastError() } != ERROR_IO_PENDING {
        return false;
    }
    if unsafe { WaitForSingleObject(event, timeout_ms) } != WAIT_OBJECT_0 {
        unsafe {
            CancelIoEx(pipe, ov_ptr);
            let mut dummy = 0u32;
            let _ = GetOverlappedResult(pipe, ov_ptr, &mut dummy, 1);
        }
        return false;
    }
    unsafe { GetOverlappedResult(pipe, ov_ptr, &mut written, 0) != 0 }
}

fn read_overlapped(pipe: isize, buf: &mut [u8], event: isize, timeout_ms: u32) -> Option<usize> {
    unsafe { ResetEvent(event) };
    let mut ov = Overlapped {
        internal: 0,
        internal_high: 0,
        offset: 0,
        offset_high: 0,
        h_event: event,
    };
    let ov_ptr = (&mut ov as *mut Overlapped).cast::<c_void>();
    let mut read = 0u32;
    let ok = unsafe { ReadFile(pipe, buf.as_mut_ptr(), buf.len() as u32, &mut read, ov_ptr) };
    if ok != 0 {
        return Some(read as usize);
    }
    if unsafe { GetLastError() } != ERROR_IO_PENDING {
        return None;
    }
    if unsafe { WaitForSingleObject(event, timeout_ms) } != WAIT_OBJECT_0 {
        unsafe {
            CancelIoEx(pipe, ov_ptr);
            let mut dummy = 0u32;
            let _ = GetOverlappedResult(pipe, ov_ptr, &mut dummy, 1);
        }
        return None;
    }
    if unsafe { GetOverlappedResult(pipe, ov_ptr, &mut read, 0) } != 0 {
        Some(read as usize)
    } else {
        None
    }
    }

fn is_stopped(handle: isize) -> bool {
    if handle == 0 {
        return false;
    }
    (unsafe { WaitForSingleObject(handle, 0) }) == WAIT_OBJECT_0
}
