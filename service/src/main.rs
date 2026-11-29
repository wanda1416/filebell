//! Filebell 后台服务。
//!
//! M1 阶段只是可运行骨架：注册为 Windows 服务（或 `--console` 前台运行），
//! 报告运行状态并阻塞等待停止事件，不做任何文件决策。
//!
//! M2 起在这里接入 Filter Manager 通信端口；M3 接入 SQLite 与命名管道。
//! 设计约束：不使用 async 运行时，所有等待都是阻塞调用，空闲时零轮询。

use std::ffi::c_void;
use std::iter::once;
use std::os::windows::ffi::OsStrExt;
use std::ptr::null_mut;
use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};

const SERVICE_WIN32_OWN_PROCESS: u32 = 0x0000_0010;
const SERVICE_ACCEPT_STOP: u32 = 0x0000_0001;
const SERVICE_ACCEPT_SHUTDOWN: u32 = 0x0000_0004;

const SERVICE_CONTROL_STOP: u32 = 0x0000_0001;
const SERVICE_CONTROL_INTERROGATE: u32 = 0x0000_0004;
const SERVICE_CONTROL_SHUTDOWN: u32 = 0x0000_0005;

const SERVICE_STOPPED: u32 = 0x0000_0001;
const SERVICE_START_PENDING: u32 = 0x0000_0002;
const SERVICE_STOP_PENDING: u32 = 0x0000_0003;
const SERVICE_RUNNING: u32 = 0x0000_0004;

const INFINITE: u32 = 0xFFFF_FFFF;

#[repr(C)]
struct ServiceStatus {
    service_type: u32,
    current_state: u32,
    controls_accepted: u32,
    win32_exit_code: u32,
    service_specific_exit_code: u32,
    check_point: u32,
    wait_hint: u32,
}

type ServiceMain = unsafe extern "system" fn(u32, *mut *mut u16);
type HandlerEx = unsafe extern "system" fn(u32, u32, *mut c_void, *mut c_void) -> u32;

#[repr(C)]
struct ServiceTableEntryW {
    service_name: *const u16,
    service_proc: Option<ServiceMain>,
}

#[link(name = "advapi32")]
extern "system" {
    fn StartServiceCtrlDispatcherW(service_table: *const ServiceTableEntryW) -> i32;
    fn RegisterServiceCtrlHandlerExW(
        service_name: *const u16,
        handler: Option<HandlerEx>,
        context: *mut c_void,
    ) -> isize;
    fn SetServiceStatus(handle: isize, status: *const ServiceStatus) -> i32;
}

#[link(name = "kernel32")]
extern "system" {
    fn CreateEventW(
        attributes: *mut c_void,
        manual_reset: i32,
        initial_state: i32,
        name: *const u16,
    ) -> isize;
    fn SetEvent(handle: isize) -> i32;
    fn WaitForSingleObject(handle: isize, milliseconds: u32) -> u32;
    fn CloseHandle(handle: isize) -> i32;
    fn SetConsoleCtrlHandler(handler: Option<unsafe extern "system" fn(u32) -> i32>, add: i32) -> i32;
}

static STATUS_HANDLE: AtomicIsize = AtomicIsize::new(0);
static STOP_EVENT: AtomicIsize = AtomicIsize::new(0);
static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);

fn wide(value: &str) -> Vec<u16> {
    std::ffi::OsStr::new(value).encode_wide().chain(once(0)).collect()
}

fn report_status(state: u32, wait_hint: u32) {
    let handle = STATUS_HANDLE.load(Ordering::SeqCst);
    if handle == 0 {
        return;
    }

    let controls = if state == SERVICE_RUNNING {
        SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
    } else {
        0
    };

    let status = ServiceStatus {
        service_type: SERVICE_WIN32_OWN_PROCESS,
        current_state: state,
        controls_accepted: controls,
        win32_exit_code: 0,
        service_specific_exit_code: 0,
        check_point: if state == SERVICE_RUNNING || state == SERVICE_STOPPED { 0 } else { 1 },
        wait_hint,
    };

    unsafe {
        SetServiceStatus(handle, &status);
    }
}

fn signal_stop() {
    STOP_REQUESTED.store(true, Ordering::SeqCst);
    let event = STOP_EVENT.load(Ordering::SeqCst);
    if event != 0 {
        unsafe {
            SetEvent(event);
        }
    }
}

fn wait_for_stop() {
    let event = STOP_EVENT.load(Ordering::SeqCst);
    if event == 0 {
        return;
    }

    // 阻塞等待，空闲时不让 CPU 醒来轮询。
    unsafe {
        WaitForSingleObject(event, INFINITE);
    }
}

fn create_stop_event() {
    let event = unsafe { CreateEventW(null_mut(), 1, 0, std::ptr::null()) };
    if event != 0 {
        STOP_EVENT.store(event, Ordering::SeqCst);
    }
}

unsafe extern "system" fn service_handler(
    control: u32,
    _event_type: u32,
    _event_data: *mut c_void,
    _context: *mut c_void,
) -> u32 {
    match control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            report_status(SERVICE_STOP_PENDING, 0);
            signal_stop();
            0
        }
        SERVICE_CONTROL_INTERROGATE => {
            report_status(SERVICE_RUNNING, 0);
            0
        }
        _ => 0,
    }
}

unsafe extern "system" fn console_ctrl_handler(_control: u32) -> i32 {
    signal_stop();
    1
}

unsafe extern "system" fn service_main(_argc: u32, _argv: *mut *mut u16) {
    let name = wide("FileBell");
    let handle = RegisterServiceCtrlHandlerExW(name.as_ptr(), Some(service_handler), null_mut());
    STATUS_HANDLE.store(handle, Ordering::SeqCst);

    report_status(SERVICE_START_PENDING, 1);
    create_stop_event();
    report_status(SERVICE_RUNNING, 0);

    // M2：在此阻塞读取 Filter Manager 通信端口。
    wait_for_stop();

    report_status(SERVICE_STOP_PENDING, 0);
    let event = STOP_EVENT.load(Ordering::SeqCst);
    if event != 0 {
        CloseHandle(event);
        STOP_EVENT.store(0, Ordering::SeqCst);
    }
    report_status(SERVICE_STOPPED, 0);
}

fn run_console() {
    create_stop_event();
    unsafe {
        SetConsoleCtrlHandler(Some(console_ctrl_handler), 1);
    }

    println!(
        "FileBell Service {} 控制台模式，等待停止信号（Ctrl+C）",
        env!("CARGO_PKG_VERSION")
    );

    wait_for_stop();
    println!("FileBell Service 已停止");
}

fn run_service() {
    let name = wide("FileBell");
    let table = [
        ServiceTableEntryW {
            service_name: name.as_ptr(),
            service_proc: Some(service_main),
        },
        ServiceTableEntryW {
            service_name: std::ptr::null(),
            service_proc: None,
        },
    ];

    let result = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };
    if result == 0 {
        eprintln!("无法连接服务控制管理器。调试时请加 --console 参数前台运行。");
        std::process::exit(1);
    }
}

fn main() {
    let console_mode = std::env::args().any(|arg| arg == "--console");
    if console_mode {
        run_console();
    } else {
        run_service();
    }
}
