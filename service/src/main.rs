//! Filebell 后台服务。
//!
//! 当前实现为**观察模式**：
//! - 用 ETW 实时采集 `Microsoft-Windows-Kernel-File`（Create 事件）与 `Microsoft-Windows-Kernel-Process`（进程链与命令行）；
//! - 规则与审计统一落盘 `%ProgramData%\Filebell\filebell.db`（SQLite WAL 低内存配置）；
//! - 通过 `\\.\pipe\filebell-control` 对接前台 Slint 主窗口并支持热生效；
//! - 通过 `\\.\pipe\filebell-alerts` 向常驻原生 Win32 托盘推送气泡提示。

mod actor;
mod approval;
mod config;
mod control;
mod db;
mod dispatch;
mod driver_client;
mod etw;
mod kernel_config;
mod log;
mod notify;
mod paths;

use std::ffi::c_void;
use std::iter::once;
use std::os::windows::ffi::OsStrExt;
use std::path::PathBuf;
use std::ptr::null_mut;
use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};

use dispatch::AlertSink;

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
    fn SetConsoleCtrlHandler(
        handler: Option<unsafe extern "system" fn(u32) -> i32>,
        add: i32,
    ) -> i32;
    fn CreateMutexW(
        attributes: *mut c_void,
        initial_owner: i32,
        name: *const u16,
    ) -> isize;
    fn GetLastError() -> u32;
    fn FreeConsole() -> i32;
}

const SERVICE_MUTEX_NAME: &str = "Global\\FileBellServiceSingleInstance";
const ERROR_ALREADY_EXISTS: u32 = 183;

fn acquire_service_instance() -> bool {
    let name = wide(SERVICE_MUTEX_NAME);
    let handle = unsafe { CreateMutexW(null_mut(), 0, name.as_ptr()) };
    if handle == 0 {
        return true;
    }
    (unsafe { GetLastError() }) != ERROR_ALREADY_EXISTS
}

static STATUS_HANDLE: AtomicIsize = AtomicIsize::new(0);
static STOP_EVENT: AtomicIsize = AtomicIsize::new(0);
static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);
static CONFIG_PATH: OnceLock<Option<PathBuf>> = OnceLock::new();

fn wide(value: &str) -> Vec<u16> {
    std::ffi::OsStr::new(value)
        .encode_wide()
        .chain(once(0))
        .collect()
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
        check_point: if state == SERVICE_RUNNING || state == SERVICE_STOPPED {
            0
        } else {
            1
        },
        wait_hint,
    };

    unsafe {
        SetServiceStatus(handle, &status);
    }
}

static ALLOW_PIPE_SHUTDOWN: AtomicBool = AtomicBool::new(false);

pub fn request_pipe_shutdown() -> bool {
    if !ALLOW_PIPE_SHUTDOWN.load(Ordering::SeqCst) {
        return false;
    }
    signal_stop();
    true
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

struct Runtime {
    session: etw::EtwSession,
    consumer: Option<std::thread::JoinHandle<u32>>,
    sink: Arc<AlertSink>,
    #[allow(dead_code)]
    driver: Option<Arc<driver_client::DriverBridge>>,
}

impl Runtime {
    fn start(console: bool, verbose: bool) -> Result<Self, String> {
        let config_path = CONFIG_PATH
            .get()
            .cloned()
            .flatten()
            .unwrap_or_else(config::default_config_path);

        let data_dir = config_path
            .parent()
            .map(|parent| parent.to_path_buf())
            .unwrap_or_else(|| PathBuf::from("."));
        let db_path = data_dir.join("filebell.db");
        let log_dir = data_dir.join("logs");

        let database = db::Database::open(&db_path, Some(&config_path))?;
        let today = dispatch::format_local_date();
        let initial_snapshot = database.snapshot(&today)?;

        if console {
            println!(
                "Filebell Service {}（观察模式：仅提示，不拦截）",
                env!("CARGO_PKG_VERSION")
            );
            println!("数据库：{}", db_path.display());
            println!(
                "保护目录：{}",
                initial_snapshot
                    .dirs
                    .iter()
                    .filter(|d| d.enabled)
                    .map(|d| d.path.as_str())
                    .collect::<Vec<_>>()
                    .join("；")
            );
            println!("日志目录：{}", log_dir.display());
            println!("控制管道：{}", control::CONTROL_PIPE_NAME);

            if verbose {
                let mapper = paths::PathMapper::new();
                for (device, drive) in mapper.volumes() {
                    println!("卷映射：{device} → {drive}\\");
                }
            }
        }

        let db_arc = Arc::new(Mutex::new(database));
        let snapshot_arc = Arc::new(RwLock::new(initial_snapshot));
        let processes_arc = Arc::new(Mutex::new(actor::ProcessTable::new()));
        let kcfg_path = kernel_config::default_kernel_config_path(&data_dir);
        let kcfg_arc = Arc::new(RwLock::new(
            kernel_config::KernelFileConfig::load_or_default(&kcfg_path),
        ));

        let stop_event = STOP_EVENT.load(Ordering::SeqCst);
        let notifier = notify::Notifier::start(stop_event);
        let approval = approval::ApprovalBroker::start(stop_event);
        let driver = match driver_client::DriverBridge::try_connect(
            Arc::clone(&snapshot_arc),
            Arc::clone(&kcfg_arc),
            Arc::clone(&db_arc),
            Arc::clone(&processes_arc),
            Arc::clone(&notifier),
            Arc::clone(&approval),
        ) {
            Ok(bridge) => {
                if console {
                    println!("内核驱动已连接：\\FileBellPort（PROTECT 目录拦截已激活）");
                }
                Some(bridge)
            }
            Err(hr) => {
                if console {
                    let code = hr as u32;
                    let hint = match code {
                        0x8007_0002 => "驱动未加载（fltmc load FileBell）",
                        0x8007_0005 => "权限不足（需管理员身份运行）",
                        0x8007_04C9 | 0x8007_00AA | 0xC000_0236 => {
                            "端口已被另一个 filebell-service.exe 占用"
                        }
                        _ => "可检查 fltmc filters 状态",
                    };
                    println!(
                        "内核驱动未连接（HRESULT=0x{code:08X}，{hint}），当前运行于纯观察模式（OBSERVE）"
                    );
                }
                None
            }
        };
        kernel_config::start_watcher(
            kcfg_path.clone(),
            Arc::clone(&kcfg_arc),
            Arc::clone(&db_arc),
            Arc::clone(&snapshot_arc),
            driver.clone(),
            stop_event,
        );
        control::start(
            Arc::clone(&db_arc),
            Arc::clone(&snapshot_arc),
            Arc::clone(&kcfg_arc),
            kcfg_path,
            driver.clone(),
            stop_event,
        );

        let driver_connected = driver.is_some();
        let sink = Arc::new(AlertSink::new(
            snapshot_arc,
            db_arc,
            processes_arc,
            notifier,
            driver_connected,
            log_dir,
            console,
            verbose,
        ));

        let session = etw::EtwSession::start()?;
        let consumer = etw::open_consumer(event_callback, Arc::as_ptr(&sink) as *mut c_void)?;
        let handle = consumer.run();

        if console {
            println!("ETW 会话已启用：{}", etw::SESSION_NAME);
        }

        Ok(Self {
            session,
            consumer: Some(handle),
            sink,
            driver,
        })
    }

    fn stop(mut self) {
        let lost = self.session.events_lost();
        self.session.stop();

        if let Some(handle) = self.consumer.take() {
            let _ = handle.join();
        }
        if let Some(ref bridge) = self.driver {
            bridge.shutdown();
        }

        println!("Filebell 观察统计：{}", self.sink.stats.summary());
        if lost > 0 {
            println!("注意：ETW 上报丢失 {lost} 个事件（负载过高），提示可能不完整。");
        }
    }
}

unsafe extern "system" fn event_callback(record: *mut etw::EventRecord) {
    let context = etw::user_context(record);
    if context.is_null() {
        return;
    }
    let sink = &*(context as *const AlertSink);
    sink.on_event(record);
}

unsafe extern "system" fn service_main(_argc: u32, _argv: *mut *mut u16) {
    let name = wide("FileBellService");
    let handle = RegisterServiceCtrlHandlerExW(name.as_ptr(), Some(service_handler), null_mut());
    STATUS_HANDLE.store(handle, Ordering::SeqCst);

    report_status(SERVICE_START_PENDING, 1);
    create_stop_event();
    // 正式服务同样接受控制管道的 shutdown：托盘是唯一的交互入口，
    // 退出托盘后用户不应再面对一个没有界面的常驻服务。
    ALLOW_PIPE_SHUTDOWN.store(true, Ordering::SeqCst);

    match Runtime::start(false, false) {
        Ok(runtime) => {
            report_status(SERVICE_RUNNING, 0);
            wait_for_stop();
            report_status(SERVICE_STOP_PENDING, 0);
            runtime.stop();
        }
        Err(error) => {
            eprintln!("Filebell 观察模式启动失败：{error}");
            report_status(SERVICE_STOPPED, 0);
            return;
        }
    }

    let event = STOP_EVENT.load(Ordering::SeqCst);
    if event != 0 {
        CloseHandle(event);
        STOP_EVENT.store(0, Ordering::SeqCst);
    }
    report_status(SERVICE_STOPPED, 0);
}

fn run_background() {
    if !acquire_service_instance() {
        return;
    }
    ALLOW_PIPE_SHUTDOWN.store(true, Ordering::SeqCst);
    unsafe {
        FreeConsole();
    }
    create_stop_event();
    unsafe {
        SetConsoleCtrlHandler(Some(console_ctrl_handler), 1);
    }

    let runtime = match Runtime::start(false, false) {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("后台模式启动失败：{error}");
            std::process::exit(3);
        }
    };

    wait_for_stop();
    runtime.stop();
}

fn run_console(verbose: bool) {
    if !acquire_service_instance() {
        eprintln!("已有另一个 filebell-service.exe 正在后台运行（会占用内核端口与控制管道），请先退出托盘或结束后台进程后再运行 --console。");
        std::process::exit(2);
    }
    ALLOW_PIPE_SHUTDOWN.store(true, Ordering::SeqCst);
    create_stop_event();
    unsafe {
        SetConsoleCtrlHandler(Some(console_ctrl_handler), 1);
    }

    let runtime = match Runtime::start(true, verbose) {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("启动失败：{error}");
            eprintln!("提示：ETW 需要管理员权限；请以管理员身份打开 PowerShell 后重试。");
            std::process::exit(3);
        }
    };

    println!("观察中，按 Ctrl+C 停止。");
    wait_for_stop();
    runtime.stop();
    println!("Filebell Service 已停止");
}

fn run_service() {
    let name = wide("FileBellService");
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

fn parse_config_path(args: &[String]) -> Option<PathBuf> {
    let mut index = 0;
    while index < args.len() {
        let arg = &args[index];
        if arg == "--config" {
            if let Some(value) = args.get(index + 1) {
                return Some(std::path::absolute(value).unwrap_or_else(|_| PathBuf::from(value)));
            }
            return None;
        }
        if let Some(value) = arg.strip_prefix("--config=") {
            return Some(std::path::absolute(value).unwrap_or_else(|_| PathBuf::from(value)));
        }
        index += 1;
    }
    None
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let console_mode = args.iter().any(|arg| arg == "--console");
    let background_mode = args.iter().any(|arg| arg == "--background");
    let verbose = args.iter().any(|arg| arg == "--verbose");

    if args.iter().any(|arg| arg == "--help" || arg == "-h") {
        println!(
            "Filebell 观察模式 {}\n\
             \n\
             用法：filebell-service.exe [--console | --background] [--verbose] [--config <path>]\n\
             \n\
             --console     前台运行，便于调试（默认以 Windows 服务方式启动）\n\
             --background  无黑框后台运行（供托盘程序一步提权拉起）\n\
             --verbose     打印每一条 ETW 事件，用于排查采集问题\n\
             --config      指定旧配置文件所在目录，默认 %ProgramData%\\Filebell\\config.ini",
            env!("CARGO_PKG_VERSION")
        );
        return;
    }

    let _ = CONFIG_PATH.set(parse_config_path(&args));

    if console_mode {
        run_console(verbose);
    } else if background_mode {
        run_background();
    } else {
        run_service();
    }
}
