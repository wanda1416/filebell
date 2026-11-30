//! 服务 ↔ 主窗口控制面命名管道（`\\.\pipe\filebell-control`）。
//!
//! 采用一请求一响应的 UTF-8 JSON 协议，由 `filebell-window.exe` 按需连接：
//! - 所有目录、规则、设置的增删改查统一由服务落盘 SQLite，并即时刷新内存快照热生效；
//! - 彻底替代普通权限 UI 直写 `%ProgramData%\Filebell\config.ini` 的旧方式。

use std::ffi::c_void;
use std::iter::once;
use std::os::windows::ffi::OsStrExt;
use std::ptr::null_mut;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::db::{AuditFilter, Database, GlobalSettings, RuntimeSnapshot};
use crate::dispatch::format_local_date;
use crate::driver_client::DriverBridge;
pub const CONTROL_PIPE_NAME: &str = r"\\.\pipe\filebell-control";

const INVALID_HANDLE_VALUE: isize = -1;
const PIPE_ACCESS_DUPLEX: u32 = 0x0000_0003;
const FILE_FLAG_FIRST_PIPE_INSTANCE: u32 = 0x0008_0000;
const PIPE_TYPE_MESSAGE: u32 = 0x0000_0004;
const PIPE_READMODE_MESSAGE: u32 = 0x0000_0002;
const PIPE_WAIT: u32 = 0x0000_0000;
const ERROR_PIPE_CONNECTED: u32 = 535;
const MAX_PAYLOAD_BYTES: usize = 512 * 1024;

/// 观察模式允许本机已登录用户读写配置；PROTECT 内核拦截模式收紧为仅 SYSTEM + Administrators。
const CONTROL_SDDL_OBSERVE: &str = "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;AU)";
const CONTROL_SDDL_PROTECT: &str = "D:(A;;GA;;;SY)(A;;GA;;;BA)";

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
    fn ReadFile(
        file: isize,
        buffer: *mut u8,
        bytes_to_read: u32,
        bytes_read: *mut u32,
        overlapped: *mut c_void,
    ) -> i32;
    fn WriteFile(
        file: isize,
        buffer: *const u8,
        bytes_to_write: u32,
        bytes_written: *mut u32,
        overlapped: *mut c_void,
    ) -> i32;
    fn FlushFileBuffers(file: isize) -> i32;
    fn DisconnectNamedPipe(pipe: isize) -> i32;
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

#[derive(Debug, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
enum ControlRequest {
    Ping,
    Shutdown,
    GetOverview,
    ListDirs,
    AddDir {
        path: String,
        #[serde(default = "default_observe")]
        mode: String,
        #[serde(default)]
        note: String,
    },
    UpdateDir {
        id: i64,
        path: String,
        mode: String,
        enabled: bool,
        #[serde(default)]
        note: String,
    },
    DeleteDir {
        id: i64,
    },
    ListRules {
        dir_id: i64,
    },
    UpsertRule {
        id: Option<i64>,
        dir_id: i64,
        actor_type: String,
        exe_path: String,
        #[serde(default)]
        script_path: String,
        #[serde(default)]
        chain_hint: String,
        read_policy: String,
        write_policy: String,
        #[serde(default)]
        note: String,
    },
    DeleteRule {
        id: i64,
    },
    QueryAudits {
        #[serde(default)]
        dir_id: Option<i64>,
        #[serde(default)]
        action: Option<String>,
        #[serde(default)]
        decision: Option<String>,
        #[serde(default)]
        query: Option<String>,
        #[serde(default)]
        limit: Option<usize>,
    },
    ExportAuditsCsv {
        #[serde(default)]
        dir_id: Option<i64>,
        #[serde(default)]
        action: Option<String>,
        #[serde(default)]
        decision: Option<String>,
        #[serde(default)]
        query: Option<String>,
    },
    GetSettings,
    UpdateSettings {
        settings: GlobalSettings,
    },
}

fn default_observe() -> String {
    "observe".to_string()
}

#[derive(Debug, Serialize)]
struct ControlResponse {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    data: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

impl ControlResponse {
    fn ok<T: Serialize>(value: T) -> Self {
        Self {
            ok: true,
            data: serde_json::to_value(value).ok(),
            error: None,
        }
    }

    fn err(msg: impl Into<String>) -> Self {
        Self {
            ok: false,
            data: None,
            error: Some(msg.into()),
        }
    }
}

pub fn start(
    db: Arc<Mutex<Database>>,
    snapshot: Arc<RwLock<RuntimeSnapshot>>,
    driver: Option<Arc<DriverBridge>>,
    stop_event: isize,
) {
    std::thread::Builder::new()
        .name("filebell-control".to_string())
        .stack_size(256 * 1024)
        .spawn(move || serve(db, snapshot, driver, stop_event))
        .ok();
}

fn serve(
    db: Arc<Mutex<Database>>,
    snapshot: Arc<RwLock<RuntimeSnapshot>>,
    driver: Option<Arc<DriverBridge>>,
    stop_event: isize,
) {
    let mut read_buf = vec![0u8; MAX_PAYLOAD_BYTES];

    loop {
        if is_stopped(stop_event) {
            return;
        }

        let pipe = create_control_pipe(driver.is_some());
        if pipe == INVALID_HANDLE_VALUE || pipe == 0 {
            std::thread::sleep(Duration::from_secs(3));
            continue;
        }

        let connected = unsafe { ConnectNamedPipe(pipe, null_mut()) } != 0
            || unsafe { GetLastError() } == ERROR_PIPE_CONNECTED;

        if connected {
            let mut bytes_read = 0u32;
            let ok = unsafe {
                ReadFile(
                    pipe,
                    read_buf.as_mut_ptr(),
                    read_buf.len() as u32,
                    &mut bytes_read,
                    null_mut(),
                )
            };

            if ok != 0 && bytes_read > 0 {
                let req_str = String::from_utf8_lossy(&read_buf[..bytes_read as usize]);
                let resp = handle_request(&req_str, &db, &snapshot, &driver);
                let resp_bytes = serde_json::to_vec(&resp).unwrap_or_else(|_| {
                    b"{\"ok\":false,\"error\":\"serialize failed\"}".to_vec()
                });
                let mut written = 0u32;
                unsafe {
                    WriteFile(
                        pipe,
                        resp_bytes.as_ptr(),
                        resp_bytes.len() as u32,
                        &mut written,
                        null_mut(),
                    );
                    FlushFileBuffers(pipe);
                }
            }

            unsafe { DisconnectNamedPipe(pipe) };
        }

        unsafe { CloseHandle(pipe) };
    }
}

fn handle_request(
    raw: &str,
    db_lock: &Arc<Mutex<Database>>,
    snapshot_lock: &Arc<RwLock<RuntimeSnapshot>>,
    driver: &Option<Arc<DriverBridge>>,
) -> ControlResponse {
    let req: ControlRequest = match serde_json::from_str(raw.trim()) {
        Ok(r) => r,
        Err(e) => return ControlResponse::err(format!("无效请求格式：{e}")),
    };

    let today = format_local_date();
    let active_mode = if driver.is_some() { "protect" } else { "observe" };
    let (response, new_snapshot) = {
        let db = db_lock.lock().unwrap_or_else(|p| p.into_inner());
        let mut dirty = false;

        let response = match req {
            ControlRequest::Ping => ControlResponse::ok(serde_json::json!({
                "version": env!("CARGO_PKG_VERSION"),
                "mode": active_mode,
                "driver_connected": driver.is_some()
            })),
            ControlRequest::Shutdown => {
                let stopping = crate::request_pipe_shutdown();
                ControlResponse::ok(serde_json::json!({ "stopping": stopping }))
            }
            ControlRequest::GetOverview => match db.get_overview(&today) {
                Ok(mut v) => {
                    v.mode = active_mode.to_string();
                    ControlResponse::ok(v)
                }
                Err(e) => ControlResponse::err(e),
            },
            ControlRequest::ListDirs => match db.list_dirs(&today) {
                Ok(v) => ControlResponse::ok(v),
                Err(e) => ControlResponse::err(e),
            },
            ControlRequest::AddDir { path, mode, note } => match db.add_dir(&path, &mode, &note) {
                Ok(v) => {
                    dirty = true;
                    ControlResponse::ok(v)
                }
                Err(e) => ControlResponse::err(e),
            },
            ControlRequest::UpdateDir {
                id,
                path,
                mode,
                enabled,
                note,
            } => match db.update_dir(id, &path, &mode, enabled, &note) {
                Ok(()) => {
                    dirty = true;
                    ControlResponse::ok(serde_json::json!({ "id": id }))
                }
                Err(e) => ControlResponse::err(e),
            },
            ControlRequest::DeleteDir { id } => match db.delete_dir(id) {
                Ok(()) => {
                    dirty = true;
                    ControlResponse::ok(serde_json::json!({ "id": id }))
                }
                Err(e) => ControlResponse::err(e),
            },
            ControlRequest::ListRules { dir_id } => match db.list_rules(dir_id) {
                Ok(v) => ControlResponse::ok(v),
                Err(e) => ControlResponse::err(e),
            },
            ControlRequest::UpsertRule {
                id,
                dir_id,
                actor_type,
                exe_path,
                script_path,
                chain_hint,
                read_policy,
                write_policy,
                note,
            } => match db.upsert_rule(
                id,
                dir_id,
                &actor_type,
                &exe_path,
                &script_path,
                &chain_hint,
                &read_policy,
                &write_policy,
                &note,
            ) {
                Ok(rule_id) => {
                    dirty = true;
                    ControlResponse::ok(serde_json::json!({ "id": rule_id }))
                }
                Err(e) => ControlResponse::err(e),
            },
            ControlRequest::DeleteRule { id } => match db.delete_rule(id) {
                Ok(()) => {
                    dirty = true;
                    ControlResponse::ok(serde_json::json!({ "id": id }))
                }
                Err(e) => ControlResponse::err(e),
            },
            ControlRequest::QueryAudits {
                dir_id,
                action,
                decision,
                query,
                limit,
            } => match db.query_audits(&AuditFilter {
                dir_id,
                action,
                decision,
                query,
                limit,
            }) {
                Ok(v) => ControlResponse::ok(v),
                Err(e) => ControlResponse::err(e),
            },
            ControlRequest::ExportAuditsCsv {
                dir_id,
                action,
                decision,
                query,
            } => match db.export_audits_csv(&AuditFilter {
                dir_id,
                action,
                decision,
                query,
                limit: Some(1000),
            }) {
                Ok(csv) => ControlResponse::ok(serde_json::json!({ "csv": csv })),
                Err(e) => ControlResponse::err(e),
            },
            ControlRequest::GetSettings => match db.get_settings() {
                Ok(v) => ControlResponse::ok(v),
                Err(e) => ControlResponse::err(e),
            },
            ControlRequest::UpdateSettings { settings } => match db.update_settings(&settings) {
                Ok(()) => {
                    dirty = true;
                    ControlResponse::ok(serde_json::json!({ "updated": true }))
                }
                Err(e) => ControlResponse::err(e),
            },
        };

        let snap = if dirty { db.snapshot(&today).ok() } else { None };
        (response, snap)
    };

    // 释放 db 锁后再执行内核端口 IPC 与刷新快照，消除持锁 IPC 阻塞风险。
    if let Some(new_snap) = new_snapshot {
        if let Some(ref bridge) = driver {
            let _ = bridge.sync_dirs(&new_snap);
        }
        if let Ok(mut guard) = snapshot_lock.write() {
            *guard = new_snap;
        }
    }

    response
}

fn create_control_pipe(protect_active: bool) -> isize {
    let name: Vec<u16> = std::ffi::OsStr::new(CONTROL_PIPE_NAME)
        .encode_wide()
        .chain(once(0))
        .collect();
    let sddl_str = if protect_active {
        CONTROL_SDDL_PROTECT
    } else {
        CONTROL_SDDL_OBSERVE
    };
    let sddl: Vec<u16> = std::ffi::OsStr::new(sddl_str)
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
    }

    let pipe = unsafe {
        CreateNamedPipeW(
            name.as_ptr(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
            1,
            MAX_PAYLOAD_BYTES as u32,
            MAX_PAYLOAD_BYTES as u32,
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

fn is_stopped(handle: isize) -> bool {
    if handle == 0 {
        return false;
    }
    (unsafe { WaitForSingleObject(handle, 0) }) == 0
}
