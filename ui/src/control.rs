//! 主窗口控制面客户端：通过 `\\.\pipe\filebell-control` 与 `filebell-service.exe` 通信，
//! 并封装 Windows 原生文件夹选择对话框（`IFileOpenDialog`）。

#![allow(dead_code)]

use std::ffi::c_void;
use std::iter::once;
use std::os::windows::ffi::OsStrExt;
use std::ptr::null_mut;

use serde::{Deserialize, Serialize};
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_INPROC_SERVER,
    COINIT_APARTMENTTHREADED,
};
use windows::Win32::UI::Shell::{
    FileOpenDialog, IFileOpenDialog, FOS_FORCEFILESYSTEM, FOS_PICKFOLDERS, SIGDN_FILESYSPATH,
};

const CONTROL_PIPE_NAME: &str = r"\\.\pipe\filebell-control";
const INVALID_HANDLE_VALUE: isize = -1;
const GENERIC_READ: u32 = 0x8000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const OPEN_EXISTING: u32 = 3;
const PIPE_READMODE_MESSAGE: u32 = 0x0000_0002;
const MAX_PAYLOAD_BYTES: usize = 512 * 1024;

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
    fn WaitNamedPipeW(name: *const u16, timeout: u32) -> i32;
    fn SetNamedPipeHandleState(
        pipe: isize,
        mode: *mut u32,
        max_collection_count: *mut u32,
        collect_data_timeout: *mut u32,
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
        buffer: *mut c_void,
        bytes_to_read: u32,
        bytes_read: *mut u32,
        overlapped: *mut c_void,
    ) -> i32;
    fn CloseHandle(handle: isize) -> i32;
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProtectedDir {
    pub id: i64,
    pub path: String,
    pub path_lower: String,
    #[serde(default)]
    pub file_patterns: String,
    pub mode: String,
    pub enabled: bool,
    pub note: String,
    pub rule_count: i64,
    pub today_hits: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActorRule {
    pub id: i64,
    pub dir_id: i64,
    pub actor_type: String,
    pub exe_path: String,
    pub exe_name: String,
    pub script_path: String,
    pub chain_hint: String,
    pub read_policy: String,
    pub write_policy: String,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEvent {
    pub id: i64,
    pub ts: String,
    pub mode: String,
    pub dir_id: Option<i64>,
    pub dir_path: String,
    pub file_path: String,
    pub action: String,
    pub decision: String,
    pub source: String,
    pub pid: u32,
    pub actor_type: String,
    pub exe_path: String,
    pub exe_name: String,
    pub command_line: String,
    pub script_target: String,
    pub ancestor_chain: Vec<String>,
    pub desired_access: u32,
    pub create_options: u32,
    pub hit_count: i64,
}

fn default_true() -> bool {
    true
}

fn default_ttl_secs() -> u32 {
    30
}

fn default_timeout_ms() -> u32 {
    35_000
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GlobalSettings {
    pub interpreters: Vec<String>,
    pub ignore_processes: Vec<String>,
    pub retention_days: i64,
    pub max_db_mb: i64,
    pub block_inline_always: bool,
    #[serde(default = "default_true")]
    pub ignore_windows_shell_noise: bool,
    #[serde(default)]
    pub exclude_dirs: Vec<String>,
    #[serde(default = "default_true")]
    pub kernel_intercept_truncate: bool,
    #[serde(default = "default_true")]
    pub kernel_enable_fast_cache: bool,
    #[serde(default = "default_ttl_secs")]
    pub kernel_fast_cache_ttl_secs: u32,
    #[serde(default)]
    pub kernel_fail_open_no_service: bool,
    #[serde(default = "default_timeout_ms")]
    pub kernel_request_timeout_ms: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OverviewStats {
    pub mode: String,
    #[serde(default)]
    pub driver_connected: bool,
    #[serde(default)]
    pub fast_cache_hits: u64,
    pub total_dirs: i64,
    pub enabled_dirs: i64,
    pub today_hits: i64,
    pub today_date: String,
    pub high_risk_count: i64,
    pub recent: Vec<AuditEvent>,
}

#[derive(Debug, Deserialize)]
struct ControlResponse {
    ok: bool,
    data: Option<serde_json::Value>,
    error: Option<String>,
}

fn call_raw(payload: &serde_json::Value) -> Result<serde_json::Value, String> {
    let name: Vec<u16> = std::ffi::OsStr::new(CONTROL_PIPE_NAME)
        .encode_wide()
        .chain(once(0))
        .collect();

    unsafe {
        let _ = WaitNamedPipeW(name.as_ptr(), 1500);
    }

    let handle = unsafe {
        CreateFileW(
            name.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            0,
            null_mut(),
            OPEN_EXISTING,
            0,
            0,
        )
    };
    if handle == INVALID_HANDLE_VALUE || handle == 0 {
        return Err("无法连接 Filebell 后台服务，请确认 filebell-service.exe 已以管理员身份运行".to_string());
    }

    let mut mode = PIPE_READMODE_MESSAGE;
    unsafe {
        SetNamedPipeHandleState(handle, &mut mode, null_mut(), null_mut());
    }

    let req_bytes = serde_json::to_vec(payload).map_err(|e| e.to_string())?;
    let mut written = 0u32;
    let write_ok = unsafe {
        WriteFile(
            handle,
            req_bytes.as_ptr(),
            req_bytes.len() as u32,
            &mut written,
            null_mut(),
        )
    };
    if write_ok == 0 {
        unsafe { CloseHandle(handle) };
        return Err("向后台服务发送请求失败".to_string());
    }

    let mut buf = vec![0u8; MAX_PAYLOAD_BYTES];
    let mut read = 0u32;
    let read_ok = unsafe {
        ReadFile(
            handle,
            buf.as_mut_ptr() as *mut c_void,
            buf.len() as u32,
            &mut read,
            null_mut(),
        )
    };
    unsafe { CloseHandle(handle) };

    if read_ok == 0 || read == 0 {
        return Err("读取后台服务响应失败".to_string());
    }

    let resp: ControlResponse = serde_json::from_slice(&buf[..read as usize])
        .map_err(|e| format!("解析服务响应失败：{e}"))?;
    if !resp.ok {
        return Err(resp.error.unwrap_or_else(|| "服务返回未知错误".to_string()));
    }
    Ok(resp.data.unwrap_or(serde_json::Value::Null))
}

pub fn get_overview() -> Result<OverviewStats, String> {
    let v = call_raw(&serde_json::json!({ "cmd": "get_overview" }))?;
    serde_json::from_value(v).map_err(|e| e.to_string())
}

pub fn list_dirs() -> Result<Vec<ProtectedDir>, String> {
    let v = call_raw(&serde_json::json!({ "cmd": "list_dirs" }))?;
    serde_json::from_value(v).map_err(|e| e.to_string())
}

pub fn add_dir(
    path: &str,
    file_patterns: &str,
    mode: &str,
    note: &str,
) -> Result<ProtectedDir, String> {
    let v = call_raw(&serde_json::json!({
        "cmd": "add_dir",
        "path": path,
        "file_patterns": file_patterns,
        "mode": mode,
        "note": note
    }))?;
    serde_json::from_value(v).map_err(|e| e.to_string())
}

pub fn update_dir(
    id: i64,
    path: &str,
    file_patterns: &str,
    mode: &str,
    enabled: bool,
    note: &str,
) -> Result<(), String> {
    call_raw(&serde_json::json!({
        "cmd": "update_dir",
        "id": id,
        "path": path,
        "file_patterns": file_patterns,
        "mode": mode,
        "enabled": enabled,
        "note": note
    }))?;
    Ok(())
}

pub fn delete_dir(id: i64) -> Result<(), String> {
    call_raw(&serde_json::json!({ "cmd": "delete_dir", "id": id }))?;
    Ok(())
}

pub fn list_rules(dir_id: i64) -> Result<Vec<ActorRule>, String> {
    let v = call_raw(&serde_json::json!({ "cmd": "list_rules", "dir_id": dir_id }))?;
    serde_json::from_value(v).map_err(|e| e.to_string())
}

#[allow(clippy::too_many_arguments)]
pub fn upsert_rule(
    id: Option<i64>,
    dir_id: i64,
    actor_type: &str,
    exe_path: &str,
    script_path: &str,
    chain_hint: &str,
    read_policy: &str,
    write_policy: &str,
    note: &str,
) -> Result<(), String> {
    call_raw(&serde_json::json!({
        "cmd": "upsert_rule",
        "id": id,
        "dir_id": dir_id,
        "actor_type": actor_type,
        "exe_path": exe_path,
        "script_path": script_path,
        "chain_hint": chain_hint,
        "read_policy": read_policy,
        "write_policy": write_policy,
        "note": note
    }))?;
    Ok(())
}

pub fn delete_rule(id: i64) -> Result<(), String> {
    call_raw(&serde_json::json!({ "cmd": "delete_rule", "id": id }))?;
    Ok(())
}

pub fn query_audits(
    dir_id: Option<i64>,
    action: &str,
    decision: &str,
    query: &str,
    limit: usize,
) -> Result<Vec<AuditEvent>, String> {
    let v = call_raw(&serde_json::json!({
        "cmd": "query_audits",
        "dir_id": dir_id,
        "action": action,
        "decision": decision,
        "query": query,
        "limit": limit
    }))?;
    serde_json::from_value(v).map_err(|e| e.to_string())
}

pub fn export_audits_csv(
    dir_id: Option<i64>,
    action: &str,
    decision: &str,
    query: &str,
) -> Result<String, String> {
    let v = call_raw(&serde_json::json!({
        "cmd": "export_audits_csv",
        "dir_id": dir_id,
        "action": action,
        "decision": decision,
        "query": query
    }))?;
    v.get("csv")
        .and_then(|s| s.as_str())
        .map(|s| s.to_string())
        .ok_or_else(|| "导出响应缺少 CSV 内容".to_string())
}

pub fn get_settings() -> Result<GlobalSettings, String> {
    let v = call_raw(&serde_json::json!({ "cmd": "get_settings" }))?;
    serde_json::from_value(v).map_err(|e| e.to_string())
}

pub fn update_settings(settings: &GlobalSettings) -> Result<(), String> {
    call_raw(&serde_json::json!({
        "cmd": "update_settings",
        "settings": settings
    }))?;
    Ok(())
}

/// 打开 Windows 原生文件夹选择对话框（IFileOpenDialog + FOS_PICKFOLDERS）。
pub fn pick_folder() -> Option<String> {
    pick_path_dialog(true)
}

/// 打开 Windows 原生文件选择对话框（用于选择可执行程序或脚本）。
pub fn pick_file() -> Option<String> {
    pick_path_dialog(false)
}

fn pick_path_dialog(folders_only: bool) -> Option<String> {
    unsafe {
        let com_ok = CoInitializeEx(None, COINIT_APARTMENTTHREADED).is_ok();
        let result = (|| -> windows::core::Result<String> {
            let dialog: IFileOpenDialog =
                CoCreateInstance(&FileOpenDialog, None, CLSCTX_INPROC_SERVER)?;
            let opts = dialog.GetOptions()?;
            let extra = if folders_only {
                FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM
            } else {
                FOS_FORCEFILESYSTEM
            };
            dialog.SetOptions(opts | extra)?;
            dialog.Show(None)?;
            let item = dialog.GetResult()?;
            let pwstr = item.GetDisplayName(SIGDN_FILESYSPATH)?;
            let path = pwstr.to_string()?;
            windows::Win32::System::Com::CoTaskMemFree(Some(pwstr.0 as *const c_void));
            Ok(path)
        })();
        if com_ok {
            CoUninitialize();
        }
        result.ok()
    }
}
