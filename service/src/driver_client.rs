//! 内核 Minifilter 通信端口客户端（`\FileBellPort`，协议 v3）。
//!
//! 优雅降级与高并发设计：
//! - 若 `FileBell.sys` 未加载，`try_connect` 安静返回 `Err(hresult)`，服务继续以纯 OBSERVE 模式运行；
//! - 采用 4 个并发工作线程同时处理 `FilterGetMessage`，彻底消除弹窗等待导致的头部阻塞；
//! - 将目录 + 通配符 + 全局排除目录 + `kernel-config.json` 序列化为 8 字节对齐的变长规则表下发内核；
//! - 命中确定性规则时下发 `CacheTtlMs + CacheOpMask`，启用内核 Fast-Path 缓存。

use std::collections::HashMap;
use std::ffi::c_void;
use std::iter::once;
use std::os::windows::ffi::OsStrExt;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::actor::{ActorType, ProcessTable, ResolvedActor};
use crate::approval::{ApprovalBroker, ApprovalChoice, ApprovalPrompt};
use crate::db::{Database, ProtectEval, RuntimeSnapshot};
use crate::dispatch::{format_local_date, format_local_time};
use crate::kernel_config::KernelFileConfig;
use crate::notify::Notifier;
use crate::paths::PathMapper;

const FILEBELL_PROTOCOL_VERSION: u16 = 3;
const FILEBELL_PORT_NAME: &str = r"\FileBellPort";
const WORKER_THREAD_COUNT: usize = 4;

const FILEBELL_MSG_ACCESS_REQUEST: u16 = 1;
const FILEBELL_MSG_ACCESS_REPLY: u16 = 2;
const FILEBELL_MSG_SYNC_CONFIG: u16 = 3;
const FILEBELL_MSG_FLUSH_CACHE: u16 = 4;
const FILEBELL_MSG_QUERY_INFO: u16 = 5;

#[allow(dead_code)]
const FILEBELL_ACCESS_READ: u32 = 1;
const FILEBELL_ACCESS_WRITE: u32 = 2;
const FILEBELL_ACCESS_DELETE: u32 = 3;
const FILEBELL_ACCESS_RENAME: u32 = 4;
const FILEBELL_ACCESS_TRUNCATE: u32 = 5;

const FILEBELL_RULE_OBSERVE: u32 = 1;
const FILEBELL_RULE_PROTECT: u32 = 2;
const FILEBELL_RULE_EXCLUDE: u32 = 3;

const FILEBELL_DECISION_ALLOW_ONCE: u32 = 1;
const FILEBELL_DECISION_DENY: u32 = 3;

const FILEBELL_SOURCE_RULE_ALLOW: u32 = 2;
const FILEBELL_SOURCE_RULE_DENY: u32 = 3;
const FILEBELL_SOURCE_IGNORE: u32 = 4;

const FILEBELL_OPMASK_READ: u32 = 0x0000_0001;
const FILEBELL_OPMASK_WRITE: u32 = 0x0000_0002;
const FILEBELL_OPMASK_DELETE: u32 = 0x0000_0004;
const FILEBELL_OPMASK_RENAME: u32 = 0x0000_0008;
const FILEBELL_OPMASK_TRUNCATE: u32 = 0x0000_0010;
const FILEBELL_OPMASK_ALL: u32 = 0x0000_001F;
const FILEBELL_OPMASK_MUTATE: u32 =
    FILEBELL_OPMASK_WRITE | FILEBELL_OPMASK_DELETE | FILEBELL_OPMASK_RENAME | FILEBELL_OPMASK_TRUNCATE;

const FILEBELL_CFG_FAIL_OPEN_NO_SERVICE: u32 = 0x0000_0001;
const FILEBELL_CFG_INTERCEPT_TRUNCATE: u32 = 0x0000_0002;
const FILEBELL_CFG_SKIP_NETWORK_VOLUMES: u32 = 0x0000_0004;
const FILEBELL_CFG_ENABLE_FAST_CACHE: u32 = 0x0000_0008;

const MAX_FILE_PATH_CHARS: usize = 1040;
const MAX_DEST_PATH_CHARS: usize = 520;
const MAX_SYNC_RULES: usize = 256;
const MAX_MESSAGE_SIZE: usize = 65_536;

#[repr(C)]
#[derive(Clone, Copy)]
struct MessageHeader {
    size: u32,
    version: u16,
    msg_type: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct AccessRequest {
    header: MessageHeader,
    request_id: u64,
    process_id: u64,
    process_create_time: u64,
    parent_process_id: u64,
    session_id: u32,
    rule_dir_id: u32,
    op_type: u32,
    access_kind: u32,
    desired_access: u32,
    create_disposition: u32,
    create_options: u32,
    set_info_class: u32,
    file_path: [u16; MAX_FILE_PATH_CHARS],
    dest_path: [u16; MAX_DEST_PATH_CHARS],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct AccessReply {
    header: MessageHeader,
    request_id: u64,
    decision: u32,
    source: u32,
    cache_ttl_ms: u32,
    cache_op_mask: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SyncConfigHeader {
    header: MessageHeader,
    config_flags: u32,
    request_timeout_ms: u32,
    rule_count: u32,
    reserved: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SyncRuleRecord {
    record_size: u32,
    dir_id: u32,
    kind: u32,
    op_mask: u32,
    path_chars: u32,
    pattern_chars: u32,
    reserved1: u32,
    reserved2: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct DriverInfoReply {
    header: MessageHeader,
    pub capabilities: u32,
    pub config_flags: u32,
    pub rule_count: u32,
    pub cache_entries: u32,
    pub fast_cache_hits: u64,
    pub ipc_requests: u64,
    pub ipc_timeouts: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct FilterMessageHeader {
    reply_length: u32,
    _pad: u32,
    message_id: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct FilterReplyHeader {
    status: i32,
    _pad: u32,
    message_id: u64,
}

#[repr(C)]
struct KernelGetMessagePacket {
    flt_header: FilterMessageHeader,
    body: AccessRequest,
}

#[repr(C)]
struct KernelReplyMessagePacket {
    flt_header: FilterReplyHeader,
    body: AccessReply,
}

#[link(name = "fltlib")]
extern "system" {
    fn FilterConnectCommunicationPort(
        port_name: *const u16,
        options: u32,
        context: *const c_void,
        size_of_context: u16,
        security_attributes: *mut c_void,
        port: *mut isize,
    ) -> i32;
    fn FilterSendMessage(
        port: isize,
        in_buffer: *const c_void,
        in_buffer_size: u32,
        out_buffer: *mut c_void,
        out_buffer_size: u32,
        bytes_returned: *mut u32,
    ) -> i32;
    fn FilterGetMessage(
        port: isize,
        message_buffer: *mut c_void,
        message_buffer_size: u32,
        overlapped: *mut c_void,
    ) -> i32;
    fn FilterReplyMessage(
        port: isize,
        reply_buffer: *const c_void,
        reply_buffer_size: u32,
    ) -> i32;
}

const HRESULT_IO_PENDING: i32 = 0x8007_03E5_u32 as i32;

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
    fn CreateEventW(
        security_attributes: *mut c_void,
        manual_reset: i32,
        initial_state: i32,
        name: *const u16,
    ) -> isize;
    fn ResetEvent(handle: isize) -> i32;
    fn GetOverlappedResult(
        file: isize,
        overlapped: *mut c_void,
        bytes_transferred: *mut u32,
        wait: i32,
    ) -> i32;
    fn CancelIoEx(file: isize, overlapped: *mut c_void) -> i32;
    fn GetLastError() -> u32;
    fn CloseHandle(handle: isize) -> i32;
}

pub struct DriverBridge {
    port: AtomicIsize,
    stopping: AtomicBool,
    send_lock: Mutex<()>,
    workers: Mutex<Vec<JoinHandle<()>>>,
}

impl Drop for DriverBridge {
    fn drop(&mut self) {
        self.close_port();
    }
}

impl DriverBridge {
    /// 尝试连接 `\FileBellPort`。返回 `Err(hresult)` 便于诊断未加载 / 端口被占用 / 权限不足。
    pub fn try_connect(
        snapshot: Arc<RwLock<RuntimeSnapshot>>,
        kernel_cfg: Arc<RwLock<KernelFileConfig>>,
        db: Arc<Mutex<Database>>,
        processes: Arc<Mutex<ProcessTable>>,
        notifier: Arc<Notifier>,
        approval: Arc<ApprovalBroker>,
    ) -> Result<Arc<Self>, i32> {
        let name: Vec<u16> = std::ffi::OsStr::new(FILEBELL_PORT_NAME)
            .encode_wide()
            .chain(once(0))
            .collect();
        let mut port: isize = 0;
        let hr = unsafe {
            FilterConnectCommunicationPort(name.as_ptr(), 0, null(), 0, null_mut(), &mut port)
        };
        if hr < 0 || port == 0 || port == -1 {
            return Err(hr);
        }

        let bridge = Arc::new(Self {
            port: AtomicIsize::new(port),
            stopping: AtomicBool::new(false),
            send_lock: Mutex::new(()),
            workers: Mutex::new(Vec::with_capacity(WORKER_THREAD_COUNT)),
        });

        if let (Ok(snap_guard), Ok(kcfg_guard)) = (snapshot.read(), kernel_cfg.read()) {
            let _ = bridge.sync_config(&snap_guard, &kcfg_guard);
        }

        let shared_grants: Arc<Mutex<Vec<SessionGrant>>> = Arc::new(Mutex::new(Vec::new()));
        let shared_toast_dedupe: Arc<Mutex<HashMap<(i64, String, &'static str), Instant>>> =
            Arc::new(Mutex::new(HashMap::new()));

        let mut handles = Vec::with_capacity(WORKER_THREAD_COUNT);
        for idx in 0..WORKER_THREAD_COUNT {
            let worker_bridge = Arc::clone(&bridge);
            let snap_c = Arc::clone(&snapshot);
            let kcfg_c = Arc::clone(&kernel_cfg);
            let db_c = Arc::clone(&db);
            let proc_c = Arc::clone(&processes);
            let notif_c = Arc::clone(&notifier);
            let appr_c = Arc::clone(&approval);
            let grants_c = Arc::clone(&shared_grants);
            let dedupe_c = Arc::clone(&shared_toast_dedupe);

            if let Ok(h) = std::thread::Builder::new()
                .name(format!("filebell-driver-{idx}"))
                .stack_size(256 * 1024)
                .spawn(move || {
                    worker_bridge.message_loop(
                        idx,
                        snap_c,
                        kcfg_c,
                        db_c,
                        proc_c,
                        notif_c,
                        appr_c,
                        grants_c,
                        dedupe_c,
                    )
                })
            {
                handles.push(h);
            }
        }
        if let Ok(mut w) = bridge.workers.lock() {
            *w = handles;
        }

        Ok(bridge)
    }

    fn close_port(&self) {
        let port = self.port.swap(0, Ordering::AcqRel);
        if port != 0 && port != -1 {
            unsafe {
                CancelIoEx(port, null_mut());
                CloseHandle(port);
            }
        }
    }

    pub fn shutdown(&self) {
        self.stopping.store(true, Ordering::Release);
        self.close_port();
        if let Ok(mut w) = self.workers.lock() {
            for handle in w.drain(..) {
                let _ = handle.join();
            }
        }
    }

    /// 将 SQLite 目录规则、排除目录与可选 `kernel-config.json` 合并为变长配置包下发给内核。
    pub fn sync_config(
        &self,
        snapshot: &RuntimeSnapshot,
        kernel_cfg: &KernelFileConfig,
    ) -> Result<(), String> {
        let port = self.port.load(Ordering::Acquire);
        if port == 0 || port == -1 {
            return Err("内核端口未连接".to_string());
        }

        let mapper = PathMapper::new();
        let payload = build_sync_config_payload(snapshot, kernel_cfg, &mapper);

        let _guard = self.send_lock.lock().unwrap_or_else(|p| p.into_inner());
        let mut returned = 0u32;
        let hr = unsafe {
            FilterSendMessage(
                port,
                payload.as_ptr() as *const c_void,
                payload.len() as u32,
                null_mut(),
                0,
                &mut returned,
            )
        };
        if hr < 0 {
            return Err(format!("同步规则到内核驱动失败（HRESULT 0x{:08X}）", hr as u32));
        }
        Ok(())
    }

    pub fn flush_cache(&self) -> Result<(), String> {
        let port = self.port.load(Ordering::Acquire);
        if port == 0 || port == -1 {
            return Ok(());
        }
        let msg = MessageHeader {
            size: std::mem::size_of::<MessageHeader>() as u32,
            version: FILEBELL_PROTOCOL_VERSION,
            msg_type: FILEBELL_MSG_FLUSH_CACHE,
        };
        let _guard = self.send_lock.lock().unwrap_or_else(|p| p.into_inner());
        let mut returned = 0u32;
        let hr = unsafe {
            FilterSendMessage(
                port,
                (&msg as *const MessageHeader) as *const c_void,
                std::mem::size_of::<MessageHeader>() as u32,
                null_mut(),
                0,
                &mut returned,
            )
        };
        if hr < 0 {
            return Err(format!("刷新内核缓存失败（HRESULT 0x{:08X}）", hr as u32));
        }
        Ok(())
    }

    pub fn query_info(&self) -> Option<DriverInfoReply> {
        let port = self.port.load(Ordering::Acquire);
        if port == 0 || port == -1 {
            return None;
        }
        let msg = MessageHeader {
            size: std::mem::size_of::<MessageHeader>() as u32,
            version: FILEBELL_PROTOCOL_VERSION,
            msg_type: FILEBELL_MSG_QUERY_INFO,
        };
        let mut reply: DriverInfoReply = unsafe { std::mem::zeroed() };
        let _guard = self.send_lock.lock().unwrap_or_else(|p| p.into_inner());
        let mut returned = 0u32;
        let hr = unsafe {
            FilterSendMessage(
                port,
                (&msg as *const MessageHeader) as *const c_void,
                std::mem::size_of::<MessageHeader>() as u32,
                (&mut reply as *mut DriverInfoReply) as *mut c_void,
                std::mem::size_of::<DriverInfoReply>() as u32,
                &mut returned,
            )
        };
        if hr < 0 || returned < std::mem::size_of::<DriverInfoReply>() as u32 {
            return None;
        }
        Some(reply)
    }

    #[allow(clippy::too_many_arguments)]
    fn message_loop(
        &self,
        worker_idx: usize,
        snapshot: Arc<RwLock<RuntimeSnapshot>>,
        kernel_cfg: Arc<RwLock<KernelFileConfig>>,
        db: Arc<Mutex<Database>>,
        processes: Arc<Mutex<ProcessTable>>,
        notifier: Arc<Notifier>,
        approval: Arc<ApprovalBroker>,
        session_grants: Arc<Mutex<Vec<SessionGrant>>>,
        notify_dedupe: Arc<Mutex<HashMap<(i64, String, &'static str), Instant>>>,
    ) {
        let mut mapper = PathMapper::new();
        let mut packet: Box<KernelGetMessagePacket> = Box::new(unsafe { std::mem::zeroed() });
        let event = unsafe { CreateEventW(null_mut(), 1, 0, null()) };
        if event == 0 {
            eprintln!("[内核-{worker_idx}] CreateEventW 失败，工作线程退出");
            return;
        }

        if worker_idx == 0 {
            println!(
                "[内核] 驱动决策线程池已就绪（\\FileBellPort，{} 线程）",
                WORKER_THREAD_COUNT
            );
        }

        loop {
            if self.stopping.load(Ordering::Acquire) {
                break;
            }
            let port = self.port.load(Ordering::Acquire);
            if port == 0 || port == -1 {
                break;
            }

            unsafe {
                std::ptr::write_bytes(packet.as_mut() as *mut KernelGetMessagePacket, 0, 1);
                ResetEvent(event);
            }
            let mut ov = Overlapped {
                internal: 0,
                internal_high: 0,
                offset: 0,
                offset_high: 0,
                h_event: event,
            };
            let ov_ptr = (&mut ov as *mut Overlapped).cast::<c_void>();
            let hr = unsafe {
                FilterGetMessage(
                    port,
                    (packet.as_mut() as *mut KernelGetMessagePacket) as *mut c_void,
                    std::mem::size_of::<KernelGetMessagePacket>() as u32,
                    ov_ptr,
                )
            };
            if hr == HRESULT_IO_PENDING {
                let mut transferred = 0u32;
                let ok = unsafe { GetOverlappedResult(port, ov_ptr, &mut transferred, 1) };
                if ok == 0 {
                    let err = unsafe { GetLastError() };
                    if !self.stopping.load(Ordering::Acquire) {
                        eprintln!("[内核-{worker_idx}] GetOverlappedResult 退出：err={err}");
                    }
                    break;
                }
            } else if hr < 0 {
                if !self.stopping.load(Ordering::Acquire) {
                    eprintln!(
                        "[内核-{worker_idx}] FilterGetMessage 退出：HRESULT=0x{:08X}",
                        hr as u32
                    );
                }
                break;
            }

            let req = &packet.body;
            if req.header.version != FILEBELL_PROTOCOL_VERSION
                || req.header.msg_type != FILEBELL_MSG_ACCESS_REQUEST
            {
                continue;
            }

            let nt_path = read_utf16(&req.file_path);
            let dos_path = mapper
                .to_dos_or_refresh(&nt_path)
                .unwrap_or_else(|| nt_path.clone());
            let nt_dest = read_utf16(&req.dest_path);
            let dos_dest = if nt_dest.is_empty() {
                String::new()
            } else {
                mapper.to_dos_or_refresh(&nt_dest).unwrap_or(nt_dest)
            };

            let lower = dos_path.to_lowercase();
            let dest_lower = dos_dest.to_lowercase();
            let pid = req.process_id as u32;
            let action = match req.access_kind {
                FILEBELL_ACCESS_WRITE => "write",
                FILEBELL_ACCESS_DELETE => "delete",
                FILEBELL_ACCESS_RENAME => "rename",
                FILEBELL_ACCESS_TRUNCATE => "truncate",
                _ => "read",
            };
            let rule_action = if action == "read" { "read" } else { "write" };

            let snap = snapshot.read().unwrap_or_else(|p| p.into_inner());
            let matched_dir = snap
                .match_dir(&lower)
                .or_else(|| {
                    if dest_lower.is_empty() {
                        None
                    } else {
                        snap.match_dir(&dest_lower)
                    }
                })
                .cloned();
            let interpreters = snap.settings.interpreters.clone();
            let fast_cache_enabled = kernel_cfg
                .read()
                .ok()
                .and_then(|c| c.enable_fast_cache)
                .unwrap_or(snap.settings.kernel_enable_fast_cache);
            let fast_cache_ttl_ms = kernel_cfg
                .read()
                .ok()
                .and_then(|c| c.fast_cache_ttl_secs)
                .unwrap_or(snap.settings.kernel_fast_cache_ttl_secs)
                .clamp(5, 300)
                * 1000;
            drop(snap);

            let actor = processes
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .resolve_with_create_time(pid, req.process_create_time, &interpreters);

            let snap = snapshot.read().unwrap_or_else(|p| p.into_inner());
            let initial_eval = if snap.is_ignored_process(&actor.exe_name)
                || snap.is_windows_shell_noise(&actor.exe_name, &dos_path)
            {
                ProtectEval::Allow("ignore")
            } else if let Some(ref dir) = matched_dir {
                snap.evaluate_protect(dir.id, rule_action, &actor)
            } else {
                ProtectEval::Allow("not_protected")
            };

            let matched_rule_masks = matched_dir.as_ref().map(|dir| {
                compute_rule_cache_masks(&snap, dir.id, &actor, fast_cache_enabled, fast_cache_ttl_ms)
            });
            drop(snap);

            let (allow, decision_str, source_str, reply_source, cache_ttl_ms, cache_op_mask) =
                match initial_eval {
                    ProtectEval::Allow("ignore") => (
                        true,
                        "allowed",
                        "ignore",
                        FILEBELL_SOURCE_IGNORE,
                        if fast_cache_enabled { fast_cache_ttl_ms } else { 0 },
                        FILEBELL_OPMASK_ALL,
                    ),
                    ProtectEval::Allow("not_protected") => {
                        (true, "allowed", "not_protected", FILEBELL_SOURCE_IGNORE, 0, 0)
                    }
                    ProtectEval::Allow(src) => {
                        let (ttl, mask) = matched_rule_masks.unwrap_or((0, 0));
                        (true, "allowed", src, FILEBELL_SOURCE_RULE_ALLOW, ttl, mask)
                    }
                    ProtectEval::Deny(src) => {
                        let (ttl, mask) = matched_rule_masks.unwrap_or((0, 0));
                        (false, "denied", src, FILEBELL_SOURCE_RULE_DENY, ttl, mask)
                    }
                    ProtectEval::Ask(_ask_src) => {
                        let dir = matched_dir.as_ref().expect("matched_dir present for Ask");
                        let now = Instant::now();
                        let actor_key = build_actor_key(&actor);
                        let existing_grant = {
                            let mut g = session_grants.lock().unwrap_or_else(|p| p.into_inner());
                            g.retain(|item| item.expires_at > now);
                            g.iter()
                                .find(|item| {
                                    item.matches(
                                        dir.id,
                                        rule_action,
                                        pid,
                                        req.process_create_time,
                                        &actor_key,
                                    )
                                })
                                .map(|item| item.allow)
                        };

                        if let Some(granted_allow) = existing_grant {
                            if granted_allow {
                                (
                                    true,
                                    "allowed",
                                    "session_grant",
                                    FILEBELL_SOURCE_RULE_ALLOW,
                                    if fast_cache_enabled { 15_000 } else { 0 },
                                    if rule_action == "read" {
                                        FILEBELL_OPMASK_READ
                                    } else {
                                        FILEBELL_OPMASK_ALL
                                    },
                                )
                            } else {
                                (false, "denied", "session_deny", FILEBELL_SOURCE_RULE_DENY, 0, 0)
                            }
                        } else {
                            let display_path = if dos_dest.is_empty() {
                                dos_path.clone()
                            } else {
                                format!("{dos_path} → {dos_dest}")
                            };
                            let prompt = ApprovalPrompt {
                                request_id: req.request_id,
                                pid,
                                action: action.to_string(),
                                dir_path: dir.path.clone(),
                                file_path: display_path,
                                actor_type: actor_type_str(actor.actor_type).to_string(),
                                exe_name: actor.exe_name.clone(),
                                exe_path: actor.exe_path.clone(),
                                script_target: actor.script_target.clone(),
                                chain_text: actor.ancestor_chain.join(" → "),
                                is_inline: actor.actor_type == ActorType::Inline,
                                timeout_secs: 28,
                            };
                            match approval.ask(prompt) {
                                None => {
                                    (false, "denied", "default_deny", FILEBELL_SOURCE_RULE_DENY, 0, 0)
                                }
                                Some(ApprovalChoice::AllowOnce) => {
                                    let mut g = session_grants
                                        .lock()
                                        .unwrap_or_else(|p| p.into_inner());
                                    g.push(SessionGrant::new(
                                        dir.id,
                                        pid,
                                        req.process_create_time,
                                        actor_key,
                                        rule_action != "read",
                                        true,
                                        now + Duration::from_secs(300),
                                    ));
                                    (
                                        true,
                                        "allowed",
                                        "user_allow_once",
                                        FILEBELL_SOURCE_RULE_ALLOW,
                                        if fast_cache_enabled { 15_000 } else { 0 },
                                        if rule_action == "read" {
                                            FILEBELL_OPMASK_READ
                                        } else {
                                            FILEBELL_OPMASK_ALL
                                        },
                                    )
                                }
                                Some(ApprovalChoice::DenyOnce) => {
                                    let mut g = session_grants
                                        .lock()
                                        .unwrap_or_else(|p| p.into_inner());
                                    g.push(SessionGrant::new(
                                        dir.id,
                                        pid,
                                        req.process_create_time,
                                        actor_key,
                                        true,
                                        false,
                                        now + Duration::from_secs(15),
                                    ));
                                    (
                                        false,
                                        "denied",
                                        "user_deny_once",
                                        FILEBELL_SOURCE_RULE_DENY,
                                        0,
                                        0,
                                    )
                                }
                                Some(ApprovalChoice::AllowAlways) => {
                                    if actor.actor_type == ActorType::Inline {
                                        let mut g = session_grants
                                            .lock()
                                            .unwrap_or_else(|p| p.into_inner());
                                        g.push(SessionGrant::new(
                                            dir.id,
                                            pid,
                                            req.process_create_time,
                                            actor_key,
                                            rule_action != "read",
                                            true,
                                            now + Duration::from_secs(300),
                                        ));
                                        (
                                            true,
                                            "allowed",
                                            "user_allow_once",
                                            FILEBELL_SOURCE_RULE_ALLOW,
                                            0,
                                            0,
                                        )
                                    } else {
                                        persist_approval_rule(
                                            &db,
                                            &snapshot,
                                            dir.id,
                                            rule_action,
                                            &actor,
                                            true,
                                        );
                                        (
                                            true,
                                            "allowed",
                                            "user_allow_always",
                                            FILEBELL_SOURCE_RULE_ALLOW,
                                            if fast_cache_enabled { fast_cache_ttl_ms } else { 0 },
                                            if rule_action == "read" {
                                                FILEBELL_OPMASK_READ
                                            } else {
                                                FILEBELL_OPMASK_ALL
                                            },
                                        )
                                    }
                                }
                                Some(ApprovalChoice::DenyAlways) => {
                                    persist_approval_rule(
                                        &db,
                                        &snapshot,
                                        dir.id,
                                        rule_action,
                                        &actor,
                                        false,
                                    );
                                    (
                                        false,
                                        "denied",
                                        "user_deny_always",
                                        FILEBELL_SOURCE_RULE_DENY,
                                        if fast_cache_enabled { fast_cache_ttl_ms } else { 0 },
                                        if rule_action == "read" {
                                            FILEBELL_OPMASK_ALL
                                        } else {
                                            FILEBELL_OPMASK_MUTATE
                                        },
                                    )
                                }
                            }
                        }
                    }
                };

            let reply = KernelReplyMessagePacket {
                flt_header: FilterReplyHeader {
                    status: 0,
                    _pad: 0,
                    message_id: packet.flt_header.message_id,
                },
                body: AccessReply {
                    header: MessageHeader {
                        size: std::mem::size_of::<AccessReply>() as u32,
                        version: FILEBELL_PROTOCOL_VERSION,
                        msg_type: FILEBELL_MSG_ACCESS_REPLY,
                    },
                    request_id: req.request_id,
                    decision: if allow {
                        FILEBELL_DECISION_ALLOW_ONCE
                    } else {
                        FILEBELL_DECISION_DENY
                    },
                    source: reply_source,
                    cache_ttl_ms,
                    cache_op_mask,
                },
            };

            let reply_hr = unsafe {
                FilterReplyMessage(
                    port,
                    (&reply as *const KernelReplyMessagePacket) as *const c_void,
                    std::mem::size_of::<KernelReplyMessagePacket>() as u32,
                )
            };
            println!(
                "[内核] req={} pid={} action={} decision={}({}) actor={} file={} reply_hr=0x{:08X}",
                req.request_id,
                pid,
                action,
                decision_str,
                source_str,
                if actor.script_target.is_empty() {
                    actor.exe_name.as_str()
                } else {
                    actor.script_target.as_str()
                },
                dos_path,
                reply_hr as u32
            );

            if source_str != "ignore" && source_str != "not_protected" {
                let time = format_local_time();
                let audit_file = if dos_dest.is_empty() {
                    dos_path.clone()
                } else {
                    format!("{dos_path} -> {dos_dest}")
                };
                let mut db_guard = db.lock().unwrap_or_else(|p| p.into_inner());
                db_guard.record_audit(
                    &time,
                    "protect",
                    matched_dir.as_ref().map(|d| d.id),
                    &audit_file,
                    action,
                    decision_str,
                    source_str,
                    pid,
                    &actor,
                    req.desired_access,
                    req.create_options,
                );
                drop(db_guard);

                let should_toast =
                    !allow && matches!(source_str, "rule_deny" | "default_deny");
                if should_toast {
                    let now = Instant::now();
                    let mut dedupe = notify_dedupe.lock().unwrap_or_else(|p| p.into_inner());
                    dedupe.retain(|_, exp| *exp > now);
                    let nkey = (
                        matched_dir.as_ref().map(|d| d.id).unwrap_or(0),
                        build_actor_key(&actor),
                        action,
                    );
                    if !dedupe.contains_key(&nkey) {
                        dedupe.insert(nkey, now + Duration::from_secs(60));
                        let display_actor = if actor.script_target.is_empty() {
                            actor.exe_path.clone()
                        } else {
                            format!("{} ({})", actor.exe_name, actor.script_target)
                        };
                        let msg = format!(
                            "v1\t{time}\t{pid}\t[已拦截:{action}] {display_actor}\t{audit_file}\t{:#x}",
                            req.desired_access
                        );
                        notifier.send(&msg);
                    }
                }
            }
        }
        unsafe { CloseHandle(event) };
    }
}

fn compute_rule_cache_masks(
    snap: &RuntimeSnapshot,
    dir_id: i64,
    actor: &ResolvedActor,
    enabled: bool,
    ttl_ms: u32,
) -> (u32, u32) {
    if !enabled {
        return (0, 0);
    }
    let read_eval = snap.evaluate_protect(dir_id, "read", actor);
    let write_eval = snap.evaluate_protect(dir_id, "write", actor);

    let mut allow_mask = 0u32;
    let mut deny_mask = 0u32;

    match read_eval {
        ProtectEval::Allow(_) => allow_mask |= FILEBELL_OPMASK_READ,
        ProtectEval::Deny(_) => deny_mask |= FILEBELL_OPMASK_READ,
        ProtectEval::Ask(_) => {}
    }
    match write_eval {
        ProtectEval::Allow(_) => allow_mask |= FILEBELL_OPMASK_MUTATE,
        ProtectEval::Deny(_) => deny_mask |= FILEBELL_OPMASK_MUTATE,
        ProtectEval::Ask(_) => {}
    }

    if deny_mask != 0 && allow_mask == 0 {
        (ttl_ms, deny_mask)
    } else if allow_mask != 0 {
        (ttl_ms, allow_mask)
    } else {
        (0, 0)
    }
}

fn build_sync_config_payload(
    snapshot: &RuntimeSnapshot,
    kernel_cfg: &KernelFileConfig,
    mapper: &PathMapper,
) -> Vec<u8> {
    let mut flags = 0u32;
    let intercept_truncate = kernel_cfg
        .intercept_truncate
        .unwrap_or(snapshot.settings.kernel_intercept_truncate);
    let enable_fast_cache = kernel_cfg
        .enable_fast_cache
        .unwrap_or(snapshot.settings.kernel_enable_fast_cache);
    let fail_open = kernel_cfg
        .fail_open_no_service
        .unwrap_or(snapshot.settings.kernel_fail_open_no_service);
    let skip_net = kernel_cfg.skip_network_volumes.unwrap_or(true);
    let timeout_ms = kernel_cfg
        .request_timeout_ms
        .unwrap_or(snapshot.settings.kernel_request_timeout_ms)
        .clamp(5000, 60000);

    if fail_open {
        flags |= FILEBELL_CFG_FAIL_OPEN_NO_SERVICE;
    }
    if intercept_truncate {
        flags |= FILEBELL_CFG_INTERCEPT_TRUNCATE;
    }
    if skip_net {
        flags |= FILEBELL_CFG_SKIP_NETWORK_VOLUMES;
    }
    if enable_fast_cache {
        flags |= FILEBELL_CFG_ENABLE_FAST_CACHE;
    }

    struct RuleItem {
        dir_id: u32,
        kind: u32,
        op_mask: u32,
        nt_path: Vec<u16>,
        patterns: Vec<u16>,
    }

    let mut items: Vec<RuleItem> = Vec::new();

    for dir in snapshot.dirs.iter().filter(|d| d.enabled) {
        if items.len() >= MAX_SYNC_RULES {
            break;
        }
        let nt_prefix = dos_to_nt_prefix(&dir.path, mapper);
        let kind = if dir.mode.eq_ignore_ascii_case("protect") {
            FILEBELL_RULE_PROTECT
        } else {
            FILEBELL_RULE_OBSERVE
        };
        items.push(RuleItem {
            dir_id: dir.id as u32,
            kind,
            op_mask: FILEBELL_OPMASK_ALL,
            nt_path: nt_prefix.encode_utf16().collect(),
            patterns: dir.file_patterns.trim().encode_utf16().collect(),
        });
    }

    for extra in &kernel_cfg.extra_rules {
        if items.len() >= MAX_SYNC_RULES {
            break;
        }
        let trimmed = extra.path.trim();
        if trimmed.is_empty() {
            continue;
        }
        let nt_prefix = dos_to_nt_prefix(trimmed, mapper);
        let kind = match extra.mode.to_lowercase().as_str() {
            "exclude" => FILEBELL_RULE_EXCLUDE,
            "observe" => FILEBELL_RULE_OBSERVE,
            _ => FILEBELL_RULE_PROTECT,
        };
        let op_mask = if extra.op_mask.is_empty() {
            FILEBELL_OPMASK_ALL
        } else {
            let mut m = 0u32;
            for op in &extra.op_mask {
                match op.to_lowercase().as_str() {
                    "read" => m |= FILEBELL_OPMASK_READ,
                    "write" => m |= FILEBELL_OPMASK_WRITE,
                    "delete" => m |= FILEBELL_OPMASK_DELETE,
                    "rename" => m |= FILEBELL_OPMASK_RENAME,
                    "truncate" => m |= FILEBELL_OPMASK_TRUNCATE,
                    _ => {}
                }
            }
            if m == 0 { FILEBELL_OPMASK_ALL } else { m }
        };
        items.push(RuleItem {
            dir_id: 0,
            kind,
            op_mask,
            nt_path: nt_prefix.encode_utf16().collect(),
            patterns: extra.file_patterns.trim().encode_utf16().collect(),
        });
    }

    for ex in snapshot
        .settings
        .exclude_dirs
        .iter()
        .chain(kernel_cfg.exclude_dirs.iter())
    {
        if items.len() >= MAX_SYNC_RULES {
            break;
        }
        let trimmed = ex.trim();
        if trimmed.is_empty() {
            continue;
        }
        let nt_prefix = dos_to_nt_prefix(trimmed, mapper);
        items.push(RuleItem {
            dir_id: 0,
            kind: FILEBELL_RULE_EXCLUDE,
            op_mask: FILEBELL_OPMASK_ALL,
            nt_path: nt_prefix.encode_utf16().collect(),
            patterns: Vec::new(),
        });
    }

    let hdr_size = std::mem::size_of::<SyncConfigHeader>();
    let rec_hdr_size = std::mem::size_of::<SyncRuleRecord>();
    let mut buf = vec![0u8; hdr_size];
    let mut accepted = 0u32;

    for item in items {
        if item.nt_path.is_empty() || item.nt_path.len() > 1024 || item.patterns.len() > 512 {
            continue;
        }
        let payload_bytes = (item.nt_path.len() + 1 + item.patterns.len() + 1) * 2;
        let raw_size = rec_hdr_size + payload_bytes;
        let aligned_size = (raw_size + 7) & !7;
        if buf.len() + aligned_size > MAX_MESSAGE_SIZE {
            break;
        }

        let rec = SyncRuleRecord {
            record_size: aligned_size as u32,
            dir_id: item.dir_id,
            kind: item.kind,
            op_mask: item.op_mask,
            path_chars: item.nt_path.len() as u32,
            pattern_chars: item.patterns.len() as u32,
            reserved1: 0,
            reserved2: 0,
        };
        let rec_bytes = unsafe {
            std::slice::from_raw_parts((&rec as *const SyncRuleRecord) as *const u8, rec_hdr_size)
        };
        buf.extend_from_slice(rec_bytes);

        for unit in &item.nt_path {
            buf.extend_from_slice(&unit.to_le_bytes());
        }
        buf.extend_from_slice(&0u16.to_le_bytes());
        for unit in &item.patterns {
            buf.extend_from_slice(&unit.to_le_bytes());
        }
        buf.extend_from_slice(&0u16.to_le_bytes());

        let pad = aligned_size - raw_size;
        if pad > 0 {
            buf.resize(buf.len() + pad, 0);
        }
        accepted += 1;
    }

    let cfg_hdr = SyncConfigHeader {
        header: MessageHeader {
            size: buf.len() as u32,
            version: FILEBELL_PROTOCOL_VERSION,
            msg_type: FILEBELL_MSG_SYNC_CONFIG,
        },
        config_flags: flags,
        request_timeout_ms: timeout_ms,
        rule_count: accepted,
        reserved: 0,
    };
    let hdr_bytes = unsafe {
        std::slice::from_raw_parts((&cfg_hdr as *const SyncConfigHeader) as *const u8, hdr_size)
    };
    buf[..hdr_size].copy_from_slice(hdr_bytes);
    buf
}

struct SessionGrant {
    dir_id: i64,
    pid: u32,
    process_create_time: u64,
    actor_key: String,
    allow_write: bool,
    allow: bool,
    expires_at: Instant,
}

impl SessionGrant {
    fn new(
        dir_id: i64,
        pid: u32,
        process_create_time: u64,
        actor_key: String,
        allow_write: bool,
        allow: bool,
        expires_at: Instant,
    ) -> Self {
        Self {
            dir_id,
            pid,
            process_create_time,
            actor_key,
            allow_write,
            allow,
            expires_at,
        }
    }

    fn matches(
        &self,
        dir_id: i64,
        action: &str,
        pid: u32,
        process_create_time: u64,
        actor_key: &str,
    ) -> bool {
        if self.dir_id != dir_id {
            return false;
        }
        if action != "read" && !self.allow_write {
            return false;
        }
        if self.actor_key == actor_key {
            return true;
        }
        self.pid == pid
            && (self.process_create_time == 0
                || process_create_time == 0
                || self.process_create_time == process_create_time)
    }
}

fn build_actor_key(actor: &ResolvedActor) -> String {
    match actor.actor_type {
        ActorType::Exe => format!("exe:{}", actor.exe_path.to_lowercase()),
        ActorType::Script => format!(
            "script:{}:{}",
            actor.exe_name.to_lowercase(),
            actor.script_target.to_lowercase()
        ),
        ActorType::Module => format!(
            "module:{}:{}",
            actor.exe_name.to_lowercase(),
            actor.script_target.to_lowercase()
        ),
        ActorType::Inline => format!("inline:{}", actor.exe_name.to_lowercase()),
    }
}

fn actor_type_str(t: ActorType) -> &'static str {
    match t {
        ActorType::Exe => "exe",
        ActorType::Script => "script",
        ActorType::Module => "module",
        ActorType::Inline => "inline",
    }
}

fn persist_approval_rule(
    db_lock: &Arc<Mutex<Database>>,
    snapshot_lock: &Arc<RwLock<RuntimeSnapshot>>,
    dir_id: i64,
    action: &str,
    actor: &ResolvedActor,
    allow: bool,
) {
    let existing = {
        let snap = snapshot_lock.read().unwrap_or_else(|p| p.into_inner());
        let exe_lower = actor.exe_name.to_lowercase();
        let path_lower = actor.exe_path.to_lowercase();
        let script_lower = actor.script_target.to_lowercase();
        snap.rules
            .iter()
            .find(|r| {
                r.dir_id == dir_id
                    && match (actor.actor_type, r.actor_type.as_str()) {
                        (ActorType::Exe, "exe") => r.exe_path.to_lowercase() == path_lower,
                        (ActorType::Script, "script") | (ActorType::Module, "module") => {
                            r.exe_name.to_lowercase() == exe_lower
                                && !script_lower.is_empty()
                                && r.script_path.to_lowercase() == script_lower
                        }
                        (ActorType::Inline, "inline") => r.exe_name.to_lowercase() == exe_lower,
                        _ => false,
                    }
            })
            .cloned()
    };

    let (read_p, write_p) = match (action == "read", allow) {
        (true, true) => (
            "allow",
            existing.as_ref().map(|r| r.write_policy.as_str()).unwrap_or("ask"),
        ),
        (false, true) => ("allow", "allow"),
        (true, false) => ("deny", "deny"),
        (false, false) => (
            existing.as_ref().map(|r| r.read_policy.as_str()).unwrap_or("ask"),
            "deny",
        ),
    };

    let chain_joined = actor.ancestor_chain.join(" → ");
    let db = db_lock.lock().unwrap_or_else(|p| p.into_inner());
    let res = db.upsert_rule(
        existing.as_ref().map(|r| r.id),
        dir_id,
        actor_type_str(actor.actor_type),
        &actor.exe_path,
        &actor.script_target,
        &chain_joined,
        read_p,
        write_p,
        "实时审批弹窗保存",
    );
    if res.is_ok() {
        let today = format_local_date();
        if let Ok(new_snap) = db.snapshot(&today) {
            drop(db);
            let mut w = snapshot_lock.write().unwrap_or_else(|p| p.into_inner());
            *w = new_snap;
        }
    }
}

fn dos_to_nt_prefix(dos_path: &str, mapper: &PathMapper) -> String {
    if dos_path.len() >= 2 && dos_path.as_bytes()[1] == b':' {
        let drive = &dos_path[..2];
        let rest = &dos_path[2..];
        for (device, mapped_drive) in mapper.volumes() {
            if mapped_drive.eq_ignore_ascii_case(drive) {
                return format!("{device}{rest}");
            }
        }
    }
    dos_path.to_string()
}

fn read_utf16(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol_v3_struct_sizes_match_c_header() {
        assert_eq!(std::mem::size_of::<MessageHeader>(), 8);
        assert_eq!(std::mem::size_of::<AccessReply>(), 32);
        assert_eq!(std::mem::size_of::<AccessRequest>(), 3192);
        assert_eq!(std::mem::size_of::<SyncConfigHeader>(), 24);
        assert_eq!(std::mem::size_of::<SyncRuleRecord>(), 32);
        assert_eq!(std::mem::size_of::<DriverInfoReply>(), 48);
        assert_eq!(std::mem::size_of::<FilterMessageHeader>(), 16);
        assert_eq!(std::mem::size_of::<FilterReplyHeader>(), 16);
    }
}
