//! 内核 Minifilter 通信端口客户端（`\FileBellPort`，协议 v2）。
//!
//! 优雅降级设计：
//! - 若 `FileBell.sys` 未加载，`try_connect` 安静返回 `None`，服务继续以纯 OBSERVE 模式运行；
//! - 若驱动已加载，自动将 SQLite 中的受保护目录转换为 NT 设备路径下发内核，
//!   并在工作线程中接收驱动的访问询问，结合 `actor.rs` 解析真实 Python/脚本执行者与父进程链后回包决策。

use std::collections::HashMap;
use std::ffi::c_void;
use std::iter::once;
use std::os::windows::ffi::OsStrExt;
use std::ptr::{null, null_mut};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use crate::actor::{ActorType, ProcessTable, ResolvedActor};
use crate::approval::{ApprovalBroker, ApprovalChoice, ApprovalPrompt};
use crate::db::{Database, ProtectEval, RuntimeSnapshot};
use crate::dispatch::{format_local_date, format_local_time};
use crate::notify::Notifier;
use crate::paths::PathMapper;

const FILEBELL_PROTOCOL_VERSION: u16 = 2;
const FILEBELL_PORT_NAME: &str = r"\FileBellPort";

const FILEBELL_MSG_ACCESS_REQUEST: u16 = 1;
const FILEBELL_MSG_ACCESS_REPLY: u16 = 2;
const FILEBELL_MSG_SYNC_DIRS: u16 = 3;

#[allow(dead_code)]
const FILEBELL_ACCESS_READ: u32 = 1;
const FILEBELL_ACCESS_WRITE: u32 = 2;
const FILEBELL_ACCESS_DELETE: u32 = 3;

const FILEBELL_DIR_MODE_OBSERVE: u32 = 1;
const FILEBELL_DIR_MODE_PROTECT: u32 = 2;

const FILEBELL_DECISION_ALLOW_ONCE: u32 = 1;
const FILEBELL_DECISION_DENY: u32 = 3;

const FILEBELL_SOURCE_RULE_ALLOW: u32 = 2;
const FILEBELL_SOURCE_RULE_DENY: u32 = 3;
const FILEBELL_SOURCE_IGNORE: u32 = 4;

const MAX_PROCESS_PATH_CHARS: usize = 520;
const MAX_FILE_PATH_CHARS: usize = 1040;
const MAX_SYNC_DIRS: usize = 64;
const MAX_DIR_PREFIX_CHARS: usize = 260;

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
    parent_process_id: u64,
    session_id: u32,
    desired_access: u32,
    create_disposition: u32,
    access_kind: u32,
    process_path: [u16; MAX_PROCESS_PATH_CHARS],
    file_path: [u16; MAX_FILE_PATH_CHARS],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct AccessReply {
    header: MessageHeader,
    request_id: u64,
    decision: u32,
    source: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SyncDirEntry {
    mode: u32,
    reserved: u32,
    prefix: [u16; MAX_DIR_PREFIX_CHARS],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SyncDirsMsg {
    header: MessageHeader,
    count: u32,
    reserved: u32,
    entries: [SyncDirEntry; MAX_SYNC_DIRS],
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
    fn GetLastError() -> u32;
    fn CloseHandle(handle: isize) -> i32;
}

pub struct DriverBridge {
    port: isize,
    send_lock: Mutex<()>,
}

impl Drop for DriverBridge {
    fn drop(&mut self) {
        if self.port != 0 && self.port != -1 {
            unsafe { CloseHandle(self.port) };
        }
    }
}

impl DriverBridge {
    /// 尝试连接 `\FileBellPort`。返回 `Err(hresult)` 便于诊断未加载 / 端口被占用 / 权限不足。
    pub fn try_connect(
        snapshot: Arc<RwLock<RuntimeSnapshot>>,
        db: Arc<Mutex<Database>>,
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
            port,
            send_lock: Mutex::new(()),
        });

        if let Ok(guard) = snapshot.read() {
            let _ = bridge.sync_dirs(&guard);
        }

        let worker_bridge = Arc::clone(&bridge);
        std::thread::Builder::new()
            .name("filebell-driver".to_string())
            .stack_size(256 * 1024)
            .spawn(move || worker_bridge.message_loop(snapshot, db, notifier, approval))
            .ok();
        Ok(bridge)
    }

    /// 将 SQLite 中的启用受保护目录转为 NT 设备路径前缀下发给内核。
    pub fn sync_dirs(&self, snapshot: &RuntimeSnapshot) -> Result<(), String> {
        let mapper = PathMapper::new();
        let mut msg: SyncDirsMsg = unsafe { std::mem::zeroed() };
        msg.header = MessageHeader {
            size: std::mem::size_of::<SyncDirsMsg>() as u32,
            version: FILEBELL_PROTOCOL_VERSION,
            msg_type: FILEBELL_MSG_SYNC_DIRS,
        };

        let mut count = 0usize;
        for dir in snapshot.dirs.iter().filter(|d| d.enabled) {
            if count >= MAX_SYNC_DIRS {
                break;
            }
            let nt_prefix = dos_to_nt_prefix(&dir.path, &mapper);
            let mode = if dir.mode.eq_ignore_ascii_case("protect") {
                FILEBELL_DIR_MODE_PROTECT
            } else {
                FILEBELL_DIR_MODE_OBSERVE
            };
            msg.entries[count].mode = mode;
            copy_utf16(&mut msg.entries[count].prefix, &nt_prefix);
            count += 1;
        }
        msg.count = count as u32;

        let _guard = self.send_lock.lock().unwrap_or_else(|p| p.into_inner());
        let mut returned = 0u32;
        let hr = unsafe {
            FilterSendMessage(
                self.port,
                (&msg as *const SyncDirsMsg) as *const c_void,
                std::mem::size_of::<SyncDirsMsg>() as u32,
                null_mut(),
                0,
                &mut returned,
            )
        };
        if hr < 0 {
            return Err(format!("同步受保护目录到内核驱动失败（HRESULT 0x{:08X}）", hr as u32));
        }
        Ok(())
    }

    fn message_loop(
        &self,
        snapshot: Arc<RwLock<RuntimeSnapshot>>,
        db: Arc<Mutex<Database>>,
        notifier: Arc<Notifier>,
        approval: Arc<ApprovalBroker>,
    ) {
        let mut mapper = PathMapper::new();
        let mut processes = ProcessTable::new();
        let mut session_grants: Vec<SessionGrant> = Vec::new();
        let mut notify_dedupe: HashMap<(i64, String, &'static str), Instant> = HashMap::new();
        let mut packet: Box<KernelGetMessagePacket> =
            Box::new(unsafe { std::mem::zeroed() });
        let event = unsafe { CreateEventW(null_mut(), 1, 0, null()) };
        if event == 0 {
            eprintln!("[内核] CreateEventW 失败，无法启动驱动决策工作线程");
            return;
        }

        println!("[内核] 驱动决策工作线程已就绪（\\FileBellPort）");
        loop {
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
            let hr = unsafe {
                FilterGetMessage(
                    self.port,
                    (packet.as_mut() as *mut KernelGetMessagePacket) as *mut c_void,
                    std::mem::size_of::<KernelGetMessagePacket>() as u32,
                    (&mut ov as *mut Overlapped) as *mut c_void,
                )
            };
            if hr == HRESULT_IO_PENDING {
                let mut transferred = 0u32;
                let ok = unsafe {
                    GetOverlappedResult(
                        self.port,
                        (&mut ov as *mut Overlapped).cast::<c_void>(),
                        &mut transferred,
                        1,
                    )
                };
                if ok == 0 {
                    let err = unsafe { GetLastError() };
                    eprintln!("[内核] GetOverlappedResult 退出：err={err}");
                    break;
                }
            } else if hr < 0 {
                eprintln!("[内核] FilterGetMessage 退出：HRESULT=0x{:08X}", hr as u32);
                break;
            }

            let req = &packet.body;
            if req.header.version != FILEBELL_PROTOCOL_VERSION
                || req.header.msg_type != FILEBELL_MSG_ACCESS_REQUEST
            {
                eprintln!(
                    "[内核] 忽略未知消息：version={} type={} size={}",
                    req.header.version, req.header.msg_type, req.header.size
                );
                continue;
            }

            let nt_path = read_utf16(&req.file_path);
            let dos_path = mapper
                .to_dos_or_refresh(&nt_path)
                .unwrap_or_else(|| nt_path.clone());
            let lower = dos_path.to_lowercase();
            let pid = req.process_id as u32;
            let action = match req.access_kind {
                FILEBELL_ACCESS_WRITE => "write",
                FILEBELL_ACCESS_DELETE => "delete",
                _ => "read",
            };

            let snap = snapshot.read().unwrap_or_else(|p| p.into_inner());
            let matched_dir = snap.match_dir(&lower).cloned();
            let interpreters = snap.settings.interpreters.clone();
            drop(snap);

            let actor = processes.resolve(pid, &interpreters);

            let snap = snapshot.read().unwrap_or_else(|p| p.into_inner());
            let initial_eval = if snap.is_ignored_process(&actor.exe_name)
                || snap.is_windows_shell_noise(&actor.exe_name, &dos_path)
            {
                ProtectEval::Allow("ignore")
            } else if let Some(ref dir) = matched_dir {
                snap.evaluate_protect(dir.id, action, &actor)
            } else {
                ProtectEval::Allow("not_protected")
            };
            drop(snap);

            let (allow, decision_str, source_str, reply_source) = match initial_eval {
                ProtectEval::Allow("ignore") => {
                    (true, "allowed", "ignore", FILEBELL_SOURCE_IGNORE)
                }
                ProtectEval::Allow("not_protected") => {
                    (true, "allowed", "not_protected", FILEBELL_SOURCE_IGNORE)
                }
                ProtectEval::Allow(src) => (true, "allowed", src, FILEBELL_SOURCE_RULE_ALLOW),
                ProtectEval::Deny(src) => (false, "denied", src, FILEBELL_SOURCE_RULE_DENY),
                ProtectEval::Ask(_ask_src) => {
                    let dir = matched_dir.as_ref().expect("matched_dir present for Ask");
                    let now = Instant::now();
                    session_grants.retain(|g| g.expires_at > now);
                    let actor_key = build_actor_key(&actor);

                    if let Some(grant) = session_grants
                        .iter()
                        .find(|g| g.matches(dir.id, action, pid, &actor_key, &actor))
                    {
                        if grant.allow {
                            (true, "allowed", "session_grant", FILEBELL_SOURCE_RULE_ALLOW)
                        } else {
                            (false, "denied", "session_deny", FILEBELL_SOURCE_RULE_DENY)
                        }
                    } else {
                        let prompt = ApprovalPrompt {
                            request_id: req.request_id,
                            pid,
                            action: action.to_string(),
                            dir_path: dir.path.clone(),
                            file_path: dos_path.clone(),
                            actor_type: actor_type_str(actor.actor_type).to_string(),
                            exe_name: actor.exe_name.clone(),
                            exe_path: actor.exe_path.clone(),
                            script_target: actor.script_target.clone(),
                            chain_text: actor.ancestor_chain.join(" → "),
                            is_inline: actor.actor_type == ActorType::Inline,
                            timeout_secs: 28,
                        };
                        match approval.ask(prompt) {
                            None => (false, "denied", "default_deny", FILEBELL_SOURCE_RULE_DENY),
                            Some(ApprovalChoice::AllowOnce) => {
                                session_grants.push(SessionGrant::new(
                                    dir.id,
                                    pid,
                                    actor_key,
                                    actor.exe_name.to_lowercase(),
                                    action != "read",
                                    true,
                                    now + Duration::from_secs(300),
                                ));
                                (true, "allowed", "user_allow_once", FILEBELL_SOURCE_RULE_ALLOW)
                            }
                            Some(ApprovalChoice::DenyOnce) => {
                                session_grants.push(SessionGrant::new(
                                    dir.id,
                                    pid,
                                    actor_key,
                                    actor.exe_name.to_lowercase(),
                                    true,
                                    false,
                                    now + Duration::from_secs(15),
                                ));
                                (false, "denied", "user_deny_once", FILEBELL_SOURCE_RULE_DENY)
                            }
                            Some(ApprovalChoice::AllowAlways) => {
                                if actor.actor_type == ActorType::Inline {
                                    session_grants.push(SessionGrant::new(
                                        dir.id,
                                        pid,
                                        actor_key,
                                        actor.exe_name.to_lowercase(),
                                        action != "read",
                                        true,
                                        now + Duration::from_secs(300),
                                    ));
                                    (true, "allowed", "user_allow_once", FILEBELL_SOURCE_RULE_ALLOW)
                                } else {
                                    persist_approval_rule(&db, &snapshot, dir.id, action, &actor, true);
                                    (true, "allowed", "user_allow_always", FILEBELL_SOURCE_RULE_ALLOW)
                                }
                            }
                            Some(ApprovalChoice::DenyAlways) => {
                                persist_approval_rule(&db, &snapshot, dir.id, action, &actor, false);
                                (false, "denied", "user_deny_always", FILEBELL_SOURCE_RULE_DENY)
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
                },
            };

            let reply_hr = unsafe {
                FilterReplyMessage(
                    self.port,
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
                let mut db_guard = db.lock().unwrap_or_else(|p| p.into_inner());
                db_guard.record_audit(
                    &time,
                    "protect",
                    matched_dir.as_ref().map(|d| d.id),
                    &dos_path,
                    action,
                    decision_str,
                    source_str,
                    pid,
                    &actor,
                    req.desired_access,
                    0,
                );
                drop(db_guard);

                // 通知粒度与审批保持一致：
                // - 已放行、用户刚在弹窗里手动点拒绝、或处于短时去重窗口内，均不再弹冗余气泡；
                // - 仅对后台静默拦截（永久禁止规则 / 无托盘默认拒绝）按「目录+主体+动作」60 秒去重后提示一次。
                let should_toast = !allow
                    && matches!(source_str, "rule_deny" | "default_deny");
                if should_toast {
                    let now = Instant::now();
                    notify_dedupe.retain(|_, exp| *exp > now);
                    let nkey = (
                        matched_dir.as_ref().map(|d| d.id).unwrap_or(0),
                        build_actor_key(&actor),
                        action,
                    );
                    if !notify_dedupe.contains_key(&nkey) {
                        notify_dedupe.insert(nkey, now + Duration::from_secs(60));
                        let display_actor = if actor.script_target.is_empty() {
                            actor.exe_path.clone()
                        } else {
                            format!("{} ({})", actor.exe_name, actor.script_target)
                        };
                        let msg = format!(
                            "v1\t{time}\t{pid}\t[已拦截:{action}] {display_actor}\t{dos_path}\t{:#x}",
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

struct SessionGrant {
    dir_id: i64,
    pid: u32,
    actor_key: String,
    exe_name_lower: String,
    allow_write: bool,
    allow: bool,
    expires_at: Instant,
}

impl SessionGrant {
    fn new(
        dir_id: i64,
        pid: u32,
        actor_key: String,
        exe_name_lower: String,
        allow_write: bool,
        allow: bool,
        expires_at: Instant,
    ) -> Self {
        Self {
            dir_id,
            pid,
            actor_key,
            exe_name_lower,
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
        actor_key: &str,
        actor: &ResolvedActor,
    ) -> bool {
        if self.dir_id != dir_id {
            return false;
        }
        if action != "read" && !self.allow_write {
            return false;
        }
        if self.pid == pid || self.actor_key == actor_key {
            return true;
        }
        // 链路覆盖：若被授权进程出现在当前调用链祖先中，子进程同样继承本次临时授权。
        if !self.exe_name_lower.is_empty()
            && actor
                .ancestor_chain
                .iter()
                .any(|anc| anc.to_lowercase().contains(&self.exe_name_lower))
        {
            return true;
        }
        false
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

fn copy_utf16(dest: &mut [u16], value: &str) {
    if dest.is_empty() {
        return;
    }
    let mut i = 0;
    for unit in value.encode_utf16() {
        if i + 1 >= dest.len() {
            break;
        }
        dest[i] = unit;
        i += 1;
    }
    dest[i] = 0;
}

fn read_utf16(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol_v2_struct_sizes_match_c_header() {
        assert_eq!(std::mem::size_of::<MessageHeader>(), 8);
        assert_eq!(std::mem::size_of::<AccessReply>(), 24);
        assert_eq!(std::mem::size_of::<AccessRequest>(), 3168);
        assert_eq!(std::mem::size_of::<SyncDirEntry>(), 528);
        assert_eq!(std::mem::size_of::<FilterMessageHeader>(), 16);
        assert_eq!(std::mem::size_of::<FilterReplyHeader>(), 16);
    }
}
