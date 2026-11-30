//! 真正执行者（Effective Actor）识别与实时进程表。
//!
//! 解决 Python / Node / PowerShell / CMD / Java 等解释器进程不能只按主程序路径授权的问题：
//! - 维护有界进程表（由 ETW `Kernel-Process` 实时更新，并由 `NtQueryInformationProcess` 兜底）；
//! - 自动解析解释器命令行中的真实脚本路径、模块名或内联命令标记；
//! - 向上回溯父进程构建可读调用链（如 `Code.exe → pwsh.exe → python.exe`）。

use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
const PROCESS_BASIC_INFORMATION: u32 = 0;
const PROCESS_COMMAND_LINE_INFORMATION: u32 = 60;
const CACHE_TTL: Duration = Duration::from_secs(120);
const MAX_CACHE_ENTRIES: usize = 2048;

pub const DEFAULT_INTERPRETERS: &[&str] = &[
    "python.exe",
    "pythonw.exe",
    "py.exe",
    "node.exe",
    "pwsh.exe",
    "powershell.exe",
    "cmd.exe",
    "wscript.exe",
    "cscript.exe",
    "java.exe",
    "javaw.exe",
    "dotnet.exe",
    "ruby.exe",
    "bash.exe",
];

#[repr(C)]
struct UnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: *const u16,
}

#[repr(C)]
struct ProcessBasicInformation {
    exit_status: i32,
    peb_base_address: *mut c_void,
    affinity_mask: usize,
    base_priority: i32,
    unique_process_id: usize,
    inherited_from_unique_process_id: usize,
}

#[repr(C)]
struct FileTime {
    low_date_time: u32,
    high_date_time: u32,
}

#[link(name = "kernel32")]
extern "system" {
    fn OpenProcess(desired_access: u32, inherit_handle: i32, process_id: u32) -> isize;
    fn QueryFullProcessImageNameW(
        process: isize,
        flags: u32,
        buffer: *mut u16,
        size: *mut u32,
    ) -> i32;
    fn GetProcessTimes(
        process: isize,
        creation_time: *mut FileTime,
        exit_time: *mut FileTime,
        kernel_time: *mut FileTime,
        user_time: *mut FileTime,
    ) -> i32;
    fn CloseHandle(handle: isize) -> i32;
}

#[link(name = "ntdll")]
extern "system" {
    fn NtQueryInformationProcess(
        process_handle: isize,
        process_information_class: u32,
        process_information: *mut c_void,
        process_information_length: u32,
        return_length: *mut u32,
    ) -> i32;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActorType {
    Exe,
    Script,
    Module,
    Inline,
}

impl ActorType {
    pub fn as_str(self) -> &'static str {
        match self {
            ActorType::Exe => "exe",
            ActorType::Script => "script",
            ActorType::Module => "module",
            ActorType::Inline => "inline",
        }
    }
}

#[derive(Debug, Clone)]
pub struct ResolvedActor {
    pub actor_type: ActorType,
    pub exe_path: String,
    pub exe_name: String,
    pub script_target: String,
    pub command_line: String,
    pub ancestor_chain: Vec<String>,
}

#[derive(Debug, Clone)]
struct ProcessEntry {
    image_path: String,
    command_line: String,
    parent_pid: u32,
    create_time: u64,
    updated_at: Instant,
    from_etw: bool,
}

pub struct ProcessTable {
    entries: HashMap<u32, ProcessEntry>,
}

impl ProcessTable {
    pub fn new() -> Self {
        Self {
            entries: HashMap::new(),
        }
    }

    pub fn on_process_start(
        &mut self,
        pid: u32,
        parent_pid: u32,
        image_path: String,
        command_line: String,
    ) {
        if pid == 0 {
            return;
        }
        self.prune_if_needed();
        self.entries.insert(
            pid,
            ProcessEntry {
                image_path,
                command_line,
                parent_pid,
                create_time: 0,
                updated_at: Instant::now(),
                from_etw: true,
            },
        );
    }

    pub fn on_process_stop(&mut self, pid: u32) {
        self.entries.remove(&pid);
    }

    /// 解析指定 PID 的真正执行者与父进程调用链。
    pub fn resolve(&mut self, pid: u32, interpreters: &[String]) -> ResolvedActor {
        self.resolve_with_create_time(pid, 0, interpreters)
    }

    /// 带进程创建时间校验的解析（消除 PID 复用导致命中旧缓存的问题）。
    pub fn resolve_with_create_time(
        &mut self,
        pid: u32,
        create_time: u64,
        interpreters: &[String],
    ) -> ResolvedActor {
        let entry = self.get_or_query_with_create_time(pid, create_time);
        let exe_path = if entry.image_path.is_empty() {
            format!("PID {pid}")
        } else {
            entry.image_path.clone()
        };
        let exe_name = basename(&exe_path).to_string();
        let command_line = entry.command_line.clone();

        let (actor_type, script_target) = resolve_actor(&exe_path, &command_line, interpreters);
        let ancestor_chain = self.build_ancestor_chain(pid);

        ResolvedActor {
            actor_type,
            exe_path,
            exe_name,
            script_target,
            command_line,
            ancestor_chain,
        }
    }

    fn get_or_query(&mut self, pid: u32) -> ProcessEntry {
        self.get_or_query_with_create_time(pid, 0)
    }

    fn get_or_query_with_create_time(&mut self, pid: u32, expected_create_time: u64) -> ProcessEntry {
        if let Some(entry) = self.entries.get(&pid) {
            let ct_matches = expected_create_time == 0
                || entry.create_time == 0
                || entry.create_time == expected_create_time;
            if ct_matches && (entry.from_etw || entry.updated_at.elapsed() < CACHE_TTL) {
                return entry.clone();
            }
        }

        let live = query_live_process(pid);
        let entry = ProcessEntry {
            image_path: live.image_path,
            command_line: live.command_line,
            parent_pid: live.parent_pid,
            create_time: if expected_create_time != 0 {
                expected_create_time
            } else {
                live.create_time
            },
            updated_at: Instant::now(),
            from_etw: false,
        };
        self.prune_if_needed();
        self.entries.insert(pid, entry.clone());
        entry
    }

    fn build_ancestor_chain(&mut self, pid: u32) -> Vec<String> {
        let mut chain = Vec::new();
        let mut visited = HashSet::new();
        let mut current = pid;

        for _ in 0..4 {
            if current == 0 || !visited.insert(current) {
                break;
            }
            let entry = self.get_or_query(current);
            let label = if entry.image_path.is_empty() {
                format!("PID {current}")
            } else {
                format!("{} (PID {current})", basename(&entry.image_path))
            };
            chain.push(label);
            if entry.parent_pid == 0 || entry.parent_pid == current {
                break;
            }
            current = entry.parent_pid;
        }

        chain.reverse();
        chain
    }

    fn prune_if_needed(&mut self) {
        if self.entries.len() < MAX_CACHE_ENTRIES {
            return;
        }
        let now = Instant::now();
        self.entries
            .retain(|_, entry| entry.from_etw || now.duration_since(entry.updated_at) < CACHE_TTL);
        if self.entries.len() >= MAX_CACHE_ENTRIES {
            self.entries.clear();
        }
    }
}

struct LiveProcessInfo {
    image_path: String,
    command_line: String,
    parent_pid: u32,
    create_time: u64,
}

fn query_live_process(pid: u32) -> LiveProcessInfo {
    if pid == 0 {
        return LiveProcessInfo {
            image_path: String::new(),
            command_line: String::new(),
            parent_pid: 0,
            create_time: 0,
        };
    }

    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle == 0 {
        return LiveProcessInfo {
            image_path: String::new(),
            command_line: String::new(),
            parent_pid: 0,
            create_time: 0,
        };
    }

    let image_path = query_image_path(handle).unwrap_or_default();
    let command_line = query_command_line(handle).unwrap_or_default();
    let parent_pid = query_parent_pid(handle).unwrap_or(0);
    let create_time = query_create_time(handle).unwrap_or(0);
    unsafe { CloseHandle(handle) };

    LiveProcessInfo {
        image_path,
        command_line,
        parent_pid,
        create_time,
    }
}

fn query_create_time(handle: isize) -> Option<u64> {
    let mut create = FileTime { low_date_time: 0, high_date_time: 0 };
    let mut exit = FileTime { low_date_time: 0, high_date_time: 0 };
    let mut kernel = FileTime { low_date_time: 0, high_date_time: 0 };
    let mut user = FileTime { low_date_time: 0, high_date_time: 0 };
    let ok = unsafe { GetProcessTimes(handle, &mut create, &mut exit, &mut kernel, &mut user) };
    if ok == 0 {
        return None;
    }
    Some(((create.high_date_time as u64) << 32) | (create.low_date_time as u64))
}

fn query_image_path(handle: isize) -> Option<String> {
    let mut buffer = vec![0u16; 1024];
    let mut size = buffer.len() as u32;
    let ok = unsafe { QueryFullProcessImageNameW(handle, 0, buffer.as_mut_ptr(), &mut size) };
    if ok == 0 || size == 0 {
        return None;
    }
    Some(String::from_utf16_lossy(&buffer[..size as usize]))
}

fn query_command_line(handle: isize) -> Option<String> {
    let mut needed = 0u32;
    let _ = unsafe {
        NtQueryInformationProcess(
            handle,
            PROCESS_COMMAND_LINE_INFORMATION,
            std::ptr::null_mut(),
            0,
            &mut needed,
        )
    };
    if needed == 0 || needed > 65_536 {
        return None;
    }

    let mut buffer = vec![0u8; needed as usize];
    let status = unsafe {
        NtQueryInformationProcess(
            handle,
            PROCESS_COMMAND_LINE_INFORMATION,
            buffer.as_mut_ptr() as *mut c_void,
            needed,
            &mut needed,
        )
    };
    if status < 0 {
        return None;
    }

    let us = unsafe { &*(buffer.as_ptr() as *const UnicodeString) };
    if us.buffer.is_null() || us.length == 0 {
        return None;
    }
    let words = unsafe { std::slice::from_raw_parts(us.buffer, (us.length / 2) as usize) };
    Some(String::from_utf16_lossy(words))
}

fn query_parent_pid(handle: isize) -> Option<u32> {
    let mut info: ProcessBasicInformation = unsafe { std::mem::zeroed() };
    let mut returned = 0u32;
    let status = unsafe {
        NtQueryInformationProcess(
            handle,
            PROCESS_BASIC_INFORMATION,
            (&mut info as *mut ProcessBasicInformation) as *mut c_void,
            std::mem::size_of::<ProcessBasicInformation>() as u32,
            &mut returned,
        )
    };
    if status < 0 {
        return None;
    }
    Some(info.inherited_from_unique_process_id as u32)
}

pub fn basename(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

/// 按 Windows 命令行风格切分参数（支持双引号与 `\"` 转义）。
pub fn split_windows_cmdline(cmdline: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut has_token = false;
    let mut chars = cmdline.chars().peekable();

    while let Some(ch) = chars.next() {
        match ch {
            '\\' if chars.peek() == Some(&'"') => {
                chars.next();
                current.push('"');
                has_token = true;
            }
            '"' => {
                in_quotes = !in_quotes;
                has_token = true;
            }
            c if c.is_whitespace() && !in_quotes => {
                if has_token {
                    args.push(std::mem::take(&mut current));
                    has_token = false;
                }
            }
            c => {
                current.push(c);
                has_token = true;
            }
        }
    }
    if has_token {
        args.push(current);
    }
    args
}

/// 根据主程序路径、完整命令行与解释器名单解析真正执行者。
pub fn resolve_actor(
    exe_path: &str,
    command_line: &str,
    interpreters: &[String],
) -> (ActorType, String) {
    let exe_name = basename(exe_path).to_lowercase();
    let is_interpreter = interpreters
        .iter()
        .any(|item| item.eq_ignore_ascii_case(&exe_name));

    if !is_interpreter {
        return (ActorType::Exe, String::new());
    }

    let tokens = split_windows_cmdline(command_line);
    if tokens.len() <= 1 {
        return (ActorType::Inline, "交互式 / 无命令行参数".to_string());
    }
    let args = &tokens[1..];

    let (kind, target) = match exe_name.as_str() {
        "python.exe" | "pythonw.exe" | "py.exe" => parse_python(args),
        "pwsh.exe" | "powershell.exe" => parse_powershell(args),
        "cmd.exe" => parse_cmd(args),
        "node.exe" => parse_node(args),
        "java.exe" | "javaw.exe" => parse_java(args),
        _ => parse_generic_interpreter(args),
    };
    let normalized = if kind == ActorType::Script {
        target.replace('/', "\\")
    } else {
        target
    };
    (kind, normalized)
}

fn parse_python(args: &[String]) -> (ActorType, String) {
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        // py.exe 允许首参指定版本，如 -3 / -3.12
        if arg == "-c" || arg.starts_with("-c") && arg.len() > 2 {
            return (ActorType::Inline, "内联命令 (-c)".to_string());
        }
        if arg == "-m" {
            let module = args.get(i + 1).cloned().unwrap_or_default();
            if module.is_empty() {
                return (ActorType::Inline, "模块参数缺失 (-m)".to_string());
            }
            return (ActorType::Module, format!("-m {module}"));
        }
        if let Some(rest) = arg.strip_prefix("-m") {
            if !rest.is_empty() {
                return (ActorType::Module, format!("-m {rest}"));
            }
        }
        if arg == "-W" || arg == "-X" || arg == "--check-hash-based-pycs" {
            i += 2;
            continue;
        }
        if arg == "-" {
            return (ActorType::Inline, "标准输入脚本 (-)".to_string());
        }
        if arg.starts_with('-') {
            i += 1;
            continue;
        }
        return (ActorType::Script, arg.to_string());
    }
    (ActorType::Inline, "交互式 REPL".to_string())
}

fn parse_powershell(args: &[String]) -> (ActorType, String) {
    let mut i = 0;
    while i < args.len() {
        let lower = args[i].to_lowercase();
        if lower == "-c" || lower == "-command" {
            return (ActorType::Inline, "内联命令 (-Command)".to_string());
        }
        if lower == "-e" || lower == "-ec" || lower == "-enc" || lower == "-encodedcommand" {
            return (ActorType::Inline, "编码命令 (-EncodedCommand)".to_string());
        }
        if lower == "-f" || lower == "-file" {
            if let Some(file) = args.get(i + 1) {
                return (ActorType::Script, file.clone());
            }
            return (ActorType::Inline, "脚本参数缺失 (-File)".to_string());
        }
        if lower == "-executionpolicy" || lower == "-ep" || lower == "-windowstyle" || lower == "-w"
        {
            i += 2;
            continue;
        }
        if lower.starts_with('-') {
            i += 1;
            continue;
        }
        if lower.ends_with(".ps1") {
            return (ActorType::Script, args[i].clone());
        }
        return (ActorType::Inline, "内联脚本命令".to_string());
    }
    (ActorType::Inline, "交互式 PowerShell".to_string())
}

fn parse_cmd(args: &[String]) -> (ActorType, String) {
    let mut i = 0;
    while i < args.len() {
        let lower = args[i].to_lowercase();
        if lower == "/c" || lower == "/k" {
            if let Some(next) = args.get(i + 1) {
                let next_lower = next.to_lowercase();
                if next_lower.ends_with(".bat") || next_lower.ends_with(".cmd") {
                    return (ActorType::Script, next.clone());
                }
            }
            return (ActorType::Inline, format!("内联批处理 ({})", args[i]));
        }
        i += 1;
    }
    (ActorType::Inline, "交互式 CMD".to_string())
}

fn parse_node(args: &[String]) -> (ActorType, String) {
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "-e" || arg == "--eval" || arg == "-p" || arg == "--print" {
            return (ActorType::Inline, format!("内联脚本 ({arg})"));
        }
        if arg == "-r" || arg == "--require" || arg == "--import" {
            i += 2;
            continue;
        }
        if arg.starts_with('-') {
            i += 1;
            continue;
        }
        return (ActorType::Script, arg.to_string());
    }
    (ActorType::Inline, "交互式 Node REPL".to_string())
}

fn parse_java(args: &[String]) -> (ActorType, String) {
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "-jar" {
            if let Some(jar) = args.get(i + 1) {
                return (ActorType::Script, jar.clone());
            }
            return (ActorType::Inline, "缺少 JAR 参数".to_string());
        }
        if arg == "-cp" || arg == "-classpath" || arg == "-p" || arg == "--module-path" {
            i += 2;
            continue;
        }
        if arg.starts_with('-') {
            i += 1;
            continue;
        }
        return (ActorType::Module, arg.to_string());
    }
    (ActorType::Inline, "未知 Java 入口".to_string())
}

fn parse_generic_interpreter(args: &[String]) -> (ActorType, String) {
    for arg in args {
        if arg == "-c" || arg == "-e" {
            return (ActorType::Inline, format!("内联命令 ({arg})"));
        }
        if !arg.starts_with('-') && !arg.starts_with('/') {
            return (ActorType::Script, arg.clone());
        }
    }
    (ActorType::Inline, "交互式解释器".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn default_interps() -> Vec<String> {
        DEFAULT_INTERPRETERS
            .iter()
            .map(|s| s.to_string())
            .collect()
    }

    #[test]
    fn split_cmdline_preserves_quoted_spaces() {
        let parts = split_windows_cmdline(
            r#""C:\Program Files\Python312\python.exe" -u "D:\my scripts\sync data.py" --fast"#,
        );
        assert_eq!(
            parts,
            vec![
                r"C:\Program Files\Python312\python.exe",
                "-u",
                r"D:\my scripts\sync data.py",
                "--fast"
            ]
        );
    }

    #[test]
    fn python_script_module_and_inline_are_distinguished() {
        let interps = default_interps();

        let (t1, s1) = resolve_actor(
            r"C:\Python312\python.exe",
            r#"C:\Python312\python.exe -u "D:\tools\finance backup.py" --inc"#,
            &interps,
        );
        assert_eq!(t1, ActorType::Script);
        assert_eq!(s1, r"D:\tools\finance backup.py");

        let (t2, s2) = resolve_actor(
            r"C:\Python312\python.exe",
            r"C:\Python312\python.exe -m pytest tests/",
            &interps,
        );
        assert_eq!(t2, ActorType::Module);
        assert_eq!(s2, "-m pytest");

        let (t3, s3) = resolve_actor(
            r"C:\Python312\python.exe",
            r#"python.exe -c "print(open('secret.txt').read())""#,
            &interps,
        );
        assert_eq!(t3, ActorType::Inline);
        assert!(s3.contains("-c"));
    }

    #[test]
    fn powershell_and_regular_exe() {
        let interps = default_interps();

        let (t1, s1) = resolve_actor(
            r"C:\Program Files\PowerShell\7\pwsh.exe",
            r"pwsh.exe -NoProfile -ExecutionPolicy Bypass -File D:\ops\deploy.ps1",
            &interps,
        );
        assert_eq!(t1, ActorType::Script);
        assert_eq!(s1, r"D:\ops\deploy.ps1");

        let (t2, _) = resolve_actor(
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            r"powershell.exe -EncodedCommand SQBFAFgA",
            &interps,
        );
        assert_eq!(t2, ActorType::Inline);

        let (t3, s3) = resolve_actor(
            r"C:\Windows\System32\notepad.exe",
            r"notepad.exe C:\FileBellTest\secret.txt",
            &interps,
        );
        assert_eq!(t3, ActorType::Exe);
        assert!(s3.is_empty());
    }
}
