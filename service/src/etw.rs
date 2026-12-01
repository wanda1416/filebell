//! ETW 观察模式：同时订阅
//! - `Microsoft-Windows-Kernel-File`（Create 事件）
//! - `Microsoft-Windows-Kernel-Process`（ProcessStart / ProcessStop，用于维护实时进程表与命令行）
//!
//! 纯用户态，不挂载驱动、不拦截任何 I/O；结构体布局对齐 x64。

use std::cell::RefCell;
use std::ffi::{c_void, OsStr};
use std::iter::once;
use std::os::windows::ffi::OsStrExt;
use std::ptr::{null, null_mut};
use std::thread::JoinHandle;

pub const SESSION_NAME: &str = "FileBell-Observe";

pub const KERNEL_FILE_PROVIDER: Guid = Guid::new(
    0xEDD0_8927,
    0x9CC4,
    0x4E65,
    [0xB9, 0x70, 0xC2, 0x56, 0x0F, 0xB5, 0xC2, 0x89],
);

pub const KERNEL_PROCESS_PROVIDER: Guid = Guid::new(
    0x22FB_2CD6,
    0x0E7B,
    0x422B,
    [0xA0, 0xC7, 0x2F, 0xAD, 0x1F, 0xD0, 0xE7, 0x16],
);

const SESSION_GUID: Guid = Guid::new(
    0x7A35_2E61,
    0x4C0B,
    0x4B7E,
    [0x9C, 0x11, 0x3D, 0x5A, 0x8E, 0x42, 0x6F, 0x21],
);

/// 文件 Provider：Create 事件需要同时订阅 FILENAME 关键字，否则事件里取不到 FileName。
/// ID 10/11（NameCreate/NameDelete）仍会被投递，但在 `is_create_event` 里提前过滤，不做 TDH 解析。
const KERNEL_FILE_KEYWORD_FILENAME: u64 = 0x10;
const KERNEL_FILE_KEYWORD_CREATE: u64 = 0x80;
const ENABLED_FILE_KEYWORDS: u64 = KERNEL_FILE_KEYWORD_FILENAME | KERNEL_FILE_KEYWORD_CREATE;

/// 进程 Provider：只启用 WINEVENT_KEYWORD_PROCESS (0x10)。
const KERNEL_PROCESS_KEYWORD_PROCESS: u64 = 0x10;

const ERROR_SUCCESS: u32 = 0;
const ERROR_ACCESS_DENIED: u32 = 5;
const ERROR_ALREADY_EXISTS: u32 = 183;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

const WNODE_FLAG_TRACED_GUID: u32 = 0x0002_0000;
const EVENT_TRACE_REAL_TIME_MODE: u32 = 0x0000_0100;
const PROCESS_TRACE_MODE_REAL_TIME: u32 = 0x0000_0100;
const PROCESS_TRACE_MODE_EVENT_RECORD: u32 = 0x1000_0000;

const EVENT_CONTROL_CODE_ENABLE_PROVIDER: u32 = 1;
const TRACE_LEVEL_VERBOSE: u8 = 5;
const TRACE_LEVEL_INFORMATION: u8 = 4;

const EVENT_TRACE_CONTROL_QUERY: u32 = 0;
const EVENT_TRACE_CONTROL_STOP: u32 = 1;

const INVALID_TRACE_HANDLE: u64 = u64::MAX;

/// `FILE_DIRECTORY_FILE`：目录打开不提示，避免资源管理器刷屏。
pub const FILE_DIRECTORY_FILE: u32 = 0x0000_0001;

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Guid {
    pub data1: u32,
    pub data2: u16,
    pub data3: u16,
    pub data4: [u8; 8],
}

impl Guid {
    pub const fn new(data1: u32, data2: u16, data3: u16, data4: [u8; 8]) -> Self {
        Self {
            data1,
            data2,
            data3,
            data4,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct WnodeHeader {
    buffer_size: u32,
    provider_id: u32,
    historical_context: u64,
    timestamp: u64,
    guid: Guid,
    client_context: u32,
    flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct EventTraceProperties {
    wnode: WnodeHeader,
    buffer_size: u32,
    minimum_buffers: u32,
    maximum_buffers: u32,
    maximum_file_size: u32,
    log_file_mode: u32,
    flush_timer: u32,
    enable_flags: u32,
    age_limit: u32,
    number_of_buffers: u32,
    free_buffers: u32,
    events_lost: u32,
    buffers_written: u32,
    log_buffers_lost: u32,
    real_time_buffers_lost: u32,
    logger_thread_id: isize,
    log_file_name_offset: u32,
    logger_name_offset: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct EventTraceHeader {
    size: u16,
    field_type_flags: u16,
    version: u32,
    thread_id: u32,
    process_id: u32,
    timestamp: i64,
    guid: Guid,
    processor_time: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct EventTrace {
    header: EventTraceHeader,
    instance_id: u32,
    parent_instance_id: u32,
    parent_guid: Guid,
    mof_data: *mut c_void,
    mof_length: u32,
    buffer_context: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct TraceLogfileHeader {
    buffer_size: u32,
    version: u32,
    provider_version: u32,
    number_of_processors: u32,
    end_time: i64,
    timer_resolution: u32,
    maximum_file_size: u32,
    log_file_mode: u32,
    buffers_written: u32,
    log_instance_guid: Guid,
    logger_name: *mut u16,
    log_file_name: *mut u16,
    time_zone: [u8; 172],
    boot_time: i64,
    perf_freq: i64,
    start_time: i64,
    reserved_flags: u32,
    buffers_lost: u32,
}

type BufferCallback = Option<unsafe extern "system" fn(*mut EventTraceLogfileW) -> u32>;

#[repr(C)]
#[derive(Clone, Copy)]
struct EventTraceLogfileW {
    log_file_name: *mut u16,
    logger_name: *mut u16,
    current_time: i64,
    buffers_read: u32,
    process_trace_mode: u32,
    current_event: EventTrace,
    logfile_header: TraceLogfileHeader,
    buffer_callback: BufferCallback,
    buffer_size: u32,
    filled: u32,
    events_lost: u32,
    event_record_callback: Option<EventCallback>,
    is_kernel_trace: u32,
    context: *mut c_void,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct EventDescriptor {
    id: u16,
    version: u8,
    channel: u8,
    level: u8,
    opcode: u8,
    task: u16,
    keyword: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct EventHeader {
    size: u16,
    header_type: u16,
    flags: u16,
    event_property: u16,
    thread_id: u32,
    process_id: u32,
    timestamp: i64,
    provider_id: Guid,
    event_descriptor: EventDescriptor,
    kernel_time: u32,
    user_time: u32,
    activity_id: Guid,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct EtwBufferContext {
    processor_index: u16,
    logger_id: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct EventRecord {
    event_header: EventHeader,
    buffer_context: EtwBufferContext,
    extended_data_count: u16,
    user_data_length: u16,
    extended_data: *mut c_void,
    user_data: *mut c_void,
    user_context: *mut c_void,
}

pub type EventCallback = unsafe extern "system" fn(*mut EventRecord);

#[repr(C)]
struct PropertyDataDescriptor {
    property_name: *const u16,
    array_index: u32,
    reserved: u32,
}

#[link(name = "advapi32")]
extern "system" {
    fn StartTraceW(
        session_handle: *mut u64,
        session_name: *const u16,
        properties: *mut EventTraceProperties,
    ) -> u32;
    fn ControlTraceW(
        session_handle: u64,
        session_name: *const u16,
        properties: *mut EventTraceProperties,
        control_code: u32,
    ) -> u32;
    fn EnableTraceEx2(
        session_handle: u64,
        provider_id: *const Guid,
        control_code: u32,
        level: u8,
        match_any_keyword: u64,
        match_all_keyword: u64,
        timeout: u32,
        enable_parameters: *mut c_void,
    ) -> u32;
    fn OpenTraceW(logfile: *mut EventTraceLogfileW) -> u64;
    fn ProcessTrace(
        handle_array: *const u64,
        handle_count: u32,
        start_time: *mut i64,
        end_time: *mut i64,
    ) -> u32;
    fn CloseTrace(trace_handle: u64) -> u32;
}

#[link(name = "tdh")]
extern "system" {
    fn TdhGetPropertySize(
        event: *const EventRecord,
        context_count: u32,
        context: *const c_void,
        property_count: u32,
        property_data: *const PropertyDataDescriptor,
        property_size: *mut u32,
    ) -> u32;
    fn TdhGetProperty(
        event: *const EventRecord,
        context_count: u32,
        context: *const c_void,
        property_count: u32,
        property_data: *const PropertyDataDescriptor,
        buffer_size: u32,
        buffer: *mut u8,
    ) -> u32;
}

#[link(name = "kernel32")]
extern "system" {
    fn GetLastError() -> u32;
}

fn wide(value: &str) -> Vec<u16> {
    OsStr::new(value).encode_wide().chain(once(0)).collect()
}

fn build_properties(name: &[u16]) -> Vec<u64> {
    let props_size = std::mem::size_of::<EventTraceProperties>();
    let total = props_size + name.len() * 2;
    let words = (total + 7) / 8;
    let mut props = vec![0u64; words];
    let base = props.as_mut_ptr() as *mut u8;

    unsafe {
        let p = base as *mut EventTraceProperties;
        (*p).wnode.buffer_size = total as u32;
        (*p).wnode.flags = WNODE_FLAG_TRACED_GUID;
        (*p).wnode.client_context = 1; // QPC 时间戳
        (*p).wnode.guid = SESSION_GUID;
        // BufferSize 的单位是 KB（文档：最小 4，最大 16384）。曾误写成 64 * 1024，
        // 被 ETW 当成 64MB 后钳制到 16MB 上限；实时会话的缓冲区下限又是 2 × CPU
        // 逻辑核（16 核 → 32 个），消费端因此映射 32 × 16MB ≈ 512MB 私有内存。
        (*p).buffer_size = 64;
        (*p).minimum_buffers = 32;
        (*p).maximum_buffers = 64;
        (*p).flush_timer = 1;
        (*p).log_file_mode = EVENT_TRACE_REAL_TIME_MODE;
        (*p).logger_name_offset = props_size as u32;

        let dst = base.add(props_size) as *mut u16;
        for (index, word) in name.iter().enumerate() {
            *dst.add(index) = *word;
        }
    }
    props
}

/// 正在运行的实时 ETW 会话；实现 `Drop` 防止异常退出时会话残留。
pub struct EtwSession {
    name: Vec<u16>,
    props: Vec<u64>,
    handle: u64,
    running: bool,
}

impl Drop for EtwSession {
    fn drop(&mut self) {
        self.stop();
    }
}

impl EtwSession {
    pub fn start() -> Result<Self, String> {
        let name = wide(SESSION_NAME);

        // 用独立缓冲先停掉上次可能残留的同名会话，避免 ControlTraceW 改写后续 StartTraceW 的 props。
        let mut stale_props = build_properties(&name);
        unsafe {
            ControlTraceW(
                0,
                name.as_ptr(),
                stale_props.as_mut_ptr() as *mut EventTraceProperties,
                EVENT_TRACE_CONTROL_STOP,
            );
        }

        let mut props = build_properties(&name);
        let mut handle: u64 = 0;
        let rc = unsafe {
            StartTraceW(
                &mut handle,
                name.as_ptr(),
                props.as_mut_ptr() as *mut EventTraceProperties,
            )
        };
        if rc != ERROR_SUCCESS {
            return Err(format!("StartTraceW 失败（错误 {rc}）{}", error_hint(rc)));
        }

        let rc = unsafe {
            EnableTraceEx2(
                handle,
                &KERNEL_FILE_PROVIDER,
                EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                TRACE_LEVEL_VERBOSE,
                ENABLED_FILE_KEYWORDS,
                0,
                0,
                null_mut(),
            )
        };
        if rc != ERROR_SUCCESS {
            unsafe {
                ControlTraceW(
                    handle,
                    name.as_ptr(),
                    props.as_mut_ptr() as *mut EventTraceProperties,
                    EVENT_TRACE_CONTROL_STOP,
                );
            }
            return Err(format!("启用 Microsoft-Windows-Kernel-File 失败（错误 {rc}）"));
        }

        // 附加启用 Kernel-Process，用于捕获进程启动命令行与父进程链；失败时仅警告降级，不阻断文件监控。
        let proc_rc = unsafe {
            EnableTraceEx2(
                handle,
                &KERNEL_PROCESS_PROVIDER,
                EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                TRACE_LEVEL_INFORMATION,
                KERNEL_PROCESS_KEYWORD_PROCESS,
                0,
                0,
                null_mut(),
            )
        };
        if proc_rc != ERROR_SUCCESS {
            eprintln!("警告：启用 Microsoft-Windows-Kernel-Process 失败（错误 {proc_rc}），将退回实时进程查询");
        }

        Ok(Self {
            name,
            props,
            handle,
            running: true,
        })
    }

    pub fn events_lost(&mut self) -> u32 {
        let p = self.props.as_mut_ptr() as *mut EventTraceProperties;
        let rc = unsafe { ControlTraceW(0, self.name.as_ptr(), p, EVENT_TRACE_CONTROL_QUERY) };
        if rc != ERROR_SUCCESS {
            return 0;
        }
        unsafe { (*p).events_lost }
    }

    pub fn stop(&mut self) {
        if !self.running {
            return;
        }
        let p = self.props.as_mut_ptr() as *mut EventTraceProperties;
        unsafe {
            ControlTraceW(0, self.name.as_ptr(), p, EVENT_TRACE_CONTROL_STOP);
        }
        self.running = false;
        let _ = self.handle;
    }
}

pub struct TraceConsumer {
    name: Vec<u16>,
    #[allow(dead_code)]
    logfile: EventTraceLogfileW,
    handle: u64,
}

pub fn open_consumer(callback: EventCallback, context: *mut c_void) -> Result<TraceConsumer, String> {
    let name = wide(SESSION_NAME);
    let mut logfile: EventTraceLogfileW = unsafe { std::mem::zeroed() };
    logfile.logger_name = name.as_ptr() as *mut u16;
    logfile.process_trace_mode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
    logfile.event_record_callback = Some(callback);
    logfile.context = context;

    let handle = unsafe { OpenTraceW(&mut logfile) };
    if handle == INVALID_TRACE_HANDLE || handle == 0 {
        let code = unsafe { GetLastError() };
        return Err(format!("OpenTraceW 失败（错误 {code}）"));
    }

    Ok(TraceConsumer {
        name,
        logfile,
        handle,
    })
}

unsafe impl Send for TraceConsumer {}

impl TraceConsumer {
    pub fn run(self) -> JoinHandle<u32> {
        std::thread::Builder::new()
            .name("filebell-etw".to_string())
            .stack_size(256 * 1024)
            .spawn(move || {
                let consumer = self;
                let _ = &consumer.name;
                let rc = unsafe { ProcessTrace(&consumer.handle, 1, null_mut(), null_mut()) };
                if rc != ERROR_SUCCESS {
                    eprintln!("ProcessTrace 返回错误 {rc}，ETW 采集已中断");
                }
                unsafe { CloseTrace(consumer.handle) };
                rc
            })
            .expect("无法创建 ETW 消费线程")
    }
}

pub fn provider_id(record: *const EventRecord) -> Guid {
    unsafe { (*record).event_header.provider_id }
}

pub fn is_kernel_file_event(record: *const EventRecord) -> bool {
    provider_id(record) == KERNEL_FILE_PROVIDER
}

pub fn is_kernel_process_event(record: *const EventRecord) -> bool {
    provider_id(record) == KERNEL_PROCESS_PROVIDER
}

pub fn is_process_start_event(record: *const EventRecord) -> bool {
    is_kernel_process_event(record)
        && unsafe { (*record).event_header.event_descriptor.id == 1 }
}

pub fn is_process_stop_event(record: *const EventRecord) -> bool {
    is_kernel_process_event(record)
        && unsafe { (*record).event_header.event_descriptor.id == 2 }
}

/// 事件是否值得按文件 Create 解析：ID 12 或带 CREATE 关键字。
/// ID 13 在 manifest 中是 Cleanup，不在这里处理。
pub fn is_create_event(record: *const EventRecord) -> bool {
    if !is_kernel_file_event(record) {
        return false;
    }
    let header = unsafe { &(*record).event_header };
    let id = header.event_descriptor.id;
    id == 12 || (header.event_descriptor.keyword & KERNEL_FILE_KEYWORD_CREATE) != 0
}

pub fn event_process_id(record: *const EventRecord) -> u32 {
    unsafe { (*record).event_header.process_id }
}

pub fn user_context(record: *const EventRecord) -> *mut c_void {
    unsafe { (*record).user_context }
}

pub fn event_identity(record: *const EventRecord) -> (u16, u64) {
    unsafe {
        let descriptor = (*record).event_header.event_descriptor;
        (descriptor.id, descriptor.keyword)
    }
}

thread_local! {
    /// ETW 回调线程独享的属性缓冲，避免每个事件重新分配。
    static PROPERTY_BUFFER: RefCell<Vec<u8>> = RefCell::new(vec![0u8; 1024]);
}

/// 属性名都很短，直接编码到栈上；超长名字回退到堆。
fn with_property_name<R>(name: &str, f: impl FnOnce(*const u16) -> R) -> Option<R> {
    let mut buffer = [0u16; 32];
    let mut len = 0usize;
    for unit in name.encode_utf16() {
        if len + 1 >= buffer.len() {
            let wide: Vec<u16> = name.encode_utf16().chain(once(0)).collect();
            return Some(f(wide.as_ptr()));
        }
        buffer[len] = unit;
        len += 1;
    }
    buffer[len] = 0;
    Some(f(buffer.as_ptr()))
}

/// 用 TDH 按属性名取 UTF-16 字符串。先直接写入复用缓冲，空间不足时才查询大小。
pub fn property_unicode(record: *const EventRecord, name: &str) -> Option<String> {
    with_property_name(name, |name_ptr| {
        let descriptor = PropertyDataDescriptor {
            property_name: name_ptr,
            array_index: 0,
            reserved: 0,
        };

        PROPERTY_BUFFER.with(|cell| {
            let mut buffer = cell.borrow_mut();
            if buffer.len() < 1024 {
                buffer.resize(1024, 0);
            }

            let mut size = buffer.len() as u32;
            let mut rc = unsafe {
                TdhGetProperty(record, 0, null(), 1, &descriptor, size, buffer.as_mut_ptr())
            };
            if rc == ERROR_INSUFFICIENT_BUFFER {
                let mut needed = 0u32;
                let size_rc = unsafe {
                    TdhGetPropertySize(record, 0, null(), 1, &descriptor, &mut needed)
                };
                if size_rc != ERROR_SUCCESS || needed == 0 || needed > 65_536 {
                    return None;
                }
                buffer.resize(needed as usize, 0);
                size = needed;
                rc = unsafe {
                    TdhGetProperty(record, 0, null(), 1, &descriptor, size, buffer.as_mut_ptr())
                };
            }
            if rc != ERROR_SUCCESS {
                return None;
            }

            let count = size as usize / 2;
            let words = unsafe { std::slice::from_raw_parts(buffer.as_ptr() as *const u16, count) };
            let end = words.iter().position(|&word| word == 0).unwrap_or(count);
            Some(String::from_utf16_lossy(&words[..end]))
        })
    })
    .flatten()
}

pub fn property_u32(record: *const EventRecord, name: &str) -> Option<u32> {
    with_property_name(name, |name_ptr| {
        let descriptor = PropertyDataDescriptor {
            property_name: name_ptr,
            array_index: 0,
            reserved: 0,
        };
        let mut buffer = [0u8; 4];
        let rc = unsafe {
            TdhGetProperty(record, 0, null(), 1, &descriptor, 4, buffer.as_mut_ptr())
        };
        if rc != ERROR_SUCCESS {
            return None;
        }
        Some(u32::from_le_bytes(buffer))
    })
    .flatten()
}

fn error_hint(code: u32) -> &'static str {
    match code {
        ERROR_ACCESS_DENIED => "，需要管理员权限或以 LocalSystem 运行",
        ERROR_ALREADY_EXISTS => "，同名会话已存在",
        _ => "",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn struct_sizes_match_windows_x64() {
        assert_eq!(std::mem::size_of::<WnodeHeader>(), 48);
        assert_eq!(std::mem::size_of::<EventTraceProperties>(), 120);
        assert_eq!(std::mem::size_of::<EventTrace>(), 88);
        assert_eq!(std::mem::size_of::<TraceLogfileHeader>(), 280);
        assert_eq!(std::mem::size_of::<EventTraceLogfileW>(), 448);
        assert_eq!(std::mem::size_of::<EventHeader>(), 80);
        assert_eq!(std::mem::size_of::<EventRecord>(), 112);
    }
}
