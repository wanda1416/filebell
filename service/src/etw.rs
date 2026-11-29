//! ETW 观察模式：实时消费 `Microsoft-Windows-Kernel-File` 的 Create 事件。
//!
//! 纯用户态，不挂载驱动、不拦截任何 I/O；事件是「已经发生」的通知，
//! 因此天然不存在 fail-closed，也不存在卡死应用的可能。
//!
//! 结构体布局对齐 x64 的 `EVENT_TRACE_LOGFILEW` / `EVENT_RECORD`，
//! 字段顺序不能随意调整。

use std::ffi::{c_void, OsStr};
use std::iter::once;
use std::os::windows::ffi::OsStrExt;
use std::ptr::{null, null_mut};
use std::thread::JoinHandle;

pub const SESSION_NAME: &str = "FileBell-Observe";

const KERNEL_FILE_PROVIDER: Guid = Guid::new(
    0xEDD0_8927,
    0x9CC4,
    0x4E65,
    [0xB9, 0x70, 0xC2, 0x56, 0x0F, 0xB5, 0xC2, 0x89],
);

const SESSION_GUID: Guid = Guid::new(
    0x7A35_2E61,
    0x4C0B,
    0x4B7E,
    [0x9C, 0x11, 0x3D, 0x5A, 0x8E, 0x42, 0x6F, 0x21],
);

/// 只启用文件名与 Create 两类关键字，避免全量文件 I/O 事件。
const KERNEL_FILE_KEYWORD_FILENAME: u64 = 0x10;
const KERNEL_FILE_KEYWORD_CREATE: u64 = 0x80;
const ENABLED_KEYWORDS: u64 = KERNEL_FILE_KEYWORD_FILENAME | KERNEL_FILE_KEYWORD_CREATE;

const ERROR_SUCCESS: u32 = 0;
const ERROR_ACCESS_DENIED: u32 = 5;
const ERROR_ALREADY_EXISTS: u32 = 183;

const WNODE_FLAG_TRACED_GUID: u32 = 0x0002_0000;
const EVENT_TRACE_REAL_TIME_MODE: u32 = 0x0000_0100;
const PROCESS_TRACE_MODE_REAL_TIME: u32 = 0x0000_0100;
const PROCESS_TRACE_MODE_EVENT_RECORD: u32 = 0x1000_0000;

const EVENT_CONTROL_CODE_ENABLE_PROVIDER: u32 = 1;
const TRACE_LEVEL_VERBOSE: u8 = 5;

const EVENT_TRACE_CONTROL_QUERY: u32 = 0;
const EVENT_TRACE_CONTROL_STOP: u32 = 1;

const INVALID_TRACE_HANDLE: u64 = u64::MAX;

/// `FILE_DIRECTORY_FILE`：目录打开不提示，避免资源管理器刷屏。
pub const FILE_DIRECTORY_FILE: u32 = 0x0000_0001;

#[repr(C)]
#[derive(Clone, Copy)]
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
    fn StartTraceW(session_handle: *mut u64, session_name: *const u16, properties: *mut EventTraceProperties) -> u32;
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

/// 一个正在运行的实时会话。Drop 前必须调用 `stop`，否则会话会残留。
pub struct EtwSession {
    name: Vec<u16>,
    props: Vec<u64>,
    handle: u64,
    running: bool,
}

impl EtwSession {
    pub fn start() -> Result<Self, String> {
        let name = wide(SESSION_NAME);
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
            (*p).buffer_size = 64 * 1024;
            (*p).minimum_buffers = 4;
            (*p).maximum_buffers = 8;
            // 1 秒刷新一次，保证提示及时又不至于频繁唤醒。
            (*p).flush_timer = 1;
            (*p).log_file_mode = EVENT_TRACE_REAL_TIME_MODE;
            (*p).logger_name_offset = props_size as u32;

            let dst = base.add(props_size) as *mut u16;
            for (index, word) in name.iter().enumerate() {
                *dst.add(index) = *word;
            }
        }

        // 上次异常退出可能留下同名会话，先停掉再建。
        unsafe {
            ControlTraceW(
                0,
                name.as_ptr(),
                base as *mut EventTraceProperties,
                EVENT_TRACE_CONTROL_STOP,
            );
        }

        let mut handle: u64 = 0;
        let rc = unsafe {
            StartTraceW(
                &mut handle,
                name.as_ptr(),
                base as *mut EventTraceProperties,
            )
        };
        if rc != ERROR_SUCCESS {
            return Err(format!(
                "StartTraceW 失败（错误 {rc}）{}",
                error_hint(rc)
            ));
        }

        let rc = unsafe {
            EnableTraceEx2(
                handle,
                &KERNEL_FILE_PROVIDER,
                EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                TRACE_LEVEL_VERBOSE,
                ENABLED_KEYWORDS,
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
                    base as *mut EventTraceProperties,
                    EVENT_TRACE_CONTROL_STOP,
                );
            }
            return Err(format!("启用 Microsoft-Windows-Kernel-File 失败（错误 {rc}）"));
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
        let rc = unsafe {
            ControlTraceW(0, self.name.as_ptr(), p, EVENT_TRACE_CONTROL_QUERY)
        };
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
    /// 必须活到 `ProcessTrace` 结束；字段本身不直接读取。
    #[allow(dead_code)]
    logfile: EventTraceLogfileW,
    handle: u64,
}

/// 打开实时消费者。`context` 会原样出现在每个 `EventRecord::user_context`。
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

/// 只在单独线程里被 `ProcessTrace` 使用，原始指针不跨线程共享。
unsafe impl Send for TraceConsumer {}

impl TraceConsumer {
    /// `ProcessTrace` 阻塞到会话停止；因此单独占一个线程。
    pub fn run(self) -> JoinHandle<u32> {
        std::thread::Builder::new()
            .name("filebell-etw".to_string())
            .stack_size(256 * 1024)
            .spawn(move || {
                // 让 logfile 与 name 的生命周期覆盖整个 ProcessTrace。
                let consumer = self;
                let _ = &consumer.name;
                let rc = unsafe {
                    ProcessTrace(&consumer.handle, 1, null_mut(), null_mut())
                };
                if rc != ERROR_SUCCESS {
                    eprintln!("ProcessTrace 返回错误 {rc}，ETW 采集已中断");
                }
                unsafe { CloseTrace(consumer.handle) };
                rc
            })
            .expect("无法创建 ETW 消费线程")
    }
}

/// 事件是否值得解析：Create（ID 12/13）或带 CREATE 关键字。
pub fn is_create_event(record: *const EventRecord) -> bool {
    let header = unsafe { &(*record).event_header };
    let id = header.event_descriptor.id;
    id == 12 || id == 13 || (header.event_descriptor.keyword & KERNEL_FILE_KEYWORD_CREATE) != 0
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

/// 用 TDH 按属性名取值，避免手写各版本 manifest 的字段偏移。
pub fn property_unicode(record: *const EventRecord, name: &str) -> Option<String> {
    let name_wide: Vec<u16> = name.encode_utf16().chain(once(0)).collect();
    let descriptor = PropertyDataDescriptor {
        property_name: name_wide.as_ptr(),
        array_index: 0,
        reserved: 0,
    };

    let size = property_size(record, &descriptor)?;
    if size == 0 || size > 65_536 {
        return None;
    }

    let mut buffer = vec![0u8; size as usize];
    let rc = unsafe {
        TdhGetProperty(
            record,
            0,
            null(),
            1,
            &descriptor,
            size,
            buffer.as_mut_ptr(),
        )
    };
    if rc != ERROR_SUCCESS {
        return None;
    }

    let count = size as usize / 2;
    let words = unsafe { std::slice::from_raw_parts(buffer.as_ptr() as *const u16, count) };
    let end = words.iter().position(|&word| word == 0).unwrap_or(count);
    Some(String::from_utf16_lossy(&words[..end]))
}

pub fn property_u32(record: *const EventRecord, name: &str) -> Option<u32> {
    let name_wide: Vec<u16> = name.encode_utf16().chain(once(0)).collect();
    let descriptor = PropertyDataDescriptor {
        property_name: name_wide.as_ptr(),
        array_index: 0,
        reserved: 0,
    };

    let size = property_size(record, &descriptor)?;
    if size != 4 {
        return None;
    }

    let mut buffer = [0u8; 4];
    let rc = unsafe {
        TdhGetProperty(record, 0, null(), 1, &descriptor, 4, buffer.as_mut_ptr())
    };
    if rc != ERROR_SUCCESS {
        return None;
    }

    Some(u32::from_le_bytes(buffer))
}

fn property_size(record: *const EventRecord, descriptor: &PropertyDataDescriptor) -> Option<u32> {
    let mut size = 0u32;
    let rc = unsafe { TdhGetPropertySize(record, 0, null(), 1, descriptor, &mut size) };
    if rc != ERROR_SUCCESS {
        return None;
    }
    Some(size)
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
