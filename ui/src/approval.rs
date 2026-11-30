//! 实时审批弹窗客户端（纯原生 Win32，0 额外 UI 框架内存）。
//!
//! 后台线程常连 `\\.\pipe\filebell-approval`，收到内核拦截询问后立即弹出置顶原生窗口，
//! 支持倒计时自动拒绝、临时允许（5 分钟会话缓存）、永久允许（内联脚本自动禁用）、本次拒绝与永久禁止。

use std::cell::RefCell;
use std::ffi::c_void;
use std::iter::once;
use std::os::windows::ffi::OsStrExt;
use std::ptr::{null, null_mut};
use std::sync::Once;
use std::time::Duration;

use serde::{Deserialize, Serialize};

const APPROVAL_PIPE_NAME: &str = r"\\.\pipe\filebell-approval";

const INVALID_HANDLE_VALUE: isize = -1;
const GENERIC_READ: u32 = 0x8000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const OPEN_EXISTING: u32 = 3;
const PIPE_READMODE_MESSAGE: u32 = 0x0000_0002;

const WS_OVERLAPPED: u32 = 0x0000_0000;
const WS_CAPTION: u32 = 0x00C0_0000;
const WS_SYSMENU: u32 = 0x0008_0000;
const WS_VISIBLE: u32 = 0x1000_0000;
const WS_CHILD: u32 = 0x4000_0000;
const WS_TABSTOP: u32 = 0x0001_0000;
const WS_BORDER: u32 = 0x0080_0000;
const WS_VSCROLL: u32 = 0x0020_0000;
const WS_EX_TOPMOST: u32 = 0x0000_0008;
const WS_EX_DLGMODALFRAME: u32 = 0x0000_0001;

const BS_PUSHBUTTON: u32 = 0x0000_0000;
const BS_DEFPUSHBUTTON: u32 = 0x0000_0001;
const ES_MULTILINE: u32 = 0x0004;
const ES_READONLY: u32 = 0x0800;
const ES_AUTOVSCROLL: u32 = 0x0040;

const WM_DESTROY: u32 = 0x0002;
const WM_CLOSE: u32 = 0x0010;
const WM_SETFONT: u32 = 0x0030;
const WM_COMMAND: u32 = 0x0111;
const WM_TIMER: u32 = 0x0113;

const SM_CXSCREEN: i32 = 0;
const SM_CYSCREEN: i32 = 1;
const COLOR_WINDOW: usize = 5;
const TIMER_COUNTDOWN_ID: usize = 1;

const ID_ALLOW_ONCE: usize = 101;
const ID_ALLOW_ALWAYS: usize = 102;
const ID_DENY_ONCE: usize = 103;
const ID_DENY_ALWAYS: usize = 104;

#[repr(C)]
struct WndClassW {
    style: u32,
    lpfn_wnd_proc: Option<unsafe extern "system" fn(isize, u32, usize, isize) -> isize>,
    cb_cls_extra: i32,
    cb_wnd_extra: i32,
    h_instance: isize,
    h_icon: isize,
    h_cursor: isize,
    hbr_background: isize,
    lpsz_menu_name: *const u16,
    lpsz_class_name: *const u16,
}

#[repr(C)]
struct Point {
    x: i32,
    y: i32,
}

#[repr(C)]
struct Msg {
    hwnd: isize,
    message: u32,
    w_param: usize,
    l_param: isize,
    time: u32,
    pt: Point,
}

#[link(name = "kernel32")]
extern "system" {
    fn CreateFileW(
        name: *const u16,
        access: u32,
        share: u32,
        security: *mut c_void,
        disposition: u32,
        flags: u32,
        template: isize,
    ) -> isize;
    fn SetNamedPipeHandleState(
        pipe: isize,
        mode: *mut u32,
        max_collection_count: *mut u32,
        collect_data_timeout: *mut u32,
    ) -> i32;
    fn ReadFile(
        file: isize,
        buffer: *mut c_void,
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
    fn CloseHandle(handle: isize) -> i32;
    fn GetModuleHandleW(module_name: *const u16) -> isize;
}

#[link(name = "user32")]
extern "system" {
    fn GetDC(hwnd: isize) -> isize;
    fn ReleaseDC(hwnd: isize, hdc: isize) -> i32;
    fn RegisterClassW(wc: *const WndClassW) -> u16;
    fn CreateWindowExW(
        ex_style: u32,
        class_name: *const u16,
        window_name: *const u16,
        style: u32,
        x: i32,
        y: i32,
        width: i32,
        height: i32,
        parent: isize,
        menu: isize,
        instance: isize,
        param: *mut c_void,
    ) -> isize;
    fn DefWindowProcW(hwnd: isize, msg: u32, w_param: usize, l_param: isize) -> isize;
    fn DestroyWindow(hwnd: isize) -> i32;
    fn PostQuitMessage(exit_code: i32);
    fn GetMessageW(msg: *mut Msg, hwnd: isize, min_filter: u32, max_filter: u32) -> i32;
    fn TranslateMessage(msg: *const Msg) -> i32;
    fn DispatchMessageW(msg: *const Msg) -> isize;
    fn SetForegroundWindow(hwnd: isize) -> i32;
    fn SetWindowTextW(hwnd: isize, text: *const u16) -> i32;
    fn SendMessageW(hwnd: isize, msg: u32, w_param: usize, l_param: isize) -> isize;
    fn EnableWindow(hwnd: isize, enable: i32) -> i32;
    fn SetTimer(hwnd: isize, id: usize, elapse_ms: u32, proc: *const c_void) -> usize;
    fn KillTimer(hwnd: isize, id: usize) -> i32;
    fn GetSystemMetrics(index: i32) -> i32;
    fn LoadCursorW(instance: isize, cursor_name: *const u16) -> isize;
}

#[link(name = "gdi32")]
extern "system" {
    fn CreateFontW(
        height: i32,
        width: i32,
        escapement: i32,
        orientation: i32,
        weight: i32,
        italic: u32,
        underline: u32,
        strike_out: u32,
        char_set: u32,
        out_precision: u32,
        clip_precision: u32,
        quality: u32,
        pitch_and_family: u32,
        face_name: *const u16,
    ) -> isize;
    fn DeleteObject(obj: isize) -> i32;
    fn GetDeviceCaps(hdc: isize, index: i32) -> i32;
}

const LOGPIXELSX: i32 = 88;

fn dpi_scale(val: i32, dpi: i32) -> i32 {
    (val * dpi + 48) / 96
}

#[derive(Debug, Deserialize)]
struct ApprovalPrompt {
    request_id: u64,
    pid: u32,
    action: String,
    dir_path: String,
    file_path: String,
    #[allow(dead_code)]
    actor_type: String,
    exe_name: String,
    exe_path: String,
    script_target: String,
    chain_text: String,
    is_inline: bool,
    timeout_secs: u32,
}

#[derive(Debug, Serialize)]
struct ApprovalReply<'a> {
    request_id: u64,
    choice: &'a str,
}

struct DialogState {
    choice: &'static str,
    remaining_secs: u32,
    countdown_hwnd: isize,
}

thread_local! {
    static ACTIVE_DIALOG: RefCell<Option<DialogState>> = const { RefCell::new(None) };
}

static REGISTER_CLASS: Once = Once::new();

pub fn spawn() {
    std::thread::Builder::new()
        .name("filebell-approval-ui".to_string())
        .stack_size(256 * 1024)
        .spawn(client_loop)
        .ok();
}

fn wide(s: &str) -> Vec<u16> {
    std::ffi::OsStr::new(s).encode_wide().chain(once(0)).collect()
}

fn client_loop() {
    let pipe_name = wide(APPROVAL_PIPE_NAME);
    let mut buf = vec![0u8; 16 * 1024];

    loop {
        let pipe = unsafe {
            CreateFileW(
                pipe_name.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                null_mut(),
                OPEN_EXISTING,
                0,
                0,
            )
        };
        if pipe == INVALID_HANDLE_VALUE || pipe == 0 {
            std::thread::sleep(Duration::from_secs(2));
            continue;
        }

        let mut mode = PIPE_READMODE_MESSAGE;
        unsafe { SetNamedPipeHandleState(pipe, &mut mode, null_mut(), null_mut()) };

        loop {
            let mut bytes_read = 0u32;
            let ok = unsafe {
                ReadFile(
                    pipe,
                    buf.as_mut_ptr().cast::<c_void>(),
                    buf.len() as u32,
                    &mut bytes_read,
                    null_mut(),
                )
            };
            if ok == 0 || bytes_read == 0 {
                break;
            }

            let Ok(prompt) = serde_json::from_slice::<ApprovalPrompt>(&buf[..bytes_read as usize])
            else {
                continue;
            };

            let choice = show_approval_dialog(&prompt);
            let reply = ApprovalReply {
                request_id: prompt.request_id,
                choice,
            };
            if let Ok(bytes) = serde_json::to_vec(&reply) {
                let mut written = 0u32;
                let wok = unsafe {
                    WriteFile(
                        pipe,
                        bytes.as_ptr(),
                        bytes.len() as u32,
                        &mut written,
                        null_mut(),
                    )
                };
                unsafe { FlushFileBuffers(pipe) };
                if wok == 0 {
                    break;
                }
            }
        }

        unsafe { CloseHandle(pipe) };
        std::thread::sleep(Duration::from_secs(1));
    }
}

fn show_approval_dialog(prompt: &ApprovalPrompt) -> &'static str {
    let instance = unsafe { GetModuleHandleW(null()) };
    let class_name = wide("FileBellApprovalDialog");

    REGISTER_CLASS.call_once(|| {
        let wc = WndClassW {
            style: 0,
            lpfn_wnd_proc: Some(dialog_proc),
            cb_cls_extra: 0,
            cb_wnd_extra: 0,
            h_instance: instance,
            h_icon: 0,
            h_cursor: unsafe { LoadCursorW(0, 32512usize as *const u16) },
            hbr_background: (COLOR_WINDOW + 1) as isize,
            lpsz_menu_name: null(),
            lpsz_class_name: class_name.as_ptr(),
        };
        unsafe { RegisterClassW(&wc) };
    });

    let dpi = unsafe {
        let hdc = GetDC(0);
        let d = if hdc != 0 {
            let v = GetDeviceCaps(hdc, LOGPIXELSX);
            ReleaseDC(0, hdc);
            v
        } else {
            96
        };
        if d >= 96 { d } else { 96 }
    };
    let s = |v: i32| dpi_scale(v, dpi);

    let width = s(540);
    let height = s(315);
    let screen_w = unsafe { GetSystemMetrics(SM_CXSCREEN) };
    let screen_h = unsafe { GetSystemMetrics(SM_CYSCREEN) };
    let x = ((screen_w - width) / 2).max(40);
    let y = ((screen_h - height) / 2).max(40);

    let title = wide("Filebell · 受保护目录实时访问审批");
    let hwnd = unsafe {
        CreateWindowExW(
            WS_EX_TOPMOST | WS_EX_DLGMODALFRAME,
            class_name.as_ptr(),
            title.as_ptr(),
            WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_VISIBLE,
            x,
            y,
            width,
            height,
            0,
            0,
            instance,
            null_mut(),
        )
    };
    if hwnd == 0 {
        return "deny_once";
    }

    let font_face = wide("Microsoft YaHei UI");
    let font = unsafe {
        CreateFontW(
            s(-14),
            0,
            0,
            0,
            400,
            0,
            0,
            0,
            1,
            0,
            0,
            5,
            0,
            font_face.as_ptr(),
        )
    };
    let bold_font = unsafe {
        CreateFontW(
            s(-16),
            0,
            0,
            0,
            700,
            0,
            0,
            0,
            1,
            0,
            0,
            5,
            0,
            font_face.as_ptr(),
        )
    };

    let action_cn = match prompt.action.as_str() {
        "write" => "写入 / 修改文件",
        "truncate" => "截断 / 修改文件",
        "delete" => "删除文件",
        "rename" => "重命名 / 移动文件",
        _ => "读取文件",
    };

    let header_text = format!("检测到未授权访问（{action_cn}）");
    let header_hwnd = create_control(
        "STATIC",
        &header_text,
        WS_CHILD | WS_VISIBLE,
        s(18),
        s(14),
        s(300),
        s(24),
        hwnd,
        0,
        instance,
        bold_font,
    );
    let _ = header_hwnd;

    let timeout_secs = prompt.timeout_secs.clamp(5, 30);
    let countdown_text = format!("剩余 {timeout_secs} 秒（超时自动拒绝）");
    let countdown_hwnd = create_control(
        "STATIC",
        &countdown_text,
        WS_CHILD | WS_VISIBLE,
        s(328),
        s(16),
        s(190),
        s(22),
        hwnd,
        0,
        instance,
        font,
    );

    let mut details = String::new();
    details.push_str(&format!("受保护目录：{}\r\n", prompt.dir_path));
    details.push_str(&format!("目标文件：{}\r\n", prompt.file_path));
    details.push_str(&format!("访问程序：{} (PID {})\r\n", prompt.exe_name, prompt.pid));
    if !prompt.exe_path.is_empty() {
        details.push_str(&format!("程序路径：{}\r\n", prompt.exe_path));
    }
    if !prompt.script_target.is_empty() {
        details.push_str(&format!("真实脚本：{}\r\n", prompt.script_target));
    }
    if !prompt.chain_text.is_empty() {
        details.push_str(&format!("调用链：{}\r\n", prompt.chain_text));
    }
    if prompt.is_inline {
        details.push_str("安全提示：内联脚本命令禁止设为「永久允许」，仅可本次放行或拒绝。");
    }

    let _details_hwnd = create_control(
        "EDIT",
        &details,
        WS_CHILD | WS_VISIBLE | WS_BORDER | WS_VSCROLL | ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL,
        s(18),
        s(46),
        s(488),
        s(162),
        hwnd,
        0,
        instance,
        font,
    );

    let _btn_allow_once = create_control(
        "BUTTON",
        "临时允许 (5分钟)",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON,
        s(18),
        s(224),
        s(130),
        s(34),
        hwnd,
        ID_ALLOW_ONCE,
        instance,
        font,
    );
    let btn_allow_always = create_control(
        "BUTTON",
        "永久允许",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
        s(156),
        s(224),
        s(104),
        s(34),
        hwnd,
        ID_ALLOW_ALWAYS,
        instance,
        font,
    );
    if prompt.is_inline && btn_allow_always != 0 {
        unsafe { EnableWindow(btn_allow_always, 0) };
    }
    let _btn_deny_once = create_control(
        "BUTTON",
        "本次拒绝",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
        s(286),
        s(224),
        s(106),
        s(34),
        hwnd,
        ID_DENY_ONCE,
        instance,
        font,
    );
    let _btn_deny_always = create_control(
        "BUTTON",
        "永久禁止",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
        s(400),
        s(224),
        s(106),
        s(34),
        hwnd,
        ID_DENY_ALWAYS,
        instance,
        font,
    );

    ACTIVE_DIALOG.with(|slot| {
        *slot.borrow_mut() = Some(DialogState {
            choice: "deny_once",
            remaining_secs: timeout_secs,
            countdown_hwnd,
        });
    });

    unsafe {
        SetTimer(hwnd, TIMER_COUNTDOWN_ID, 1000, null());
        SetForegroundWindow(hwnd);
    }

    let mut msg = Msg {
        hwnd: 0,
        message: 0,
        w_param: 0,
        l_param: 0,
        time: 0,
        pt: Point { x: 0, y: 0 },
    };
    while unsafe { GetMessageW(&mut msg, 0, 0, 0) } > 0 {
        unsafe {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }

    if font != 0 {
        unsafe { DeleteObject(font) };
    }
    if bold_font != 0 {
        unsafe { DeleteObject(bold_font) };
    }

    ACTIVE_DIALOG.with(|slot| {
        slot.borrow_mut()
            .take()
            .map(|s| s.choice)
            .unwrap_or("deny_once")
    })
}

#[allow(clippy::too_many_arguments)]
fn create_control(
    class_name: &str,
    text: &str,
    style: u32,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    parent: isize,
    id: usize,
    instance: isize,
    font: isize,
) -> isize {
    let cls = wide(class_name);
    let txt = wide(text);
    let hwnd = unsafe {
        CreateWindowExW(
            0,
            cls.as_ptr(),
            txt.as_ptr(),
            style,
            x,
            y,
            w,
            h,
            parent,
            id as isize,
            instance,
            null_mut(),
        )
    };
    if hwnd != 0 && font != 0 {
        unsafe { SendMessageW(hwnd, WM_SETFONT, font as usize, 1) };
    }
    hwnd
}

unsafe extern "system" fn dialog_proc(
    hwnd: isize,
    msg: u32,
    w_param: usize,
    l_param: isize,
) -> isize {
    match msg {
        WM_COMMAND => {
            let id = w_param & 0xFFFF;
            let chosen = match id {
                ID_ALLOW_ONCE => Some("allow_once"),
                ID_ALLOW_ALWAYS => Some("allow_always"),
                ID_DENY_ONCE => Some("deny_once"),
                ID_DENY_ALWAYS => Some("deny_always"),
                _ => None,
            };
            if let Some(choice) = chosen {
                ACTIVE_DIALOG.with(|slot| {
                    if let Some(state) = slot.borrow_mut().as_mut() {
                        state.choice = choice;
                    }
                });
                KillTimer(hwnd, TIMER_COUNTDOWN_ID);
                DestroyWindow(hwnd);
                return 0;
            }
            DefWindowProcW(hwnd, msg, w_param, l_param)
        }
        WM_TIMER => {
            if w_param == TIMER_COUNTDOWN_ID {
                let mut expired = false;
                ACTIVE_DIALOG.with(|slot| {
                    if let Some(state) = slot.borrow_mut().as_mut() {
                        if state.remaining_secs <= 1 {
                            expired = true;
                        } else {
                            state.remaining_secs -= 1;
                            let text = wide(&format!(
                                "剩余 {} 秒（超时自动拒绝）",
                                state.remaining_secs
                            ));
                            SetWindowTextW(state.countdown_hwnd, text.as_ptr());
                        }
                    }
                });
                if expired {
                    KillTimer(hwnd, TIMER_COUNTDOWN_ID);
                    DestroyWindow(hwnd);
                }
                return 0;
            }
            DefWindowProcW(hwnd, msg, w_param, l_param)
        }
        WM_CLOSE => {
            KillTimer(hwnd, TIMER_COUNTDOWN_ID);
            DestroyWindow(hwnd);
            0
        }
        WM_DESTROY => {
            PostQuitMessage(0);
            0
        }
        _ => DefWindowProcW(hwnd, msg, w_param, l_param),
    }
}
