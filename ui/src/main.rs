//! Filebell 托盘程序（原生 Win32，单进程）。
//!
//! 当前为观察模式：通过命名管道接收服务推送的「文件被打开」提示，
//! 用托盘气泡提醒用户；不弹授权窗口，也不阻止访问。
//!
//! 托盘进程保持纯原生 Win32、低内存；主窗口是独立进程（Slint），
//! 按需启动、关闭即退出，框架占用的内存随进程释放。

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod approval;
mod pipe;
mod shared;

use std::iter::once;
use std::os::windows::ffi::OsStrExt;
use std::sync::atomic::{AtomicIsize, AtomicU32, AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use windows::core::PCWSTR;
use windows::Win32::Foundation::{HINSTANCE, HWND, LPARAM, LRESULT, POINT, WPARAM};
use windows::Win32::Graphics::Gdi::HBRUSH;
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::Shell::{
    Shell_NotifyIconW, ShellExecuteW, NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_TIP, NIIF_INFO, NIM_ADD,
    NIM_DELETE, NIM_MODIFY, NOTIFYICONDATAW,
};
use windows::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreateIconFromResourceEx, CreatePopupMenu, CreateWindowExW, DefWindowProcW,
    DestroyMenu, DestroyWindow, DispatchMessageW, FindWindowW, GetCursorPos, GetMessageW,
    LoadIconW, MessageBoxW, PostMessageW, PostQuitMessage, RegisterClassW, RegisterWindowMessageW,
    SetForegroundWindow, ShowWindow, TrackPopupMenu, TranslateMessage, HCURSOR, HICON,
    IDI_APPLICATION, IDYES, IMAGE_FLAGS, MB_ICONINFORMATION, MB_ICONWARNING, MB_OK, MB_YESNO,
    MF_SEPARATOR, MF_STRING, MSG,
    SW_RESTORE, SW_SHOWNORMAL, TPM_BOTTOMALIGN, TPM_LEFTALIGN, TPM_RETURNCMD, TPM_RIGHTBUTTON,
    WM_APP, WM_DESTROY, WM_LBUTTONDBLCLK, WM_NULL, WM_RBUTTONUP, WNDCLASSW, WS_OVERLAPPED,
};

const TRAY_ICON_ID: u32 = 1;
const WM_TRAYICON: u32 = WM_APP + 1;
const IDM_MAIN: usize = 999;
const TRAY_MUTEX_NAME: &str = "Local\\FileBellTraySingleInstance";
const ERROR_ALREADY_EXISTS: u32 = 183;

/// 编进二进制的应用图标（assets/logo/filebell.ico）。
const APP_ICON_ICO: &[u8] = include_bytes!("../../assets/logo/filebell.ico");

/// 从 ICO 里挑面积最大的一帧交给 user32，避免运行时依赖外部图标文件。
fn app_icon() -> Option<HICON> {
    let count = u16::from_le_bytes([*APP_ICON_ICO.get(4)?, *APP_ICON_ICO.get(5)?]) as usize;
    let mut best: Option<(u32, usize, usize)> = None;
    for index in 0..count {
        let entry = 6 + index * 16;
        let side = match *APP_ICON_ICO.get(entry)? {
            0 => 256u32, // ICO 规范里 0 表示 256
            width => width as u32,
        };
        let size = u32::from_le_bytes([
            *APP_ICON_ICO.get(entry + 8)?,
            *APP_ICON_ICO.get(entry + 9)?,
            *APP_ICON_ICO.get(entry + 10)?,
            *APP_ICON_ICO.get(entry + 11)?,
        ]) as usize;
        let offset = u32::from_le_bytes([
            *APP_ICON_ICO.get(entry + 12)?,
            *APP_ICON_ICO.get(entry + 13)?,
            *APP_ICON_ICO.get(entry + 14)?,
            *APP_ICON_ICO.get(entry + 15)?,
        ]) as usize;
        if offset.checked_add(size)? > APP_ICON_ICO.len() {
            continue;
        }
        if best.map_or(true, |(area, _, _)| side * side > area) {
            best = Some((side * side, offset, size));
        }
    }
    let (_, offset, size) = best?;
    unsafe {
        CreateIconFromResourceEx(&APP_ICON_ICO[offset..offset + size], true, 0x0003_0000, 0, 0, IMAGE_FLAGS(0))
            .ok()
    }
}

#[link(name = "kernel32")]
extern "system" {
    fn CreateMutexW(
        attributes: *mut std::ffi::c_void,
        initial_owner: i32,
        name: *const u16,
    ) -> isize;
    fn GetLastError() -> u32;
}

/// 确保托盘程序只运行一个实例，避免出现多个托盘图标或争抢单实例管道。
fn acquire_single_instance() -> bool {
    let name = wide(TRAY_MUTEX_NAME);
    let handle = unsafe { CreateMutexW(std::ptr::null_mut(), 0, name.as_ptr()) };
    if handle == 0 {
        return true;
    }
    (unsafe { GetLastError() }) != ERROR_ALREADY_EXISTS
}
const IDM_TIPS: usize = 1000;
const IDM_ABOUT: usize = 1001;
const IDM_EXIT: usize = 1002;
const IDM_LOGS: usize = 1003;
const IDM_START_SERVICE: usize = 1004;

/// 资源管理器重启后系统广播的消息，收到后要重新加托盘图标。
static TASKBAR_CREATED: AtomicU32 = AtomicU32::new(0);
static TRAY_ICON: AtomicIsize = AtomicIsize::new(0);

fn wide(value: &str) -> Vec<u16> {
    std::ffi::OsStr::new(value).encode_wide().chain(once(0)).collect()
}

fn copy_wide(dest: &mut [u16], value: &str) {
    let encoded = wide(value);
    let len = encoded.len().min(dest.len());
    dest[..len].copy_from_slice(&encoded[..len]);
    if len == dest.len() {
        dest[len - 1] = 0;
    }
}

fn add_tray_icon(hwnd: HWND, icon: HICON) {
    let mut data: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
    data.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
    data.hWnd = hwnd;
    data.uID = TRAY_ICON_ID;
    data.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
    data.uCallbackMessage = WM_TRAYICON;
    data.hIcon = icon;
    copy_wide(&mut data.szTip, "Filebell · 文件门铃运行中");
    unsafe {
        let _ = Shell_NotifyIconW(NIM_ADD, &data);
    }
}

fn show_balloon(hwnd: HWND, title: &str, text: &str) {
    let mut data: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
    data.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
    data.hWnd = hwnd;
    data.uID = TRAY_ICON_ID;
    data.uFlags = NIF_INFO;
    data.Anonymous.uTimeout = 10_000;
    data.dwInfoFlags = NIIF_INFO;
    copy_wide(&mut data.szInfoTitle, title);
    copy_wide(&mut data.szInfo, text);

    unsafe {
        let _ = Shell_NotifyIconW(NIM_MODIFY, &data);
    }
}

static LAST_BALLOON_MS: AtomicU64 = AtomicU64::new(0);

fn show_pending_alerts(hwnd: HWND) {
    // 全局气泡节流（10 秒内最多弹 1 条），避免 Windows 通知中心排队连弹；
    // 冷却期内暂不取走队列，冷却结束后一次性汇总提示。
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let prev = LAST_BALLOON_MS.load(Ordering::Relaxed);
    if now_ms.saturating_sub(prev) < 10_000 {
        return;
    }

    let alerts = pipe::take_alerts();
    let Some(alert) = alerts.last() else {
        return;
    };
    LAST_BALLOON_MS.store(now_ms, Ordering::Relaxed);

    let is_blocked = alert.process.starts_with("[已拦截:");
    let process = if is_blocked {
        alert.process.as_str()
    } else {
        alert
            .process
            .rsplit(['\\', '/'])
            .next()
            .unwrap_or(&alert.process)
    };

    let mut body = format!(
        "{process}（PID {}）\n{}\n时间：{}",
        alert.pid, alert.file, alert.time
    );
    if alerts.len() > 1 {
        body.push_str(&format!("\n另有 {} 条，详见行为审计", alerts.len() - 1));
    }
    if !is_blocked {
        body.push_str("\n观察模式：仅提示，未阻止访问");
    }

    let title = if is_blocked {
        "Filebell · 已拦截受保护文件访问"
    } else {
        "Filebell · 文件访问提示"
    };
    show_balloon(hwnd, title, &body);
}

fn remove_tray_icon(hwnd: HWND) {
    let mut data: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
    data.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
    data.hWnd = hwnd;
    data.uID = TRAY_ICON_ID;

    unsafe {
        let _ = Shell_NotifyIconW(NIM_DELETE, &data);
    }
}

fn show_about(hwnd: HWND) {
    let text = wide(&format!(
        "Filebell {} · 文件门铃\r\n\r\n\
         原生双进程低内存架构（纯 Win32 托盘常驻约 9MB，主窗口关窗即释放内存）。\r\n\
         · 默认模式：用户态 ETW 观察提示与 SQLite 审计\r\n\
         · 内核保护模式（实验）：需本地自签名加载 Minifilter 驱动，默认不启用\r\n\r\n\
         数据与日志目录：%ProgramData%\\Filebell",
        env!("CARGO_PKG_VERSION")
    ));
    let caption = wide("关于 Filebell");

    unsafe {
        MessageBoxW(
            Some(hwnd),
            PCWSTR(text.as_ptr()),
            PCWSTR(caption.as_ptr()),
            MB_OK | MB_ICONINFORMATION,
        );
    }
}

fn show_tips(hwnd: HWND) {
    let data = shared::data_dir();
    let logs = shared::logs_dir();
    let text = wide(&format!(
        "Filebell 常驻在托盘，默认处于观察模式（仅提示，不阻止访问）。\r\n\r\n\
         · 文件命中受保护目录时，托盘会弹气泡并记录行为审计\r\n\
         · 右键图标：打开主窗口 / 使用提示 / 打开日志目录 / 关于 / 退出\r\n\
         · 主窗口关闭后托盘继续常驻，不占用 UI 框架内存\r\n\
         · 若需真正拦截未授权读写删，可部署可选内核驱动进入 PROTECT 模式\r\n\r\n\
         数据目录：{}\r\n\
         日志目录：{}",
        data.display(),
        logs.display()
    ));
    let caption = wide("Filebell 使用提示");

    unsafe {
        MessageBoxW(
            Some(hwnd),
            PCWSTR(text.as_ptr()),
            PCWSTR(caption.as_ptr()),
            MB_OK | MB_ICONINFORMATION,
        );
    }
}

pub(crate) fn open_log_dir(hwnd: HWND) {
    let dir = shared::logs_dir();
    let _ = std::fs::create_dir_all(&dir);

    let operation = wide("open");
    let path = wide(&dir.to_string_lossy());

    unsafe {
        ShellExecuteW(
            Some(hwnd),
            PCWSTR(operation.as_ptr()),
            PCWSTR(path.as_ptr()),
            PCWSTR::null(),
            PCWSTR::null(),
            SW_SHOWNORMAL,
        );
    }
}

static LAST_LAUNCH_MS: AtomicU64 = AtomicU64::new(0);

/// 打开主窗口：已有窗口就激活，没有就启动独立的 Slint 进程（带防抖避免快点多开）。
fn launch_window() {
    let title = wide("Filebell · 文件门铃");
    let existing = unsafe { FindWindowW(PCWSTR::null(), PCWSTR(title.as_ptr())) };

    if let Ok(existing) = existing {
        unsafe {
            let _ = ShowWindow(existing, SW_RESTORE);
            let _ = SetForegroundWindow(existing);
        }
        return;
    }

    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let prev = LAST_LAUNCH_MS.load(Ordering::Relaxed);
    if now_ms.saturating_sub(prev) < 1200 {
        return;
    }
    LAST_LAUNCH_MS.store(now_ms, Ordering::Relaxed);

    let Ok(current) = std::env::current_exe() else {
        message_box("无法定位 Filebell 托盘程序路径。");
        return;
    };
    let Some(dir) = current.parent() else {
        message_box("无法定位 Filebell 托盘程序所在目录。");
        return;
    };

    let exe = dir.join("filebell-window.exe");
    if let Err(error) = std::process::Command::new(&exe).spawn() {
        LAST_LAUNCH_MS.store(0, Ordering::Relaxed);
        message_box(&format!(
            "无法打开主窗口：{error}\r\n\r\n请确认 filebell-window.exe 与托盘程序在同一目录：\r\n{}",
            exe.display()
        ));
    }
}

fn message_box(text: &str) {
    let body = wide(text);
    let caption = wide("Filebell");

    unsafe {
        MessageBoxW(
            None,
            PCWSTR(body.as_ptr()),
            PCWSTR(caption.as_ptr()),
            MB_OK | MB_ICONINFORMATION,
        );
    }
}

/// 退出前确认是否连同后台服务一起停止。
fn confirm_stop_service() -> bool {
    let body = wide("退出 Filebell 将同时停止后台服务，受保护目录不再被监控。\r\n\r\n确定退出吗？");
    let caption = wide("退出 Filebell");

    unsafe {
        MessageBoxW(
            None,
            PCWSTR(body.as_ptr()),
            PCWSTR(caption.as_ptr()),
            MB_YESNO | MB_ICONWARNING,
        ) == IDYES
    }
}

fn show_menu(hwnd: HWND) {
    unsafe {
        let Ok(menu) = CreatePopupMenu() else {
            return;
        };

        let main_window = wide("打开主窗口");
        let start_service = wide("启动后台服务");
        let tips = wide("使用提示");
        let logs = wide("打开日志目录");
        let about = wide("关于 Filebell");
        let exit = wide("退出");

        let _ = AppendMenuW(menu, MF_STRING, IDM_MAIN, PCWSTR(main_window.as_ptr()));
        if !shared::service_running() {
            let _ = AppendMenuW(
                menu,
                MF_STRING,
                IDM_START_SERVICE,
                PCWSTR(start_service.as_ptr()),
            );
        }
        let _ = AppendMenuW(menu, MF_SEPARATOR, 0, PCWSTR::null());
        let _ = AppendMenuW(menu, MF_STRING, IDM_TIPS, PCWSTR(tips.as_ptr()));
        let _ = AppendMenuW(menu, MF_STRING, IDM_LOGS, PCWSTR(logs.as_ptr()));
        let _ = AppendMenuW(menu, MF_SEPARATOR, 0, PCWSTR::null());
        let _ = AppendMenuW(menu, MF_STRING, IDM_ABOUT, PCWSTR(about.as_ptr()));
        let _ = AppendMenuW(menu, MF_SEPARATOR, 0, PCWSTR::null());
        let _ = AppendMenuW(menu, MF_STRING, IDM_EXIT, PCWSTR(exit.as_ptr()));

        let mut point = POINT::default();
        let _ = GetCursorPos(&mut point);
        let _ = SetForegroundWindow(hwnd);

        let command = TrackPopupMenu(
            menu,
            TPM_RETURNCMD | TPM_RIGHTBUTTON | TPM_LEFTALIGN | TPM_BOTTOMALIGN,
            point.x,
            point.y,
            None,
            hwnd,
            None,
        );

        let _ = DestroyMenu(menu);
        let _ = PostMessageW(Some(hwnd), WM_NULL, WPARAM(0), LPARAM(0));

        match command.0 as usize {
            IDM_EXIT => {
                if shared::service_running() {
                    if !confirm_stop_service() {
                        return;
                    }
                    shared::request_service_shutdown();
                    shared::wait_for_service_stop(5000);
                }
                let _ = DestroyWindow(hwnd);
            }
            IDM_MAIN => launch_window(),
            IDM_START_SERVICE => {
                if let Err(err) = shared::ensure_service_running() {
                    message_box(&err);
                }
            }
            IDM_TIPS => show_tips(hwnd),
            IDM_LOGS => open_log_dir(hwnd),
            IDM_ABOUT => show_about(hwnd),
            _ => {}
        }
    }
}

unsafe extern "system" fn window_proc(
    hwnd: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let taskbar_created = TASKBAR_CREATED.load(Ordering::Relaxed);
    if taskbar_created != 0 && message == taskbar_created {
        // 资源管理器重启会清空托盘区，这里重新加图标保持常驻（复用已加载的 HICON 避免泄漏）。
        let cached = TRAY_ICON.load(Ordering::Relaxed);
        let icon = if cached != 0 {
            Some(HICON(cached as *mut std::ffi::c_void))
        } else {
            app_icon().or_else(|| unsafe { LoadIconW(None, IDI_APPLICATION).ok() })
        };
        if let Some(icon) = icon {
            add_tray_icon(hwnd, icon);
        }
        return LRESULT(0);
    }

    match message {
        WM_DESTROY => {
            remove_tray_icon(hwnd);
            PostQuitMessage(0);
            LRESULT(0)
        }
        WM_TRAYICON => {
            let event = (lparam.0 & 0xFFFF) as u32;
            if event == WM_RBUTTONUP {
                show_menu(hwnd);
            } else if event == WM_LBUTTONDBLCLK {
                launch_window();
            }
            LRESULT(0)
        }
        pipe::WM_FILEBELL_ALERT => {
            show_pending_alerts(hwnd);
            LRESULT(0)
        }
        _ => DefWindowProcW(hwnd, message, wparam, lparam),
    }
}

fn run() -> windows::core::Result<()> {
    let instance = HINSTANCE(unsafe { GetModuleHandleW(None)?.0 });
    let icon = app_icon()
        .or_else(|| unsafe { LoadIconW(None, IDI_APPLICATION).ok() })
        .ok_or_else(windows::core::Error::from_thread)?;
    let class_name = wide("FileBellTrayWindow");
    let window_title = wide("Filebell");

    let taskbar_created = wide("TaskbarCreated");
    let taskbar_id = unsafe { RegisterWindowMessageW(PCWSTR(taskbar_created.as_ptr())) };
    TASKBAR_CREATED.store(taskbar_id, Ordering::Relaxed);

    let mut window_class: WNDCLASSW = unsafe { std::mem::zeroed() };
    window_class.lpfnWndProc = Some(window_proc);
    window_class.hInstance = instance;
    window_class.hIcon = icon;
    window_class.hCursor = HCURSOR::default();
    window_class.hbrBackground = HBRUSH::default();
    window_class.lpszMenuName = PCWSTR::null();
    window_class.lpszClassName = PCWSTR(class_name.as_ptr());

    if unsafe { RegisterClassW(&window_class) } == 0 {
        return Err(windows::core::Error::from_thread());
    }

    let hwnd = unsafe {
        CreateWindowExW(
            Default::default(),
            PCWSTR(class_name.as_ptr()),
            PCWSTR(window_title.as_ptr()),
            WS_OVERLAPPED,
            0,
            0,
            0,
            0,
            None,
            None,
            Some(instance),
            None,
        )?
    };

    add_tray_icon(hwnd, icon);
    pipe::spawn(hwnd.0 as isize);
    approval::spawn();
    // 异步拉起后台服务（避免同步 UAC 阻塞托盘消息循环与主窗口启动）。
    std::thread::Builder::new()
        .name("filebell-ensure-svc".to_string())
        .stack_size(128 * 1024)
        .spawn(|| {
            let _ = shared::ensure_service_running();
        })
        .ok();
    // 除非显式传入 --minimized（供开机自启最小化到托盘使用），默认打开主窗口。
    let start_minimized = std::env::args().any(|a| a.eq_ignore_ascii_case("--minimized"));
    if !start_minimized {
        launch_window();
    }
    let mut message: MSG = unsafe { std::mem::zeroed() };
    loop {
        let result = unsafe { GetMessageW(&mut message, None, 0, 0) };
        if result.0 <= 0 {
            break;
        }
        unsafe {
            let _ = TranslateMessage(&message);
            DispatchMessageW(&message);
        }
    }

    Ok(())
}

fn main() {
    let start_minimized = std::env::args().any(|a| a.eq_ignore_ascii_case("--minimized"));
    if !acquire_single_instance() {
        // 托盘已在运行：再次双击 filebell.exe 时直接唤起主窗口（除非 --minimized）。
        if !start_minimized {
            launch_window();
        }
        return;
    }
    if let Err(error) = run() {
        let text = wide(&format!("Filebell 启动失败：{error}"));
        let caption = wide("Filebell");
        unsafe {
            MessageBoxW(
                None,
                PCWSTR(text.as_ptr()),
                PCWSTR(caption.as_ptr()),
                MB_OK | MB_ICONINFORMATION,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn embedded_icon_decodes() {
        // ICO 若被改成 PNG 压缩帧或结构损坏，这里会直接暴露。
        assert!(super::app_icon().is_some(), "assets/logo/filebell.ico 无法被 user32 解析");
    }
}
