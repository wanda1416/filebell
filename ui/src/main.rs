//! Filebell 托盘程序（原生 Win32，单进程）。
//!
//! M1 阶段只提供托盘图标与退出菜单，不弹授权窗口。
//! M2 起由服务推送授权请求，在这里创建审批窗口；M3 增加日志窗口。
//!
//! 低内存约束：不引入 UI 框架，不常驻后台线程；窗口与菜单按需创建、用完销毁。

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::iter::once;
use std::os::windows::ffi::OsStrExt;

use windows::core::PCWSTR;
use windows::Win32::Foundation::{HINSTANCE, HWND, LPARAM, LRESULT, POINT, WPARAM};
use windows::Win32::Graphics::Gdi::HBRUSH;
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::Shell::{
    Shell_NotifyIconW, NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NOTIFYICONDATAW,
};
use windows::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyMenu, DestroyWindow,
    DispatchMessageW, GetCursorPos, GetMessageW, LoadIconW, MessageBoxW, PostQuitMessage,
    RegisterClassW, SetForegroundWindow, TrackPopupMenu, TranslateMessage, HCURSOR, HICON,
    IDI_APPLICATION, MB_ICONINFORMATION, MB_OK, MF_SEPARATOR, MF_STRING, MSG, TPM_BOTTOMALIGN,
    TPM_LEFTALIGN, TPM_RETURNCMD, TPM_RIGHTBUTTON, WM_APP, WM_DESTROY, WM_LBUTTONDBLCLK,
    WM_RBUTTONUP, WNDCLASSW, WS_OVERLAPPED,
};

const TRAY_ICON_ID: u32 = 1;
const WM_TRAYICON: u32 = WM_APP + 1;
const IDM_ABOUT: usize = 1001;
const IDM_EXIT: usize = 1002;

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
    copy_wide(&mut data.szTip, "Filebell · 文件门铃");

    unsafe {
        let _ = Shell_NotifyIconW(NIM_ADD, &data);
    }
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
    let text = wide(
        "Filebell 0.1.0（M1）\r\n\r\n\
         当前只做内核拦截：C:\\FileBellTest 下的文件打开会被直接拒绝。\r\n\
         授权弹窗、规则和日志在 M2 / M3 提供。",
    );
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

fn show_menu(hwnd: HWND) {
    unsafe {
        let Ok(menu) = CreatePopupMenu() else {
            return;
        };

        let about = wide("关于 Filebell");
        let exit = wide("退出");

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

        match command.0 as usize {
            IDM_EXIT => {
                let _ = DestroyWindow(hwnd);
            }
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
                show_about(hwnd);
            }
            LRESULT(0)
        }
        _ => DefWindowProcW(hwnd, message, wparam, lparam),
    }
}

fn run() -> windows::core::Result<()> {
    let instance = HINSTANCE(unsafe { GetModuleHandleW(None)?.0 });
    let icon = unsafe { LoadIconW(None, IDI_APPLICATION)? };
    let class_name = wide("FileBellTrayWindow");
    let window_title = wide("Filebell");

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
