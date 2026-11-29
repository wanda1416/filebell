//! 前台主窗口（Slint）。
//!
//! 独立进程：托盘按需启动，关闭窗口即退出进程，Slint 运行时占用的内存全部交还系统。
//! 托盘常驻进程不加载 Slint。

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

#[path = "../shared.rs"]
mod shared;

slint::include_modules!();

use slint::{ModelRc, VecModel};

fn main() -> Result<(), slint::PlatformError> {
    let ui = AppWindow::new()?;

    refresh(&ui);
    ui.set_config_text(shared::read_config().into());

    let weak = ui.as_weak();
    ui.on_refresh(move || {
        if let Some(ui) = weak.upgrade() {
            refresh(&ui);
        }
    });

    let weak = ui.as_weak();
    ui.on_reload(move || {
        if let Some(ui) = weak.upgrade() {
            ui.set_config_text(shared::read_config().into());
            ui.set_save_hint("".into());
        }
    });

    let weak = ui.as_weak();
    ui.on_save(move || {
        if let Some(ui) = weak.upgrade() {
            let text = ui.get_config_text().to_string();
            if let Some(parent) = shared::config_path().parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            match std::fs::write(shared::config_path(), text) {
                Ok(()) => ui.set_save_hint("已保存，重启服务后生效".into()),
                Err(error) => ui.set_save_hint(format!("保存失败：{error}").into()),
            }
        }
    });

    ui.on_open_logs(|| {
        let _ = shared::open_log_dir();
    });

    ui.run()
}

fn refresh(ui: &AppWindow) {
    let running = shared::service_running();
    ui.set_status_text("观察模式 · 仅提示，不拦截".into());
    ui.set_channel_text(
        if running {
            "提示通道：服务在运行"
        } else {
            "提示通道：未连接（请以管理员启动 filebell-service.exe）"
        }
        .into(),
    );

    let dirs = shared::protected_dirs();
    ui.set_protect_text(
        if dirs.is_empty() {
            "未配置（默认 C:\\FileBellTest）".to_string()
        } else {
            dirs.join("\n")
        }
        .into(),
    );

    let (file, count, latest) = shared::summary();
    match file {
        Some(name) => {
            ui.set_stats_text(format!("今日提示：{count} 条（{name}）").into());
            ui.set_latest_text(latest.into());
        }
        None => {
            ui.set_stats_text("今天还没有提示记录".into());
            ui.set_latest_text("—".into());
        }
    }

    let rows: Vec<HistoryRow> = shared::read_history(300)
        .into_iter()
        .map(|row| HistoryRow {
            time: row.time.into(),
            process: row.process.into(),
            file: row.file.into(),
        })
        .collect();
    ui.set_history_rows(ModelRc::new(VecModel::from(rows)));
}
