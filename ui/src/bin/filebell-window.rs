//! 前台主窗口（Slint）。
//!
//! 独立进程：由原生 Win32 托盘按需启动，关闭窗口即退出进程，界面框架内存全部归还系统。
//! 通过 `\\.\pipe\filebell-control` 与后台服务通信，所有配置与规则变更即时热生效。

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

#[path = "../control.rs"]
mod control;
#[path = "../shared.rs"]
mod shared;

slint::include_modules!();

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::iter::once;
use std::os::windows::ffi::OsStrExt;
use std::rc::Rc;

use slint::{ModelRc, SharedString, VecModel};
use windows::core::PCWSTR;
use windows::Win32::UI::WindowsAndMessaging::{
    FindWindowW, SetForegroundWindow, ShowWindow, SW_RESTORE,
};

use control::{ActorRule, AuditEvent, GlobalSettings, ProtectedDir};

const WINDOW_MUTEX_NAME: &str = "Local\\FileBellWindowSingleInstance";
const ERROR_ALREADY_EXISTS: u32 = 183;

#[link(name = "kernel32")]
extern "system" {
    fn CreateMutexW(
        attributes: *mut std::ffi::c_void,
        initial_owner: i32,
        name: *const u16,
    ) -> isize;
    fn GetLastError() -> u32;
}

/// 进程级单实例锁：防止快点托盘图标时在首窗未建好前并发拉起多个主窗口。
fn acquire_window_single_instance() -> bool {
    let name: Vec<u16> = std::ffi::OsStr::new(WINDOW_MUTEX_NAME)
        .encode_wide()
        .chain(once(0))
        .collect();
    let handle = unsafe { CreateMutexW(std::ptr::null_mut(), 0, name.as_ptr()) };
    if handle == 0 {
        return true;
    }
    if (unsafe { GetLastError() }) == ERROR_ALREADY_EXISTS {
        let title: Vec<u16> = std::ffi::OsStr::new("Filebell · 文件门铃")
            .encode_wide()
            .chain(once(0))
            .collect();
        if let Ok(existing) = unsafe { FindWindowW(PCWSTR::null(), PCWSTR(title.as_ptr())) } {
            unsafe {
                let _ = ShowWindow(existing, SW_RESTORE);
                let _ = SetForegroundWindow(existing);
            }
        }
        return false;
    }
    true
}
#[derive(Default)]
struct AppState {
    dirs: Vec<ProtectedDir>,
    selected_dir_id: Option<i64>,
    dir_rules: Vec<ActorRule>,
    dir_audits: Vec<AuditEvent>,
    audits: Vec<AuditEvent>,
    selected_audit_id: Option<i64>,
    editing_dir_id: Option<i64>,
    editing_rule_id: Option<i64>,
    editing_rule_chain: String,
    driver_connected: bool,
    settings: Option<GlobalSettings>,
}

fn main() -> Result<(), slint::PlatformError> {
    if !acquire_window_single_instance() {
        return Ok(());
    }
    // 默认使用轻量软件渲染器：兼容无 3D 加速的虚拟机，且比 OpenGL/GPU 上下文内存占用更低。
    if std::env::var_os("SLINT_BACKEND").is_none() {
        std::env::set_var("SLINT_BACKEND", "winit-software");
    }
    let ui = AppWindow::new()?;
    let state = Rc::new(RefCell::new(AppState::default()));
    reload_all(&ui, &state);

    // 刷新全部
    {
        let weak = ui.as_weak();
        let st = Rc::clone(&state);
        ui.on_refresh_all(move || {
            if let Some(ui) = weak.upgrade() {
                reload_all(&ui, &st);
            }
        });
    }

    // 一键启动后台服务
    {
        let weak = ui.as_weak();
        let st = Rc::clone(&state);
        ui.on_start_service(move || {
            let Some(ui) = weak.upgrade() else { return };
            match shared::ensure_service_running() {
                Ok(true) => {
                    reload_all(&ui, &st);
                    set_toast(&ui, "后台服务已在线", false);
                }
                Ok(false) => {
                    // 服务刚拉起，建管道需要一点时间；用单次定时器延迟刷新，避免阻塞 UI 线程。
                    let weak2 = ui.as_weak();
                    let st2 = Rc::clone(&st);
                    slint::Timer::single_shot(
                        std::time::Duration::from_millis(900),
                        move || {
                            if let Some(ui) = weak2.upgrade() {
                                reload_all(&ui, &st2);
                            }
                        },
                    );
                }
                Err(e) => set_toast(&ui, &e, true),
            }
        });
    }

    // 选中目录
    {
        let weak = ui.as_weak();
        let st = Rc::clone(&state);
        ui.on_select_dir(move |dir_id| {
            if let Some(ui) = weak.upgrade() {
                st.borrow_mut().selected_dir_id = Some(dir_id as i64);
                refresh_selected_dir(&ui, &st);
                render_dir_list(&ui, &st);
            }
        });
    }

    // 启停目录开关
    {
        let weak = ui.as_weak();
        let st = Rc::clone(&state);
        ui.on_toggle_dir_enabled(move |dir_id, enabled| {
            let Some(ui) = weak.upgrade() else { return };
            let target = st
                .borrow()
                .dirs
                .iter()
                .find(|d| d.id == dir_id as i64)
                .cloned();
            if let Some(dir) = target {
                match control::update_dir(
                    dir.id,
                    &dir.path,
                    &dir.file_patterns,
                    &dir.mode,
                    enabled,
                    &dir.note,
                ) {
                    Ok(()) => {
                        set_toast(
                            &ui,
                            &format!(
                                "{}目录保护并热生效：{}",
                                if enabled { "已启用" } else { "已暂停" },
                                dir.path
                            ),
                            false,
                        );
                        reload_all(&ui, &st);
                    }
                    Err(e) => {
                        set_toast(&ui, &e, true);
                        render_dir_list(&ui, &st);
                    }
                }
            }
        });
    }

    // 二级弹层：添加目录
    {
        let weak = ui.as_weak();
        let st = Rc::clone(&state);
        ui.on_open_add_dir_modal(move || {
            let Some(ui) = weak.upgrade() else { return };
            st.borrow_mut().editing_dir_id = None;
            ui.set_dir_modal_title("添加受保护文件夹".into());
            ui.set_dir_modal_path("".into());
            ui.set_dir_modal_patterns("".into());
            ui.set_dir_modal_note("".into());
            ui.set_dir_modal_mode_index(0);
            ui.set_dir_modal_open(true);
        });
    }

    // 二级弹层：编辑目录
    {
        let weak = ui.as_weak();
        let st = Rc::clone(&state);
        ui.on_open_edit_dir_modal(move |dir_id| {
            let Some(ui) = weak.upgrade() else { return };
            let target = st
                .borrow()
                .dirs
                .iter()
                .find(|d| d.id == dir_id as i64)
                .cloned();
            if let Some(dir) = target {
                st.borrow_mut().editing_dir_id = Some(dir.id);
                ui.set_dir_modal_title("编辑受保护目录".into());
                ui.set_dir_modal_path(dir.path.into());
                ui.set_dir_modal_patterns(dir.file_patterns.into());
                ui.set_dir_modal_note(dir.note.into());
                ui.set_dir_modal_mode_index(if dir.mode == "protect" { 1 } else { 0 });
                ui.set_dir_modal_open(true);
            }
        });
    }

    // 原生文件夹选择对话框
    {
        let weak = ui.as_weak();
        ui.on_pick_folder_for_modal(move || {
            let Some(ui) = weak.upgrade() else { return };
            if let Some(folder) = control::pick_folder() {
                ui.set_dir_modal_path(folder.into());
            }
        });
    }

    // 提交目录二级弹层
    {
        let weak = ui.as_weak();
        let st = Rc::clone(&state);
        ui.on_submit_dir_modal(move || {
            let Some(ui) = weak.upgrade() else { return };
            let path = ui.get_dir_modal_path().to_string();
            let patterns = ui.get_dir_modal_patterns().to_string();
            let note = ui.get_dir_modal_note().to_string();
            let mode = if ui.get_dir_modal_mode_index() == 1 {
                "protect"
            } else {
                "observe"
            };
            let edit_id = st.borrow().editing_dir_id;

            let result = if let Some(id) = edit_id {
                let enabled = st
                    .borrow()
                    .dirs
                    .iter()
                    .find(|d| d.id == id)
                    .map(|d| d.enabled)
                    .unwrap_or(true);
                control::update_dir(id, &path, &patterns, mode, enabled, &note)
            } else {
                control::add_dir(&path, &patterns, mode, &note).map(|created| {
                    st.borrow_mut().selected_dir_id = Some(created.id);
                })
            };

            match result {
                Ok(()) => {
                    ui.set_dir_modal_open(false);
                    set_toast(&ui, "目录配置已保存并热生效", false);
                    reload_all(&ui, &st);
                }
                Err(e) => set_toast(&ui, &e, true),
            }
        });
    }

    // 删除目录
    {
        let weak = ui.as_weak();
        let st = Rc::clone(&state);
        ui.on_delete_dir(move |dir_id| {
            let Some(ui) = weak.upgrade() else { return };
            match control::delete_dir(dir_id as i64) {
                Ok(()) => {
                    if st.borrow().selected_dir_id == Some(dir_id as i64) {
                        st.borrow_mut().selected_dir_id = None;
                    }
                    set_toast(&ui, "已移除受保护目录并热生效", false);
                    reload_all(&ui, &st);
                }
                Err(e) => set_toast(&ui, &e, true),
            }
        });
    }

    // 二级弹层：添加规则
    {
        let weak = ui.as_weak();
        let st = Rc::clone(&state);
        ui.on_open_add_rule_modal(move || {
            let Some(ui) = weak.upgrade() else { return };
            {
                let mut guard = st.borrow_mut();
                guard.editing_rule_id = None;
                guard.editing_rule_chain.clear();
            }
            ui.set_rule_modal_title("添加应用 / 脚本权限规则".into());
            ui.set_rule_modal_type_index(0);
            ui.set_rule_modal_exe("".into());
            ui.set_rule_modal_script("".into());
            ui.set_rule_modal_read_index(0);
            ui.set_rule_modal_write_index(2);
            ui.set_rule_modal_note("".into());
            ui.set_rule_modal_open(true);
        });
    }

    // 二级弹层：编辑规则
    {
        let weak = ui.as_weak();
        let st = Rc::clone(&state);
        ui.on_open_edit_rule_modal(move |rule_id| {
            let Some(ui) = weak.upgrade() else { return };
            let target = st
                .borrow()
                .dir_rules
                .iter()
                .find(|r| r.id == rule_id as i64)
                .cloned();
            if let Some(rule) = target {
                {
                    let mut guard = st.borrow_mut();
                    guard.editing_rule_id = Some(rule.id);
                    guard.editing_rule_chain = rule.chain_hint.clone();
                }
                ui.set_rule_modal_title("编辑应用 / 脚本权限规则".into());
                ui.set_rule_modal_type_index(actor_type_to_index(&rule.actor_type));
                ui.set_rule_modal_exe(rule.exe_path.into());
                ui.set_rule_modal_script(rule.script_path.into());
                ui.set_rule_modal_read_index(policy_to_index(&rule.read_policy));
                ui.set_rule_modal_write_index(policy_to_index(&rule.write_policy));
                ui.set_rule_modal_note(rule.note.into());
                ui.set_rule_modal_open(true);
            }
        });
    }

    // 二级弹层：从目录行为日志预填添加规则
    {
        let weak = ui.as_weak();
        let st = Rc::clone(&state);
        ui.on_open_rule_from_audit(move |ev_id| {
            let Some(ui) = weak.upgrade() else { return };
            let target = st
                .borrow()
                .dir_audits
                .iter()
                .find(|e| e.id == ev_id as i64)
                .cloned();
            if let Some(ev) = target {
                {
                    let mut guard = st.borrow_mut();
                    guard.editing_rule_id = None;
                    guard.editing_rule_chain = ev.ancestor_chain.join(" → ");
                }
                ui.set_rule_modal_title("从行为记录添加主体规则".into());
                ui.set_rule_modal_type_index(actor_type_to_index(&ev.actor_type));
                ui.set_rule_modal_exe(ev.exe_path.into());
                ui.set_rule_modal_script(ev.script_target.into());
                ui.set_rule_modal_read_index(if ev.actor_type == "inline" { 1 } else { 0 });
                ui.set_rule_modal_write_index(2);
                ui.set_rule_modal_note("".into());
                ui.set_rule_modal_open(true);
            }
        });
    }

    // 原生文件选择对话框（规则主程序）
    {
        let weak = ui.as_weak();
        ui.on_pick_exe_for_rule_modal(move || {
            let Some(ui) = weak.upgrade() else { return };
            if let Some(file) = control::pick_file() {
                ui.set_rule_modal_exe(file.into());
            }
        });
    }

    // 提交规则二级弹层
    {
        let weak = ui.as_weak();
        let st = Rc::clone(&state);
        ui.on_submit_rule_modal(move || {
            let Some(ui) = weak.upgrade() else { return };
            let (dir_id, rule_id, chain_hint) = {
                let g = st.borrow();
                (g.selected_dir_id, g.editing_rule_id, g.editing_rule_chain.clone())
            };
            let Some(dir_id) = dir_id else {
                set_toast(&ui, "请先选择一个受保护目录", true);
                return;
            };

            let actor_type = index_to_actor_type(ui.get_rule_modal_type_index());
            let exe_path = ui.get_rule_modal_exe().to_string();
            let script_path = ui.get_rule_modal_script().to_string();
            let read_policy = index_to_policy(ui.get_rule_modal_read_index());
            let write_policy = index_to_policy(ui.get_rule_modal_write_index());
            let note = ui.get_rule_modal_note().to_string();

            match control::upsert_rule(
                rule_id,
                dir_id,
                actor_type,
                &exe_path,
                &script_path,
                &chain_hint,
                read_policy,
                write_policy,
                &note,
            ) {
                Ok(()) => {
                    ui.set_rule_modal_open(false);
                    ui.set_dir_detail_tab(0);
                    set_toast(&ui, "主体规则已写入 SQLite 并热生效", false);
                    reload_all(&ui, &st);
                }
                Err(e) => set_toast(&ui, &e, true),
            }
        });
    }

    // 删除规则
    {
        let weak = ui.as_weak();
        let st = Rc::clone(&state);
        ui.on_delete_rule(move |rule_id| {
            let Some(ui) = weak.upgrade() else { return };
            match control::delete_rule(rule_id as i64) {
                Ok(()) => {
                    set_toast(&ui, "主体规则已删除并热生效", false);
                    reload_all(&ui, &st);
                }
                Err(e) => set_toast(&ui, &e, true),
            }
        });
    }

    // 审计筛选
    {
        let weak = ui.as_weak();
        let st = Rc::clone(&state);
        ui.on_apply_audit_filters(move || {
            if let Some(ui) = weak.upgrade() {
                refresh_audits(&ui, &st);
            }
        });
    }

    // 选中审计行展开调用链与命令行详情
    {
        let weak = ui.as_weak();
        let st = Rc::clone(&state);
        ui.on_select_audit_row(move |ev_id| {
            if let Some(ui) = weak.upgrade() {
                let mut guard = st.borrow_mut();
                guard.selected_audit_id = if guard.selected_audit_id == Some(ev_id as i64) {
                    None
                } else {
                    Some(ev_id as i64)
                };
                drop(guard);
                render_audit_rows(&ui, &st);
            }
        });
    }

    // 导出 CSV
    {
        let weak = ui.as_weak();
        let st = Rc::clone(&state);
        ui.on_export_audit_csv(move || {
            let Some(ui) = weak.upgrade() else { return };
            let (dir_id, action, decision, query) = read_audit_filters(&ui, &st);
            match control::export_audits_csv(dir_id, action, decision, &query) {
                Ok(csv) => {
                    let dir = shared::logs_dir();
                    let _ = std::fs::create_dir_all(&dir);
                    let path = dir.join("filebell-audit-export.csv");
                    match std::fs::write(&path, csv) {
                        Ok(()) => {
                            set_toast(&ui, &format!("已导出 CSV：{}", path.display()), false)
                        }
                        Err(e) => set_toast(&ui, &format!("写入导出文件失败：{e}"), true),
                    }
                }
                Err(e) => set_toast(&ui, &e, true),
            }
        });
    }

    // 打开日志目录
    ui.on_open_logs_folder(|| {
        let _ = shared::open_log_dir();
    });

    // 保存全局设置
    {
        let weak = ui.as_weak();
        let st = Rc::clone(&state);
        ui.on_save_settings(move || {
            let Some(ui) = weak.upgrade() else { return };
            let interpreters: Vec<String> = ui
                .get_set_interpreters()
                .split(',')
                .map(|s| s.trim().to_lowercase())
                .filter(|s| !s.is_empty())
                .collect();
            let ignore_processes: Vec<String> = ui
                .get_set_ignore_processes()
                .split(',')
                .map(|s| s.trim().to_lowercase())
                .filter(|s| !s.is_empty())
                .collect();
            let exclude_dirs: Vec<String> = ui
                .get_set_exclude_dirs()
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            let retention_days = ui
                .get_set_retention_days()
                .trim()
                .parse::<i64>()
                .unwrap_or(30);
            let max_db_mb = ui.get_set_max_db_mb().trim().parse::<i64>().unwrap_or(100);
            let block_inline_always = ui.get_set_block_inline_always();
            let ignore_windows_shell_noise = ui.get_set_ignore_win_shell_noise();
            let kernel_enable_fast_cache = ui.get_set_kernel_fast_cache();
            let autostart_minimized = ui.get_set_autostart_minimized();

            let prev = st.borrow().settings.clone();
            let settings = GlobalSettings {
                interpreters,
                ignore_processes,
                retention_days,
                max_db_mb,
                block_inline_always,
                ignore_windows_shell_noise,
                exclude_dirs,
                kernel_intercept_truncate: prev
                    .as_ref()
                    .map(|s| s.kernel_intercept_truncate)
                    .unwrap_or(true),
                kernel_enable_fast_cache,
                kernel_fast_cache_ttl_secs: prev
                    .as_ref()
                    .map(|s| s.kernel_fast_cache_ttl_secs)
                    .unwrap_or(30),
                kernel_fail_open_no_service: prev
                    .as_ref()
                    .map(|s| s.kernel_fail_open_no_service)
                    .unwrap_or(false),
                kernel_request_timeout_ms: prev
                    .as_ref()
                    .map(|s| s.kernel_request_timeout_ms)
                    .unwrap_or(35_000),
            };
            match control::update_settings(&settings) {
                Ok(()) => {
                    st.borrow_mut().settings = Some(settings);
                    match set_autostart_task(autostart_minimized) {
                        Ok(()) => set_toast(&ui, "全局设置已保存并热生效", false),
                        Err(e) => {
                            ui.set_set_autostart_minimized(!autostart_minimized);
                            set_toast(&ui, &format!("服务设置已生效，但开机自启更新失败：{e}"), true);
                        }
                    }
                }
                Err(e) => set_toast(&ui, &e, true),
            }
        });
    }

    ui.run()
}

fn reload_all(ui: &AppWindow, state: &Rc<RefCell<AppState>>) {
    match control::list_dirs() {
        Ok(dirs) => {
            ui.set_service_online(true);
            {
                let mut g = state.borrow_mut();
                g.dirs = dirs;
                if g.selected_dir_id.is_none()
                    || !g.dirs.iter().any(|d| Some(d.id) == g.selected_dir_id)
                {
                    g.selected_dir_id = g.dirs.first().map(|d| d.id);
                }
            }

            // 更新审计页目录筛选下拉
            let mut opts: Vec<SharedString> = vec!["全部受保护目录".into()];
            for d in &state.borrow().dirs {
                opts.push(d.path.clone().into());
            }
            ui.set_filter_dir_options(ModelRc::new(VecModel::from(opts)));

            refresh_overview(ui, state);
            render_dir_list(ui, state);
            refresh_selected_dir(ui, state);
            refresh_audits(ui, state);
            refresh_settings(ui, state);
        }
        Err(err) => {
            ui.set_service_online(false);
            set_toast(ui, &err, true);
        }
    }
}

fn render_dir_list(ui: &AppWindow, state: &Rc<RefCell<AppState>>) {
    let g = state.borrow();
    ui.set_dir_count_badge(g.dirs.len().to_string().into());
    let drv_on = g.driver_connected;
    let items: Vec<DirItem> = g
        .dirs
        .iter()
        .map(|d| {
            let is_protect = d.mode == "protect";
            let (mode_label, mode_tone) = if is_protect {
                if drv_on {
                    ("审批拦截", 0)
                } else {
                    ("拦截(未激活)", 1)
                }
            } else {
                ("仅观察", 3)
            };
            let pat_hint = if d.file_patterns.trim().is_empty() {
                String::new()
            } else {
                format!(" · {}", d.file_patterns)
            };
            DirItem {
                id: d.id as i32,
                name: shared::basename(&d.path).to_string().into(),
                path: d.path.clone().into(),
                file_patterns: d.file_patterns.clone().into(),
                mode_label: mode_label.into(),
                mode_tone,
                is_protect,
                enabled: d.enabled,
                note: d.note.clone().into(),
                stats: format!("{} 条规则 · 今日 {} 次命中{}", d.rule_count, d.today_hits, pat_hint).into(),
                selected: Some(d.id) == g.selected_dir_id,
            }
        })
        .collect();
    ui.set_dirs(ModelRc::new(VecModel::from(items)));
}

fn refresh_selected_dir(ui: &AppWindow, state: &Rc<RefCell<AppState>>) {
    let (selected, drv_on) = {
        let g = state.borrow();
        (
            g.selected_dir_id
                .and_then(|id| g.dirs.iter().find(|d| d.id == id).cloned()),
            g.driver_connected,
        )
    };

    let Some(dir) = selected else {
        ui.set_selected_dir_id(-1);
        ui.set_selected_dir_path("尚未选择受保护目录".into());
        ui.set_selected_dir_note("".into());
        ui.set_selected_dir_patterns("全部文件".into());
        ui.set_dir_rules(ModelRc::new(VecModel::from(Vec::<RuleItem>::new())));
        ui.set_dir_audits(ModelRc::new(VecModel::from(Vec::<AuditItem>::new())));
        return;
    };

    ui.set_selected_dir_id(dir.id as i32);
    ui.set_selected_dir_path(dir.path.clone().into());
    ui.set_selected_dir_note(dir.note.clone().into());
    ui.set_selected_dir_patterns(
        if dir.file_patterns.trim().is_empty() {
            "全部文件".to_string()
        } else {
            dir.file_patterns.clone()
        }
        .into(),
    );
    ui.set_selected_dir_is_protect(dir.mode == "protect");
    ui.set_selected_dir_mode_label(
        if dir.mode == "protect" {
            if drv_on {
                "目录策略：审批拦截（内核已激活）"
            } else {
                "目录策略：审批拦截（未加载驱动，当前仅观察）"
            }
        } else {
            "目录策略：仅观察提示"
        }
        .into(),
    );

    if let Ok(rules) = control::list_rules(dir.id) {
        let items: Vec<RuleItem> = rules
            .iter()
            .map(|r| RuleItem {
                id: r.id as i32,
                actor_tag: actor_type_label(&r.actor_type).into(),
                is_script: r.actor_type == "script" || r.actor_type == "module",
                is_inline: r.actor_type == "inline",
                title: r.exe_name.clone().into(),
                script_text: r.script_path.clone().into(),
                chain_text: r.chain_hint.clone().into(),
                read_label: format!("读取：{}", policy_label(&r.read_policy)).into(),
                read_tone: policy_tone(&r.read_policy),
                write_label: format!("写入/删：{}", policy_label(&r.write_policy)).into(),
                write_tone: policy_tone(&r.write_policy),
            })
            .collect();
        state.borrow_mut().dir_rules = rules;
        ui.set_dir_rules(ModelRc::new(VecModel::from(items)));
    }

    if let Ok(events) = control::query_audits(Some(dir.id), "all", "all", "", 100) {
        let items: Vec<AuditItem> = events.iter().map(|e| to_audit_item(e, false)).collect();
        state.borrow_mut().dir_audits = events;
        ui.set_dir_audits(ModelRc::new(VecModel::from(items)));
    }
}

fn read_audit_filters(
    ui: &AppWindow,
    state: &Rc<RefCell<AppState>>,
) -> (Option<i64>, &'static str, &'static str, String) {
    let dir_idx = ui.get_filter_dir_index();
    let dir_id = if dir_idx > 0 {
        state
            .borrow()
            .dirs
            .get((dir_idx - 1) as usize)
            .map(|d| d.id)
    } else {
        None
    };
    let action = match ui.get_filter_action_index() {
        1 => "open",
        2 => "read",
        3 => "write",
        4 => "delete",
        5 => "rename",
        6 => "truncate",
        _ => "all",
    };
    let decision = match ui.get_filter_decision_index() {
        1 => "observed",
        2 => "allowed",
        3 => "denied",
        _ => "all",
    };
    let query = ui.get_filter_query().to_string();
    (dir_id, action, decision, query)
}

fn refresh_audits(ui: &AppWindow, state: &Rc<RefCell<AppState>>) {
    let (dir_id, action, decision, query) = read_audit_filters(ui, state);
    if let Ok(events) = control::query_audits(dir_id, action, decision, &query, 300) {
        ui.set_audit_count_badge(events.len().to_string().into());
        state.borrow_mut().audits = events;
        render_audit_rows(ui, state);
    }
}

fn render_audit_rows(ui: &AppWindow, state: &Rc<RefCell<AppState>>) {
    let g = state.borrow();
    let rows: Vec<AuditItem> = g
        .audits
        .iter()
        .map(|e| to_audit_item(e, Some(e.id) == g.selected_audit_id))
        .collect();
    ui.set_audit_rows(ModelRc::new(VecModel::from(rows)));

    // 聚合视图
    let mut grouped: BTreeMap<(String, String, String), (i64, usize, String)> = BTreeMap::new();
    for ev in &g.audits {
        let key = (
            ev.actor_type.clone(),
            ev.exe_name.clone(),
            ev.script_target.clone(),
        );
        let entry = grouped.entry(key).or_insert((0, 0, ev.ts.clone()));
        entry.0 += ev.hit_count;
        entry.1 += 1;
    }
    let agg: Vec<AggregateItem> = grouped
        .into_iter()
        .map(|((atype, exe, script), (hits, count, latest))| AggregateItem {
            actor_tag: actor_type_label(&atype).into(),
            actor_title: exe.into(),
            script_text: script.into(),
            summary: format!("命中记录 {count} 条 · 最近 {latest}").into(),
            hits_text: format!("累计 {hits} 次").into(),
        })
        .collect();
    ui.set_aggregate_rows(ModelRc::new(VecModel::from(agg)));

    if let Some(ev) = g
        .selected_audit_id
        .and_then(|id| g.audits.iter().find(|e| e.id == id))
    {
        ui.set_has_audit_detail(true);
        ui.set_detail_pid(format!("PID {}", ev.pid).into());
        ui.set_detail_chain(
            if ev.ancestor_chain.is_empty() {
                ev.exe_path.clone()
            } else {
                ev.ancestor_chain.join(" → ")
            }
            .into(),
        );
        ui.set_detail_cmdline(
            if ev.command_line.is_empty() {
                "（未采集到命令行）".to_string()
            } else {
                ev.command_line.clone()
            }
            .into(),
        );
        ui.set_detail_access(
            format!(
                "DesiredAccess=0x{:X} · CreateOptions=0x{:X}",
                ev.desired_access, ev.create_options
            )
            .into(),
        );
    } else {
        ui.set_has_audit_detail(false);
    }
}

fn refresh_overview(ui: &AppWindow, state: &Rc<RefCell<AppState>>) {
    if let Ok(ov) = control::get_overview() {
        let is_protect = ov.mode == "protect" || ov.driver_connected;
        state.borrow_mut().driver_connected = is_protect;
        ui.set_driver_connected(is_protect);
        ui.set_status_banner(
            if is_protect {
                "内核保护模式已激活（\\FileBellPort 已连接）· 设为「审批拦截」的目录将实时拦截未授权读写删"
            } else {
                "观察模式（OBSERVE）· 仅提示，不拦截（未检测到已加载的 FileBell 内核驱动）"
            }
            .into(),
        );
        ui.set_ov_mode(
            if is_protect {
                if ov.fast_cache_hits > 0 {
                    format!("PROTECT 内核拦截（缓存命中 {}）", ov.fast_cache_hits)
                } else {
                    "PROTECT 内核拦截已激活".to_string()
                }
            } else {
                "OBSERVE 观察提示".to_string()
            }
            .into(),
        );
        ui.set_ov_dirs(format!("{} / {}", ov.enabled_dirs, ov.total_dirs).into());
        ui.set_ov_today_hits(ov.today_hits.to_string().into());
        ui.set_ov_today_date(ov.today_date.into());
        ui.set_ov_high_risk(ov.high_risk_count.to_string().into());
        let recent: Vec<AuditItem> = ov.recent.iter().map(|e| to_audit_item(e, false)).collect();
        ui.set_ov_recent(ModelRc::new(VecModel::from(recent)));
    }
}

fn refresh_settings(ui: &AppWindow, state: &Rc<RefCell<AppState>>) {
    if let Ok(settings) = control::get_settings() {
        ui.set_set_interpreters(settings.interpreters.join(", ").into());
        ui.set_set_ignore_processes(settings.ignore_processes.join(", ").into());
        ui.set_set_exclude_dirs(settings.exclude_dirs.join(", ").into());
        ui.set_set_retention_days(settings.retention_days.to_string().into());
        ui.set_set_max_db_mb(settings.max_db_mb.to_string().into());
        ui.set_set_block_inline_always(settings.block_inline_always);
        ui.set_set_ignore_win_shell_noise(settings.ignore_windows_shell_noise);
        ui.set_set_kernel_fast_cache(settings.kernel_enable_fast_cache);
        state.borrow_mut().settings = Some(settings);
    }
    ui.set_set_autostart_minimized(query_autostart_task());
}

fn to_audit_item(e: &AuditEvent, selected: bool) -> AuditItem {
    let decision_tone = match e.decision.as_str() {
        "allowed" => 1,
        "denied" => 2,
        _ => 0,
    };
    let decision_label = match e.decision.as_str() {
        "allowed" => "已放行",
        "denied" => "已拦截",
        _ => "仅提示",
    };
    let action_label = match e.action.as_str() {
        "open" => "打开",
        "write" => "写入",
        "delete" => "删除",
        "rename" => "重命名",
        "truncate" => "截断",
        _ => "读取",
    };
    AuditItem {
        id: e.id as i32,
        time: e.ts.clone().into(),
        actor_tag: actor_type_label(&e.actor_type).into(),
        actor_title: e.exe_name.clone().into(),
        script_text: e.script_target.clone().into(),
        action_label: action_label.into(),
        decision_label: decision_label.into(),
        decision_tone,
        file: e.file_path.clone().into(),
        chain: e.ancestor_chain.join(" → ").into(),
        cmdline: e.command_line.clone().into(),
        pid_text: e.pid.to_string().into(),
        access_text: format!("0x{:X}", e.create_options).into(),
        hit_text: format!("×{}", e.hit_count).into(),
        selected,
    }
}

fn actor_type_label(t: &str) -> &'static str {
    match t {
        "script" => "脚本主体",
        "module" => "模块主体",
        "inline" => "内联脚本",
        _ => "独立程序",
    }
}

fn actor_type_to_index(t: &str) -> i32 {
    match t {
        "script" => 0,
        "exe" => 1,
        "module" => 2,
        "inline" => 3,
        _ => 1,
    }
}

fn index_to_actor_type(i: i32) -> &'static str {
    match i {
        0 => "script",
        2 => "module",
        3 => "inline",
        _ => "exe",
    }
}

fn policy_to_index(p: &str) -> i32 {
    match p {
        "allow" => 0,
        "deny" => 2,
        _ => 1,
    }
}

fn index_to_policy(i: i32) -> &'static str {
    match i {
        0 => "allow",
        2 => "deny",
        _ => "ask",
    }
}

fn policy_label(p: &str) -> &'static str {
    match p {
        "allow" => "静默放行",
        "deny" => "禁止（内核生效）",
        _ => "提示告警",
    }
}

fn policy_tone(p: &str) -> i32 {
    match p {
        "allow" => 0,
        "deny" => 2,
        _ => 1,
    }
}

fn query_autostart_task() -> bool {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    std::process::Command::new("schtasks.exe")
        .args(["/Query", "/TN", "FilebellTray"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn set_autostart_task(enable: bool) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    if enable {
        let exe = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.join("filebell.exe")))
            .ok_or_else(|| "无法定位 filebell.exe 路径".to_string())?;
        let tr = format!("\"{}\" --minimized", exe.display());
        let out = std::process::Command::new("schtasks.exe")
            .args([
                "/Create",
                "/F",
                "/TN",
                "FilebellTray",
                "/TR",
                &tr,
                "/SC",
                "ONLOGON",
                "/RL",
                "HIGHEST",
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| format!("调用 schtasks 失败：{e}"))?;
        if out.status.success() {
            Ok(())
        } else {
            Err("需要管理员权限以创建高权限计划任务".to_string())
        }
    } else {
        let _ = std::process::Command::new("schtasks.exe")
            .args(["/Delete", "/F", "/TN", "FilebellTray"])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
        Ok(())
    }
}

fn set_toast(ui: &AppWindow, msg: &str, is_error: bool) {
    use std::sync::atomic::{AtomicU64, Ordering};
    static TOAST_SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = TOAST_SEQ.fetch_add(1, Ordering::Relaxed) + 1;
    ui.set_toast_text(msg.into());
    ui.set_toast_is_error(is_error);
    let weak = ui.as_weak();
    slint::Timer::single_shot(std::time::Duration::from_secs(4), move || {
        if TOAST_SEQ.load(Ordering::Relaxed) == seq {
            if let Some(ui) = weak.upgrade() {
                ui.set_toast_text("".into());
            }
        }
    });
}
