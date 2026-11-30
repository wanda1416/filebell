use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    slint_build::compile("ui/app.slint").expect("Slint UI 编译失败");
    embed_icon();
}

/// 把 assets/logo/filebell.ico 编进 exe 的资源段，资源管理器里才不是默认空白图标。
/// 用系统的 rc.exe 直接编译，避免为一个图标引入额外构建依赖。
fn embed_icon() {
    let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let icon = manifest.join("../assets/logo/filebell.ico");
    if !icon.exists() {
        println!("cargo:warning=未找到图标 {}，跳过 exe 图标嵌入", icon.display());
        return;
    }
    println!("cargo:rerun-if-changed={}", icon.display());

    let Some(rc_exe) = find_rc() else {
        println!("cargo:warning=未找到 Windows SDK rc.exe，跳过 exe 图标嵌入");
        return;
    };

    let out_dir = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    let rc_file = out_dir.join("filebell.rc");
    let res_file = out_dir.join("filebell.res");
    let icon_literal = icon.to_string_lossy().replace('\\', "\\\\");
    std::fs::write(&rc_file, format!("1 ICON \"{icon_literal}\"\n")).expect("写入 filebell.rc 失败");

    let status = Command::new(&rc_exe)
        .arg("/nologo")
        .arg("/fo")
        .arg(&res_file)
        .arg(&rc_file)
        .status()
        .expect("调用 rc.exe 失败");
    if !status.success() {
        panic!("rc.exe 编译图标资源失败：{status}");
    }
    println!("cargo:rustc-link-arg={}", res_file.display());
}

fn find_rc() -> Option<PathBuf> {
    let kits = std::env::var_os("ProgramFiles(x86)")
        .map(PathBuf::from)?
        .join("Windows Kits")
        .join("10")
        .join("bin");
    let mut candidates: Vec<PathBuf> = std::fs::read_dir(kits)
        .ok()?
        .filter_map(Result::ok)
        .map(|entry| entry.path().join("x64").join("rc.exe"))
        .filter(|path| path.is_file())
        .collect();
    candidates.sort();
    candidates.pop().or_else(|| Some(Path::new("rc.exe").to_path_buf()))
}
