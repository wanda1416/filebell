use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    slint_build::compile("ui/app.slint").expect("Slint UI 编译失败");
    println!("cargo:rerun-if-changed=../assets/logo/filebell.ico");

    if env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        embed_windows_icon();
    }
}

fn embed_windows_icon() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let ico_path = manifest_dir.join("../assets/logo/filebell.ico");
    let Ok(ico_abs) = fs::canonicalize(&ico_path) else {
        println!(
            "cargo:warning=未找到图标文件 {}，跳过 PE 图标嵌入",
            ico_path.display()
        );
        return;
    };

    // canonicalize 在 Windows 上带 \\?\ 前缀，rc.exe 不识别该前缀
    let ico_str = ico_abs.to_string_lossy();
    let ico_clean = ico_str.strip_prefix(r"\\?\").unwrap_or(&ico_str);
    let ico_escaped = ico_clean.replace('\\', "\\\\");

    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let rc_path = out_dir.join("filebell.rc");
    let res_path = out_dir.join("filebell.res");

    let rc_content = format!("1 ICON \"{ico_escaped}\"\r\n");
    if let Err(e) = fs::write(&rc_path, rc_content) {
        println!("cargo:warning=写入资源脚本失败：{e}");
        return;
    }

    let Some(rc_exe) = find_rc_exe() else {
        println!("cargo:warning=未找到 Windows SDK rc.exe，跳过 PE 图标嵌入");
        return;
    };

    let status = Command::new(&rc_exe)
        .args(["/nologo", "/fo"])
        .arg(&res_path)
        .arg(&rc_path)
        .status();

    match status {
        Ok(s) if s.success() && res_path.exists() => {
            println!("cargo:rustc-link-arg-bin=filebell={}", res_path.display());
            println!(
                "cargo:rustc-link-arg-bin=filebell-window={}",
                res_path.display()
            );
        }
        Ok(s) => {
            println!("cargo:warning=rc.exe 编译图标资源失败（exit {:?}）", s.code());
        }
        Err(e) => {
            println!("cargo:warning=无法启动 rc.exe：{e}");
        }
    }
}

fn find_rc_exe() -> Option<PathBuf> {
    if let Ok(path_var) = env::var("PATH") {
        for dir in env::split_paths(&path_var) {
            let candidate = dir.join("rc.exe");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }

    let pf86 =
        env::var("ProgramFiles(x86)").unwrap_or_else(|_| r"C:\Program Files (x86)".to_string());
    let kits_bin = Path::new(&pf86).join(r"Windows Kits\10\bin");
    let entries = fs::read_dir(&kits_bin).ok()?;
    let mut candidates: Vec<PathBuf> = entries
        .filter_map(|e| e.ok())
        .map(|e| e.path().join(r"x64\rc.exe"))
        .filter(|p| p.is_file())
        .collect();
    candidates.sort();
    candidates.pop()
}
