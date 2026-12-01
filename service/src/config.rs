//! 配置读取。
//!
//! 默认位置 `%ProgramData%\Filebell\config.ini`，不存在时自动生成。
//! 格式故意保持简单（INI 风格、UTF-8），不引入第三方解析库。

#![allow(dead_code)]

use std::fs;
use std::path::{Path, PathBuf};

pub const DEFAULT_PROTECT: &str = "C:\\FileBellTest";

const DEFAULT_CONFIG: &str = "; Filebell 配置文件（UTF-8，不带 BOM）
; mode 目前只支持 observe：命中保护目录时只提示，不阻止访问。
mode = observe

; 需要提示的目录，每行一个绝对路径。
; 子目录自动包含；目录本身不提示，避免资源管理器刷屏。
[protect]
C:\\FileBellTest

; 不提示的进程（按镜像文件名匹配，不区分大小写）。
[ignore_process]
filebell.exe
filebell-service.exe
filebell-ui.exe
";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// 只观察与提示，绝不拦截。
    Observe,
}

impl Mode {
    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Observe => "observe（仅提示，不拦截）",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Config {
    pub mode: Mode,
    /// 小写、已去掉末尾分隔符的绝对路径。
    pub protect: Vec<String>,
    /// 小写镜像文件名。
    pub ignore_processes: Vec<String>,
}

impl Config {
    /// 读取配置；文件不存在时写入默认配置。返回值第二项表示是否新建。
    pub fn load_or_create(path: &Path) -> Result<(Self, bool), String> {
        let created = if path.exists() {
            false
        } else {
            if let Some(dir) = path.parent() {
                fs::create_dir_all(dir)
                    .map_err(|e| format!("无法创建配置目录 {}：{e}", dir.display()))?;
            }
            fs::write(path, DEFAULT_CONFIG)
                .map_err(|e| format!("无法写入默认配置 {}：{e}", path.display()))?;
            true
        };

        let text = fs::read_to_string(path)
            .map_err(|e| format!("无法读取配置 {}：{e}", path.display()))?;

        Self::parse(&text).map(|config| (config, created))
    }

    pub fn parse(text: &str) -> Result<Self, String> {
        let text = text.strip_prefix('\u{feff}').unwrap_or(text);

        let mut mode = None;
        let mut protect = Vec::new();
        let mut ignore_processes = Vec::new();
        let mut section = String::from("global");

        for (index, raw) in text.lines().enumerate() {
            let line_number = index + 1;
            let line = raw.trim();
            if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
                continue;
            }

            if line.starts_with('[') && line.ends_with(']') {
                section = line[1..line.len() - 1].trim().to_lowercase();
                continue;
            }

            match section.as_str() {
                "global" => {
                    let Some((key, value)) = line.split_once('=') else {
                        return Err(format!("第 {line_number} 行：应为 key = value"));
                    };
                    if key.trim().eq_ignore_ascii_case("mode") {
                        let value = value.trim().to_lowercase();
                        if value != "observe" {
                            return Err(format!(
                                "第 {line_number} 行：暂不支持 mode = {value}，当前只能使用 observe"
                            ));
                        }
                        mode = Some(Mode::Observe);
                    }
                }
                "protect" => match normalize_dir(line) {
                    Some(path) => protect.push(path),
                    None => {
                        return Err(format!(
                            "第 {line_number} 行：保护目录必须是绝对路径，且不能是盘符根以下空值"
                        ))
                    }
                },
                "ignore_process" => {
                    let name = line.trim_matches('"').trim().to_lowercase();
                    if !name.is_empty() {
                        ignore_processes.push(name);
                    }
                }
                other => {
                    return Err(format!("第 {line_number} 行：未知小节 [{other}]"));
                }
            }
        }

        if protect.is_empty() {
            protect.push(DEFAULT_PROTECT.to_lowercase());
        }

        Ok(Self {
            mode: mode.unwrap_or(Mode::Observe),
            protect,
            ignore_processes,
        })
    }

    pub fn is_ignored_process(&self, process_path: &str) -> bool {
        let name = process_path
            .rsplit(['\\', '/'])
            .next()
            .unwrap_or(process_path)
            .to_lowercase();
        self.ignore_processes.iter().any(|ignored| ignored == &name)
    }
}

/// 规范化配置里的目录：去引号、斜杠统一、去尾部分隔符、转小写。
fn normalize_dir(raw: &str) -> Option<String> {
    let value = raw.trim().trim_matches('"').trim();
    if value.is_empty() {
        return None;
    }

    let mut path = value.replace('/', "\\");

    let is_absolute = path.starts_with("\\\\")
        || (path.len() >= 3
            && path.as_bytes()[1] == b':'
            && path.as_bytes()[2] == b'\\');
    if !is_absolute {
        return None;
    }

    while path.len() > 3 && path.ends_with('\\') {
        path.pop();
    }

    Some(path.to_lowercase())
}

/// 目录边界匹配，语义与驱动侧 `FileBellPathIsUnderPrefix` 一致。
/// 仅匹配目录**内部**的子项，目录本身（无论是否带尾部反斜杠 `\`）一律不命中。
pub fn path_matches(path_lower: &str, prefix_lower: &str) -> bool {
    let trimmed = if path_lower.len() > 3 {
        path_lower.trim_end_matches('\\')
    } else {
        path_lower
    };

    if !trimmed.starts_with(prefix_lower) {
        return false;
    }

    let rest = &trimmed[prefix_lower.len()..];
    if rest.is_empty() {
        // 目录本身（含 C:\FileBellTest 与 C:\FileBellTest\）不提示。
        return false;
    }

    // 盘符根（c:\）本身就是分隔符结尾，直接前缀命中。
    if prefix_lower.ends_with('\\') {
        return true;
    }

    rest.starts_with('\\') && rest.len() > 1
}

/// 与 `path_matches` 同语义，但直接做 ASCII 大小写不敏感比较，避免为未命中的事件分配小写路径。
pub fn path_matches_ci(path: &str, prefix_lower: &str) -> bool {
    let trimmed = if path.len() > 3 {
        path.trim_end_matches('\\')
    } else {
        path
    };

    let Some(head) = trimmed.get(..prefix_lower.len()) else {
        return false;
    };
    if !head.eq_ignore_ascii_case(prefix_lower) {
        return false;
    }

    let rest = &trimmed[prefix_lower.len()..];
    if rest.is_empty() {
        return false;
    }
    if prefix_lower.ends_with('\\') {
        return true;
    }
    rest.starts_with('\\') && rest.len() > 1
}

/// 零递归双指针通配符匹配（`*` 与 `?`，忽略 ASCII/Unicode 大小写），与内核 `FileBellWildcardMatch` 语义一致。
pub fn wildcard_match_ci(text: &str, pattern: &str) -> bool {
    let t: Vec<char> = text.chars().flat_map(|c| c.to_uppercase()).collect();
    let p: Vec<char> = pattern.chars().flat_map(|c| c.to_uppercase()).collect();

    let (mut ti, mut pi) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_idx = 0usize;

    while ti < t.len() {
        if pi < p.len() && p[pi] == '*' {
            star_idx = Some(pi);
            pi += 1;
            match_idx = ti;
        } else if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if let Some(s) = star_idx {
            pi = s + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// 按分号或逗号分隔的文件名通配符匹配（空串表示匹配目录下全部文件）。
pub fn matches_file_patterns(file_path: &str, pattern_list: &str) -> bool {
    let trimmed = pattern_list.trim();
    if trimmed.is_empty() {
        return true;
    }
    let file_name = file_path.rsplit(['\\', '/']).next().unwrap_or(file_path);
    if file_name.is_empty() {
        return false;
    }
    trimmed
        .split([';', ','])
        .map(str::trim)
        .filter(|pat| !pat.is_empty())
        .any(|pat| wildcard_match_ci(file_name, pat))
}

pub fn default_config_path() -> PathBuf {
    match std::env::var("ProgramData") {
        Ok(dir) if !dir.is_empty() => Path::new(&dir).join("Filebell").join("config.ini"),
        _ => Path::new(".").join("filebell-config.ini"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_default_config() {
        let config = Config::parse(DEFAULT_CONFIG).expect("默认配置应可解析");
        assert_eq!(config.mode, Mode::Observe);
        assert_eq!(config.protect, vec!["c:\\filebelltest"]);
        assert!(config.protect.iter().any(|p| p == "c:\\filebelltest"));
        assert!(config.is_ignored_process("C:\\FileBell\\filebell-ui.exe"));
    }

    #[test]
    fn boundary_matching() {
        assert!(path_matches("c:\\filebelltest\\a.txt", "c:\\filebelltest"));
        assert!(path_matches("c:\\filebelltest\\sub\\a.txt", "c:\\filebelltest"));
        assert!(!path_matches("c:\\filebelltest", "c:\\filebelltest"));
        assert!(!path_matches("c:\\filebelltest\\", "c:\\filebelltest"));
        assert!(!path_matches("c:\\filebelltest\\\\", "c:\\filebelltest"));
        assert!(!path_matches("c:\\filebelltest2\\a.txt", "c:\\filebelltest"));
        assert!(path_matches("c:\\a.txt", "c:\\"));
    }

    #[test]
    fn case_insensitive_prefix_matching() {
        assert!(path_matches_ci("C:\\FileBellTest\\A.txt", "c:\\filebelltest"));
        assert!(path_matches_ci("C:\\FILEBELLTEST\\sub\\a.txt", "c:\\filebelltest"));
        assert!(!path_matches_ci("C:\\FileBellTest", "c:\\filebelltest"));
        assert!(!path_matches_ci("C:\\FileBellTest2\\a.txt", "c:\\filebelltest"));
        assert!(path_matches_ci("C:\\a.txt", "c:\\"));
    }

    #[test]
    fn reject_unknown_mode() {
        assert!(Config::parse("mode = protect\n[protect]\nC:\\x\n").is_err());
    }

    #[test]
    fn reject_relative_protect_path() {
        assert!(Config::parse("[protect]\nrelative\\dir\n").is_err());
    }

    #[test]
    fn fallback_protect_when_missing() {
        let config = Config::parse("mode = observe\n").expect("应可解析");
        assert_eq!(config.protect, vec!["c:\\filebelltest"]);
    }

    #[test]
    fn wildcard_patterns_match_case_insensitively() {
        assert!(matches_file_patterns(r"C:\Secret\prod.env", ""));
        assert!(matches_file_patterns(r"C:\Secret\.ENV", "*.env;*.pem"));
        assert!(matches_file_patterns(r"C:\Secret\id_rsa.PEM", "*.env, *.pem"));
        assert!(!matches_file_patterns(r"C:\Secret\readme.md", "*.env;*.pem"));
        assert!(matches_file_patterns(r"C:\Secret\doc1.docx", "doc?.docx"));
        assert!(!matches_file_patterns(r"C:\Secret\doc12.docx", "doc?.docx"));
    }
}
