//! 提示日志：按天切分的 CSV。
//!
//! 只记录观察模式下的命中事件，用于事后核对，不参与任何决策。

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::PathBuf;

pub struct AlertLog {
    dir: PathBuf,
    day: String,
    file: Option<File>,
}

impl AlertLog {
    pub fn new(dir: PathBuf) -> Self {
        Self {
            dir,
            day: String::new(),
            file: None,
        }
    }

    pub fn write_row(&mut self, time: &str, pid: u32, process: &str, path: &str, options: u32) {
        let day = time.get(..10).unwrap_or("unknown");

        if self.file.is_none() || self.day != day {
            if self.rotate(day).is_err() {
                return;
            }
        }

        let Some(file) = self.file.as_mut() else {
            return;
        };

        let line = format!(
            "{},{},{},{},{},0x{:X}\r\n",
            csv_field(time),
            pid,
            csv_field(process),
            csv_field("打开"),
            csv_field(path),
            options
        );

        let _ = file.write_all(line.as_bytes());
        let _ = file.flush();
    }

    fn rotate(&mut self, day: &str) -> std::io::Result<()> {
        fs::create_dir_all(&self.dir)?;
        let path = self.dir.join(format!("alerts-{day}.csv"));
        let new_file = !path.exists();

        let mut file = OpenOptions::new().create(true).append(true).open(&path)?;
        if new_file {
            file.write_all("时间,PID,进程,操作,文件,CreateOptions\r\n".as_bytes())?;
        }

        self.file = Some(file);
        self.day = day.to_string();
        prune_old_csv_logs(&self.dir, 30);
        Ok(())
    }
}

fn prune_old_csv_logs(dir: &PathBuf, retention_days: usize) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut files: Vec<PathBuf> = entries
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .map(|n| n.starts_with("alerts-") && n.ends_with(".csv"))
                .unwrap_or(false)
        })
        .collect();
    if files.len() <= retention_days {
        return;
    }
    files.sort();
    let to_remove = files.len().saturating_sub(retention_days);
    for old in files.into_iter().take(to_remove) {
        let _ = fs::remove_file(old);
    }
}

fn csv_field(value: &str) -> String {
    let safe = match value.as_bytes().first().copied() {
        Some(b'=' | b'+' | b'-' | b'@' | b'\t' | b'\r') => format!("'{value}"),
        _ => value.to_string(),
    };
    if safe.contains([',', '"', '\r', '\n']) {
        format!("\"{}\"", safe.replace('"', "\"\""))
    } else {
        safe
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csv_escape() {
        assert_eq!(csv_field(r#"C:\a,b.txt"#), "\"C:\\a,b.txt\"");
        assert_eq!(csv_field(r#"C:\a"b.txt"#), "\"C:\\a\"\"b.txt\"");
        assert_eq!(csv_field(r#"C:\a.txt"#), r#"C:\a.txt"#);
    }
}
