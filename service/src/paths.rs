//! NT 设备路径 → DOS 路径映射。
//!
//! ETW 的 `Microsoft-Windows-Kernel-File` 事件给出的是
//! `\Device\HarddiskVolumeN\...` 形式，需要先映射成盘符路径才能与配置比较。
//! 支持在遇到未映射卷时按需节流刷新（兼容运行期间热插拔 U 盘 / VHD）。

use std::iter::once;
use std::os::windows::ffi::OsStrExt;
use std::time::{Duration, Instant};

const REFRESH_COOLDOWN: Duration = Duration::from_secs(5);

#[link(name = "kernel32")]
extern "system" {
    fn QueryDosDeviceW(device_name: *const u16, target_path: *mut u16, max: u32) -> u32;
}

fn wide(value: &str) -> Vec<u16> {
    std::ffi::OsStr::new(value)
        .encode_wide()
        .chain(once(0))
        .collect()
}

fn scan_volumes() -> Vec<(String, String)> {
    let mut volumes = Vec::new();

    for letter in b'A'..=b'Z' {
        let drive = format!("{}:", letter as char);
        let drive_wide = wide(&drive);
        let mut buffer = vec![0u16; 1024];
        let len = unsafe {
            QueryDosDeviceW(
                drive_wide.as_ptr(),
                buffer.as_mut_ptr(),
                buffer.len() as u32,
            )
        };
        if len == 0 {
            continue;
        }

        let mut device = String::from_utf16_lossy(&buffer[..len as usize]);
        while device.ends_with('\0') {
            device.pop();
        }
        if device.starts_with("\\Device\\") {
            // 设备名小写用于比较，盘符保留原样用于展示。
            volumes.push((device.to_lowercase(), drive));
        }
    }

    // 卷号大的优先，避免 \Device\HarddiskVolume1 抢 \Device\HarddiskVolume10。
    volumes.sort_by(|a, b| b.0.len().cmp(&a.0.len()));
    volumes
}

/// 小写的设备路径 → 盘符，例如 `\device\harddiskvolume3` → `C:`。
pub struct PathMapper {
    volumes: Vec<(String, String)>,
    system_root: Option<String>,
    last_refresh: Instant,
}

impl PathMapper {
    pub fn new() -> Self {
        let system_root = std::env::var("SystemRoot").ok().filter(|s| !s.is_empty());

        Self {
            volumes: scan_volumes(),
            system_root,
            last_refresh: Instant::now(),
        }
    }

    /// 转换失败返回 `None`；已是 DOS 路径时原样返回。
    pub fn to_dos(&self, nt_path: &str) -> Option<String> {
        if nt_path.is_empty() {
            return None;
        }

        if let Some(rest) = nt_path.strip_prefix("\\??\\") {
            return Some(rest.to_string());
        }

        if nt_path.len() >= 3 && nt_path.as_bytes()[1] == b':' {
            return Some(nt_path.to_string());
        }

        if let Some(rest) = nt_path.strip_prefix("\\SystemRoot\\") {
            return self
                .system_root
                .as_ref()
                .map(|root| format!("{root}\\{rest}"));
        }

        for (device, drive) in &self.volumes {
            if nt_path.len() <= device.len() {
                continue;
            }
            // 用 get() 取前缀：设备名若切在多字节字符中间会返回 None，避免 panic。
            let Some(head) = nt_path.get(..device.len()) else {
                continue;
            };
            if !head.eq_ignore_ascii_case(device) {
                continue;
            }
            let rest = &nt_path[device.len()..];
            if !rest.starts_with('\\') {
                continue;
            }
            return Some(format!("{drive}{rest}"));
        }

        None
    }

    /// 转换失败且看起来像本地卷路径时，按冷却时间节流刷新一次卷表后再试。
    pub fn to_dos_or_refresh(&mut self, nt_path: &str) -> Option<String> {
        if let Some(path) = self.to_dos(nt_path) {
            return Some(path);
        }
        if nt_path.starts_with("\\Device\\HarddiskVolume")
            && self.last_refresh.elapsed() >= REFRESH_COOLDOWN
        {
            self.volumes = scan_volumes();
            self.last_refresh = Instant::now();
            return self.to_dos(nt_path);
        }
        None
    }

    pub fn volumes(&self) -> &[(String, String)] {
        &self.volumes
    }
}
