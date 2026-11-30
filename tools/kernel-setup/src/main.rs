//! Filebell 独立内核驱动自签名安装 / 卸载工具。
//!
//! 设计原则：
//! - 内嵌未签名的 `FileBell.sys` 与 `FileBell.inf`，绝不携带任何发行方证书或共享私钥；
//! - 由用户在目标机器上现场生成本机唯一代码签名证书，仅信任本机，使用 Windows 原生
//!   `New-SelfSignedCertificate` + `Set-AuthenticodeSignature` 完成签名（无需 WDK/SDK）；
//! - 同时支持双击交互菜单与 `--status` / `--install` / `--uninstall` / `--enable-testsigning` CLI 参数。

use std::env;
use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::{Command, ExitCode};

const DRIVER_SYS_BYTES: &[u8] = include_bytes!("../../../driver/x64/Release/FileBell.sys");
const DRIVER_INF_BYTES: &[u8] = include_bytes!("../../../driver/FileBell.inf");

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if let Some(first) = args.first() {
        let code = match first.as_str() {
            "--status" => run_status(),
            "--install" => run_install(),
            "--uninstall" => run_uninstall(),
            "--enable-testsigning" => run_testsigning(true),
            "--disable-testsigning" => run_testsigning(false),
            "-h" | "--help" => {
                print_help();
                0
            }
            other => {
                eprintln!("未知参数：{other}");
                print_help();
                2
            }
        };
        return ExitCode::from(code as u8);
    }

    interactive_menu();
    ExitCode::SUCCESS
}

fn print_help() {
    println!(
        "Filebell 内核保护模式独立安装工具 v{}",
        env!("CARGO_PKG_VERSION")
    );
    println!("说明：本工具内置未签名 FileBell.sys，全程在本机生成用户独有自签名证书，不含任何厂商默认证书。");
    println!();
    println!("用法：");
    println!("  Filebell-KernelMode-Setup.exe                   打开交互式向导菜单");
    println!("  Filebell-KernelMode-Setup.exe --status          检查管理员权限、testsigning 与驱动加载状态");
    println!("  Filebell-KernelMode-Setup.exe --install         本机自签名并安装加载 FileBell 内核驱动");
    println!("  Filebell-KernelMode-Setup.exe --uninstall       卸载驱动并清理本机自签名证书");
    println!("  Filebell-KernelMode-Setup.exe --enable-testsigning   开启 Windows 测试签名模式（需重启生效）");
    println!("  Filebell-KernelMode-Setup.exe --disable-testsigning  关闭 Windows 测试签名模式（需重启生效）");
}

fn interactive_menu() {
    loop {
        println!("================================================================");
        println!(
            "  Filebell 内核保护模式 · 独立自签名安装工具 v{}",
            env!("CARGO_PKG_VERSION")
        );
        println!("  声明：本工具不附带任何厂商证书，所有签名均在本机现场生成并仅限本机信任");
        println!("================================================================");
        println!("  [1] 检查本机环境状态（权限 / Secure Boot / testsigning / 驱动）");
        println!("  [2] 本机自签名并安装加载内核驱动（激活 PROTECT 实时审批拦截）");
        println!("  [3] 卸载内核驱动并清理本机自签名证书（恢复纯观察模式）");
        println!("  [4] 开启 Windows 测试签名模式（bcdedit /set testsigning on）");
        println!("  [5] 关闭 Windows 测试签名模式（bcdedit /set testsigning off）");
        println!("  [0] 退出");
        println!("================================================================");
        print!("请输入选项编号并回车：");
        let _ = io::stdout().flush();

        let mut line = String::new();
        if io::stdin().read_line(&mut line).is_err() {
            break;
        }
        println!();
        match line.trim() {
            "1" => {
                let _ = run_status();
            }
            "2" => {
                let _ = run_install();
            }
            "3" => {
                let _ = run_uninstall();
            }
            "4" => {
                let _ = run_testsigning(true);
            }
            "5" => {
                let _ = run_testsigning(false);
            }
            "0" | "q" | "Q" => break,
            _ => println!("无效选项，请输入 0-5。"),
        }
        println!();
    }
}

fn run_ps(script: &str) -> i32 {
    let encoded = encode_utf16le_base64(script);
    let status = Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-EncodedCommand",
            &encoded,
        ])
        .status();
    match status {
        Ok(s) => s.code().unwrap_or(1),
        Err(e) => {
            eprintln!("无法调用 powershell.exe：{e}");
            1
        }
    }
}

fn run_status() -> i32 {
    let script = r#"
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
Write-Host ("管理员权限   : " + $(if ($isAdmin) { '是' } else { '否（请右键以管理员身份运行）' }))

try {
    $sb = Confirm-SecureBootUEFI
    Write-Host ("Secure Boot  : " + $(if ($sb) { '已开启（需先在 BIOS/虚拟机设置中关闭才能开启 testsigning）' } else { '已关闭' }))
} catch {
    Write-Host "Secure Boot  : 不支持或传统 BIOS"
}

$bcd = (bcdedit.exe /enum '{current}' 2>$null | Out-String)
$ts = ($bcd -match 'testsigning\s+Yes')
Write-Host ("测试签名模式 : " + $(if ($ts) { '已开启 (testsigning Yes)' } else { '未开启' }))

$flt = (fltmc.exe filters 2>$null | Select-String 'FileBell')
Write-Host ("内核驱动状态 : " + $(if ($flt) { "已加载 ($($flt.ToString().Trim()))" } else { '未加载' }))

$svc = Get-Service -Name 'FileBellService' -ErrorAction SilentlyContinue
Write-Host ("后台服务状态 : " + $(if ($svc) { "$($svc.Status) (FileBellService)" } else { '未注册为 Windows 服务' }))

$certs = Get-ChildItem 'Cert:\LocalMachine\Root' -ErrorAction SilentlyContinue | Where-Object { $_.Subject -like 'CN=FileBell Local Self-Signed Driver*' }
Write-Host ("本机自签证书 : " + $(if ($certs) { ($certs | ForEach-Object { "$($_.Subject) [$($_.Thumbprint)]" }) -join '; ' } else { '无' }))
"#;
    run_ps(script)
}

fn run_testsigning(enable: bool) -> i32 {
    let flag = if enable { "on" } else { "off" };
    let script = format!(
        r#"
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {{
    Write-Error '需要管理员权限，请右键以管理员身份运行。'
    exit 1
}}
& bcdedit.exe /set testsigning {flag}
if ($LASTEXITCODE -ne 0) {{
    Write-Error 'bcdedit 执行失败。若系统开启了 Secure Boot，请先在 BIOS/虚拟机设置中关闭 Secure Boot。'
    exit $LASTEXITCODE
}}
Write-Host '已设置 testsigning {flag}，请重启计算机使其生效。' -ForegroundColor Green
"#
    );
    run_ps(&script)
}

fn run_install() -> i32 {
    let temp_dir = env::temp_dir().join("filebell-kernel-setup");
    if let Err(e) = fs::create_dir_all(&temp_dir) {
        eprintln!("无法创建临时目录 {}：{e}", temp_dir.display());
        return 1;
    }

    let sys_path: PathBuf = temp_dir.join("FileBell.sys");
    let inf_path: PathBuf = temp_dir.join("FileBell.inf");
    if let Err(e) = fs::write(&sys_path, DRIVER_SYS_BYTES) {
        eprintln!("释放未签名 FileBell.sys 失败：{e}");
        return 1;
    }
    if let Err(e) = fs::write(&inf_path, DRIVER_INF_BYTES) {
        eprintln!("释放 FileBell.inf 失败：{e}");
        return 1;
    }

    let sys_str = sys_path.display().to_string().replace('\'', "''");
    let script = format!(
        r#"
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$ErrorActionPreference = 'Stop'

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {{
    Write-Error '需要管理员权限：请右键以管理员身份运行本工具。'
    exit 1
}}

$bcd = (bcdedit.exe /enum '{{current}}' 2>$null | Out-String)
if ($bcd -notmatch 'testsigning\s+Yes') {{
    Write-Error '当前未开启 Windows 测试签名模式（testsigning）。请先执行 --enable-testsigning（或在菜单选 4）、关闭 Secure Boot 并重启电脑后再安装驱动。'
    exit 2
}}

$srcSys = '{sys_str}'
$subject = "CN=FileBell Local Self-Signed Driver ($env:COMPUTERNAME)"

Write-Host "==> [1/4] 准备本机唯一自签名代码签名证书：$subject" -ForegroundColor Cyan
$cert = Get-ChildItem 'Cert:\LocalMachine\My' |
    Where-Object {{ $_.Subject -eq $subject -and $_.HasPrivateKey -and $_.NotAfter -gt (Get-Date).AddDays(30) }} |
    Sort-Object NotAfter -Descending |
    Select-Object -First 1

if (-not $cert) {{
    $cert = New-SelfSignedCertificate `
        -Type CodeSigningCert `
        -Subject $subject `
        -CertStoreLocation 'Cert:\LocalMachine\My' `
        -NotAfter (Get-Date).AddYears(5) `
        -HashAlgorithm SHA256 `
        -KeyLength 2048 `
        -KeyExportPolicy NonExportable
    Write-Host "    已生成新证书，指纹：$($cert.Thumbprint)" -ForegroundColor Green
}} else {{
    Write-Host "    复用已有本机证书，指纹：$($cert.Thumbprint)" -ForegroundColor Green
}}

$cerPath = Join-Path ([IO.Path]::GetDirectoryName($srcSys)) 'filebell-local-selfsigned.cer'
Export-Certificate -Cert $cert -FilePath $cerPath -Force | Out-Null
Import-Certificate -FilePath $cerPath -CertStoreLocation 'Cert:\LocalMachine\Root' | Out-Null
try {{
    Import-Certificate -FilePath $cerPath -CertStoreLocation 'Cert:\LocalMachine\TrustedPublisher' -ErrorAction Stop | Out-Null
}} catch {{
    # 部分 Win11 环境下 TrustedPublisher 写入可能返回权限限制，Root 已足够支撑 testsigning 加载。
}}

Write-Host '==> [2/4] 使用本机证书现场签名 FileBell.sys（不经过任何第三方或厂商证书）' -ForegroundColor Cyan
$sig = Set-AuthenticodeSignature -FilePath $srcSys -Certificate $cert -HashAlgorithm SHA256
if ($sig.Status -ne 'Valid') {{
    throw "本机自签名失败：状态=$($sig.Status) ($($sig.StatusMessage))"
}}
Write-Host "    签名校验通过：$($sig.SignerCertificate.Subject)" -ForegroundColor Green

Write-Host '==> [3/4] 部署驱动并注册 Minifilter（Altitude 370045）' -ForegroundColor Cyan
$svc = Get-Service -Name 'FileBellService' -ErrorAction SilentlyContinue
$wasRunning = ($svc -and $svc.Status -eq 'Running')
if ($wasRunning) {{
    Stop-Service -Name 'FileBellService' -Force -ErrorAction SilentlyContinue
    Start-Sleep -Milliseconds 400
}}

& fltmc.exe unload FileBell 2>$null | Out-Null
$dstSys = Join-Path $env:SystemRoot 'System32\drivers\FileBell.sys'
Copy-Item $srcSys $dstSys -Force

& sc.exe query FileBell 2>$null | Out-Null
if ($LASTEXITCODE -eq 0) {{
    & sc.exe config FileBell type= filesys start= demand error= normal binPath= '\SystemRoot\System32\drivers\FileBell.sys' 2>$null | Out-Null
}} else {{
    & sc.exe create FileBell type= filesys start= demand error= normal binPath= '\SystemRoot\System32\drivers\FileBell.sys' 2>$null | Out-Null
}}

$svcKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\FileBell'
if (-not (Test-Path $svcKey)) {{ New-Item -Path $svcKey -Force | Out-Null }}
New-ItemProperty -Path $svcKey -Name DisplayName -Value 'FileBell' -Force | Out-Null
New-ItemProperty -Path $svcKey -Name ImagePath -PropertyType ExpandString -Value '\SystemRoot\System32\drivers\FileBell.sys' -Force | Out-Null
New-ItemProperty -Path $svcKey -Name Type -PropertyType DWord -Value 2 -Force | Out-Null
New-ItemProperty -Path $svcKey -Name Start -PropertyType DWord -Value 3 -Force | Out-Null
New-ItemProperty -Path $svcKey -Name ErrorControl -PropertyType DWord -Value 1 -Force | Out-Null
New-ItemProperty -Path $svcKey -Name Group -Value 'FSFilter Activity Monitor' -Force | Out-Null
New-ItemProperty -Path $svcKey -Name SupportedFeatures -PropertyType DWord -Value 1 -Force | Out-Null

$instRoot = Join-Path $svcKey 'Instances'
if (-not (Test-Path $instRoot)) {{ New-Item -Path $instRoot -Force | Out-Null }}
New-ItemProperty -Path $instRoot -Name DefaultInstance -Value 'FileBell Instance' -Force | Out-Null

$instKey = Join-Path $instRoot 'FileBell Instance'
if (-not (Test-Path $instKey)) {{ New-Item -Path $instKey -Force | Out-Null }}
New-ItemProperty -Path $instKey -Name Altitude -Value '370045' -Force | Out-Null
New-ItemProperty -Path $instKey -Name Flags -PropertyType DWord -Value 0 -Force | Out-Null

Write-Host '==> [4/4] 加载内核微过滤驱动并激活 Filebell 保护模式' -ForegroundColor Cyan
try {{
    & fltmc.exe load FileBell
    if ($LASTEXITCODE -ne 0) {{
        throw "fltmc load FileBell 失败（exit $LASTEXITCODE）。请确认 Secure Boot 已关闭且 testsigning 已生效。"
    }}
    & fltmc.exe filters | Select-String 'FileBell'
}} finally {{
    if ($wasRunning) {{
        Start-Service -Name 'FileBellService' -ErrorAction SilentlyContinue
    }}
}}
if ($wasRunning) {{
    Write-Host '    已重启 FileBellService，内核保护模式（PROTECT）已激活。' -ForegroundColor Green
}} else {{
    Write-Host '    驱动已加载。启动 Filebell 后主窗口将显示「内核保护模式已激活」。' -ForegroundColor Green
}}
"#
    );

    let code = run_ps(&script);
    let _ = fs::remove_dir_all(&temp_dir);
    code
}

fn run_uninstall() -> i32 {
    let script = r#"
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$ErrorActionPreference = 'Continue'

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Error '需要管理员权限：请右键以管理员身份运行本工具。'
    exit 1
}

Write-Host '==> [1/3] 停止后台服务并卸载 FileBell 内核驱动' -ForegroundColor Cyan
$svc = Get-Service -Name 'FileBellService' -ErrorAction SilentlyContinue
$wasRunning = ($svc -and $svc.Status -eq 'Running')
if ($wasRunning) {
    Stop-Service -Name 'FileBellService' -Force -ErrorAction SilentlyContinue
    Start-Sleep -Milliseconds 400
}

& fltmc.exe unload FileBell 2>$null | Out-Null
& sc.exe delete FileBell 2>$null | Out-Null
$dstSys = Join-Path $env:SystemRoot 'System32\drivers\FileBell.sys'
if (Test-Path $dstSys) {
    Remove-Item $dstSys -Force -ErrorAction SilentlyContinue
}

Write-Host '==> [2/3] 清理本机生成的 FileBell 自签名证书' -ForegroundColor Cyan
foreach ($store in @('Cert:\LocalMachine\My', 'Cert:\LocalMachine\Root', 'Cert:\LocalMachine\TrustedPublisher')) {
    Get-ChildItem $store -ErrorAction SilentlyContinue |
        Where-Object { $_.Subject -like 'CN=FileBell Local Self-Signed Driver*' } |
        ForEach-Object {
            Write-Host "    移除证书：$store\$($_.Thumbprint)"
            Remove-Item $_.PSPath -Force -ErrorAction SilentlyContinue
        }
}

Write-Host '==> [3/3] 恢复后台服务至观察模式' -ForegroundColor Cyan
if ($wasRunning) {
    Start-Service -Name 'FileBellService' -ErrorAction SilentlyContinue
}
Write-Host '内核驱动与本机自签名证书已全部清理完毕。' -ForegroundColor Green
"#;
    run_ps(script)
}

fn encode_utf16le_base64(input: &str) -> String {
    let mut bytes = Vec::with_capacity(input.len() * 2);
    for unit in input.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    base64_encode(&bytes)
}

fn base64_encode(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    let mut i = 0;
    while i < data.len() {
        let b0 = data[i];
        let b1 = if i + 1 < data.len() { data[i + 1] } else { 0 };
        let b2 = if i + 2 < data.len() { data[i + 2] } else { 0 };
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if i + 1 < data.len() {
            out.push(TABLE[(((b1 & 0x0F) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if i + 2 < data.len() {
            out.push(TABLE[(b2 & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        i += 3;
    }
    out
}
