#Requires -Version 7.0
<#
.SYNOPSIS
    构建 Filebell 用户态组件（service / ui）并汇总到 dist\ 目录，支持一步启动。
#>
[CmdletBinding()]
param(
    [ValidateSet('debug', 'release')]
    [string]$Configuration = 'release'
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot

# 注意：不要写成 $profileArgs = if (...) { @('--release') } else { @() }。
# if 作为表达式时数组会被展开成标量字符串，splat 时每个字符会被当成独立参数传给 cargo。
$profileArgs = @()
if ($Configuration -eq 'release') { $profileArgs = @('--release') }

foreach ($crate in @('service', 'ui')) {
    $manifest = Join-Path $root "$crate\Cargo.toml"
    Write-Host "==> 构建 $crate ($Configuration)" -ForegroundColor Cyan
    & cargo build --manifest-path $manifest @profileArgs
    if ($LASTEXITCODE -ne 0) {
        throw "$crate 构建失败（exit $LASTEXITCODE）"
    }
}

$outDir = if ($Configuration -eq 'release') { 'release' } else { 'debug' }
$distDir = Join-Path $root 'dist'
New-Item -ItemType Directory -Force $distDir | Out-Null

Copy-Item (Join-Path $root "service\target\$outDir\filebell-service.exe") $distDir -Force
Copy-Item (Join-Path $root "ui\target\$outDir\filebell.exe") $distDir -Force
Copy-Item (Join-Path $root "ui\target\$outDir\filebell-window.exe") $distDir -Force
Remove-Item (Join-Path $distDir 'filebell-ui.exe') -Force -ErrorAction SilentlyContinue

Write-Host ""
Write-Host "汇总完成：$distDir" -ForegroundColor Green
Write-Host "  - filebell.exe           # 一步启动入口（双击即可自动拉起后台服务并常驻托盘）" -ForegroundColor Green
Write-Host "  - filebell-service.exe   # 后台服务（由托盘自动无黑框提权拉起，或注册为 Windows 服务）" -ForegroundColor Green
Write-Host "  - filebell-window.exe    # Slint 主窗口（按需启动，关窗即释放内存）" -ForegroundColor Green
