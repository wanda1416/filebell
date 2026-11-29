#Requires -Version 7.0
<#
.SYNOPSIS
    构建 Filebell 用户态组件（service / ui）。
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
Write-Host "完成：$root\service\target\$outDir\filebell-service.exe" -ForegroundColor Green
Write-Host "完成：$root\ui\target\$outDir\filebell-ui.exe        # 托盘，常驻" -ForegroundColor Green
Write-Host "完成：$root\ui\target\$outDir\filebell-window.exe    # Slint 主窗口，由托盘按需启动" -ForegroundColor Green
