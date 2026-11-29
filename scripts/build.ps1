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

$profileArgs = if ($Configuration -eq 'release') { @('--release') } else { @() }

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
Write-Host "完成：$root\ui\target\$outDir\filebell-ui.exe" -ForegroundColor Green
