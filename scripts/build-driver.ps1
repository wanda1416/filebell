#Requires -Version 7.0
<#
.SYNOPSIS
    构建 FileBell Minifilter 驱动。需要 Visual Studio 2022 + WDK。
#>
[CmdletBinding()]
param(
    [ValidateSet('Debug', 'Release')]
    [string]$Configuration = 'Release'
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot

$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
if (-not (Test-Path $vswhere)) {
    throw '找不到 vswhere.exe，请先安装 Visual Studio 2022。'
}

$msbuild = & $vswhere -latest -products * -requires Microsoft.Component.MSBuild -find 'MSBuild\**\Bin\MSBuild.exe' |
    Select-Object -First 1
if (-not $msbuild) {
    throw '找不到 MSBuild.exe，请安装「使用 C++ 的桌面开发」工作负载。'
}

$wdkHeaders = Get-ChildItem (Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\Include') -Directory -ErrorAction SilentlyContinue |
    Where-Object { Test-Path (Join-Path $_.FullName 'km\fltkernel.h') }
if (-not $wdkHeaders) {
    throw @'
未检测到 WDK（缺少 Windows Kits\10\Include\*\km\fltkernel.h）。

安装方式：从 https://learn.microsoft.com/windows-hardware/drivers/download-the-wdk
下载对应 Windows 11 版本的 WDK 安装包，安装时勾选与 Visual Studio 2022 的集成。
安装需要管理员权限，脚本不会自动安装。
'@
}

$toolset = Get-ChildItem 'C:\Program Files\Microsoft Visual Studio\2022' -Directory -ErrorAction SilentlyContinue |
    ForEach-Object {
        Join-Path $_.FullName 'MSBuild\Microsoft\VC\v170\Platforms\x64\PlatformToolsets\WindowsKernelModeDriver10.0'
    } |
    Where-Object { Test-Path $_ } |
    Select-Object -First 1
if (-not $toolset) {
    throw 'WDK 头文件存在，但 Visual Studio 未集成 WindowsKernelModeDriver10.0 工具集。请重新运行 WDK 安装程序并勾选 VS 集成。'
}

Write-Host "==> MSBuild: $msbuild" -ForegroundColor Cyan
Write-Host "==> 配置: $Configuration|x64" -ForegroundColor Cyan
& $msbuild (Join-Path $root 'FileBell.sln') "/p:Configuration=$Configuration" '/p:Platform=x64' '/p:PreferredToolArchitecture=x64' /m
if ($LASTEXITCODE -ne 0) {
    throw "驱动构建失败（exit $LASTEXITCODE）"
}

$sys = Join-Path $root "driver\x64\$Configuration\FileBell.sys"
if (-not (Test-Path $sys)) {
    throw "构建结束但未找到 $sys"
}
Write-Host "完成：$sys" -ForegroundColor Green
