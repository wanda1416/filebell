#Requires -Version 7.0
<#
.SYNOPSIS
    一键构建 Filebell 发行产物：
      1. dist\release\Filebell-Setup-<ver>-x64.exe          （Inno Setup 主安装包，默认观察模式）
      2. dist\release\Filebell-KernelMode-Setup-<ver>-x64.exe（独立自签名内核驱动安装/卸载工具，内置未签名驱动）
#>
[CmdletBinding()]
param(
    [string]$Version = '0.1.0',
    [switch]$SkipDriverBuild,
    [switch]$SkipKernelTool
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$releaseDir = Join-Path $root 'dist\release'
New-Item -ItemType Directory -Force $releaseDir | Out-Null

# 1. 构建用户态 service + ui 并汇总到 dist\
Write-Host '==> [1/4] 构建用户态 service 与 ui (release)' -ForegroundColor Cyan
& (Join-Path $PSScriptRoot 'build.ps1') -Configuration release

# 2. 重新编译未签名内核驱动（绝不附带厂商测试签名证书）
if (-not $SkipDriverBuild) {
    Write-Host '==> [2/4] 重新编译未签名内核驱动 FileBell.sys (Release|x64)' -ForegroundColor Cyan
    $msbuild = 'C:\Program Files\Microsoft Visual Studio\2022\Community\MSBuild\Current\Bin\MSBuild.exe'
    if (-not (Test-Path $msbuild)) {
        throw "未找到 MSBuild：$msbuild"
    }
    & $msbuild (Join-Path $root 'FileBell.sln') /t:Rebuild /p:Configuration=Release /p:Platform=x64 /p:PreferredToolArchitecture=x64 /p:TrackFileAccess=false /m /nologo /v:minimal
    if ($LASTEXITCODE -ne 0) {
        throw "驱动编译失败（exit $LASTEXITCODE）"
    }
}

# 3. 构建独立自签名驱动工具（内嵌未签名 FileBell.sys + FileBell.inf）
$kernelToolOut = Join-Path $releaseDir "Filebell-KernelMode-Setup-$Version-x64.exe"
if (-not $SkipKernelTool -and (Test-Path (Join-Path $root 'tools\kernel-setup\Cargo.toml'))) {
    Write-Host '==> [3/4] 构建独立自签名驱动工具 Filebell-KernelMode-Setup' -ForegroundColor Cyan
    & cargo build --release --manifest-path (Join-Path $root 'tools\kernel-setup\Cargo.toml')
    if ($LASTEXITCODE -ne 0) {
        throw "独立自签名驱动工具编译失败（exit $LASTEXITCODE）"
    }
    Copy-Item (Join-Path $root 'tools\kernel-setup\target\release\filebell-kernel-setup.exe') $kernelToolOut -Force
}

# 4. 查找 Inno Setup 6 并编译主安装包
Write-Host '==> [4/4] 使用 Inno Setup 6 编译主安装包' -ForegroundColor Cyan
$isccCandidates = @(
    (Join-Path $env:LOCALAPPDATA 'Programs\Inno Setup 6\ISCC.exe'),
    'C:\Program Files (x86)\Inno Setup 6\ISCC.exe',
    'C:\Program Files\Inno Setup 6\ISCC.exe'
)
$iscc = $isccCandidates | Where-Object { $_ -and (Test-Path $_) } | Select-Object -First 1
if (-not $iscc) {
    throw '未找到 Inno Setup 6 (ISCC.exe)，请先安装 Inno Setup 6。'
}

& $iscc "/DAppVersion=$Version" (Join-Path $root 'installer\filebell.iss')
if ($LASTEXITCODE -ne 0) {
    throw "Inno Setup 编译失败（exit $LASTEXITCODE）"
}

Write-Host ''
Write-Host '发行产物已就绪：' -ForegroundColor Green
Get-ChildItem $releaseDir -Filter "*.exe" | ForEach-Object {
    $hash = (Get-FileHash $_.FullName -Algorithm SHA256).Hash
    $mb = [Math]::Round($_.Length / 1MB, 2)
    Write-Host ("  - {0} ({1} MB)  SHA256={2}" -f $_.Name, $mb, $hash) -ForegroundColor Green
}
