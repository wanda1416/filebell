#Requires -RunAsAdministrator
<#
.SYNOPSIS
    安装并加载 FileBell 驱动（开发用，未签名）。

.DESCRIPTION
    只做本地测试安装，不生成目录。写入：
      %SystemRoot%\System32\drivers\FileBell.sys
      HKLM\SYSTEM\CurrentControlSet\Services\FileBell
    加载前请确认已开启 testsigning 并关闭 Secure Boot。
#>
[CmdletBinding()]
param(
    [ValidateSet('Debug', 'Release')]
    [string]$Configuration = 'Release'
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$serviceName = 'FileBell'
$instanceName = 'FileBell Instance'
$altitude = '370045'

$source = Join-Path $PSScriptRoot 'FileBell.sys'
if (-not (Test-Path $source)) {
    $source = Join-Path $root "driver\x64\$Configuration\FileBell.sys"
}
if (-not (Test-Path $source)) {
    throw "找不到驱动文件：请将 FileBell.sys 放在同目录，或先运行 scripts\build-driver.ps1。"
}

$signature = Get-AuthenticodeSignature -FilePath $source
if ($signature.Status -ne 'Valid') {
    Write-Warning "驱动签名状态为 $($signature.Status)。testsigning 模式要求测试证书签名，未签名 .sys 通常无法加载。"
}

$testsigning = (bcdedit.exe /enum '{current}' 2>$null | Out-String)
if ($testsigning -notmatch 'testsigning\s+Yes') {
    Write-Warning '当前未开启 testsigning。未签名驱动加载会失败：先执行 bcdedit /set testsigning on 并重启（同时需关闭 Secure Boot）。'
}

& fltmc.exe unload $serviceName 2>$null | Out-Null

$target = Join-Path $env:SystemRoot 'System32\drivers\FileBell.sys'
Copy-Item $source $target -Force
Write-Host "已复制驱动到 $target"

$query = & sc.exe query $serviceName 2>$null
if ($LASTEXITCODE -eq 0) {
    & sc.exe config $serviceName type= filesys start= demand error= normal binPath= '\SystemRoot\System32\drivers\FileBell.sys' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'sc.exe config 失败' }
} else {
    & sc.exe create $serviceName type= filesys start= demand error= normal binPath= '\SystemRoot\System32\drivers\FileBell.sys' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'sc.exe create 失败' }
}

$serviceKey = "HKLM:\SYSTEM\CurrentControlSet\Services\$serviceName"
New-Item -Path $serviceKey -Force | Out-Null
New-ItemProperty -Path $serviceKey -Name DisplayName -Value 'FileBell' -Force | Out-Null
New-ItemProperty -Path $serviceKey -Name Group -Value 'FSFilter Activity Monitor' -Force | Out-Null
New-ItemProperty -Path $serviceKey -Name SupportedFeatures -PropertyType DWord -Value 1 -Force | Out-Null

$instancesKey = Join-Path $serviceKey 'Instances'
New-Item -Path $instancesKey -Force | Out-Null
New-ItemProperty -Path $instancesKey -Name DefaultInstance -Value $instanceName -Force | Out-Null

$instanceKey = Join-Path $instancesKey $instanceName
New-Item -Path $instanceKey -Force | Out-Null
New-ItemProperty -Path $instanceKey -Name Altitude -Value $altitude -Force | Out-Null
New-ItemProperty -Path $instanceKey -Name Flags -PropertyType DWord -Value 0 -Force | Out-Null

& fltmc.exe load $serviceName
if ($LASTEXITCODE -ne 0) {
    throw 'fltmc load 失败。检查 testsigning、Secure Boot 与驱动签名状态。'
}

& fltmc.exe filters
Write-Host '' 
Write-Host "FileBell 已加载，保护目录：C:\FileBellTest" -ForegroundColor Green
