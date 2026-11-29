#Requires -Version 7.0
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    停止并卸载 FileBell 驱动，删除服务与驱动文件。
#>
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$serviceName = 'FileBell'

& fltmc.exe unload $serviceName 2>$null | Out-Null
if ($LASTEXITCODE -eq 0) {
    Write-Host '已停止过滤器'
} else {
    Write-Host '过滤器未在运行，继续清理'
}

& sc.exe delete $serviceName 2>$null | Out-Null
if ($LASTEXITCODE -eq 0) {
    Write-Host '已删除服务'
}

$target = Join-Path $env:SystemRoot 'System32\drivers\FileBell.sys'
if (Test-Path $target) {
    Remove-Item $target -Force
    Write-Host "已删除 $target"
}

Write-Host '卸载完成' -ForegroundColor Green
