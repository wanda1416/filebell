#Requires -Version 7.0
<#
.SYNOPSIS
    为开发测试虚拟机生成自签名测试证书，并对 FileBell.sys 执行测试签名。
.DESCRIPTION
    Windows 11 开启 `bcdedit /set testsigning on` 后仍要求驱动带有测试证书签名。
    本脚本在本地生成（或复用）filebell-local-selfsigned.cer，并用 WDK signtool.exe 签名。
#>
[CmdletBinding()]
param(
    [ValidateSet('Debug', 'Release')]
    [string]$Configuration = 'Release'
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$sys = Join-Path $root "driver\x64\$Configuration\FileBell.sys"
if (-not (Test-Path $sys)) {
    throw "未找到 $sys，请先运行 .\scripts\build-driver.ps1"
}

$signtool = Get-ChildItem (Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\bin') -Filter 'signtool.exe' -Recurse -ErrorAction SilentlyContinue |
    Where-Object { $_.FullName -like '*\x64\signtool.exe' } |
    Sort-Object FullName -Descending |
    Select-Object -First 1 -ExpandProperty FullName
if (-not $signtool) {
    throw '找不到 Windows Kits x64 signtool.exe'
}

$cert = Get-ChildItem Cert:\CurrentUser\My | Where-Object { $_.Subject -eq 'CN=FileBell Test Driver' } | Select-Object -First 1
if (-not $cert) {
    Write-Host '==> 创建测试代码签名证书 (CN=FileBell Test Driver)' -ForegroundColor Cyan
    $cert = New-SelfSignedCertificate `
        -Type CodeSigningCert `
        -Subject 'CN=FileBell Test Driver' `
        -CertStoreLocation 'Cert:\CurrentUser\My' `
        -NotAfter (Get-Date).AddYears(3)
}

$certDir = Join-Path $root 'dist\driver-test'
New-Item -ItemType Directory -Force $certDir | Out-Null
$cerPath = Join-Path $certDir 'filebell-local-selfsigned.cer'
Export-Certificate -Cert $cert -FilePath $cerPath -Force | Out-Null

Write-Host "==> 使用 signtool 签名 $sys ($($cert.Thumbprint))" -ForegroundColor Cyan
& $signtool sign /v /s My /sha1 $cert.Thumbprint /fd SHA256 $sys
if ($LASTEXITCODE -ne 0) {
    throw "signtool 签名失败（exit $LASTEXITCODE）"
}

Copy-Item $sys $certDir -Force
Copy-Item (Join-Path $root "driver\x64\$Configuration\FileBell.inf") $certDir -Force
Copy-Item (Join-Path $root 'scripts\install-driver.ps1') $certDir -Force
Copy-Item (Join-Path $root 'scripts\uninstall-driver.ps1') $certDir -Force

Write-Host ""
Write-Host "测试签名完成，虚拟机部署包已就绪：$certDir" -ForegroundColor Green
Write-Host "虚拟机内步骤（管理员 PowerShell）：" -ForegroundColor Yellow
Write-Host "  1. bcdedit /set testsigning on  （重启生效，且需关闭 Secure Boot）"
Write-Host "  2. Import-Certificate -FilePath .\filebell-local-selfsigned.cer -CertStoreLocation Cert:\LocalMachine\Root"
Write-Host "  3. Import-Certificate -FilePath .\filebell-local-selfsigned.cer -CertStoreLocation Cert:\LocalMachine\TrustedPublisher"
Write-Host "  4. .\install-driver.ps1 && fltmc filters"
