#Requires -Version 7.0
<#
.SYNOPSIS
    通过 SSH/SCP 将本地构建的驱动与用户态产物推送到测试虚拟机并重新加载 FileBell。
#>
[CmdletBinding()]
param(
    [string]$Remote = 'wanda@192.168.110.128',
    [string]$IdentityFile = 'C:/Users/wanghui/.ssh/id_rsa',
    [switch]$Regression,
    [switch]$CheckLogs,
    [switch]$DumpAudits,
    [switch]$TestRelease
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$ssh = 'C:\Program Files\Git\usr\bin\ssh.exe'
$scp = 'C:\Program Files\Git\usr\bin\scp.exe'

$sys = Join-Path $root 'dist\driver-test\FileBell.sys'
$svc = Join-Path $root 'dist\filebell-service.exe'
$ui  = Join-Path $root 'dist\filebell.exe'
$win = Join-Path $root 'dist\filebell-window.exe'

if ($TestRelease) {
    $setupExe = Join-Path $root 'dist\release\Filebell-Setup-0.2.0-x64.exe'
    $kernExe  = Join-Path $root 'dist\release\Filebell-KernelMode-Setup-0.2.0-x64.exe'
    Write-Host "==> 上传发行包至 $Remote" -ForegroundColor Cyan
    & $scp -i $IdentityFile -o BatchMode=yes $setupExe $kernExe "${Remote}:filebell-staging/"
    if ($LASTEXITCODE -ne 0) { throw "scp 上传发行包失败（exit $LASTEXITCODE）" }

    $verifyScript = @'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$ErrorActionPreference = 'Continue'
$stage = Join-Path $HOME 'filebell-staging'
$setupExe = Join-Path $stage 'Filebell-Setup-0.2.0-x64.exe'
$kernExe  = Join-Path $stage 'Filebell-KernelMode-Setup-0.2.0-x64.exe'

function Ping-Service {
    try {
        $pipe = New-Object System.IO.Pipes.NamedPipeClientStream('.', 'filebell-control', [System.IO.Pipes.PipeDirection]::InOut)
        $pipe.Connect(3000)
        $pipe.ReadMode = [System.IO.Pipes.PipeTransmissionMode]::Message
        $b = [Text.Encoding]::UTF8.GetBytes('{"cmd":"ping"}')
        $pipe.Write($b, 0, $b.Length); $pipe.Flush()
        $buf = New-Object byte[] 4096
        $n = $pipe.Read($buf, 0, $buf.Length); $pipe.Dispose()
        return [Text.Encoding]::UTF8.GetString($buf, 0, $n)
    } catch {
        return "PING_ERR: $($_.Exception.Message)"
    }
}

Write-Output '=== STEP 1: 清理旧驱动，确保处于无驱动纯净起点 ==='
fltmc unload FileBell 2>$null | Out-Null
sc.exe delete FileBell 2>$null | Out-Null
Remove-Item (Join-Path $env:SystemRoot 'System32\drivers\FileBell.sys') -Force -ErrorAction SilentlyContinue

Write-Output '=== STEP 2: 静默安装主包 Filebell-Setup-0.2.0-x64.exe ==='
$p = Start-Process -FilePath $setupExe -ArgumentList '/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /TASKS="desktopicon,autostart"' -Wait -PassThru
Write-Output ("SETUP_EXIT: " + $p.ExitCode)
Start-Sleep -Seconds 2
$svc = Get-Service -Name 'FileBellService' -ErrorAction SilentlyContinue
Write-Output ("SERVICE_STATUS: " + $svc.Status)
$task = schtasks.exe /Query /TN 'FilebellTray' /FO LIST 2>&1 | Out-String
Write-Output ("TASK_EXISTS: " + ($LASTEXITCODE -eq 0))
Write-Output ("PING_OBSERVE: " + (Ping-Service))

Write-Output '=== STEP 3: 运行独立工具本机自签并安装内核驱动 ==='
& $kernExe --install
Write-Output ("KERN_INSTALL_EXIT: " + $LASTEXITCODE)
Start-Sleep -Seconds 2
Write-Output ("PING_PROTECT: " + (Ping-Service))

Write-Output '=== STEP 4: 运行独立工具卸载驱动并清理本机证书 ==='
& $kernExe --uninstall
Write-Output ("KERN_UNINSTALL_EXIT: " + $LASTEXITCODE)
Start-Sleep -Seconds 2
Write-Output ("PING_AFTER_UNINSTALL: " + (Ping-Service))

Write-Output '=== STEP 5: 重新安装内核驱动，保持虚拟机就绪 ==='
& $kernExe --install
Write-Output ("KERN_REINSTALL_EXIT: " + $LASTEXITCODE)
Start-Sleep -Seconds 2
& $kernExe --status
Write-Output ("PING_FINAL: " + (Ping-Service))
'@
    $tmpVer = Join-Path ([IO.Path]::GetTempPath()) 'filebell-vm-verify-release.ps1'
    [IO.File]::WriteAllText($tmpVer, $verifyScript, [Text.UTF8Encoding]::new($true))
    & $scp -i $IdentityFile -o BatchMode=yes $tmpVer "${Remote}:filebell-staging/verify-release.ps1"
    Remove-Item $tmpVer -Force -ErrorAction SilentlyContinue
    Write-Host '==> 执行实机发行包全链路验收' -ForegroundColor Cyan
    & $ssh -i $IdentityFile -o BatchMode=yes $Remote 'powershell -NoProfile -ExecutionPolicy Bypass -File filebell-staging/verify-release.ps1'
    exit $LASTEXITCODE
}

if ($DumpAudits) {
    $q = @'
[Console]::OutputEncoding=[Text.Encoding]::UTF8
$pipe = New-Object System.IO.Pipes.NamedPipeClientStream('.', 'filebell-control', [System.IO.Pipes.PipeDirection]::InOut)
$pipe.Connect(3000)
$pipe.ReadMode = [System.IO.Pipes.PipeTransmissionMode]::Message
$b = [Text.Encoding]::UTF8.GetBytes('{"cmd":"query_audits","limit":20}')
$pipe.Write($b, 0, $b.Length); $pipe.Flush()
$buf = New-Object byte[] 131072
$n = $pipe.Read($buf, 0, $buf.Length); $pipe.Dispose()
$resp = [Text.Encoding]::UTF8.GetString($buf, 0, $n) | ConvertFrom-Json
foreach ($a in $resp.data) {
    Write-Output ("{0} | {1} | pid={2} | {3} | {4}({5}) | exe={6} | script={7} | chain={8} | mask=0x{9:X} | file={10}" -f $a.ts, $a.mode, $a.pid, $a.action, $a.decision, $a.decision_source, $a.exe_name, $a.script_target, $a.chain_text, $a.desired_access, $a.file_path)
}
'@
    $b64q = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($q))
    & $ssh -i $IdentityFile -o BatchMode=yes $Remote "powershell -NoProfile -EncodedCommand $b64q"
    exit 0
}

if ($CheckLogs) {
    & $ssh -i $IdentityFile -o BatchMode=yes $Remote 'powershell -NoProfile -Command "[Console]::OutputEncoding=[Text.Encoding]::UTF8; Write-Output ''=== OUT ===''; Get-Content $HOME\filebell-reg-out.log -Raw -ErrorAction SilentlyContinue; Write-Output ''=== ERR ===''; Get-Content $HOME\filebell-reg-err.log -Raw -ErrorAction SilentlyContinue; Write-Output ''=== PROCS ===''; Get-Process filebell* -ErrorAction SilentlyContinue | Select-Object Id,Name"'
    exit 0
}

Write-Host "==> 上传最新产物至 $Remote" -ForegroundColor Cyan
& $scp -i $IdentityFile -o BatchMode=yes $sys $svc $ui $win "${Remote}:filebell-staging/" 2>$null
if ($LASTEXITCODE -ne 0) {
    & $ssh -i $IdentityFile -o BatchMode=yes $Remote 'mkdir filebell-staging' | Out-Null
    & $scp -i $IdentityFile -o BatchMode=yes $sys $svc $ui $win "${Remote}:filebell-staging/"
    if ($LASTEXITCODE -ne 0) { throw "scp 上传失败（exit $LASTEXITCODE）" }
}

$deployScript = @'
Get-Process filebell* -ErrorAction SilentlyContinue | Stop-Process -Force
Start-Sleep -Milliseconds 300
fltmc unload FileBell 2>$null | Out-Null
$stage = Join-Path $HOME 'filebell-staging'
Copy-Item (Join-Path $stage 'FileBell.sys') (Join-Path $env:SystemRoot 'System32\drivers\FileBell.sys') -Force
$appDir = Join-Path $env:ProgramFiles 'filebell'
New-Item -ItemType Directory -Force $appDir | Out-Null
Copy-Item (Join-Path $stage 'filebell-service.exe') $appDir -Force
Copy-Item (Join-Path $stage 'filebell.exe') $appDir -Force
Remove-Item (Join-Path $appDir 'filebell-ui.exe') -Force -ErrorAction SilentlyContinue
Copy-Item (Join-Path $stage 'filebell-window.exe') $appDir -Force
fltmc load FileBell
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
fltmc filters | Select-String 'FileBell'
'@
$b64 = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($deployScript))
Write-Host '==> 虚拟机重载驱动与二进制' -ForegroundColor Cyan
& $ssh -i $IdentityFile -o BatchMode=yes $Remote "powershell -NoProfile -EncodedCommand $b64"
if ($LASTEXITCODE -ne 0) { throw "远程部署失败（exit $LASTEXITCODE）" }

if ($SmokeTest) {
    $smokeScript = @'
$ErrorActionPreference = 'Continue'
$appDir = Join-Path $env:ProgramFiles 'filebell'
$svcExe = Join-Path $appDir 'filebell-service.exe'
$outLog = Join-Path $HOME 'filebell-smoke-out.log'
$errLog = Join-Path $HOME 'filebell-smoke-err.log'
Remove-Item $outLog,$errLog -Force -ErrorAction SilentlyContinue

New-Item -ItemType Directory -Force 'C:\FileBellTest' | Out-Null
if (-not (Test-Path 'C:\FileBellTest\secret.txt')) {
    Set-Content 'C:\FileBellTest\secret.txt' 'hello-kernel'
}
$p = Start-Process -FilePath $svcExe -ArgumentList '--console' -RedirectStandardOutput $outLog -RedirectStandardError $errLog -PassThru -WindowStyle Hidden
Start-Sleep -Seconds 2

function Call-Pipe($json) {
    $pipe = New-Object System.IO.Pipes.NamedPipeClientStream('.', 'filebell-control', [System.IO.Pipes.PipeDirection]::InOut)
    $pipe.Connect(3000)
    $pipe.ReadMode = [System.IO.Pipes.PipeTransmissionMode]::Message
    $bytes = [Text.Encoding]::UTF8.GetBytes($json)
    $pipe.Write($bytes, 0, $bytes.Length)
    $pipe.Flush()
    $buf = New-Object byte[] 65536
    $n = $pipe.Read($buf, 0, $buf.Length)
    $pipe.Dispose()
    return [Text.Encoding]::UTF8.GetString($buf, 0, $n)
}

$dirsResp = Call-Pipe '{"cmd":"list_dirs"}'
Write-Output ("DIRS_BEFORE: " + $dirsResp)
$dirs = ($dirsResp | ConvertFrom-Json).data
if ($dirs.Count -gt 0) {
    $d = $dirs[0]
    $upd = Call-Pipe (@{ cmd='update_dir'; id=[int64]$d.id; path=$d.path; mode='protect'; enabled=$true; note='smoke-protect' } | ConvertTo-Json -Compress)
    Write-Output ("UPDATE_DIR: " + $upd)
} else {
    $add = Call-Pipe '{"cmd":"add_dir","path":"C:\\FileBellTest","mode":"protect","note":"smoke-protect"}'
    Write-Output ("ADD_DIR: " + $add)
}

$sw = [Diagnostics.Stopwatch]::StartNew()
$job = Start-Job -ScriptBlock {
    try {
        $c = Get-Content 'C:\FileBellTest\secret.txt' -ErrorAction Stop
        "READ_OK: $c"
    } catch {
        "READ_ERR: $($_.Exception.Message)"
    }
}
$done = Wait-Job $job -Timeout 12
$sw.Stop()
if ($done) {
    $res = Receive-Job $job
    Write-Output ("SMOKE_RESULT ({0}ms): {1}" -f $sw.ElapsedMilliseconds, $res)
} else {
    Write-Output ("SMOKE_RESULT ({0}ms): HUNG_TIMEOUT" -f $sw.ElapsedMilliseconds)
    Stop-Job $job -ErrorAction SilentlyContinue
}
Remove-Job $job -Force -ErrorAction SilentlyContinue

Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 500
Write-Output '--- SERVICE STDOUT ---'
if (Test-Path $outLog) { Get-Content $outLog -Raw }
Write-Output '--- SERVICE STDERR ---'
if (Test-Path $errLog) { Get-Content $errLog -Raw }
'@
    $b64s = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($smokeScript))
    Write-Host '==> 执行实机内核拦截烟测' -ForegroundColor Cyan
    & $ssh -i $IdentityFile -o BatchMode=yes $Remote "powershell -NoProfile -EncodedCommand $b64s"
}

if ($Regression) {
    $regScript = @'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$ErrorActionPreference = 'Continue'
$appDir = Join-Path $env:ProgramFiles 'filebell'
$svcExe = Join-Path $appDir 'filebell-service.exe'
$outLog = Join-Path $HOME 'filebell-reg-out.log'
$errLog = Join-Path $HOME 'filebell-reg-err.log'
$testScript = Join-Path $HOME 'fb-reg-runner.ps1'
Remove-Item $outLog,$errLog,$testScript -Force -ErrorAction SilentlyContinue

New-Item -ItemType Directory -Force 'C:\FileBellTest' | Out-Null
Set-Content 'C:\FileBellTest\secret.txt' 'hello-kernel-regression' -Encoding UTF8

@(
    'param([string]$Mode)'
    '$target = "C:\FileBellTest\secret.txt"'
    'try {'
    '    switch ($Mode) {'
    '        "read"   { $c = Get-Content $target -ErrorAction Stop; Write-Output "READ_OK:$c" }'
    '        "write"  { Add-Content $target "mutated" -ErrorAction Stop; Write-Output "WRITE_OK" }'
    '        "delete" { Remove-Item $target -Force -ErrorAction Stop; Write-Output "DELETE_OK" }'
    '    }'
    '} catch {'
    '    Write-Output ("ERR:{0}:{1}" -f $Mode, $_.Exception.Message)'
    '    exit 1'
    '}'
) -join "`r`n" | Set-Content $testScript -Encoding UTF8

$p = Start-Process -FilePath $svcExe -ArgumentList '--console' -RedirectStandardOutput $outLog -RedirectStandardError $errLog -PassThru -WindowStyle Hidden
Start-Sleep -Seconds 2

function Call-Pipe($json) {
    $pipe = New-Object System.IO.Pipes.NamedPipeClientStream('.', 'filebell-control', [System.IO.Pipes.PipeDirection]::InOut)
    $pipe.Connect(3000)
    $pipe.ReadMode = [System.IO.Pipes.PipeTransmissionMode]::Message
    $bytes = [Text.Encoding]::UTF8.GetBytes($json)
    $pipe.Write($bytes, 0, $bytes.Length)
    $pipe.Flush()
    $buf = New-Object byte[] 65536
    $n = $pipe.Read($buf, 0, $buf.Length)
    $pipe.Dispose()
    return [Text.Encoding]::UTF8.GetString($buf, 0, $n)
}
$dirs = ((Call-Pipe '{"cmd":"list_dirs"}') | ConvertFrom-Json).data
$targetDir = $dirs | Where-Object { $_.path -ieq 'C:\FileBellTest' } | Select-Object -First 1
if ($targetDir) {
    $dirId = [int64]$targetDir.id
    $null = Call-Pipe (@{ cmd='update_dir'; id=$dirId; path=$targetDir.path; mode='protect'; enabled=$true; note='reg-protect' } | ConvertTo-Json -Compress)
} else {
    $added = (Call-Pipe '{"cmd":"add_dir","path":"C:\\FileBellTest","mode":"protect","note":"reg-protect"}' | ConvertFrom-Json)
    $dirId = [int64]$added.data.id
}
$psExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'

# Case 1: 默认拒绝（无规则脚本读）
$sw = [Diagnostics.Stopwatch]::StartNew()
$c1 = & $psExe -NoProfile -File $testScript read 2>&1 | Out-String
$sw.Stop()
Write-Output ("CASE1_DEFAULT_DENY ({0}ms, exit={1}): {2}" -f $sw.ElapsedMilliseconds, $LASTEXITCODE, $c1.Trim())

# Case 2: 内联脚本永久允许保护
$inlineResp = Call-Pipe (@{
    cmd='upsert_rule'; dir_id=$dirId; actor_type='inline'; exe_path=$psExe;
    script_path=''; chain_hint=''; read_policy='allow'; write_policy='deny'; note='reg-inline'
} | ConvertTo-Json -Compress)
Write-Output ("CASE2_INLINE_GUARD: " + $inlineResp)

# Case 3: 为真实脚本授予 只读放行 + 写入拒绝
$addRule = (Call-Pipe (@{
    cmd='upsert_rule'; dir_id=$dirId; actor_type='script'; exe_path=$psExe;
    script_path=$testScript; chain_hint=''; read_policy='allow'; write_policy='deny'; note='reg-script'
} | ConvertTo-Json -Compress) | ConvertFrom-Json)
$ruleId = [int64]$addRule.data.id
Write-Output ("ADDED_RULE_ID: $ruleId")

$c3r = & $psExe -NoProfile -File $testScript read 2>&1 | Out-String
Write-Output ("CASE3A_SCRIPT_READ (exit={0}): {1}" -f $LASTEXITCODE, $c3r.Trim())

$c3w = & $psExe -NoProfile -File $testScript write 2>&1 | Out-String
Write-Output ("CASE3B_SCRIPT_WRITE (exit={0}): {1}" -f $LASTEXITCODE, $c3w.Trim())

$c3d = & $psExe -NoProfile -File $testScript delete 2>&1 | Out-String
Write-Output ("CASE3C_SCRIPT_DELETE (exit={0}): {1}" -f $LASTEXITCODE, $c3d.Trim())

$c3verify = & $psExe -NoProfile -File $testScript read 2>&1 | Out-String
Write-Output ("CASE3D_STILL_INTACT (exit={0}): {1}" -f $LASTEXITCODE, $c3verify.Trim())
# 清理临时规则
$null = Call-Pipe (@{ cmd='delete_rule'; id=$ruleId } | ConvertTo-Json -Compress)

# Case 4: 数据目录 ACL 检查
$acl = Get-Acl 'C:\ProgramData\Filebell'
Write-Output ("CASE4_DATADIR_SDDL: " + $acl.Sddl)

# Case 5: 服务断开后 fltmc unload / load 干净卸载验证（EX_RUNDOWN_REF）
Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 500
$unloadOut = fltmc unload FileBell 2>&1 | Out-String
$unloadExit = $LASTEXITCODE
Write-Output ("CASE5_UNLOAD (exit={0}): {1}" -f $unloadExit, $unloadOut.Trim())
$loadOut = fltmc load FileBell 2>&1 | Out-String
Write-Output ("CASE5_RELOAD (exit={0}): {1}" -f $LASTEXITCODE, $loadOut.Trim())

Remove-Item $testScript -Force -ErrorAction SilentlyContinue
Write-Output '--- SERVICE STDOUT ---'
if (Test-Path $outLog) { Get-Content $outLog -Raw }
Write-Output '--- SERVICE STDERR ---'
if (Test-Path $errLog) { Get-Content $errLog -Raw }
'@
    $tmpReg = Join-Path ([IO.Path]::GetTempPath()) 'filebell-vm-reg.ps1'
    [IO.File]::WriteAllText($tmpReg, $regScript, [Text.UTF8Encoding]::new($true))
    & $scp -i $IdentityFile -o BatchMode=yes $tmpReg "${Remote}:filebell-staging/reg.ps1"
    Remove-Item $tmpReg -Force -ErrorAction SilentlyContinue
    Write-Host '==> 执行实机全链路内核回归测试' -ForegroundColor Cyan
    & $ssh -i $IdentityFile -o BatchMode=yes $Remote 'powershell -NoProfile -ExecutionPolicy Bypass -File filebell-staging/reg.ps1'
}
