; Filebell 发行版安装脚本（Inno Setup 6，默认纯用户态观察模式）
; 产出单文件安装包：dist\release\Filebell-Setup-{#AppVersion}-x64.exe

#ifndef AppVersion
  #define AppVersion "0.1.0"
#endif

#define AppName "Filebell"
#define AppPublisher "Filebell Project"
#define AppExeName "filebell.exe"
#define ServiceName "FileBellService"
#define TaskName "FilebellTray"

[Setup]
AppId={{8D7E4A62-6F1A-4D3C-9E2B-7B6E3A9F1C40}
AppName={#AppName}
AppVersion={#AppVersion}
AppVerName={#AppName} {#AppVersion}
AppPublisher={#AppPublisher}
DefaultDirName={autopf}\{#AppName}
DefaultGroupName={#AppName}
DisableProgramGroupPage=yes
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=admin
OutputDir=..\dist\release
OutputBaseFilename=Filebell-Setup-{#AppVersion}-x64
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
UninstallDisplayIcon={app}\{#AppExeName}
SetupIconFile=..\assets\logo\filebell.ico
UninstallDisplayName={#AppName} {#AppVersion}
CloseApplications=no

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut (Filebell)"; GroupDescription: "Additional options:"
Name: "autostart"; Description: "Start Filebell automatically at logon (minimized to tray, elevated via Scheduled Task)"; GroupDescription: "Additional options:"

[Files]
Source: "..\dist\filebell.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\dist\filebell-window.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\dist\filebell-service.exe"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\{#AppName}"; Filename: "{app}\{#AppExeName}"; WorkingDir: "{app}"
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\{#AppExeName}"; WorkingDir: "{app}"; Tasks: desktopicon

[Run]
; 注册或更新后台 Windows 服务（LocalSystem，开机自启；覆盖安装时更新 binPath）
Filename: "{sys}\cmd.exe"; Parameters: "/C sc.exe query {#ServiceName} >nul 2>&1 && sc.exe config {#ServiceName} binPath= ""\""{app}\filebell-service.exe\"""" start= auto DisplayName= ""Filebell Background Service"" || sc.exe create {#ServiceName} binPath= ""\""{app}\filebell-service.exe\"""" start= auto DisplayName= ""Filebell Background Service"""; Flags: runhidden waituntilterminated
Filename: "{sys}\sc.exe"; Parameters: "description {#ServiceName} ""Filebell protected folder monitor and access gate service."""; Flags: runhidden waituntilterminated
Filename: "{sys}\sc.exe"; Parameters: "failure {#ServiceName} reset= 86400 actions= restart/5000/restart/10000/none/0"; Flags: runhidden waituntilterminated
Filename: "{sys}\sc.exe"; Parameters: "start {#ServiceName}"; Flags: runhidden waituntilterminated

; 可选：创建高权限开机自启计划任务（登录后静默最小化到托盘，免二次 UAC）
Filename: "{sys}\schtasks.exe"; Parameters: "/Create /F /TN ""{#TaskName}"" /TR ""\""{app}\{#AppExeName}\"" --minimized"" /SC ONLOGON /RL HIGHEST"; Flags: runhidden waituntilterminated; Tasks: autostart

; 安装完成后立即以原登录用户身份启动 Filebell（默认打开主窗口）
Filename: "{app}\{#AppExeName}"; Description: "Launch Filebell now"; Flags: nowait postinstall skipifsilent runasoriginaluser

[UninstallRun]
Filename: "{sys}\taskkill.exe"; Parameters: "/F /IM filebell.exe /IM filebell-window.exe"; Flags: runhidden waituntilterminated; RunOnceId: "KillFilebellUI"
Filename: "{sys}\schtasks.exe"; Parameters: "/Delete /F /TN ""{#TaskName}"""; Flags: runhidden waituntilterminated; RunOnceId: "DeleteFilebellTask"
Filename: "{sys}\sc.exe"; Parameters: "stop {#ServiceName}"; Flags: runhidden waituntilterminated; RunOnceId: "StopFilebellService"
Filename: "{sys}\sc.exe"; Parameters: "delete {#ServiceName}"; Flags: runhidden waituntilterminated; RunOnceId: "DeleteFilebellService"

; 若安装过内核驱动，卸载时一并停止并删除，避免驱动继续开机加载却没有用户态服务
Filename: "{sys}\fltmc.exe"; Parameters: "unload FileBell"; Flags: runhidden waituntilterminated; RunOnceId: "UnloadKernelDriver"
Filename: "{sys}\sc.exe"; Parameters: "delete FileBell"; Flags: runhidden waituntilterminated; RunOnceId: "DeleteKernelDriver"
Filename: "{sys}\cmd.exe"; Parameters: "/C del /F /Q ""{sys}\drivers\FileBell.sys"" 2>nul"; Flags: runhidden waituntilterminated; RunOnceId: "DeleteKernelDriverFile"

[Code]
procedure StopExistingFilebell();
var
  ResultCode: Integer;
begin
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /IM filebell.exe /IM filebell-window.exe /IM filebell-ui.exe', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec(ExpandConstant('{sys}\sc.exe'), 'stop {#ServiceName}', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Sleep(1500);
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /IM filebell-service.exe', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Sleep(400);
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  StopExistingFilebell();
  Result := '';
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  DataDir: String;
begin
  if CurUninstallStep = usPostUninstall then
  begin
    DataDir := ExpandConstant('{commonappdata}\Filebell');
    if DirExists(DataDir) then
    begin
      if not UninstallSilent then
      begin
        if MsgBox('Remove Filebell rules and audit database in ' + DataDir + '?', mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES then
        begin
          DelTree(DataDir, True, True, True);
        end;
      end;
    end;
  end;
end;
