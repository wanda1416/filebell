# Filebell 构建与验证

## 环境

| 组件 | 要求 | 本机状态 |
|---|---|---|
| Windows | 11 x64 | 满足 |
| Rust | stable-x86_64-pc-windows-msvc | 1.97.0 |
| Visual Studio 2022 | 「使用 C++ 的桌面开发」+ WDK 组件 | 17.14 Community，已加装 DriverKit 组件 |
| Windows SDK | 10.0.26100 | 已安装 |
| WDK | 10.1.26100.6584 | 已安装 |

驱动已经能在本机编译。安装 WDK 时还需要在 Visual Studio Installer 里加装 `Component.Microsoft.Windows.DriverKit` 与 `Component.Microsoft.Windows.DriverKit.BuildTools`，否则缺少 `WindowsKernelModeDriver10.0` 工具集：

```powershell
# 管理员 PowerShell
& 'C:\Program Files (x86)\Microsoft Visual Studio\Installer\vs_installer.exe' modify `
  --installPath 'C:\Program Files\Microsoft Visual Studio\2022\Community' `
  --add Component.Microsoft.Windows.DriverKit `
  --add Component.Microsoft.Windows.DriverKit.BuildTools `
  --quiet --norestart
```

验证安装：

```powershell
Test-Path 'C:\Program Files (x86)\Windows Kits\10\Include\10.0.26100.0\km\fltkernel.h'
Test-Path 'C:\Program Files\Microsoft Visual Studio\2022\Community\MSBuild\Microsoft\VC\v170\Platforms\x64\PlatformToolsets\WindowsKernelModeDriver10.0\Toolset.props'
```

## 构建用户态

```powershell
.\scripts\build.ps1              # release
.\scripts\build.ps1 -Configuration debug
```

产物：

```text
service\target\release\filebell-service.exe
ui\target\release\filebell-ui.exe        # 托盘，常驻
ui\target\release\filebell-window.exe    # Slint 主窗口，由托盘按需启动
```

只验证类型：

```powershell
cargo check --manifest-path service\Cargo.toml
cargo check --manifest-path ui\Cargo.toml
```

单元测试（不需要管理员，不触发 ETW）：

```powershell
cargo test --manifest-path service\Cargo.toml
cargo test --manifest-path ui\Cargo.toml
```

## 运行观察模式（无需驱动）

```powershell
# 管理员 PowerShell：前台观察
.\service\target\release\filebell-service.exe --console

# 另一个普通 PowerShell：托盘提示
.\ui\target\release\filebell-ui.exe

# 造文件并触发
New-Item -ItemType Directory -Force C:\FileBellTest | Out-Null
Set-Content C:\FileBellTest\secret.txt 'bell'
Get-Content C:\FileBellTest\secret.txt
```

预期：

- 服务窗口出现 `[提示] ... 打开 C:\FileBellTest\secret.txt（仅提示，未阻止）`；
- 托盘弹出气泡；
- `%ProgramData%\Filebell\logs\alerts-YYYYMMDD.csv` 新增一行；
- 文件内容仍然正常读出（观察模式不拦截）。

排查采集问题时加 `--verbose`，会打印 ETW 事件 ID、关键字、卷映射与命中路径。原理与限制见 [OBSERVE.md](OBSERVE.md)。

## 构建驱动

```powershell
.\scripts\build-driver.ps1
```

脚本会通过 `vswhere` 找 MSBuild，检查 `fltkernel.h` 与 `WindowsKernelModeDriver10.0` 工具集，然后构建 `FileBell.sln`。

产物：

```text
driver\x64\Release\FileBell.sys
```

本地开发配置在 [FileBell.vcxproj](../driver/FileBell.vcxproj) 中做了三处放宽，正式分发前必须恢复：

| 属性 | 本地值 | 正式做法 |
|---|---|---|
| `SpectreMitigation` | `false` | 安装 Spectre 缓解库组件并开启 |
| `SignMode` | `Off` | 测试签名或 EV/WHQL 签名 |
| `SkipPackageVerification` | `true` | 由完整 WDK 打包组件执行 InfVerif |

因此构建出的 `.sys` 是**未签名**的。`testsigning on` 只允许加载用测试证书签名的驱动，未签名文件仍会加载失败；加载前需要自行用测试证书签名，或改用完整签名流程。

## 加载与验证 PROTECT-M1（可选，观察模式不需要）

> 未签名驱动只能在开启测试签名、关闭 Secure Boot 的机器（建议虚拟机）上加载。不要在日常主力机上试。

```powershell
# 管理员
bcdedit /set testsigning on
# 重启

.\scripts\install-driver.ps1
fltmc filters            # 应看到 FileBell

New-Item -ItemType Directory -Force C:\FileBellTest | Out-Null
Set-Content C:\FileBellTest\secret.txt 'bell'

Get-Content C:\FileBellTest\secret.txt     # 预期：拒绝访问
Get-Content C:\Windows\win.ini             # 预期：正常
```

还可以验证：

- `cmd /c type C:\FileBellTest\secret.txt` → 拒绝
- Python `open(r"C:\FileBellTest\secret.txt").read()` → `PermissionError`
- 打开 `C:\FileBellTest` 目录本身 → 正常（目录不拦截）
- `C:\FileBellTest2\a.txt`（若存在）→ 正常（不做子串匹配）

## 卸载与回滚

```powershell
# 管理员
.\scripts\uninstall-driver.ps1
bcdedit /set testsigning off      # 如需恢复
# 重启
```

脚本会 `fltmc unload`、删除服务与 `System32\drivers\FileBell.sys`。

## 常见问题

| 现象 | 处理 |
|---|---|
| `fltmc load` 失败 | 检查 testsigning、Secure Boot、驱动是否已用测试证书签名；查看 `%SystemRoot%\inf\setupapi.dev.log` |
| 所有文件访问都被拒绝 | 说明名称查询失败并触发了 fail-closed；立即 `fltmc unload FileBell`，再排查 |
| 资源管理器卡顿 | 确认没有拦截目录枚举；M1 不注册 `IRP_MJ_DIRECTORY_CONTROL` |
| `MSB8040` Spectre 库缺失 | 安装 VS 的 `VC.Runtimes.x86.x64.Spectre` 组件，或保持项目里的 `SpectreMitigation=false` |
| 构建提示找不到 `WindowsKernelModeDriver10.0` | WDK 已装但 VS 未集成，加装 `Component.Microsoft.Windows.DriverKit` |
| `SIGNTASK: No file digest algorithm` | 项目已设 `SignMode=Off`；若开启签名，需同时配置证书与 `/fd SHA256` |

## 开发约定

- 驱动源码使用 `#include "FileBell.h"`，头文件搜索路径由 vcxproj 提供（`driver\include` 与 `protocol`）。
- 协议字段改动必须同时改 C 与 Rust 两侧，并递增 `FILEBELL_PROTOCOL_VERSION`。
- 不在 PreCreate 中同步等待用户输入；M2 的挂起链路必须走 Cancel-Safe Queue。
