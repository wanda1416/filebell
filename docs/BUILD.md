# Filebell 构建与验证

## 环境

| 组件 | 要求 | 本机状态 |
|---|---|---|
| Windows | 11 x64 | 满足 |
| Rust | stable-x86_64-pc-windows-msvc | 1.97.0 |
| Visual Studio 2022 | 「使用 C++ 的桌面开发」 | 已安装 Community |
| Windows SDK | 10.0.26100 | 已安装 |
| WDK | Windows 11 对应版本 | **未安装** |

用户态组件现在就能构建。驱动需要先安装 WDK，安装程序需要管理员权限，脚本不会代为安装。

WDK 获取：<https://learn.microsoft.com/windows-hardware/drivers/download-the-wdk>
安装时勾选与 Visual Studio 2022 集成。安装后确认：

```powershell
Test-Path 'C:\Program Files (x86)\Windows Kits\10\Include\10.0.26100.0\km\fltkernel.h'
Test-Path 'C:\Program Files\Microsoft Visual Studio\2022\Community\MSBuild\Microsoft\VC\v170\Platforms\x64\PlatformToolsets\WindowsKernelModeDriver10.0'
```

两项都为 `True` 才能编译驱动。

## 构建用户态

```powershell
.\scripts\build.ps1              # release
.\scripts\build.ps1 -Configuration debug
```

产物：

```text
service\target\release\filebell-service.exe
ui\target\release\filebell-ui.exe
```

只验证类型：

```powershell
cargo check --manifest-path service\Cargo.toml
cargo check --manifest-path ui\Cargo.toml
```

## 构建驱动

```powershell
.\scripts\build-driver.ps1
```

脚本会通过 `vswhere` 找 MSBuild，检查 `fltkernel.h` 与 `WindowsKernelModeDriver10.0` 工具集，然后构建 `FileBell.sln`。

产物：

```text
driver\x64\Release\FileBell.sys
```

## 加载与验证 M1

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
| `fltmc load` 失败 | 检查 testsigning、Secure Boot、驱动是否被拦截；查看 `%SystemRoot%\inf\setupapi.dev.log` |
| 所有文件访问都被拒绝 | 说明名称查询失败并触发了 fail-closed；立即 `fltmc unload FileBell`，再排查 |
| 资源管理器卡顿 | 确认没有拦截目录枚举；M1 不注册 `IRP_MJ_DIRECTORY_CONTROL` |
| 构建提示找不到 `WindowsKernelModeDriver10.0` | WDK 未与 VS 集成，重跑 WDK 安装程序 |

## 开发约定

- 驱动源码使用 `#include "FileBell.h"`，头文件搜索路径由 vcxproj 提供（`driver\include` 与 `protocol`）。
- 协议字段改动必须同时改 C 与 Rust 两侧，并递增 `FILEBELL_PROTOCOL_VERSION`。
- 不在 PreCreate 中同步等待用户输入；M2 的挂起链路必须走 Cancel-Safe Queue。
