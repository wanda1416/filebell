# Filebell · 文件门铃

> 受保护目录的访问门铃：谁想打开你的敏感文件，先按一下门铃。

Filebell 是一个 Windows 11 x64 的本地文件访问提示与审批工具。它不查毒、不承诺安全边界，只解决两件事：**无意识的批量扫描**，以及**水平不行的顺手牵羊**。

任何进程尝试打开受保护目录中的文件时，驱动挂起请求，托盘程序弹窗询问，用户点头才放行。每一次请求与决定都写入日志。

## 当前状态

| 里程碑 | 内容 | 状态 |
|---|---|---|
| M1 内核拦截 | 硬编码保护 `C:\FileBellTest`，命中直接返回 `STATUS_ACCESS_DENIED` | 代码完成，已编译出 `FileBell.sys`；待在测试签名环境加载验证 |
| M2 弹窗审批 | Filter Communication Port + Cancel-Safe Queue + 用户态回复 + 四个按钮 | 未开始 |
| M3 规则与日志 | SQLite 规则/日志、忽略名单、日志窗口 | 未开始 |
| M4 稳定性 | 并发、取消、断连、卸载、Driver Verifier | 未开始 |

M1 阶段还没有弹窗：非内核态进程打开 `C:\FileBellTest` 下的文件会被直接拒绝，其他路径不受影响。驱动未签名，只能在开启测试签名、关闭 Secure Boot 的虚拟机里加载。

## 目录

```text
filebell/
├── driver/           Minifilter 驱动（C + WDK）
│   ├── include/      FileBell.h
│   ├── src/          Driver.c · PreCreate.c · PathMatcher.c · PolicyCache.c
│   ├── FileBell.inf  安装信息
│   └── FileBell.vcxproj
├── protocol/         Protocol.h：内核 ↔ 用户态消息结构（M2 启用）
├── service/          Rust 后台服务（Session 0，规则/日志/消息分发）
├── ui/               Rust + 原生 Win32 托盘与授权窗口
├── scripts/          构建、安装、卸载脚本
└── docs/             架构、协议、构建说明
```

## 构建

前置条件：

- Visual Studio 2022（C++ 桌面开发工作负载）
- Windows SDK 10.0.26100
- **WDK for Windows 11（驱动编译必需，当前机器尚未安装）**
- Rust 1.85+（`rustup default stable-x86_64-pc-windows-msvc`）

```powershell
# 用户态
cargo build --release --manifest-path service\Cargo.toml
cargo build --release --manifest-path ui\Cargo.toml

# 驱动（需 WDK）
.\scripts\build-driver.ps1
```

详细步骤与排错见 [docs/BUILD.md](docs/BUILD.md)。

## 验证 M1

驱动必须在**测试签名模式**的虚拟机里加载，不要在日常主力机上跑未验证驱动。

```powershell
# 管理员 PowerShell
bcdedit /set testsigning on      # 重启后生效，且需关闭 Secure Boot
.\scripts\install-driver.ps1

# 造一个受保护文件
New-Item -ItemType Directory -Force C:\FileBellTest | Out-Null
Set-Content C:\FileBellTest\secret.txt 'bell'

# 预期：拒绝
Get-Content C:\FileBellTest\secret.txt
# 预期：正常
Get-Content C:\Windows\win.ini
```

卸载：

```powershell
.\scripts\uninstall-driver.ps1
```

## 设计边界

Filebell 不是杀毒软件，不是安全边界，不做反绕过。以下行为**不会**被处理：

- 恶意进程注入、伪造弹窗、结束服务、卸载驱动
- 硬链接 / 软链接别名、备用数据流、8.3 短名
- 已打开句柄的后续读取、内存映射
- 直读磁盘、内核驱动、离线读取
- 目录枚举（不拦截，避免 Explorer 卡死）

完整设计见 [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)，协议见 [docs/PROTOCOL.md](docs/PROTOCOL.md)。

## 许可

私有项目，未授权分发。
