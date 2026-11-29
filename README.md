# Filebell · 文件门铃

> 受保护目录的访问门铃：谁想打开你的敏感文件，先按一下门铃。
>
> 给协作者 / Agent 的项目契约、上手入口、进度与踩坑记录见 [AGENTS.md](AGENTS.md)（克隆到任何工作区都自带）。

Filebell 是 Windows 11 x64 的本地文件访问提示工具。它不查毒、不承诺安全边界，只解决两件事：**无意识的批量扫描**，以及**水平不行的顺手牵羊**。

两种工作方式：

| 模式 | 机制 | 是否拦截 | 状态 |
|---|---|---|---|
| **观察模式（OBSERVE）** | 用户态 ETW 实时读取文件 Create 事件，命中后写审计库 + 托盘气泡 | **否，仅提示** | 已实现，默认模式 |
| 审批模式（PROTECT） | Minifilter 驱动挂起请求，用户决定后放行 | 是 | M2 端口/协议 v2/读写删判定已实现，审批弹窗未完成，默认不加载 |

观察模式不加载驱动、不注入、不改任何进程，事件到达时访问已经发生，因此**不可能卡住应用**，也不存在「驱动异常导致全面拒绝」的风险。

## 当前状态

| 里程碑 | 内容 | 状态 |
|---|---|---|
| OBSERVE（v0.2.0） | ETW 文件 + 进程链采集、真正执行者（Python/脚本）识别、SQLite 策略审计、控制管道热生效、四页 Slint UI | 已完成，单元测试与 release 构建通过 |
| PROTECT-M1 | 硬编码保护 `C:\FileBellTest`，命中返回 `STATUS_ACCESS_DENIED` | 已编译出未签名的 `FileBell.sys`（观察模式不加载） |
| PROTECT-M2 | `\FileBellPort` 通信端口、协议 v2、动态目录同步、读写删判定 | 驱动与 service 已实现；`--approve` 审批弹窗未完成 |
| PROTECT-M3 | `IRP_MJ_SET_INFORMATION` 防删除/重命名、忽略名单 | 未完成（SQLite 规则与审计已在 0.2.0 前置落地） |

## 快速开始（观察模式）

前置条件：Windows 11 x64、Rust 1.85+。**ETW 需要管理员权限**；托盘程序用普通权限即可。

```powershell
cargo build --release --manifest-path service\Cargo.toml
cargo build --release --manifest-path ui\Cargo.toml

# 一步启动（脚本会把三个 exe 汇总到 dist\，托盘自动拉起服务）
.\scripts\build.ps1
.\dist\filebell-ui.exe

# 或分开运行
.\ui\target\release\filebell-ui.exe          # 托盘（普通权限）
.\service\target\release\filebell-service.exe --console   # 服务（管理员）
```

首次启动会自动生成 `%ProgramData%\Filebell\config.ini`，默认保护 `C:\FileBellTest`。造一个文件验证：

```powershell
New-Item -ItemType Directory -Force C:\FileBellTest | Out-Null
Set-Content C:\FileBellTest\secret.txt 'bell'
Get-Content C:\FileBellTest\secret.txt
```

预期：托盘弹出气泡「xxx 打开了 C:\FileBellTest\secret.txt（仅提示，未阻止访问）」，同时写入
`%ProgramData%\Filebell\logs\alerts-YYYYMMDD.csv`。文件本身照常读出。

托盘图标常驻（资源管理器重启后会自动重新添加），右键菜单：**打开主窗口 / 使用提示 / 打开日志目录 / 关于 / 退出**；启动时也会弹一次「仅提示，不拦截」的说明气泡。

托盘与主窗口是两个进程：`filebell-ui.exe` 是纯原生 Win32 托盘，常驻时内存很低；点「打开主窗口」才启动 `filebell-window.exe`（Slint 界面），关闭窗口即退出该进程，界面框架占用的内存随之释放，托盘继续常驻。

主窗口四页：**受保护目录**（目录卡片列表 + 详情，添加/编辑走独立弹层，路径用系统文件夹选择器）、**行为审计**（多维筛选、时间明细/按执行者聚合双视图、调用链详情、导出 CSV）、**概览**（服务与驱动状态、今日命中统计）、**全局设置**（解释器名单、忽略进程、日志保留策略）。目录与规则变更经控制管道交给后台服务校验并**热生效**，无需重启。

版本变更见 [CHANGELOG.md](CHANGELOG.md)，全部文档见 [docs/](docs/README.md)。

也可以用 Windows 服务方式安装后常驻（管理员）：

```powershell
sc.exe create FileBell binPath= "C:\path\to\filebell-service.exe" start= auto
sc.exe start FileBell
```

配置项、权限与限制见 [docs/OBSERVE.md](docs/OBSERVE.md)。v0.2.0 起配置与审计存于 `%ProgramData%\Filebell\filebell.db`（SQLite），旧 `config.ini` 会自动迁移。

## 目录

```text
filebell/
├── driver/           Minifilter 驱动（PROTECT 模式用，当前不加载）
│   ├── include/      FileBell.h
│   ├── src/          Driver.c · PreCreate.c · PathMatcher.c · PolicyCache.c
│   ├── FileBell.inf  安装信息
│   └── FileBell.vcxproj
├── protocol/         Protocol.h：内核 ↔ 用户态消息结构（PROTECT 用）
├── service/          Rust 后台服务：ETW 采集 / 匹配 / 日志 / 管道推送
├── ui/               Rust：原生 Win32 托盘（常驻）+ Slint 主窗口（独立进程，按需启动）
├── scripts/          构建、安装、卸载脚本
├── docs/             文档（架构 / 观察模式 / 构建 / 协议），索引见 docs/README.md
└── CHANGELOG.md      版本变更记录
```

## 构建

前置条件：

- Visual Studio 2022（C++ 桌面开发工作负载）
- Windows SDK 10.0.26100
- WDK for Windows 11（只有编译驱动时需要，已安装）
- Rust 1.85+（`rustup default stable-x86_64-pc-windows-msvc`）

```powershell
# 用户态（观察模式）
cargo build --release --manifest-path service\Cargo.toml
cargo build --release --manifest-path ui\Cargo.toml

# 驱动（PROTECT 模式，需 WDK）
.\scripts\build-driver.ps1
```

详细步骤与排错见 [docs/BUILD.md](docs/BUILD.md)。

## 观察模式的边界

- 只提示，不阻止：命中后文件已经被打开，Filebell 不会、也无法撤销这次访问。
- 可见范围是全系统的 Create 事件：服务能在内存里看到所有进程打开的路径，只是按配置过滤后不记录、不提示。日志只写命中项。
- 高 I/O 时 ETW 可能丢事件（服务停止时会打印丢失数量），提示可能不完整。
- Create 事件不带 `DesiredAccess`，无法区分「只列出」和「真正读取」。
- 服务未运行时没有提示；这是纯观察，不存在 fail-closed。
- 目录打开不提示，避免资源管理器刷屏。

审批模式（PROTECT）的设计边界见 [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)。

## 许可

私有项目，未授权分发。
