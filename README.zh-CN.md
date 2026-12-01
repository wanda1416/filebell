# Filebell · 文件门铃

[English](README.md) | **简体中文**

[![CI](https://github.com/wanda1416/filebell/actions/workflows/ci.yml/badge.svg)](https://github.com/wanda1416/filebell/actions/workflows/ci.yml)
[![Release](https://github.com/wanda1416/filebell/actions/workflows/release.yml/badge.svg)](https://github.com/wanda1416/filebell/actions/workflows/release.yml)

<img src="assets/logo/filebell-logo-256.png" width="96" height="96" alt="Filebell 图标" align="right">

> 受保护目录的访问门铃：谁想打开你的敏感文件，先按一下门铃。
>
> 给协作者 / Agent 的项目契约、上手入口、进度与踩坑记录见 [AGENTS.md](AGENTS.md)（克隆到任何工作区都自带）。

Filebell 是 Windows 11 x64 的本地文件访问提示工具。它不查毒、不承诺安全边界，只解决两件事：**无意识的批量扫描**，以及**水平不行的顺手牵羊**。

两种工作方式：

| 模式 | 机制 | 是否拦截 | 状态 |
|---|---|---|---|
| **观察模式（OBSERVE）** | 用户态 ETW 实时读取文件 Create 事件，命中后写审计库 + 托盘气泡 | **否，仅提示** | 已实现，默认模式 |
| 审批模式（PROTECT） | Minifilter 驱动挂起请求，用户决定后放行 | 是 | 实验预览：驱动 v3 与原生 Win32 审批弹窗已实现，不随安装包分发；用本地生成的 `Filebell-KernelMode-Setup-<版本>-x64.exe` 安装后开机自动加载（生成方式见 [docs/BUILD.md](docs/BUILD.md)） |

观察模式不加载驱动、不注入、不改任何进程，事件到达时访问已经发生，因此**不可能卡住应用**，也不存在「驱动异常导致全面拒绝」的风险。

## 当前状态

| 里程碑 | 内容 | 状态 |
|---|---|---|
| OBSERVE（v0.1.0） | ETW 文件 + 进程链采集、真正执行者（Python/脚本）识别、SQLite 策略审计、控制管道热生效、四页 Slint UI | 已完成，单元测试与 release 构建通过 |
| PROTECT-M1 | 硬编码保护 `C:\FileBellTest`，命中返回 `STATUS_ACCESS_DENIED` | 已编译出未签名的 `FileBell.sys`（观察模式不加载） |
| PROTECT-M2 | `\FileBellPort` 通信端口、协议 v2/v3、动态目录同步、原生 Win32 倒计时审批弹窗 | 已实现（不随发行包分发；经 kernel-setup 安装后开机自动加载，需本地测试签名） |
| PROTECT-M3 | 协议 v3（OS 原语化、通配符过滤、排除目录、Fast-Path 缓存、`FileEndOfFileInformation` 截断拦截） | 已实现（非杀软边界：不做反恶意绕过，专注文件内容读写删与改名） |

## 安装（发行版）

从 [Releases](https://github.com/wanda1416/filebell/releases) 下载，三种产物：

| 产物 | 说明 |
|---|---|
| `Filebell-Setup-<版本>-x64.exe` | Inno Setup 安装包（推荐）：默认观察模式，安装时注册并启动 `FileBellService`，可选创建高权限开机自启计划任务 |
| `Filebell-v<版本>-win64.zip` | 免安装版：解压后双击 `filebell.exe` 即可，文档随包附带 |
| `SHA256SUMS.txt` | 上述产物的 SHA256 校验和 |

发行包只含**用户态观察模式**。PROTECT 内核模式需要本地编译未签名驱动，只在测试签名环境加载，不随发行包分发，步骤见 [docs/BUILD.md](docs/BUILD.md)。内核安装工具也不随 Release 发布，需本地执行 `.\scripts\package-release.ps1 -Version 0.1.0` 生成到 `dist\release\`。

> 安装过内核驱动的机器，卸载主程序前建议先运行 `Filebell-KernelMode-Setup --uninstall`；安装包卸载时也会尝试停止并删除 `FileBell` 驱动服务，避免出现「驱动仍开机加载、用户态服务已删除」的状态。

## 快速开始（观察模式）

前置条件：Windows 11 x64、Rust 1.85+。**ETW 需要管理员权限**；托盘程序用普通权限即可。

```powershell
cargo build --release --manifest-path service\Cargo.toml
cargo build --release --manifest-path ui\Cargo.toml

# 一步启动（脚本会把三个 exe 汇总到 dist\，托盘自动拉起服务）
.\scripts\build.ps1
.\dist\filebell.exe

# 或分开运行
.\dist\filebell.exe                          # 托盘（主入口）
.\dist\filebell-service.exe --console        # 服务（管理员）
```

首次启动会自动初始化 `%ProgramData%\Filebell\filebell.db`（若存在旧 `config.ini` 则自动迁移），默认保护 `C:\FileBellTest`（支持按目录配置通配符如 `*.env;*.pem` 只关注特定文件，以及全局排除目录与 `%ProgramData%\Filebell\kernel-config.json` 热加载）。造一个文件验证：

```powershell
New-Item -ItemType Directory -Force C:\FileBellTest | Out-Null
Set-Content C:\FileBellTest\secret.txt 'bell'
Get-Content C:\FileBellTest\secret.txt
```

预期：托盘弹出气泡「xxx 打开了 C:\FileBellTest\secret.txt（仅提示，未阻止访问）」，同时写入
`%ProgramData%\Filebell\logs\alerts-YYYYMMDD.csv`。文件本身照常读出。

托盘图标常驻（资源管理器重启后会自动重新添加），右键菜单：**打开主窗口 / 使用提示 / 打开日志目录 / 关于 / 退出**；启动时也会弹一次「仅提示，不拦截」的说明气泡。点「退出」会先确认，再同时停止后台服务，不会留下没有界面的常驻进程。

托盘与主窗口是两个进程：`filebell.exe` 是纯原生 Win32 托盘主入口，常驻时内存很低；点「打开主窗口」才启动 `filebell-window.exe`（Slint 界面），关闭窗口即退出该进程，界面框架占用的内存随之释放，托盘继续常驻。

主窗口四页：**受保护目录**（目录卡片列表 + 详情，添加/编辑走独立弹层，路径用系统文件夹选择器）、**行为审计**（多维筛选、时间明细/按执行者聚合双视图、调用链详情、导出 CSV）、**概览**（服务与驱动状态、今日命中统计）、**全局设置**（解释器名单、忽略进程、日志保留策略）。目录与规则变更经控制管道交给后台服务校验并**热生效**，无需重启。

<p align="center">
  <img src="docs/images/ui-directories.png" width="49%" alt="受保护目录页面">
  <img src="docs/images/ui-audit.png" width="49%" alt="行为审计页面">
</p>

*受保护目录与行为审计界面（用户名已打码）。*

版本变更见 [CHANGELOG.md](CHANGELOG.md)，全部文档见 [docs/](docs/README.md)。

也可以用 Windows 服务方式安装后常驻（管理员，注意服务名用 `FileBellService`，与内核驱动名 `FileBell` 区分）：

```powershell
sc.exe create FileBellService binPath= "C:\path\to\filebell-service.exe" start= auto
sc.exe start FileBellService
```

配置项、权限与限制见 [docs/OBSERVE.md](docs/OBSERVE.md)。v0.1.0 起配置与审计存于 `%ProgramData%\Filebell\filebell.db`（SQLite），旧 `config.ini` 会自动迁移。

## 目录

```text
filebell/
├── driver/           Minifilter 驱动（PROTECT 模式用，不随发行包分发）
│   ├── include/      FileBell.h
│   ├── src/          Driver.c · PreCreate.c · PathMatcher.c · PolicyCache.c
│   ├── FileBell.inf  安装信息
│   └── FileBell.vcxproj
├── protocol/         Protocol.h：内核 ↔ 用户态消息结构（PROTECT 用）
├── service/          Rust 后台服务：ETW 采集 / 匹配 / 日志 / 管道推送
├── ui/               Rust：原生 Win32 托盘（常驻）+ Slint 主窗口（独立进程，按需启动）
├── tools/kernel-setup/  独立自签名内核驱动安装 / 卸载工具（源码）
├── installer/        Inno Setup 6 安装脚本
├── scripts/          构建、打包、安装、卸载、虚拟机部署脚本
├── docs/             文档（架构 / 观察模式 / 构建 / 协议），索引见 docs/README.md
├── .github/workflows/  CI 与 tag 发布流水线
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

## 开发与发布

- **CI**：[.github/workflows/ci.yml](.github/workflows/ci.yml)，推送 `main` 或提交 PR 时触发，在 `windows-2022` 上校验脚本语法、跑 service / ui 单元测试、构建 release 产物。驱动需要 WDK，不在 CI 编译。
- **发布**：推送版本标签（如 `0.1.0`，不带 `v` 前缀）触发 [.github/workflows/release.yml](.github/workflows/release.yml)。流水线先校验标签与三处 `Cargo.toml` 版本、[CHANGELOG.md](CHANGELOG.md) 条目一致，再构建安装包与免安装 zip，生成 `SHA256SUMS.txt` 并创建 GitHub Release。
- **本地完整出包**（含未签名驱动与内核工具）：`.\scripts\package-release.ps1 -Version 0.1.0`，需要 VS2022 + WDK + Inno Setup 6。

## 观察模式的边界

- 只提示，不阻止：命中后文件已经被打开，Filebell 不会、也无法撤销这次访问。
- 可见范围是全系统的 Create 事件：服务能在内存里看到所有进程打开的路径，只是按配置过滤后不记录、不提示。日志只写命中项。
- 高 I/O 时 ETW 可能丢事件（服务停止时会打印丢失数量），提示可能不完整。
- Create 事件不带 `DesiredAccess`，无法区分「只列出」和「真正读取」。
- 服务未运行时没有提示；这是纯观察，不存在 fail-closed。
- 目录打开不提示，避免资源管理器刷屏。

审批模式（PROTECT）的设计边界见 [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)。

## 许可

基于 [MIT License](LICENSE) 开源。
