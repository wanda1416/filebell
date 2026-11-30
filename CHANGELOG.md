# Filebell 变更记录

格式参考 [Keep a Changelog](https://keepachangelog.com/)，版本遵循语义化版本。未发布的改动记在「未发布」下，确认可交付后再打版本号与日期。

## [未发布]

发布前全面 review（v0.2.0 之后）的成果与修复。

### 新增

- `driver/`：PROTECT-M2 通信端口 `\FileBellPort`、协议 v2、`SYNC_DIRS` 动态目录下发、读/写/删判定（默认不加载）。
- `service/`：对接内核端口 `DriverBridge`；托盘退出时经控制管道优雅停止服务。
- `ui/`：默认软件渲染以兼容虚拟机；主窗口右侧内容溢出裁切修复；动态显示内核连接状态。
- `installer/filebell.iss` + `scripts/package-release.ps1`：新增 Inno Setup 6 单文件发行包（`Filebell-Setup-0.2.0-x64.exe`），默认安装纯用户态观察版、自动注册 `FileBellService` 服务与可选高权限开机自启计划任务，支持覆盖升级停服与干净卸载。
- `tools/kernel-setup/`：新增独立内核驱动自签名安装/卸载工具（`Filebell-KernelMode-Setup-0.2.0-x64.exe`，0.24 MB），内嵌未签名 `FileBell.sys` 与 `FileBell.inf`，不含任何厂商证书；由用户在本机现场生成唯一自签名证书、签名加载与一键卸载清理。
- `scripts/sign-driver-test.ps1`、`scripts/deploy-vm.ps1`：虚拟机测试签名与一键 SSH/SCP 推送及实机内核回归脚本。

### 修复

- `ui/ui/app.slint`：补齐遗漏的顶层 `HorizontalLayout` 与目录列表容器闭合括号，修复左侧导航栏与目录列表被叠压隐藏、右侧详情面板裁切的布局错乱，并为目录统计文本补齐 `overflow: elide`。
- `ui/Cargo.toml` + `scripts/{build,deploy-vm}.ps1`：托盘主入口二进制由 `filebell-ui.exe` 改名为 `filebell.exe`，并同步加入默认忽略进程名单。
- `service/src/paths.rs`：设备前缀按字节切片改为 `get(..)`，非 ASCII/UNC 路径切在多字节字符中间不再 panic。
- `service/src/db.rs`：`protected_dirs` 的 `created_at/updated_at` 改用 SQLite 本地时间（原为硬编码日期），`update_dir` 同步刷新 `updated_at`。
- `service/src/db.rs`：`exe` 规则只按规范化完整路径匹配，移除「同 basename 即命中」的授权绕过面。
- `ui/src/{shared,control,pipe}.rs`：统一 `ReadFile` 的 extern 签名（`*mut c_void`），消除 `clashing_extern_declarations`。
- `ui/src/bin/filebell-window.rs`：一键启动后的等待由阻塞 UI 线程改为 `slint::Timer::single_shot`。
- `driver/src/Driver.c` + `Port.c`：卸载顺序改为「关端口 → `FltUnregisterFilter` → 释放端口锁」，避免在途回调访问已删除的 push lock。
- `driver/src/PreCreate.c`：`MAXIMUM_ALLOWED` / `GENERIC_ALL` 归入写权限判定。
- `driver/src/Port.c`：引入 `EX_RUNDOWN_REF` 保护在途 `FltSendMessage`，消除并发断连时的 `gClientPort` UAF 窗口。
- `service/src/driver_client.rs`：`FilterGetMessage` 改为独立 `OVERLAPPED` + 专用手动重置事件，彻底消除与 `FilterSendMessage` 共享端口事件导致的 `HRESULT=0x80004005` 决策线程退出及访问方 15s 卡顿问题。
- `service/src/control.rs`：解锁 `db` 后再调用 `DriverBridge::sync_dirs` 避免持锁跨阻塞 IPC；PROTECT 模式收紧控制管道 SDDL 为 `SY+BA` 并启用 `FILE_FLAG_FIRST_PIPE_INSTANCE`。
- `service/src/notify.rs`：告警管道改用 `PIPE_ACCESS_OUTBOUND | FILE_FLAG_FIRST_PIPE_INSTANCE`，收紧 `AU` 为只读 `GR`，补齐 `SecurityAttributes` 的 `#[repr(C)]`。
- `service/src/db.rs`：启动时校验并加固 `%ProgramData%\Filebell`（拒绝 reparse point、应用 `D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FR;;;AU)`）；目录规则拒绝包含 `..` 路径段。
- `protocol/Protocol.h`：`FILEBELL_MAX_MESSAGE_SIZE` 由 4096 修正为 65536，与 `SYNC_DIRS` 实际大小一致。

### 已知问题

见 [docs/REVIEW.md](docs/REVIEW.md)：P0 安全项已全部清零，剩余 P1/P2（`IRP_MJ_WRITE` / 重命名目标路径校验、ETW 异步写队列、UI 控制面超时等）列为后续迭代项。

## [0.2.0] - 2026-11-30

结构化目录管理、真正执行者（Python/脚本）识别、SQLite 审计与热生效控制面落地。

### 新增

- `service/src/actor.rs`：内置解释器名单（`python.exe` / `node.exe` / `pwsh.exe` / `cmd.exe` / `java.exe` 等），结合 ETW `Microsoft-Windows-Kernel-Process` 与 `NtQueryInformationProcess` 维护实时进程表，解析真实脚本路径、模块名、内联脚本（`-c` / `-EncodedCommand`）及父进程调用链。
- `service/src/db.rs`：引入 `rusqlite`（bundled 静态链接），落地 `%ProgramData%\Filebell\filebell.db`（WAL + `cache_size=-2000` + `synchronous=NORMAL`），支持旧 `config.ini` 自动迁移、按目录管理主体读写规则、多维审计查询、CSV 导出与自动保留清理。
- `service/src/control.rs`：新增控制面命名管道 `\\.\pipe\filebell-control`（JSON 请求/响应），所有目录、规则与全局设置变更落盘 SQLite 并即时刷新内存快照热生效，无需重启服务。
- `ui/src/control.rs` + `ui/ui/app.slint` + `ui/src/bin/filebell-window.rs`：彻底移除纯文本 `config.ini` 编辑，重构为「受保护目录 / 行为审计 / 概览 / 全局设置」四页，严格遵循**列表只读展示 + 独立二级弹层添加/编辑**原则；接入 Windows 原生 `IFileOpenDialog` 文件夹选择器；审计页支持多维筛选、时间明细/按执行者聚合双视图、调用链与命令行详情展开及一键导出 CSV。

### 修复

- `service/src/notify.rs`：改用有界内存通道 + 独立写线程，彻底消除同步管道写阻塞 ETW 回调线程与句柄并发关闭竞态。
- `service/src/etw.rs`：清理残留会话改用独立属性缓冲，并为 `EtwSession` 实现 `Drop`。
- `service/src/paths.rs`：命中未映射本地卷时按 5 秒冷却自动刷新卷表（兼容运行期热插拔 U 盘/VHD）。
- `ui/src/main.rs`：新增 `Local\FileBellTraySingleInstance` 单实例 Mutex，防止托盘重复启动产生多图标。


## [0.1.0] - 2026-11-29

观察模式（OBSERVE）落地：不加载驱动、纯用户态，命中保护目录只提示、绝不拦截。

### 新增

- `service/`：ETW 实时消费 `Microsoft-Windows-Kernel-File` 的 Create 事件（需管理员 / LocalSystem）。
  - TDH 按属性名取 `FileName` / `CreateOptions`，避免手写各版本 manifest 的字段偏移。
  - NT 设备路径 → 盘符映射（`QueryDosDeviceW`），设备名小写比较、盘符保留原大小写；卷号大的优先，避免 `HarddiskVolume1` 抢 `HarddiskVolume10`。
  - 目录边界匹配语义与驱动侧一致：子目录命中、目录本身不提示、不做子串匹配（`C:\FileBellTest2` 不命中 `C:\FileBellTest`）。
  - 同进程 + 同路径 10 秒去重；进程路径 `QueryFullProcessImageNameW` 缓存 30 秒。
  - 命中写 `%ProgramData%\Filebell\logs\alerts-YYYYMMDD.csv`：按天切分、UTF-8、RFC4180 转义。
  - 命名管道 `\\.\pipe\filebell-alerts` 推送提示文本给托盘（SDDL 允许本机已登录用户读取）。
  - 支持 Windows 服务方式运行（`sc create`），并提供 `--console` / `--verbose` / `--config` 参数。
  - 停止时打印统计摘要与 ETW 丢失事件数。
- `ui/`：托盘常驻 + 独立主窗口的双进程架构。
  - `filebell-ui.exe`：纯原生 Win32 托盘，不链接 UI 框架；右键菜单「打开主窗口 / 使用提示 / 打开日志目录 / 关于 / 退出」，双击打开主窗口；资源管理器重启后自动重新添加图标。
  - `filebell-window.exe`：Slint 界面，三页（概览 / 通知历史 / 设置），按需启动、关窗即退出，框架内存随进程整体释放。
  - 已开窗口时再次打开只激活、不重复启动。
- `docs/`：新增 OBSERVE 文档；ARCHITECTURE / BUILD / PROTOCOL 同步双进程与观察模式说明。
- 本变更记录。

### 实测（本机 release）

- 托盘常驻约 9MB；主窗口进程约 125MB，关闭后立即归零，托盘内存不变。
- 端到端：命中 `C:\FileBellTest\secret.txt` → 服务 `[提示]` 输出、CSV 新增一行、管道推送、托盘气泡，全部到位，文件本身照常读出。

### 已知限制（观察模式）

- 只能事后提示，无法撤销已发生的访问。
- 高 I/O 负载下 ETW 缓冲可能溢出，丢失数量在停止时打印。
- Create 事件不带 `DesiredAccess`，无法区分「打开目录/枚举」与「真正读取内容」。

## [0.0.1] - 2026-11-29

### 新增

- 项目初始化：Minifilter 驱动 M1 骨架（硬编码拦截卷内 `\FileBellTest` 前缀）、用户态骨架、协议头 `protocol/Protocol.h`、构建 / 安装 / 卸载脚本。
- WDK 构建链验证通过，编译出未签名的 `FileBell.sys`（仅测试签名环境可加载，观察模式不使用）。
