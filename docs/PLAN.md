# Filebell v0.2 → v1.0 架构演进与执行计划

> 状态：**Phase 1–3 已完成（v0.2.0）**；Phase 4（PROTECT-M2/M3 内核拦截与审批弹窗）待测试签名环境确认后实施
> 关联文档：[ARCHITECTURE.md](ARCHITECTURE.md) · [OBSERVE.md](OBSERVE.md) · [PROTOCOL.md](PROTOCOL.md) · [AGENTS.md](../AGENTS.md)

---

## 1. 核心目标与工程红线

本次迭代旨在把 Filebell 从「纯文本 `config.ini` + 每日 CSV + 仅看进程名」的早期原型，升级为**结构化目录防护 + 真正执行者归属 + SQLite 行为审计 + 内核级读写审批**的完整工具。

### 不可妥协的工程红线

1. **托盘常驻极致低内存**：`filebell-ui.exe` 保持纯原生 Win32，**不链接任何 UI 框架**，常驻内存控制在 **~9–12MB**。
2. **前台 UI 绝不使用 WebView / Electron / Tauri**：`filebell-window.exe` 继续采用编译型原生界面框架 **Slint**，按需启动、关闭窗口即退出进程，界面框架内存由操作系统彻底回收。
3. **二进制体积换部署极简**：允许 `service/` 引入 `rusqlite`（`bundled` 静态链接 SQLite，增量约 1MB），保持单文件零运行库部署；SQLite 启用低内存配置（`WAL` + `cache_size = -2000` + `synchronous = NORMAL`）。
4. **OBSERVE 与 PROTECT 策略模型统一**：用户今天在观察模式下配置的目录列表、应用/脚本规则与行为审计结构，未来启用内核驱动后**无缝继承**，不推翻重做。
5. **配置热生效与权限边界清晰**：废弃普通权限 UI 直接写 `%ProgramData%\Filebell\config.ini` 的做法，所有配置变更经命名管道交由 `filebell-service.exe` 校验、落盘并热生效。

---

## 2. 关键设计一：「真正执行者（Effective Actor）」识别与调用链归属

### 为什么不能只按进程镜像路径授权

对于 `python.exe`、`node.exe`、`pwsh.exe`、`cmd.exe`、`java.exe` 等脚本宿主/解释器，如果直接按主程序路径放行，等于放行所有脚本；如果一刀切拦截，又会误伤正常自动化工具。

### 分层主体识别模型

| 主体类型 (`actor_type`) | 识别条件 | 规则匹配键 | 授权约束 |
|---|---|---|---|
| `exe`（独立程序） | 非内置解释器进程（如 `notepad.exe`、`Code.exe`） | 规范化完整镜像路径（可选附带签名者信息） | 支持读/写/询问/禁止 |
| `script`（明确脚本） | 解释器 + 命令行解析出脚本文件（如 `python.exe D:\tools\backup.py`） | `(解释器路径或家族, 规范化脚本绝对路径)`，可选校验脚本 SHA-256 | 支持按单脚本精细授权 |
| `script_dir`（脚本目录） | 用户主动将单脚本规则放宽为所在项目目录（如 `D:\tools\*.py`） | `(解释器家族, 脚本目录前缀)` | 需用户显式选择 |
| `module`（模块运行） | 如 `python.exe -m pytest`、`node` 包入口 | `(具体 venv/解释器路径, 模块名)` | 支持按模块授权 |
| `inline`（内联/交互） | `python -c`、`powershell -enc`、stdin/REPL 或命令行缺失 | 仅绑定本次会话或父进程 | **禁止沉淀为「始终允许」规则**，最多「本次允许」 |

### 进程链与命令行采集方案

- **内置解释器名单（可在全局设置增删）**：
  `python.exe`、`pythonw.exe`、`py.exe`、`node.exe`、`pwsh.exe`、`powershell.exe`、`cmd.exe`、`wscript.exe`、`cscript.exe`、`java.exe`、`javaw.exe`、`dotnet.exe`、`ruby.exe`、`bash.exe`。
- **OBSERVE 模式采集（`service/`）**：
  1. 在 `service/src/etw.rs` 中增开 `Microsoft-Windows-Kernel-Process`（ProcessStart / ProcessStop 事件），在内存中维护有界实时进程表：`PID -> { image_path, command_line, parent_pid, create_time, script_target }`。
  2. 对服务启动前已运行的存量进程，通过 `NtQueryInformationProcess(ProcessCommandLineInformation)`（仅需 `PROCESS_QUERY_LIMITED_INFORMATION`，不读取目标进程内存）补充命令行，解决短生命周期进程查不到命令行的问题。
  3. 向上回溯最多 4 层父进程，构建可读调用链（如 `Code.exe → pwsh.exe → python.exe (backup.py)`）。
- **PROTECT 模式采集（`driver/`）**：
  - 驱动注册 `PsSetCreateProcessNotifyRoutineEx`，在进程创建回调 `PPS_CREATE_NOTIFY_INFO` 中直接获取原生 `ImageFileName`、`CommandLine` 与 `ParentProcessId`，避免 `PreCreate` 阶段临时查询失败。

---

## 3. 关键设计二：UI 结构化重构（Slint 主窗口 PRD）

彻底移除纯文本 `TextEdit` 编辑 `config.ini` 的简陋交互，重构为 **4 个核心页面 + 统一二级弹层编辑机制 + 审批弹窗**（详见配套交互原型）。**核心交互原则：列表仅做清晰只读展示（状态徽章 + 启停开关），所有目录与权限规则的「添加 / 编辑」操作统一收敛至独立的二级弹层（Modal），不把表单控件混在列表行内。**

1. **受保护目录（首页）**
   - 顶部「+ 添加文件夹」按钮打开**目录添加/编辑二级弹层**（调用 Windows 原生文件夹选择器 `IFileOpenDialog` / `FOS_PICKFOLDERS`，配置路径、备注、默认保护模式）。
   - 左侧/主区为受保护目录只读列表卡片：显示目录路径、启停开关、模式徽章（`仅观察` / `审批拦截`）、规则数、今日命中数，以及「编辑 / 移除」操作入口。
   - 选中某目录后，右侧展示该目录详情（头部提供「编辑目录」按钮打开二级弹层，下方双 Tab）：
     - **应用与执行者权限**：以只读卡片清晰展示「独立程序」与「解释器脚本（附父进程调用链）」及其**读取 / 写入权限徽章**；点击「+ 添加规则」或单条「编辑」打开**主体规则二级弹层**配置读取与写入策略（`允许` / `每次询问` / `禁止` / `静默放行`）。在观察模式下，拦截类选项标注「需启用内核保护模式」，其余观察/静默规则立即可用。
     - **该目录行为审查**：直接查看命中该目录的历史事件，每条记录点击「加为规则 →」打开**预填好程序、脚本路径与调用链的主体规则二级弹层**，确认读写策略后保存。
2. **行为审计（全量日志管理）**
   - 支持按受保护目录、时间范围、动作类型（打开/读取/写入/删除）、决策状态、关键字（文件路径/程序/脚本/命令行）多维筛选。
   - 支持「时间明细视图」与「按执行者聚合视图」切换。
   - 点击任意行展开详情：完整 `CommandLine`、解析出的 `script_target`、父进程调用链树、`DesiredAccess` / `CreateOptions`。
   - 支持一键导出当前筛选结果为 RFC4180 CSV 或 JSON。
3. **概览（仪表盘）**
   - 服务连接状态、内核驱动加载状态、今日真实命中统计（修正 v0.1.0 把昨日最新文件显示为今日的问题）、ETW 丢事件告警、双进程内存状态说明。
4. **全局设置**
   - 解释器宿主名单管理（增删标签）、全局忽略进程、日志自动清理策略（保留天数 / 体积上限）、配置导入导出。
5. **内核审批弹窗（PROTECT-M2）**
   - 复用 `filebell-window.exe`（通过启动参数 `--approve <request_id>` 弹出紧凑审批对话框），展示：调用链、脚本目标、目标文件路径、请求动作（读/写/删）、倒计时，提供「仅本次允许 / 仅允许此脚本读 / 始终允许 / 拒绝」。

---

## 4. 关键设计三：SQLite 存储与控制面 IPC

### SQLite 数据库（`%ProgramData%\Filebell\filebell.db`）

启动时执行低内存配置：
```sql
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA cache_size = -2000;   -- 限制页缓存约 2MB
PRAGMA foreign_keys = ON;
```

核心表结构：
- `protected_dirs(id, path UNIQUE, mode, enabled, note, created_at, updated_at)`
- `actor_rules(id, dir_id FK, actor_type, exe_path, script_path, script_sha256, read_policy, write_policy, note, expires_at, created_at)`
- `audit_events(id, ts, mode, dir_id, file_path, action, decision, source, pid, exe_path, command_line, script_target, ancestor_chain_json, desired_access, create_options, hit_count)`
- `settings(key PRIMARY KEY, value)`（保存解释器名单、日志保留天数、上限 MB 等）

首次升级时自动迁移旧 `config.ini` 中的 `[protect]` 与 `[ignore_process]`，迁移后保留原文件为 `config.ini.bak`。

### 服务 ↔ UI 控制管道（`\\.\pipe\filebell-control`）

- 现有 `\\.\pipe\filebell-alerts` 保留给常驻托盘接收实时气泡通知（只读、单向、极轻）。
- 新增 `\\.\pipe\filebell-control` 供 `filebell-window.exe` 按需连接（长度前缀或按行 JSON 请求/响应），命令集：
  - `get_overview` / `list_dirs` / `add_dir` / `update_dir` / `delete_dir`
  - `list_rules(dir_id)` / `upsert_rule` / `delete_rule`
  - `query_audit(filter)` / `export_audit(filter, format)`
  - `get_settings` / `update_settings`
  - `reply_approval(request_id, decision)`（PROTECT-M2）
- SDDL 策略：OBSERVE 模式允许本机已登录用户读写配置；PROTECT 模式收紧为管理员组（`BA`）与 `SYSTEM`（高危写操作通过 UAC 提权助手执行）。

---

## 5. 关键设计四：内核模式（PROTECT-M2/M3）演进

### 1. 修复 M1 现有驱动隐患（进入 M2 前置项）
- `driver/src/PreCreate.c`：排除 `FO_VOLUME_OPEN`、`SL_OPEN_PAGING_FILE`、`SL_OPEN_TARGET_DIRECTORY`；`FLT_FILE_NAME_NORMALIZED` 失败时先尝试降级 `FLT_FILE_NAME_OPENED`，仅在确需保护的常规文件打开且无法判别时拒绝，避免误伤系统正常探测。

### 2. 读写与删改权限细分
- `IRP_MJ_CREATE` 判定：
  - **写/改/删**：`DesiredAccess` 含 `FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA | FILE_WRITE_ATTRIBUTES | DELETE | WRITE_DAC | WRITE_OWNER | GENERIC_WRITE`，或 `CreateOptions` 含 `FILE_DELETE_ON_CLOSE`，或 `CreateDisposition` 为 `SUPERSEDE | CREATE | OVERWRITE | OVERWRITE_IF`。
  - **只读**：其余数据/属性读取请求。
- `IRP_MJ_SET_INFORMATION`（M3 补齐）：拦截 `FileDispositionInformation`（删除标记）与 `FileRenameInformation`（重命名/移出保护目录）。

### 3. `protocol/Protocol.h` 升级至 v2
- `FILEBELL_ACCESS_REQUEST` 新增：`AccessKind`（Read / Write / Delete）、`CommandLineHash` 或由驱动 `PsSetCreateProcessNotifyRoutineEx` 同步的进程创建事件关联。
- 新增配置下发消息：`FILEBELL_MSG_SYNC_DIRS`（服务向驱动同步受保护目录列表：卷标识 + 相对路径）与 `FILEBELL_MSG_SYNC_FAST_RULES`（确定性内核快路径规则），未命中受保护目录的 I/O 零开销直接放行。
- 挂起请求严格遵循 `FltCbdqInitialize`（Cancel-Safe Queue）、有界队列（64–128）、端口仅 SYSTEM 可连、断连/卸载一律拒绝未决请求。

### 4. 签名与运行边界
- 开发与验证期使用测试签名（`bcdedit /set testsigning on`）。
- 常规 Windows 11 生产运行需 EV 代码签名 + WHQL Attestation Signing；未启用内核保护时，系统默认以 OBSERVE 模式零风险运行。

---
### Phase 1：服务底座升级、并发修复与执行者识别（不依赖驱动） ✅ 已完成
## 6. 分阶段执行计划与验收标准

### Phase 1：服务底座升级、并发修复与执行者识别（不依赖驱动）
- **任务清单**：
  1. 修复 v0.1.0 代码审计隐患：
     - `service/src/notify.rs`：引入有界通道 + 独立发送线程，彻底解耦 ETW 回调与同步管道写，消除句柄并发关闭竞态。
     - `service/src/etw.rs`：修复 `ControlTraceW` 后复用 `props` 缓冲问题；为 `EtwSession` 实现 `Drop`。
     - `service/src/paths.rs`：命中未映射卷时按需节流刷新 `QueryDosDeviceW` 卷表（支持热插拔 U 盘/VHD）。
     - `ui/src/main.rs`：增加全局命名 Mutex 防止托盘多开。
  2. `service/` 引入 `rusqlite`（bundled）+ `serde` / `serde_json`，落地 SQLite Schema、自动迁移旧 `config.ini` 与保留清理任务。
  3. `service/src/etw.rs` 新增 `Microsoft-Windows-Kernel-Process` 采集 + `NtQueryInformationProcess` 兜底，构建进程树与「解释器脚本解析器」（覆盖 Python / Node / PowerShell / CMD / Java）。
  4. 新增 `\\.\pipe\filebell-control` 控制管道，支持配置热生效（无需重启服务）。
- **验收标准**：
  - `cargo test` 全部通过（含 Python `-m` / 脚本路径 / `-c` 内联解析单元测试、SQLite 迁移与读写测试）。
  - 用 `python.exe test.py` 与 `python.exe -c "..."` 访问受保护目录时，SQLite 中准确记录脚本路径与父进程调用链。
  - 托盘常驻内存仍维持 ≤ 12MB。
### Phase 2：Slint 主窗口结构化 UI 重构（不依赖驱动） ✅ 已完成
### Phase 2：Slint 主窗口结构化 UI 重构（不依赖驱动）
- **任务清单**：
  1. `ui/src/bin/filebell-window.rs` 接入 `\\.\pipe\filebell-control`，移除直写 `config.ini` 逻辑。
  2. 集成 Windows 原生文件夹选择器（`IFileOpenDialog`）。
  3. 按 PRD 重构 `ui/ui/app.slint`：受保护目录卡片列表、目录详情（应用/脚本权限表 + 目录行为审查）、概览仪表盘（修复今日统计）、全局设置（解释器名单 + 日志策略）。
  4. 支持从目录行为日志「一键添加规则」并立即热生效。
- **验收标准**：
  - 全程无需手写任何文本配置文件即可完成「添加目录 → 查看 Python 脚本访问 → 按脚本添加规则 → 热生效」。
### Phase 3：行为审计管理增强（不依赖驱动） ✅ 已完成

### Phase 3：行为审计管理增强（不依赖驱动）
- **任务清单**：
  1. 行为审计页支持按目录、时间范围、动作、决策、关键字多维组合筛选。
  2. 支持「时间明细」与「按执行者聚合」双视图，点开单条查看完整命令行与父进程调用链。
  3. 支持一键导出 CSV / JSON；后台自动按天数/体积清理旧审计记录。
- **验收标准**：
### Phase 4：PROTECT-M2/M3 内核拦截与审批弹窗（需测试签名环境） ⬜ 待启动

### Phase 4：PROTECT-M2/M3 内核拦截与审批弹窗（需测试签名环境）
- **任务清单**：
  1. 修复 `driver/src/PreCreate.c` 粗粒度 fail-closed 问题，实现读写权限判定。
  2. 升级 `protocol/Protocol.h` 至 v2，实现 `FltCbdqInitialize` + `\FileBellPort` + `PsSetCreateProcessNotifyRoutineEx` + 动态目录同步。
  3. 实现 `filebell-window.exe --approve` 实时审批弹窗（带调用链展示与超时拒绝），解锁 UI 中的「读取/写入」真实拦截选项。
  4. 补齐 `IRP_MJ_SET_INFORMATION` 防删除/重命名。
- **验收标准**：
  - 测试签名环境下，对同一目录配置「允许 `backup.py` 只读、禁止写入、禁止其他 Python 脚本」，实测读放行、写拦截、未知脚本弹审批窗，超时自动拒绝，驱动卸载无蓝屏/无残留挂起 IRP。
