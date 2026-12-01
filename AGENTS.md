# Filebell 项目契约（给协作者与 Agent）

> 本文件是 filebell 仓库**自带的行为契约与上手入口**，克隆到任何工作区都生效。
> 先读本文件再动手；分工：本文件管**约定、进度、决策**，[README.md](README.md) 管**用户视角的介绍与快速开始**，[docs/](docs/README.md) 管**各主题细节**。三者冲突时以本文件为准。

## 1. 五分钟上手

1. 读 [README.md](README.md) 顶部：项目定位、两种模式、当前状态表。
2. 读本文件第 2 节「当前进度与下一步」：知道现在做到哪、接下来该做什么。
3. 按 [docs/BUILD.md](docs/BUILD.md) 或直接 `.\scripts\build.ps1` 构建，跑通 README 的快速开始 smoke test。
4. 改代码前读第 4 节「关键决策与踩过的坑」，避免重踩。

## 2. 当前进度与下一步

| 里程碑 | 内容 | 状态 |
|---|---|---|
| OBSERVE 观察模式（v0.1.0） | ETW 文件 + 进程链采集 → 真正执行者（Python/脚本）识别 → SQLite 策略审计库 → 控制管道热生效 → 二级弹层 Slint UI | ✅ 已完成，单元测试与 release 构建通过 |
| PROTECT-M1 | Minifilter 硬编码拦截 `C:\FileBellTest` | ✅ 已编译出未签名 `FileBell.sys`（观察模式不加载） |
| PROTECT-M2 | `\FileBellPort` 通信端口 + 原生 Win32 审批弹窗 + 协议 v2/v3 | ✅ 已实现（不随安装包分发；经 kernel-setup 安装后开机自启，需测试签名环境） |
| PROTECT-M3 | 协议 v3（OS 原语、通配符过滤、排除目录、Fast-Path 缓存、截断拦截） | ✅ 已实现（非杀软定位，不做反恶意绕过） |

**下一步**：发布 v0.1.0 公开观察版；`FileBell.sys`（v3）继续在测试签名 VM 执行 Driver Verifier 长稳与回归测试。

开始驱动路线前需确认：未签名驱动只能在测试签名环境加载。

观察模式可独立增强的方向（不依赖驱动）：
- 用 `DesiredAccess` 区分「枚举目录」与「真正读取」——ETW 的 Create 事件不带此字段，可能需要换 provider 或接受限制。
- 高 I/O 丢事件的恢复/告警。
- 控制面/审计库的 ACL 加固与调用者身份校验。

## 3. 如何构建、测试、验证

构建（PowerShell 7）：

```powershell
.\scripts\build.ps1          # release，产出 service + ui 两个托盘/窗口 exe
cargo test                   # service 与 ui 的单元测试
```

- 两个 crate 的 `Cargo.lock` 都已入库，新机器克隆后首次 `cargo build` 会联网下载依赖（含 slint，较慢），之后可离线。
- 观察模式 smoke test 见 [README.md](README.md)「快速开始」。
- 手动验证 UI 双进程：启动托盘 → 双击打开主窗口 → 任务管理器确认有 `filebell-window.exe` → 关窗后该进程消失、托盘内存不变。

## 4. 关键决策与踩过的坑（必读，避免重踩）

### 架构决策

- **双进程 UI 是刻意的**：托盘主进程 `filebell.exe` 是纯原生 Win32、**不链接 Slint**，常驻内存才低（本机 ~9MB）；主窗口 `filebell-window.exe` 才链接 Slint，按需启动、关窗即退出，框架内存（~125MB）随进程整体释放。不要把 Slint 引进托盘进程。
- **托盘退出必须停止服务**：托盘是唯一交互入口，退出时经控制管道 `shutdown` 停止 `FileBellService` 并等待其退出，不能留下没有界面的常驻服务；正式服务与 `--background` 都要接受该命令。
- 两进程共享 [ui/src/shared.rs](ui/src/shared.rs) 读配置与 CSV；托盘通过 `FindWindowW("Filebell · 文件门铃")` 激活已开窗口，否则 `spawn` 同目录的 `filebell-window.exe`。

### ETW 采集（service）

- Provider：`Microsoft-Windows-Kernel-File`，只消费 Create 事件（ID 12）；ID 13 是 Cleanup，不要当成 Create。
- `EnableTraceEx2` 需要同时启用 `KERNEL_FILE_KEYWORD_FILENAME (0x10)` 与 `KERNEL_FILE_KEYWORD_CREATE (0x80)`：实测只订阅 CREATE 时 Create 事件取不到 `FileName`。ID 10/11（NameCreate/NameDelete）会被投递，但在 `is_create_event` 里提前过滤，不做 TDH 解析。
- **ETW 热路径**：属性名编码到栈上、复用线程本地缓冲、未命中目录的事件不做 `to_lowercase` 分配；不要重新引入逐事件 `Vec`/小写字符串分配。
- **`EVENT_TRACE_PROPERTIES.BufferSize` 的单位是 KB**：64 = 64KB，最小 4、最大 16384（16MB）。实时会话的缓冲区数量下限是 2 × CPU 逻辑核（16 核 → 32 个）。曾误按字节写成 `64 * 1024`，被 ETW 钳到 16MB，消费端因此映射 32 × 16MB ≈ 512MB 私有内存；改动这里必须同时观测服务私有内存与空载 CPU。
- 需要管理员 / LocalSystem 权限；普通用户会 `ERROR_ACCESS_DENIED`（错误 5）。
- TDH 按**属性名**取 `FileName` / `CreateOptions`，不要写死字段偏移——不同 Windows 版本的 manifest 布局不同。
- **盘符映射**：`QueryDosDeviceW` 返回长度含结尾 NUL，必须裁掉；盘符大小写保留原样。多卷时**卷号大的优先**匹配，否则 `\Device\HarddiskVolume1` 会前缀抢走 `\Device\HarddiskVolume10`。
- **目录匹配语义**（与驱动 `PathMatcher` 一致）：子目录命中、目录本身不提示（防资源管理器刷屏）、不做子串匹配（`C:\FileBellTest2` 不命中 `C:\FileBellTest`）。
- **去重**：同 PID + 同路径 10 秒；进程路径 `QueryFullProcessImageNameW` 缓存 30 秒。

### 管道协议

- `\\.\pipe\filebell-alerts`，消息模式、UTF-8，每行：`v1\t时间\tPID\t进程\t文件\tCreateOptions`。
- SDDL 允许本机已登录用户读取；托盘用 `WaitNamedPipeW` + 超时探测服务是否在线（探测不占用管道实例）。

### PowerShell 脚本

- `scripts/build.ps1` 有个已修的坑：`$x = if (...) { @(...) }` 会把数组**展开成标量字符串**，后续 `@x` splat 时每个字符被当成独立参数传给 cargo（首字符 `-` 触发 `unexpected argument`）。必须先 `$x = @()` 再条件赋值，或用 `,@(...)` 包裹。

### Rust / 依赖版本

- `windows` crate 0.62：`FindWindowW` 返回 `Result<HWND>`（用 `if let Ok`），不是裸 `HWND`；`HMENU` 在 `Win32::UI::WindowsAndMessaging`；`SendMessageW(hwnd, msg, Option<WPARAM>, Option<LPARAM>)`；句柄底层是 `*mut c_void`。
- `slint` 1.x：取模用 `Math.mod(x, y)`，**不是** `%`；`ListView` / `Button` / `TextEdit` 需 `import { ... } from "std-widgets.slint"`；`ui/src/bin/filebell-window.rs` 用 `slint::include_modules!()`，配合 [ui/build.rs](ui/build.rs) 的 `slint_build::compile`。
- edition 2021；release profile 统一 `opt-level="z"` + `lto=true` + `codegen-units=1` + `panic="abort"` + `strip=true`。

## 5. 目录契约

```text
filebell/
├── driver/      Minifilter 驱动（PROTECT 用，观察模式不加载）
├── protocol/    Protocol.h（内核↔用户态消息结构，PROTECT 用）
├── service/     Rust 后台服务：ETW 采集 / 匹配 / 日志 / 管道推送
├── ui/          Rust：托盘（常驻）+ Slint 主窗口（独立进程）
│   ├── src/bin/filebell-window.rs   前台窗口入口
│   ├── src/shared.rs                两进程共用的配置/日志读取
│   ├── ui/app.slint                 Slint 界面定义
│   └── build.rs                     slint-build 编译
├── tools/kernel-setup/  独立自签名内核驱动安装/卸载工具（编译时内嵌 FileBell.sys）
├── installer/   Inno Setup 6 安装脚本（默认观察模式）
├── assets/logo/ 图标母版（SVG）、PNG 与多尺寸 filebell.ico
├── scripts/     构建 / 打包 / 安装 / 卸载 / 虚拟机部署脚本
└── docs/        架构 / 观察模式 / 构建 / 协议，索引见 docs/README.md
```

- `target/`、构建产物、`*.pdb` 等不入 git（见 `.gitignore`）。
- 三个 `Cargo.lock`（service / ui / tools）必须入库（二进制项目，保证可复现构建）。
- `.ps1` / `.cmd` / `.bat` 用 CRLF，其余用 LF（见 `.gitattributes`）。

## 6. CI 与发布

- **CI**（`.github/workflows/ci.yml`）：推送 `main` / PR 触发，`windows-2022` 上检查 PowerShell 脚本语法、跑 `cargo test`（service + ui）并构建 release 产物。
  - 驱动不在 CI 编译：托管 runner 不装 WDK，驱动验证按 [docs/BUILD.md](docs/BUILD.md) 在本机或测试签名 VM 完成。
  - 暂不设 `cargo fmt --check` / clippy 门禁：现有代码尚未统一格式，先别让格式问题和真实回归混在一起。
- **发布**（`.github/workflows/release.yml`）：推送版本标签（`0.1.0` 这种裸版本号，**不加 `v` 前缀**）触发，也可 `workflow_dispatch` 指定已有标签。
  1. `validate`：校验标签格式、三处 `Cargo.toml`（service / ui / tools）版本与标签一致、`CHANGELOG.md` 存在对应版本条目，并抽取发布说明。
  2. `build`：跑测试 → `package-release.ps1 -SkipDriverBuild -SkipKernelTool` 出 Inno Setup 安装包 → 打免安装 zip → 生成 `SHA256SUMS.txt`。
  3. `publish`：校验产物非空与校验和，`gh release create --verify-tag` 创建 Release。
- **发行包只含观察模式**：驱动未签名，内核版由用户本地构建，不随包分发。
- 发布前手工动作：更新 `CHANGELOG.md`、同步三处 `Cargo.toml` 版本号、提交后再打标签推送。
- 本地完整出包（含驱动与内核工具）：`.\scripts\package-release.ps1 -Version <版本>`，需 VS2022 + WDK + Inno Setup 6。

## 7. 提交规范

- 直接提交到 `main`，Conventional Commits，描述用中文：`feat:` / `fix:` / `docs:` / `refactor:` / `chore(scope):`。
- 一次提交只做一件事；重构与内容修改分开。
- 不擅自 `git push`，用户明确要求时才推送；推送前先展示 `git status` 与 `git log`。
- 不把 token、密钥、凭据写进仓库、日志或归档。

## 8. 每日收尾

本次的关键结论、命令、踩坑，可复用的部分应同步沉淀到本文件第 4 节或对应 SKILL，不要只留在对话里。
