# Filebell 变更记录

格式参考 [Keep a Changelog](https://keepachangelog.com/)，版本遵循语义化版本。未发布的改动记在「未发布」下，确认可交付后再打版本号与日期。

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
