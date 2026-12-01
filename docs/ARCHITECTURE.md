# Filebell 架构

> 产品定位：受保护目录的**提示 + 审批 + 日志**工具。不是杀毒软件，不是安全边界，不做反绕过。

## 模式总览

| 模式 | 实现位置 | 拦截 | 适用 |
|---|---|---|---|
| OBSERVE（默认，已实现） | `service/` ETW + `ui/` 托盘 | 否 | 只想被提醒、不能接受任何拦截风险 |
| PROTECT（实验预览，安装后开机自启） | `driver/` Minifilter v3 + `service/` 端口 + `ui/` 原生审批弹窗 | 是 | 需要真正阻止未授权读写删改 |

两种模式共用目录边界匹配语义。OBSERVE 不加载 `driver/`，`protocol/` 的结构只在 PROTECT 使用。

## OBSERVE：用户态观察链路

```text
Microsoft-Windows-Kernel-File（ETW）
        │  Create（ID 12，keyword 0x80）
        ▼
filebell-service.exe（LocalSystem / 管理员）
        │  TDH 解码 FileName · 进程链与执行者识别 · NT 路径转盘符 · 边界匹配 · 去重
        ├──► SQLite 策略/审计库（%ProgramData%\Filebell\filebell.db）
        ├──► CSV 告警日志（%ProgramData%\Filebell\logs）
        ├──► \\.\pipe\filebell-alerts ──► filebell.exe 托盘气泡
        │                                  │ 右键「打开主窗口」
        │                                  └──► filebell-window.exe（Slint，关闭即退出）
        └──◄ \\.\pipe\filebell-control ◄── 主窗口：目录/规则/设置热生效、审计查询
```

UI 拆成两个进程，是为了让常驻部分足够轻：

| 进程 | 运行时 | 生命周期 | 内存策略 |
|---|---|---|---|
| `filebell.exe` | 原生 Win32 托盘 + 管道客户端 | 常驻 | 不链接 Slint；无窗口时不创建界面对象 |
| `filebell-window.exe` | Slint 主窗口 | 按需启动，关窗即退出 | 界面框架内存随进程整体释放 |

本机 release 实测：托盘常驻约 9MB，主窗口进程约 125MB，关闭窗口后立即归零（托盘内存不变）。

- 事件是「访问已经发生」的通知，不存在挂起、超时、fail-closed。
- 目录打开（`FILE_DIRECTORY_FILE`）丢弃，避免 Explorer 刷屏。
- 高负载可能丢事件，服务停止时报告丢失数量。
- 详细配置与限制见 [OBSERVE.md](OBSERVE.md)。

## 组件（PROTECT 模式）

OBSERVE 与 PROTECT 共用同一套双进程 UI（见上一节）：

```text
┌──────────────────────────────┐
│ filebell.exe              │  普通用户会话 · 常驻
│ 原生 Win32 托盘（不含 UI 框架）│  低内存
└──────────────┬───────────────┘
               │ 按需启动 / 关窗即退
┌──────────────▼───────────────┐
│ filebell-window.exe          │  普通用户会话
│ Slint：概览 / 审批 / 历史 / 设置│  框架内存随进程释放
└──────────────┬───────────────┘
               │ Named Pipe
┌──────────────▼───────────────┐
│ filebell-service.exe         │  Session 0
│ 规则 / 日志 / 进程信息 / 分发 │  Rust，std 线程，无 async
└──────────────┬───────────────┘
               │ Filter Manager Communication Port
┌──────────────▼───────────────┐
│ FileBell.sys                 │  内核态
│ 拦截 IRP_MJ_CREATE            │  C + WDK Minifilter
└──────────────────────────────┘
```

- 服务运行在 Session 0，不能直接弹窗，因此拆出 UI 进程；托盘与主窗口再分两个进程以压低常驻内存。
- UI 被杀或未启动时，新的请求按拒绝处理。
- 驱动只拦 `IRP_MJ_CREATE`。放行后的句柄，其后续读写不再经过询问。
- PROTECT 的审批交互落在 `filebell-window.exe`，OBSERVE 的只读展示也落在同一进程，切换模式不新增进程模型。

## PROTECT-M1 / M2：内核链路

M1 验证内核链路（硬编码前缀）；M2 已实现通信端口、协议 v2 与原生审批弹窗，实机验收待测试签名 VM（观察模式不需要这些）。

1. `DriverEntry` 注册并启动 Minifilter。
2. `FileBellPreCreate` 只处理用户态请求。
3. 取规范化路径，`FltParseFileNameInformation` 拆出卷内相对路径。
4. `FileBellPolicyLookup` 命中 `\FileBellTest` 前缀（目录边界匹配）时返回 `DENY`。
5. 拒绝方式是 `Data->IoStatus.Status = STATUS_ACCESS_DENIED` 并返回 `FLT_PREOP_COMPLETE`。

M1 不弹窗、不挂起、不落日志。目录本身不拦截，避免 Explorer 卡死。

M1 只比较卷内相对路径，所以所有卷上的 `\FileBellTest` 都会被保护；M3 引入卷标识后改为按「卷 + 相对路径」生效。

M3 / 协议 v3 现状（代码已实现、不随主安装包分发、kernel-setup 安装后开机自启）：`\FileBellPort` 通信端口（`MaxConnections=1`，按连接独立 `EX_RUNDOWN_REF`）+ 协议 v3（变长规则表、通配符过滤、`EXCLUDE` 排除目录、Fast-Path 短期缓存、`FileEndOfFileInformation` 截断拦截、`(Pid, CreateTime)` 唯一进程键）+ 服务侧 4 线程并发决策池与原生 Win32 置顶倒计时审批弹窗。非杀软定位，不做反恶意绕过。

## 失败策略

- 名称查询失败、解析失败、规则未初始化：**拒绝**，不放行。
- 队列满、端口断开、卷卸载、驱动卸载（M2 起）：**拒绝**所有未决请求。
- 不做「出错就放行」的兜底，这是同类项目最常见的漏洞来源。

## 挂起请求的硬约束（M2 实施）

1. `FLT_PREOP_PENDING` 只用于基于 IRP 的操作。
2. 使用 `FltCbdqInitialize` 的 Cancel-Safe Queue，不使用普通 Work Item。
3. 分页 I/O、`IoGetTopLevelIrp() != NULL` 的请求不能挂起，当场拒绝并记录。
4. 有界队列（64–128），固定数量专用系统线程阻塞等待回复，不占用系统工作队列。
5. 端口安全描述符限制为 SYSTEM，`MaxConnections = 1`；断连时拒绝该连接上的全部未决请求。
6. 回复必须按 `RequestId` 精确匹配。

## 低内存约束

| 项 | 做法 |
|---|---|
| 服务 | std 线程 + 阻塞 IO，线程栈 256–512KB，不引入 async runtime |
| UI | 托盘常驻进程不链接 UI 框架；Slint 主窗口独立进程，关闭即退出、内存整体释放 |
| 空闲 | 等待停止事件与设备/端口事件，不轮询 |
| SQLite（已实现） | `cache_size=-2000`、WAL、`synchronous=NORMAL`，审计记录定期清理 |
| ETW 实时会话 | `BufferSize=64`（单位 KB）× 32–64 个缓冲区，消费端只映射约 2MB；本机实测服务常驻工作集约 10MB |
| 驱动 | 只保留保护前缀表与规则哈希表，挂起队列有界 |

全组件常驻目标 20–40MB。

## 明确不做

恶意进程注入、伪造弹窗、结束服务、卸载驱动；硬链接/软链接/ADS/8.3 短名；已打开句柄撤销；内存映射；直读磁盘；目录枚举；多用户。以上属于 v1 主动放弃的范围。
