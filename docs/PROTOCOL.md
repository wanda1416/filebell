# Filebell 内核/用户态协议（v3）

源文件：[protocol/Protocol.h](../protocol/Protocol.h)

当前版本：`FILEBELL_PROTOCOL_VERSION = 3`。

## 设计原则

- **OS 原语化**：驱动只上报不可变的 OS 原语（`CREATE` / `RENAME` / `SET_DELETE` / `SET_TRUNCATE`）与原始标志，不耦合脚本解析或业务规则。
- **消除 PID 复用**：请求携带 `(ProcessId, ProcessCreateTime)` 作为唯一进程键。
- **可配置可热生效**：通过变长 `SYNC_CONFIG` 下发 `PROTECT` / `OBSERVE` / `EXCLUDE` 规则、文件通配符（`*.env;*.pem`）与内核行为开关；支持 `%ProgramData%\Filebell\kernel-config.json` 热重载。
- **Fast-Path 缓存**：回复携带 `CacheTtlMs + CacheOpMask`，允许内核在短期内对已明确放行/禁止的操作直接命中缓存，避免高频 IPC。

## 端口

- 名称：`\FileBellPort`（用户态前缀 `\\.\`）。
- 最大连接数：1。
- 安全描述符：`FltBuildDefaultSecurityDescriptor`（SYSTEM + Administrators）。
- 消息上限：64KB（`FILEBELL_MAX_MESSAGE_SIZE`）。

## 消息头

| 字段 | 类型 | 说明 |
|---|---|---|
| `Size` | `uint32_t` | 整条消息字节数，含消息头 |
| `Version` | `uint16_t` | 协议版本，必须等于 3 |
| `Type` | `uint16_t` | `1` 请求，`2` 回复，`3` 同步配置，`4` 清空缓存，`5` 查询驱动状态 |

## 访问请求（`FILEBELL_ACCESS_REQUEST`，3192 字节）

| 字段 | 说明 |
|---|---|
| `RequestId` | 驱动分配，回复必须原样带回 |
| `ProcessId` / `ProcessCreateTime` | 进程 ID 与创建时间（100ns 刻度） |
| `SessionId` / `RuleDirId` | 会话 ID 与命中的规则目录 ID |
| `OpType` / `AccessKind` | OS 原语（`CREATE`/`RENAME`/`SET_DELETE`/`SET_TRUNCATE`）与访问类别 |
| `DesiredAccess` / `CreateDisposition` / `CreateOptions` / `SetInfoClass` | 原始请求标志 |
| `FilePath` | 目标文件规范化 NT 路径，1040 字符，NUL 结尾 |
| `DestPath` | 重命名目标路径（如有），520 字符，NUL 结尾 |

## 访问回复（`FILEBELL_ACCESS_REPLY`，32 字节）

| 字段 | 说明 |
|---|---|
| `RequestId` | 对应请求 |
| `Decision` | `1` 本次允许，`2` 一直允许，`3` 拒绝，`4` 永久拒绝 |
| `Source` | 决定来源：用户、规则、忽略名单、超时、异常 |
| `CacheTtlMs` / `CacheOpMask` | 内核 Fast-Path 缓存有效时间（ms）与允许缓存的操作掩码 |

## 变长配置同步（`FILEBELL_MSG_SYNC_CONFIG`）

- 头部 `FILEBELL_SYNC_CONFIG_HEADER`（24 字节）：`ConfigFlags`、`RequestTimeoutMs`、`RuleCount`。
- 紧随 `RuleCount` 条 8 字节对齐的 `FILEBELL_SYNC_RULE_RECORD`（32 字节头 + UTF-16 `Path` + UTF-16 `Patterns` + 对齐填充）。
- `Kind`：`1 = OBSERVE`、`2 = PROTECT`、`3 = EXCLUDE`（按最长前缀优先匹配）。

## 服务 ↔ UI（命名管道）

- `\\.\pipe\filebell-alerts`：单向推送观察/拦截气泡文本（`v1\t时间\tPID\t进程\t文件\tCreateOptions`）。
- `\\.\pipe\filebell-control`：JSON 请求/响应配置控制面（热生效目录、通配符、规则、全局设置、审计查询）。
- `\\.\pipe\filebell-approval`：PROTECT 模式实时审批弹窗通道。
