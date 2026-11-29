# Filebell 内核/用户态协议

源文件：[protocol/Protocol.h](../protocol/Protocol.h)

当前版本：`FILEBELL_PROTOCOL_VERSION = 1`。M1 只使用路径拦截，协议结构已冻结，M2 启用端口通信。

## 端口

- 名称：`\FileBellPort`（用户态前缀 `\\.\`）。
- 最大连接数：1。
- 安全描述符：仅 SYSTEM。
- 消息上限：64KB（`FILEBELL_MAX_MESSAGE_SIZE`，需容纳 SYNC_DIRS 整表）。

## 消息头

| 字段 | 类型 | 说明 |
|---|---|---|
| `Size` | `uint32_t` | 整条消息字节数，含消息头 |
| `Version` | `uint16_t` | 协议版本，必须等于 1 |
| `Type` | `uint16_t` | `1` 请求，`2` 回复 |

校验顺序：长度、版本、类型、`RequestId`。任何一项不符直接丢弃，不得猜测或部分处理。

## 访问请求（驱动 → 服务）

| 字段 | 说明 |
|---|---|
| `RequestId` | 驱动分配，回复必须原样带回 |
| `ProcessId` / `ParentProcessId` | 请求进程与父进程，父进程未知时为 0 |
| `SessionId` | 会话 ID |
| `DesiredAccess` | Create 的 `DesiredAccess` |
| `CreateDisposition` | Create 的 `Disposition` |
| `IsDirectory` | 预留；目录打开不进入询问 |
| `ProcessPath` | 进程完整镜像路径，520 字符，NUL 结尾 |
| `FilePath` | 目标文件规范化路径，1040 字符，NUL 结尾 |

结构体总长约 3168 字节，低于 4096 上限。字符串截断时必须保留终止符。

## 访问回复（服务 → 驱动）

| 字段 | 说明 |
|---|---|
| `RequestId` | 对应请求 |
| `Decision` | `1` 本次允许，`2` 一直允许，`3` 拒绝，`4` 永久拒绝 |
| `Source` | 决定来源：用户、规则、忽略名单、超时、异常 |

驱动只认 `Decision`；`Source` 用于日志与排查，不参与授权判断。

## 决策优先级

1. 永久拒绝（`DENY_ALWAYS`）
2. 一直允许（`ALLOW_ALWAYS`）
3. 本次允许（`ALLOW_ONCE`）
4. 默认询问

同时命中允许与拒绝规则时，拒绝优先。

## 失败与超时

| 情况 | 行为 |
|---|---|
| 端口未连接 / 已断开 | 拒绝 |
| 发送消息失败 | 拒绝 |
| 等待回复超时（默认关闭） | 拒绝并记录 `TIMEOUT` |
| 队列已满 | 拒绝并记录 |
| 回复版本或 `RequestId` 不符 | 丢弃该回复，原请求保持等待直至取消/卸载 |
| 卷卸载、驱动卸载 | 拒绝全部未决请求 |

## 结构对齐

- 固定宽度整数，字符串为 UTF-16。
- 默认 8 字节对齐，`#pragma pack(push, 8)`。
- C 侧使用 `_Static_assert` 校验 `FILEBELL_ACCESS_REPLY` 为 24 字节；Rust 侧在 M2 接入时用相同布局的结构体与 `size_of` 断言。

## 服务 → UI（命名管道，观察模式）

观察模式不经过内核，服务与托盘之间用一条轻量文本管道：

- 名称：`\\.\pipe\filebell-alerts`
- 方向：服务写、UI 读；消息模式（`PIPE_TYPE_MESSAGE`），每条消息一条提示。
- 编码：UTF-8；字段用制表符 `\t` 分隔，路径中的制表符会被保留但不做转义（Windows 路径实际不会包含）。
- 格式：

```text
v1	<时间>	<PID>	<进程路径>	<文件路径>	<CreateOptions>
```

| 字段 | 说明 |
|---|---|
| `v1` | 协议版本，UI 只接受 `v1`，其他整条丢弃 |
| 时间 | `YYYY-MM-DD HH:MM:SS`，本机时间 |
| PID | 发起访问的进程 ID |
| 进程路径 | 进程镜像完整路径，取不到时为 `PID n` |
| 文件路径 | 命中的 DOS 路径 |
| CreateOptions | 十六进制，如 `0x1200000`，仅供展示 |

服务端每条消息最大 8192 字节，按 UTF-8 字符边界截断。管道断开只影响气泡提示，日志照常写入。
