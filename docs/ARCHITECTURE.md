# Filebell 架构

> 产品定位：受保护目录的**提示 + 审批 + 日志**工具。不是杀毒软件，不是安全边界，不做反绕过。

## 组件

```text
┌──────────────────────────────┐
│ filebell-ui.exe              │  普通用户会话
│ 托盘 + 授权弹窗 + 日志窗口    │  原生 Win32，单进程
└──────────────┬───────────────┘
               │ Named Pipe（M3）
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

- 服务运行在 Session 0，不能直接弹窗，因此拆出 UI 进程。
- UI 被杀或未启动时，新的请求按拒绝处理。
- 驱动只拦 `IRP_MJ_CREATE`。放行后的句柄，其后续读写不再经过询问。

## M1：硬编码拦截

当前代码只实现 M1，用于验证内核链路：

1. `DriverEntry` 注册并启动 Minifilter。
2. `FileBellPreCreate` 只处理用户态请求。
3. 取规范化路径，`FltParseFileNameInformation` 拆出卷内相对路径。
4. `FileBellPolicyLookup` 命中 `\FileBellTest` 前缀（目录边界匹配）时返回 `DENY`。
5. 拒绝方式是 `Data->IoStatus.Status = STATUS_ACCESS_DENIED` 并返回 `FLT_PREOP_COMPLETE`。

M1 不弹窗、不挂起、不落日志。目录本身不拦截，避免 Explorer 卡死。

M1 只比较卷内相对路径，所以所有卷上的 `\FileBellTest` 都会被保护；M3 引入卷标识后改为按「卷 + 相对路径」生效。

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
| UI | 不引入 UI 框架；托盘常驻，窗口按需创建、关闭销毁 |
| 空闲 | 等待停止事件与设备/端口事件，不轮询 |
| SQLite（M3） | `cache_size=-2000`、WAL、`synchronous=NORMAL`，日志定期清理 |
| 驱动 | 只保留保护前缀表与规则哈希表，挂起队列有界 |

全组件常驻目标 20–40MB。

## 明确不做

恶意进程注入、伪造弹窗、结束服务、卸载驱动；硬链接/软链接/ADS/8.3 短名；已打开句柄撤销；内存映射；直读磁盘；目录枚举；多用户。以上属于 v1 主动放弃的范围。
