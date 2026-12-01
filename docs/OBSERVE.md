# Filebell 观察模式（OBSERVE）

观察模式用纯用户态 ETW 看「谁打开了受保护目录中的文件」，命中后写日志并通过命名管道让托盘程序弹气泡。**它不拦截、不注入、不加载驱动。**

## 数据链路

```text
Microsoft-Windows-Kernel-File  (ETW 内核 Provider)
        │  Create 事件（ID 12 / 13，keyword 0x80）
        ▼
filebell-service.exe
        │  1. TDH 按属性名取 FileName / CreateOptions
        │  2. \Device\HarddiskVolumeN → 盘符
        │  3. 按「卷 + 目录边界」匹配保护目录
        │  4. 同进程 + 同路径 10 秒去重
        │  5. OpenProcess + QueryFullProcessImageName 取进程路径
        ├──► %ProgramData%\Filebell\logs\alerts-YYYYMMDD.csv
        └──► \\.\pipe\filebell-alerts ──► filebell.exe 托盘气泡
                                             │ 右键「打开主窗口」
                                             └──► filebell-window.exe（Slint，关闭即退出）
```

- ETW 会话名：`FileBell-Observe`，实时模式，`FlushTimer=1s`，缓冲区 64KB × 32–64 个。`EVENT_TRACE_PROPERTIES.BufferSize` 的单位是 **KB**（64 = 64KB），实时会话缓冲区下限是 2 × CPU 逻辑核；若按字节误填（如 `64 * 1024`）会被钳制到 16MB 上限，消费端将映射 32 × 16MB ≈ 512MB 私有内存。
- 同时启用 `KERNEL_FILE_KEYWORD_FILENAME (0x10)` 与 `KERNEL_FILE_KEYWORD_CREATE (0x80)`；实测只订阅 CREATE 时 Create 事件取不到 `FileName`，ID 10/11 在回调里提前过滤。
- 热路径优化：属性名栈上编码、线程本地缓冲复用；未命中受保护目录的事件不做小写路径分配。
- 目录打开（`CreateOptions & FILE_DIRECTORY_FILE`）直接丢弃。

## 配置

规则、忽略进程与全局设置存放在 `%ProgramData%\Filebell\filebell.db`（SQLite，WAL），由主窗口的「受保护目录 / 全局设置」维护；变更经控制管道 `\\.\pipe\filebell-control` 交给服务校验、落盘并**热生效**，无需重启。

| 配置项 | 说明 |
|---|---|
| 受保护目录 | 绝对路径，子目录自动包含；目录本身不提示；`C:\FileBellTest2` 不会命中 `C:\FileBellTest`。 |
| 文件规则 | 每个目录可配置通配符（如 `*.env;*.pem`），只关注特定文件。 |
| 忽略进程 | 按镜像文件名匹配（不区分大小写），用于忽略自己的服务/托盘或备份工具。 |
| 排除目录 | 全局排除，优先级高于目录规则。 |

旧版 `%ProgramData%\Filebell\config.ini` 只在首次启动时读取并迁移；`--config` 参数保留用于指定旧格式配置做兼容验证。

## 运行

```powershell
# 前台调试（管理员）
.\service\target\release\filebell-service.exe --console

# 排查采集问题：打印事件 ID / 关键字 / 命中路径
.\service\target\release\filebell-service.exe --console --verbose

# 指定配置文件
.\service\target\release\filebell-service.exe --console --config D:\filebell\config.ini

# 或 托盘（普通权限，可与服务同时运行）
.\dist\filebell.exe
```

托盘常驻时只有一个纯原生 Win32 进程；主窗口是 `filebell-window.exe`（Slint），
由托盘右键「打开主窗口」按需启动，关闭窗口即退出进程，界面框架占用随之释放。

以 Windows 服务常驻（服务名为 `FileBellService`，与驱动名 `FileBell` 区分）：

```powershell
sc.exe create FileBellService binPath= "C:\path\to\filebell-service.exe" start= auto
sc.exe start FileBellService
sc.exe stop FileBellService
sc.exe delete FileBellService
```

服务以 LocalSystem 运行，满足 ETW 权限要求。

托盘右键「退出」会先确认，再经控制管道停止 `FileBellService` 并等待其退出；也可以在服务管理器或 `sc.exe stop FileBellService` 中停止。

## 日志

`%ProgramData%\Filebell\logs\alerts-YYYYMMDD.csv`，按天切分，UTF-8，列：

| 列 | 说明 |
|---|---|
| 时间 | 本机时间 `YYYY-MM-DD HH:MM:SS` |
| PID | 发起打开的进程 ID |
| 进程 | 进程镜像完整路径（取不到时写 `PID n`） |
| 操作 | 固定为「打开」 |
| 文件 | 目标文件 DOS 路径 |
| CreateOptions | Create 选项的十六进制值，仅作参考 |

只有命中的事件会落盘。重复访问在同一进程、同一路径、10 秒内只记一次。

## 权限与隐私

- 服务需要管理员或 LocalSystem，因为启用内核 Provider 需要权限。
- ETW 会话在内存中能看到**全系统**的文件打开事件；服务按配置过滤后才写日志与提示，非命中项不会持久化。
- 命名管道 `\\.\pipe\filebell-alerts` 允许本机已登录用户读取（观察模式不涉及决策）。多用户场景不在当前范围内。

## 已知限制

- **只能事后提示**：事件到达时访问已完成，无法撤销。
- **可能丢事件**：负载过高时 ETW 缓冲溢出；服务停止时会打印 `ETW 上报丢失 N 个事件`。
- **无 DesiredAccess**：Create 事件不携带访问掩码，无法区分「打开目录/枚举」和「真正读取内容」。
- **短生命周期进程**：打开文件后立刻退出时，进程路径可能取不到，日志显示 `PID n`。
- **PID 复用**：进程路径缓存 30 秒，极端情况下可能把旧进程路径挂在复用的 PID 上。
- **网络路径**：`\Device\Mup\...` 之类不映射盘符，当前会记为「未映射路径」，不提示。
- **服务停止即无提示**：这是观察模式的正常行为，不是故障。

## 排障

| 现象 | 检查 |
|---|---|
| 启动报「启用 Microsoft-Windows-Kernel-File 失败（错误 5）」 | 没用管理员运行；改用管理员 PowerShell 或安装为服务 |
| 有 `[ETW] 事件` 但没有命中 | 确认保护路径绝对路径拼写；用 `--verbose` 看 `未映射路径` 与 `命中` 输出 |
| 命中但不弹气泡 | 检查 `filebell.exe` 是否在运行；气泡失败不影响日志 |
| 完全没有 ETW 事件 | `--verbose` 看 `ProcessTrace 返回错误`；检查是否有同名 `FileBell-Observe` 会话残留（服务启动时会自动清理） |
| 日志目录为空 | 服务运行账户对 `%ProgramData%\Filebell\logs` 没有写权限，或从未命中 |

## 与 PROTECT 的关系

`driver/`、`protocol/` 保留的是后续审批模式的原型，观察模式**完全不会加载它**。两者共用同一套目录边界匹配语义；未来切换到 PROTECT 时，观察模式可以作为「只看不拦」的调试档位保留。
