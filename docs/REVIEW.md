# Filebell 全面 review 记录（2026-11-30）

发布到 GitHub 前的整仓审查结论。已修项见 [CHANGELOG.md](../CHANGELOG.md)「未发布」；本文件只保留**未修**的遗留问题，按优先级排列，供后续迭代认领。

## P0 — 启用 PROTECT 前必须处理

| 位置 | 问题 | 建议 |
|---|---|---|
| `service/src/control.rs` | 控制管道 SDDL 为 `SY+BA+AU`（已登录用户全权），`handle_request` 不校验调用者身份。任意本地用户可改目录为 observe、把自身进程写进忽略名单、或添加 `C:\` 造成全盘拒绝。 | 按模式下发 SDDL：OBSERVE 允许 `AU`；PROTECT 收紧为 `SY+BA`，并用 `GetNamedPipeClientProcessId` + 令牌校验管理员。 |
| `driver/src/Port.c` | `AskUserMode` 在锁内取出 `gClientPort` 后释放锁再 `FltSendMessage`，`Disconnect` 可并发 `FltCloseClientPort`，存在端口指针 UAF。 | 发送期间持有 rundown protection 或引用计数。 |
| `service/src/notify.rs` | 告警管道同为 `AU` 可读，且未加 `FILE_FLAG_FIRST_PIPE_INSTANCE`，可被抢占或读取敏感路径。 | 收敛 DACL、加首实例标志。 |
| `service/src/db.rs` | `%ProgramData%\Filebell` 未显式设 ACL/校验所有者，普通用户可预建目录接管并替换 `filebell.db`。 | 建目录时设 `SY+BA` DACL、校验 owner、拒绝 reparse point。 |

## P1 — 影响稳定性 / 审计完整性

| 位置 | 问题 | 建议 |
|---|---|---|
| `driver/src/Driver.c` | 仅挂 CREATE/SETINFO/CLEANUP/CLOSE，未挂 `IRP_MJ_WRITE`；策略生效前已打开的句柄可继续写。 | 评估挂 `IRP_MJ_WRITE`（注意性能）。 |
| `driver/src/PreCreate.c` | 重命名只校验源路径，未校验目标路径，可把外部文件改名进保护目录。 | 校验 `FileRenameInformation` 的目标路径。 |
| `driver/src/Port.c` | 端口安全描述符用默认值，Connect 未校验令牌，注释承诺的「仅 SYSTEM/Admin」无代码保证。 | 显式 SDDL + Connect 内校验。 |
| `service/src/control.rs` | 持 `db` 锁跨越 `bridge.sync_dirs` 等阻塞 IPC，ETW 回调需同锁，可能阻塞消费线程。 | 缩短持锁范围，解锁后再下发。 |
| `service/src/dispatch.rs` | ETW 消费线程内同步做 `GetFileAttributesW`（网络路径可能长时间阻塞）+ SQLite 写入，无背压。 | 投递到独立写队列。 |
| `ui/src/control.rs` | 同步 `ReadFile` 无超时，回调都在 UI 线程，服务卡住会冻结窗口。 | 重叠 IO + 超时，或移到后台线程。 |
| `ui/src/main.rs` | 消息循环启动前同步 `ensure_service_running`（`runas` 会等 UAC），托盘启动卡顿；取消 UAC 无提示。 | 改为后台线程 + 结果回调提示。 |
| `service/src/db.rs` | 规则路径只换斜杠、去尾分隔符，不解析 `..`、不限制根目录，`C:\A\..\B` 会静默不命中（fail-open）。 | `GetFullPathName` 规范化 + 拒绝 `..`。 |

## P2 — 体验与健壮性

- `ui/src/main.rs`：托盘「关于」框版本仍写 0.1.0；`CreateMutexW` 失败时允许多开；`TrackPopupMenu` 后缺 `WM_NULL`。
- `ui/src/pipe.rs`：8KB 缓冲遇超长消息直接断开且不计数；`NMPWAIT_WAIT_FOREVER` 无超时。
- `ui`：`shared/control/pipe` 三份重复的 Win32 声明，可改用 `windows` crate 的 `Win32_System_Pipes`。
- `ui/ui/app.slint`：`dir.stats` 缺 `elide`（长文本挤压按钮）；toast 不自动消失；徽标显示的是本次拉取条数而非总数。
- `service/src/driver_client.rs`：`copy_utf16` 静默截断超过缓冲的前缀；未映射盘/UNC 原样下发导致内核永不命中。
- `service/src/log.rs`：CSV 未防公式注入（`= + - @` 开头）。
- `scripts/install-driver.ps1`：先复制后 `fltmc unload`，驱动在用时重装会失败；`sign-driver-test.ps1` 用证书主题而非指纹选取。

## 验证基线

- `cargo test --manifest-path service/Cargo.toml`：16 项通过。
- `cargo build --release --manifest-path ui/Cargo.toml`：通过，无警告。
- `.\scripts\build-driver.ps1`：0 警告 0 错误，产出未签名 `FileBell.sys`。
- 驱动相关修复只做了编译验证，**未在测试签名虚拟机加载**，启用前需实机回归（蓝屏/挂起 IRP/卸载清理）。
