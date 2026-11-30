# Filebell 全面 review 记录（2026-11-30）

发布到 GitHub 前的整仓审查结论。已修项见 [CHANGELOG.md](../CHANGELOG.md)「未发布」；本文件只保留**未修**的遗留问题，按优先级排列，供后续迭代认领。

## P0 — 启用 PROTECT 前必须处理

本轮审阅列出的 4 项 P0（控制管道 PROTECT 模式 SDDL 与首实例防抢占、驱动 `EX_RUNDOWN_REF` 消除并发断连 UAF、告警管道 `PIPE_ACCESS_OUTBOUND` + 首实例 + `AU` 只读、数据目录防 reparse point 与 `SY+BA` 写保护 ACL）已全部修复并在测试虚拟机实机回归通过，详情见 [CHANGELOG.md](../CHANGELOG.md)。

## P1 — 影响稳定性 / 审计完整性

| 位置 | 问题 | 建议 |
|---|---|---|
| `driver/src/Driver.c` | 仅挂 CREATE/SETINFO/CLEANUP/CLOSE，未挂 `IRP_MJ_WRITE`；策略生效前已打开的句柄可继续写。 | 评估挂 `IRP_MJ_WRITE`（注意性能）。 |
| `driver/src/PreCreate.c` | 重命名目标路径解析（`FltGetDestinationFileNameInformation`）失败时按放行处理，属 fail-open；命中目标保护目录后统一按 `FILEBELL_ACCESS_DELETE` 上报，审批文案与实际「重命名」不符。 | 解析失败时拒绝或按写权限上报；为 rename 单独定义访问类型。 |
| `driver/src/Port.c` | 端口安全描述符用默认值，Connect 未校验令牌，注释承诺的「仅 SYSTEM/Admin」无代码保证。 | 显式 SDDL + Connect 内校验。 |
| `service/src/dispatch.rs` | ETW 消费线程内同步做 `GetFileAttributesW`（网络路径可能长时间阻塞）+ SQLite 写入，无背压。 | 投递到独立写队列。 |
| `ui/src/control.rs` | 同步 `ReadFile` 无超时，回调都在 UI 线程，服务卡住会冻结窗口。 | 重叠 IO + 超时，或移到后台线程。 |
| `ui/src/main.rs` | 消息循环启动前同步 `ensure_service_running`（`runas` 会等 UAC），托盘启动卡顿；取消 UAC 无提示。 | 改为后台线程 + 结果回调提示。 |

## P2 — 体验与健壮性

- `ui/src/main.rs`：`CreateMutexW` 失败时允许多开。
- `ui/src/bin/filebell-window.rs`：开机自启的 `schtasks` 查询/创建在 UI 线程同步执行，权限不足时只提示失败，不回滚勾选状态。
- `ui/src/pipe.rs`：8KB 缓冲遇超长消息直接断开且不计数；`NMPWAIT_WAIT_FOREVER` 无超时。
- `ui`：`shared/control/pipe` 三份重复的 Win32 声明，可改用 `windows` crate 的 `Win32_System_Pipes`。
- `ui/ui/app.slint`：`dir.stats` 缺 `elide`（长文本挤压按钮）；徽标显示的是本次拉取条数而非总数。
- `service/src/driver_client.rs`：`copy_utf16` 静默截断超过缓冲的前缀；未映射盘/UNC 原样下发导致内核永不命中。
- `scripts/install-driver.ps1`：先复制后 `fltmc unload`，驱动在用时重装会失败；`sign-driver-test.ps1` 用证书主题而非指纹选取。

## 验证基线

- `cargo test --manifest-path service/Cargo.toml`：16 项通过，0 警告。
- `cargo build --release --manifest-path service/Cargo.toml`：通过，0 警告。
- `MSBuild FileBell.sln /t:Rebuild /p:Configuration=Release /p:Platform=x64`：0 警告 0 错误，测试签名产出 `dist/driver-test/FileBell.sys`。
- 测试虚拟机 `vm-win11`（Windows 11 x64，`testsigning on`）实机全链路回归（`scripts/deploy-vm.ps1 -Regression`）：全部通过且服务 stderr 为空：
  - 默认拒绝无规则脚本读取 `C:\FileBellTest\secret.txt`（1.3s 内返回 `Access is denied`，无卡顿/超时）；
  - 内联脚本禁止设为永久允许（`block_inline_always` 生效）；
  - 真实脚本配置「只读放行 + 写入拒绝」后：读取放行、写入拒绝、删除拒绝、文件保持完好；
  - `%ProgramData%\Filebell` 确认生效 `D:PAI(A;OICI;FR;;;AU)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)`；
  - 服务退出后 `fltmc unload FileBell` / `fltmc load FileBell` 干净卸载重载，无挂起与蓝屏。
