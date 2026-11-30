# Filebell 全面 review 记录（2026-11-30）

发布到 GitHub 前的整仓审查与 v0.1.0 公开版清理结论。

## 已清零项（2026-11-30 发布准备）

- **许可证与仓库清理**：补齐根路径 [LICENSE](../LICENSE)（MIT），更新 [README.md](../README.md) 许可声明，清理 `scripts/deploy-vm.ps1` 硬编码个人信息与语法错误、修复 `scripts/install-driver.ps1` 卸载顺序与 `scripts/sign-driver-test.ps1` 证书指纹签名，统一服务名为 `FileBellService`。
- **编译与资源**：修复 `ui/src/main.rs` `from_thread()` 编译报错与 `HICON` 重复加载泄漏；`ui/build.rs` 嵌入 `filebell.ico` PE 资源；`driver/FileBell.vcxproj` 恢复 `/GS` 栈保护（`BufferSecurityCheck=true`）。
- **观察模式与用户态稳健性**：
  - `service/src/dispatch.rs` 修复 ETW `ProcessStart` 的 NT 路径未转 DOS 导致 `exe` 规则不命中问题，并将观察动作诚实记为 `open`；
  - `service/src/db.rs` 实现最长前缀优先 + `file_patterns` 通配符过滤 + `exclude_dirs` 排除目录 + 拒绝优先规则评估 + `max_db_mb` 真正裁剪与 WAL checkpoint；
  - `service/src/approval.rs` 修复 `CancelIoEx` 后未等待 `GetOverlappedResult` 导致的栈破坏 UB，并将审批/控制管道统一为允许 `AU` 连接，保证普通权限 UI 畅通；
  - `ui/` 实现异步提权启动、托盘气泡冷却不丢消息、高分屏 DPI 自适应审批弹窗、规则浏览器与诚实内核状态展示。
- **内核驱动 v3 底座升级**：
  - `driver/src/Port.c` 改为每次连接独立堆分配 `FILEBELL_CLIENT_CONNECTION`（严格先等待 `ExWaitForRundownProtectionRelease` 再 `FltCloseClientPort`，彻底消除端口 UAF 与重连竞态）；
  - `driver/src/Driver.c` 移除空 `Cleanup`/`Close` 回调，新增 `InstanceSetup`/`InstanceQueryTeardown` 跳过伪文件系统并标记网络卷；
  - `protocol/Protocol.h` 与 `service/src/driver_client.rs` 升级至 v3：OS 原语化、`(Pid, ProcessCreateTime)` 唯一键、变长规则表（支持通配符与 `EXCLUDE`）、Fast-Path 短期缓存、4 线程并发决策池与 `%ProgramData%\Filebell\kernel-config.json` 热重载。

## 后续验证与演进项

- 测试签名 VM 实机运行 `FileBell.sys` v3（建议开启 Driver Verifier Special Pool / Deadlock Detection）验证高并发读写删改与卸载稳定性。
- 当前定位明确为**非杀软、不做反恶意绕过**：故意不拦截 `FILE_OPEN_BY_FILE_ID`、硬链接、`IRP_MJ_WRITE` 已开句柄及目录自身改名。
