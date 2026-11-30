# 架构与运行边界

## 源码组织与构建布局

源码按职责分类，`config/source-map.json` 是构建的白名单，47 个源映射输入（46 PS1 + 1 XAML）展开为同名平级文件，另由 C# 生成静默宿主，运行布局共 48 个文件。数量由 source map 推导，不另设固定常量；构建器拒绝缺失、摘要变化、重复文件名、来源逃逸、未映射源码和链接路径。

```text
src/core + proxy + updates + continuity + entry + ui
                        |
               scripts/Build.ps1
                        |
       .artifacts/packages/<id>/runtime   48 个代码文件（由 source map 推导）
                        |
               scripts/Stage.ps1
                        |
       .artifacts/staging/<id>            隔离副本
                        |
               scripts/Rollback.ps1
                        |
       .artifacts/retired/<id>            保留原字节和回执
```

以上工具没有启动守卫、账号切换、计划任务注册、服务修改、防火墙写入或网络探测动作。Stage 是空目录中的副本准备，Rollback 是该副本的撤销。它们不负责现有安装的就地升级。

## 首次运行与部署事务

部署工具位于 `scripts/`，不进入受保护运行包。流程为 `Detect → Plan → Consent → Acquire → Re-detect → Deploy → Validate`：

- `Setup.Query.ps1` 只读检测，区分缺失、多候选、权限不足、未验证和待人工配置。
- `Setup.Plan.ps1` 生成可审阅计划，绑定用户、源码摘要、四根、依赖状态和选项；漂移使批准失效。
- `Setup.Acquire.ps1` 仅在精确批准与 `-Execute` 后联网，限制来源、重定向、大小、时间与重试；请求和正文读取使用累计取消截止，响应头后的正文停滞也会失败并清理 `.partial`，验证后原子完成，缓存也重新验哈希/签名。
- `Setup.Transaction.ps1` 记录文件、规则与任务的 before/after；未知规则拒绝，恢复失败保留在 journal。
- `Setup.Deploy.ps1` 使用准入锁和事务执行，已提交计划重跑返回 `already-current`，不增加规则或任务；Validate 的 Desktop/CLI/Firefox 子进程各有 60 秒预算和 5000 毫秒终止确认上限，超时结果未确认且不得报告 ProtectedReady。
- `SetupUI.ps1` 是独立向导，不加载受保护运行模块；下载后强制重新检测，取消不视为同意。Acquire/Deploy/Rollback 子进程分别有 2400/900/300 秒等待预算和 5000 毫秒终止确认上限；超时/取消报告结果未确认，不等同于自动回滚。

默认来源目录不允许自动安装。下载、第三方安装、部署和 `ProtectedReady` 分别报告，私有配置与真实验收不伪造。

## 保留的模块关系

- `GuardContext.ps1`、`GuardRuntime.ps1`、`InstallBinding.ps1` 与 `SwitcherHealth.ps1` 构成四根解析、单句柄日志安全探测、安装绑定与流锁定 SHA-256 模块装载（`Open-ClaudeSealedModuleStream -CaseSensitiveHash`）的公共底层。
- `claude-bodyguard.ps1` 使用健康、边界、路由恢复、准入和受保护入口模块。
- `SwitcherUI.ps1` 使用 Panel 模型、Worker、`DashboardPaths.ps1` 与 `DashboardNodes.ps1`；后台由 PanelProbe、Action、RtcProbe 分工完成。
- `DashboardPanelModel.ps1` / `DashboardPanelProbe.ps1` 是面板模型与采集的唯一实现；`DashboardModel.ps1` / `DashboardProbe.ps1` 仅为旧文件名、旧封印与旧参数契约保留无业务函数的兼容入口。旧 `WebRTCProbe.ps1` 的 Schema 1 探测协议单独保留，不能与现行 Schema 2 混并。
- `Watch-ClaudeGuard.ps1` 与 `Set-GuardMaintenance.ps1` 在载入恢复模块前先执行 `install-binding.json` 祖先/硬链接校验与封印验证；宿主固定绑定 `CodeRoot` / `StateRoot` 与脚本摘要，以无控制台方式启动、限制时间并管理自有进程树。
- `GuardEnrollment.ps1` / `Update-GuardProtection.ps1` 保留人工计划和提交机制，当前设计不提供自动登记。

## 当前可移植性范围

源码不再含特定用户名路径；`src/ui/` 已完成四根解耦（对 `.claude-switcher` 命中 0 次），入口、更新、连续性与工具脚本（`Build.ps1`、`Package-Atomic.ps1`、`Setup.ps1`、`Install.ps1`、`Reseal.ps1`）均已支持显式四根参数。9 个核心/入口/代理/更新 `src/` 文件在未传入分离根参数时仍保留经 Windows Known Folder 一致性校验后的 `.claude-switcher` 旧布局默认回退。三处本机用户配置目录字面量改为当前 Windows 身份的 Known Folder 绑定并拒绝环境变量不一致，准入范围未扩大。

宿主接受的安装目录仅来自构建绑定，不接受命令行目标。构建参数不是生产信任锚；将来安装器必须为构建产物、安装路径、ACL、用户 SID 和清单重新建立可信关系。

生产迁移需要独立设计代码、机器状态和用户状态的权限布局，并将任务、静默宿主、配置、来源封印和完整性清单一并迁移。当前构建与安装工具不会把新目录挂为高权限任务，也不会为缺失本机状态创建假的保护通过记录。

## 性能

当前源码拆分与构建工具链未向现有守卫增加常驻进程、计时器或高频扫描。构建、源码解析和测试只在显式调用时执行；测试回执记录批次耗时、主进程 CPU/峰值内存和分组耗时。子进程指标不是完整进程树总量，不与旧运行时样本混算。跨版本保护后续需要单独验收空闲开销和更新期间的散列工作量。
