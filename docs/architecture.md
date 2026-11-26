# 架构与运行边界

## 本轮结构

源码按职责分类，`config/source-map.json` 是构建的白名单，33 个源映射输入（32 PS1 + 1 XAML）展开为同名平级文件，另由 C# 生成静默宿主，运行布局共 34 个文件。构建器拒绝缺失、摘要变化、重复文件名、来源逃逸、未映射源码和链接路径。

```text
src/core + proxy + updates + continuity + entry + ui
                        |
               scripts/Build.ps1
                        |
       .artifacts/packages/<id>/runtime   34 个代码文件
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

## 保留的模块关系

- `GuardContext.ps1`、`GuardRuntime.ps1`、`InstallBinding.ps1` 与 `SwitcherHealth.ps1` 构成四根解析、单句柄日志安全探测、安装绑定与流锁定 SHA-256 模块装载（`Open-ClaudeSealedModuleStream -CaseSensitiveHash`）的公共底层。
- `claude-bodyguard.ps1` 使用健康、边界、路由恢复、准入和受保护入口模块。
- `SwitcherUI.ps1` 使用 Panel 模型、Worker、`DashboardPaths.ps1` 与 `DashboardNodes.ps1`；后台由 PanelProbe、Action、RtcProbe 分工完成。
- `DashboardModel.ps1` / `DashboardProbe.ps1` 保留兼容及旧封印关系，未合并到 Panel 版本。
- `Watch-ClaudeGuard.ps1` 与 `Set-GuardMaintenance.ps1` 在载入恢复模块前先执行 `install-binding.json` 祖先/硬链接校验与封印验证；宿主固定绑定 `CodeRoot` / `StateRoot` 与脚本摘要，以无控制台方式启动、限制时间并管理自有进程树。
- `GuardEnrollment.ps1` / `Update-GuardProtection.ps1` 保留人工计划和提交机制，本轮没有新增自动登记。

## 当前可移植性范围

源码不再含特定用户名路径；`src/ui/` 已完成四根解耦（对 `.claude-switcher` 命中 0 次），入口、更新、连续性与工具脚本（`Build.ps1`、`Package-Atomic.ps1`、`Setup.ps1`、`Install.ps1`、`Reseal.ps1`）均已支持显式四根参数。9 个核心/入口/代理/更新 `src/` 文件在未传入分离根参数时仍保留经 Windows Known Folder 一致性校验后的 `.claude-switcher` 旧布局默认回退。三处本机用户配置目录字面量改为当前 Windows 身份的 Known Folder 绑定并拒绝环境变量不一致，准入范围未扩大。

宿主接受的安装目录仅来自构建绑定，不接受命令行目标。构建参数不是生产信任锚；将来安装器必须为构建产物、安装路径、ACL、用户 SID 和清单重新建立可信关系。

生产迁移需要独立设计代码、机器状态和用户状态的权限布局，并将任务、静默宿主、配置、来源封印和完整性清单一并迁移。本轮没有把新目录挂为高权限任务，也没有为缺失本机状态创建假的保护通过记录。

## 性能

归整没有向现有守卫增加常驻进程、计时器或高频扫描。构建、源码解析和测试只在显式调用时执行；测试回执记录批次耗时、主进程 CPU/峰值内存和分组耗时。子进程指标不是完整进程树总量，不与旧运行时样本混算。跨版本保护后续需要单独验收空闲开销和更新期间的散列工作量。
