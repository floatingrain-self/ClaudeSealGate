# 架构优化任务池

状态值：`ready` 可独立实施；`blocked` 需等上游接口或依赖批次合入；`decision` 需产品或破坏性迁移决策；`done` 已有代码与测试证据。

| ID | 状态 | 任务 | 闭环与验收 |
|---|---|---|---|
| UI-001 | done | Dashboard 双模型/双探针兼容收敛 | 旧文件无业务函数；旧参数行为验证；全量回归；[ADR-0001](adr-0001-canonical-dashboard.md) |
| CORE-001 | done | 守卫/启动/维护/更新反向依赖 | 拆出 `GuardContracts`/`Query`/`StateStore`/`ModuleLoader`/`BoundaryEvidence`/`MaintenanceQuery` 等分层模块；`Architecture.ps1` 依赖门禁与全量离线回归通过 |
| RTC-001 | decision | 退役 Schema 1 Edge WebRTC | 仍有真实测试调用方（MinorFixes/Round2ImpB）与封印/公开入口契约；删除属破坏性迁移，需产品确认是否保留旧协议；只读草案 [adr-0006-webrtc-schema1-retirement.md](adr-0006-webrtc-schema1-retirement.md) 已列保留/弃用兼容/完整退役及条件化迁移清单，未执行删除 |
| UI-002 | done | UI 手持流验封迁移到 GuardModuleLoader | DashboardAction/PanelProbe/RtcProbe/Paths 已迁移；同一已验流生成并执行 Block；行为与全量回归通过；[ADR-0003](adr-0003-pinned-module-loader.md) |
| UI-003 | done | DashboardPaths 与 GuardContext 路径算法归一 | 保留 UI 独立部署的双实现，但规范化语义已逐例对齐；Architecture 新增跨实现一致性门禁（15 个输入）；全量回归通过 |
| UI-004 | done | 前端 GM3 浅/深双主题与 DWM 窗口升级 | 完成 `Dashboard.xaml`、`SwitcherUI.ps1`、`SetupUI.xaml`、`SetupUI.ps1` 的 Material 3（GM3）视觉重构、动态字重与 Win11 DWM 标题栏着色，完整保留 `SetupUI` 有界等待与 `SwitcherUI` `MaintenanceTrustRoot` 安全修复；`source-map.json` 哈希已同步；2026-11-30 离线全量基线为 32/32 组、488 断言、`InputsStable=true`，隔离变异负对照 control 35/35、mutant 按预期被 Architecture 拒绝 |
| TEST-001 | done | 建立测试所有权索引与共享最小断言契约 | 已迁移 RtcModel/RtcAdmission/StunProtocol；回执字段与业务断言不变；负对照和 STUN 反假绿修复；[ADR-0002](adr-0002-regression-contract.md) |
| TEST-001B | done | 迁移其余局部 Assert/Check 到共享契约 | 常规回执测试全部迁移并逐字段比较；Context 的 Detail 与 ImportantBatch2B 的 ElapsedMs 属于不同语义，明确保留；Architecture 新增门禁阻止未记录的自建 Assert/Check；全量回归通过 |
| TEST-002 | declined | 将 Round/ImportantBatch 按领域重命名 | 纯命名迁移会破坏历史回执路径与既有证据链引用，收益低于可追溯性损失；历史缺陷 ID 已保留在断言名中，不实施 |
| BUILD-001 | done | 消除运行文件数量的多点硬编码 | schema/Project/Tooling/Context 已改为 map 推导与必需成员约束；新增映射模块测试通过；[ADR-0004](adr-0004-derived-source-map-count.md) |
| DOC-001 | done | 文档计数、模块职责和验证范围同步 | README/CHANGELOG/architecture/validation/source-provenance/config README/governance README 已按 47 源映射、48 运行文件、32 组 488 断言同步 |
| OBS-001 | done | 错误码与原因码目录 | 新增 `config/reason-codes.json`（15 个属主、90 条归属记录）；Architecture 门禁校验目录与源码双向一致；UI 未知码保持未验证；全量回归通过 |
| SEC-001 | decision | 生产重封与真实升级验收 | 需单独授权、备份与维护窗口；离线重构不自动执行；只读草案 [production-reseal-upgrade-runbook-draft.md](production-reseal-upgrade-runbook-draft.md) 已列 dry-run/隔离/真实机器矩阵、停止条件、证据与回滚，当前全部生产项保持 blocked |
| MERGE-001 | done | 边界证据与维护查询解耦整合 | 引入 `GuardBoundaryEvidence` 与 `GuardMaintenanceQuery` 单向边界；Architecture 门禁与全量回归通过 |
| DEDUP-001 | done | 连续性辅助函数去重 | `GuardStateQuery` 删除 6 个重复函数，`GuardMaintenanceQuery` 唯一拥有；Architecture 门禁更新；全量回归通过 |
| GATE-001 | done | 看护入口辅助函数一致性门禁 | `Get-WatchNormRoot`/`Assert-WatchSafeAncestors`/`ClaudeWatchLinkProbe` 逐字一致门禁；全量回归通过 |
| SSOT-001 | done | 宿主预算单一来源 | `Build`/`Project` 从 `source-map.json` 读取 `BudgetMs`；全量回归通过 |
| CONST-001 | done | 边界证据超时常量 | `GuardBoundaryEvidence` 提取 `DeadlineSeconds` 模块常量；全量回归通过 |
| TRUST-001 | done | 维护查询组合与独立证据生命周期加固 | 显式 `TrustRoot` 严格验封；结构化组合禁止跨 `CodeRoot` 复用；取消/Stopped 结果不采信，旧任务未退出不重复扫描；`Setup` 两阶段装配覆盖 fresh/旧设置升级；[ADR-0005](adr-0005-maintenance-composition-and-evidence-lifecycle.md)；全量回归与生产变异负对照通过 |
| FIRST-RUN-001 | done | 集成已审阅首次运行依赖部署与有界等待加固 | 接入只读依赖检测、审阅计划、独立下载/部署批准、恢复事务与独立 `SetupUI`；完成 `SetupUI` 子进程、`Validate` 三入口与 `Acquire` 停滞正文的有界等待修复；2026-11-30 离线全量基线为 32/32 组、488 断言、`InputsStable=true`，隔离变异负对照通过。仅离线/回环验收，生产范围仍由 `SEC-001` 跟踪 |

## 不实施清单

- 不要求 `seal-manifest.json` 覆盖 `GuardContext` 的 Trust/State/User 数据成员：封印清单只覆盖可执行模块，数据文件由准入清单与状态校验负责，强行合并会混淆两种信任边界。
- 不为减少文件数而合并 Schema 1 与 Schema 2 的不同 WebRTC 证明语义。
- 不把 `Write-CGJson`、`Write-SwitcherJson`、`Write-DashboardJson` 仅因名字相似就合并；它们的路径信任与调用边界不同。
- 不把 UI 纯函数改成依赖 WPF 的类，也不让核心依赖面板模型。
- 不为了“统一风格”批量重排所有 PowerShell 文件；字节稳定与可审阅性优先。
- 不新增未经调用的接口、目录或兼容层。
