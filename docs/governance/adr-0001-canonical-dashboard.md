# ADR-0001：Dashboard 模型与探针只有一个实现来源

日期：2026-11-28  
状态：已实施（已完成全量集成回归验证）

## 背景

`DashboardModel.ps1` 与 `DashboardPanelModel.ps1` 曾分别持有 23 个同名函数；`DashboardProbe.ps1` 与 `DashboardPanelProbe.ps1` 也各自实现采集、HTTP、取消和发布。历史缺陷已经证明这种结构会让修复落在未被 UI 加载的副本中。

真实调用关系：

- `SwitcherUI.ps1`、`DashboardAction.ps1`、`DashboardPanelProbe.ps1` 使用 PanelModel。
- `SwitcherUI.ps1` 只启动 PanelProbe。
- `WebRTCProbe.ps1` 仍加载旧文件名 DashboardModel，但只使用候选校验、公网地址判断和 JSON 写入。
- 旧 DashboardProbe 没有生产调用方，但仍在 source map、封印清单、GuardContext 白名单和旧部署契约中。
- 旧 WebRTC Schema 1 与现行 DashboardRtcProbe Schema 2 的浏览器、准入和结果语义不同，不属于可安全文本合并的同一实现。

## 方案比较

1. **继续双实现**：合并冲突最少，但每个规则都要改两处，已否决。
2. **立即删除旧文件**：代码最干净，但需要同步修改核心配置与模块并破坏旧文件名和旧部署封印，当前风险过高。
3. **兼容收敛**：旧文件保留公开名称和参数，所有业务实现移到现行 Panel 文件；旧 WebRTC 不动。选择此方案。
4. **新建第三套共享抽象**：会增加映射和迁移成本，没有通过 Deletion Test，已否决。

## 决策

- `DashboardPanelModel.ps1` 是 Dashboard 定义、记录、快照、汇总、导出和判定的唯一实现。
- `DashboardModel.ps1` 只 dot-source PanelModel，不声明任何业务函数。
- `DashboardPanelProbe.ps1` 是采集、取消、发布和错误处理的唯一实现。
- `DashboardProbe.ps1` 只接受旧 `Full/Local/Guard` 参数并调用 PanelProbe，不声明任何业务函数。
- `WebRTCProbe.ps1` 暂时保留，另批处理 Schema 1 退役；不把不同网络证明语义合并成一个“统一”函数。

## Deletion Test

删除旧模型/旧探针中的业务函数后，复杂性消失：规则只需修改 Panel 文件。若连旧兼容文件也删除，旧部署文件名、封印和 WebRTC 的依赖会扩散到多处跨模块耦合点，因此当前阶段保留两个有明确边界的兼容入口，而非永久平行实现。

## 防回归与验证

- `CardModel.ps1` 用 AST 断言两个旧文件均不含函数定义，并验证旧模型仍提供 Panel 行为、旧探针只调用 PanelProbe。
- `ReviewFixes.ps1` 只在权威探针检查 HTTP 输出边界，同时拒绝旧探针重新出现 HTTP 实现。
- `MinorFixes.ps1` 对旧探针验证转发，对权威探针验证空环境变量行为。
- WebRTC 测试夹具显式复制兼容入口及其权威模型，保持真实子进程正对照。
- 旧入口实测：Guard 完成 1 条记录，Local 完成 14 条记录，Full 在无保护夹具时以 error Fail-Closed，未执行公网探测。
- 独立复审发现并已修复：兼容入口最初 `exit $LASTEXITCODE` 会把已处理原生命令的陈旧退出码提升为脚本失败。现正常调用自然返回 0；契约测试同时证明陈旧退出码不污染成功、缺失权威实现仍非零失败。

## 后续退役条件

只有在旧 WebRTC 与旧部署契约完成迁移后，才能同步删除两个兼容文件及其 source map、seal manifest、GuardContext 和测试引用。删除必须是独立批次，不能留下找不到 PanelModel 的旧 WebRTC。
