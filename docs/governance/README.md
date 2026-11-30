# 架构治理工作台

本目录记录可核验的架构演进，不用“目录更整齐”代替复杂度下降。每批改动必须完成调用方迁移、旧实现删除或有证据的兼容收敛、独立复审、测试和防回归约束。

## 当前基线（2026-11-30）

- 产品：Windows 11 本地 Fail-Closed 守卫，保护 Claude Desktop、原生 CLI 和 Firefox；WPF 面板只负责观察与明确命令。
- 技术：Windows PowerShell 5.1、.NET Framework C# 静默宿主、WPF/XAML；无 Node 或第三方 PowerShell 依赖。
- 构建：`config/source-map.json` 白名单把分类源码展开为平级运行目录；当前 47 个源映射加 1 个编译宿主，共 48 个运行文件，数量由 map 推导。
- 信任：`config/seal-manifest.json` 是三层封印定义；运行模块在持锁读取流下验封后加载。不得为重构绕过封印或重封生产安装。
- 状态：`CodeRoot` 只读代码，`TrustRoot` 配置与批准清单，`StateRoot` 心跳、日志、锁和运行回执，`UserDataRoot` 账户存档。
- 测试：`scripts/Test.ps1` 构建后运行 32 组离线回归；2026-11-30 离线基线（本地回执不随仓库分发）为 488 断言全过、`InputsStable=true`。Setup 隔离装配验收独立成组，使用显式 240 秒上限，其余组仍为 120 秒。
- 性能：不向守卫新增常驻进程、计时器或高频全量扫描；UI 保留原位刷新、有界后台进程和静默无窗行为。

## 治理文档索引

| 文档 | 内容 |
|---|---|
| [task-pool.md](task-pool.md) | 架构优化任务池、完成验收与不实施清单 |
| [adr-0001-canonical-dashboard.md](adr-0001-canonical-dashboard.md) | ADR-0001：Dashboard 模型与探针单一权威实现 |
| [adr-0002-regression-contract.md](adr-0002-regression-contract.md) | ADR-0002：共享最小回归契约（`tests/Regression.ps1`） |
| [adr-0003-pinned-module-loader.md](adr-0003-pinned-module-loader.md) | ADR-0003：持锁读取流验封与同对象执行 |
| [adr-0004-derived-source-map-count.md](adr-0004-derived-source-map-count.md) | ADR-0004：运行时文件数量由 `source-map.json` 推导 |
| [adr-0005-maintenance-composition-and-evidence-lifecycle.md](adr-0005-maintenance-composition-and-evidence-lifecycle.md) | ADR-0005：维护查询组合与边界证据生命周期 |
| [adr-0006-webrtc-schema1-retirement.md](adr-0006-webrtc-schema1-retirement.md) | ADR-0006：旧 WebRTC Schema 1 保留/弃用/退役方案草案（`proposed`） |
| [production-reseal-upgrade-runbook-draft.md](production-reseal-upgrade-runbook-draft.md) | SEC-001：生产重封与真实升级验收运行手册草案（`blocked`） |

## 模块与依赖方向

| 层 | 权威职责 | 允许依赖 | 禁止反向依赖 |
|---|---|---|---|
| `src/core` | 四根、准入、边界、运行健康与启动门 | 受封印基础模块、代理契约 | UI、面板状态、账号展示 |
| `src/proxy` | Clash/Firefox 配置与运行观察、WebRTC 协议 | 核心查询、共享 Dashboard 纯函数 | UI 控件、WPF |
| `src/continuity` | 活性观察、维护、恢复、任务控制 | 版本化状态与核心查询 | UI、启动展示逻辑 |
| `src/updates` | 人工更新计划、信任发布、回滚 | 核心查询、维护/任务接口 | UI |
| `src/entry` | 受保护启动与账号命令 | 核心准入、共享锁 | 面板模型 |
| `src/ui` | 面板模型、采集编排、路径与进程基础设施 | 核心只读接口、代理观察 | 被核心/连续性/更新依赖 |
| `scripts` | 白名单构建、包验证、隔离测试与受控部署 | `Project.ps1` 工具契约 | 运行入口业务状态 |

`core`、`continuity`、`proxy` 与 `updates` 的共享契约、查询、状态存储、信任发布与任务控制模块已完成职责解耦并由 `Architecture.ps1` 门禁守护。

## 状态所有权地图

| 数据 | 所有者 | 读取方 | 约束 |
|---|---|---|---|
| 四根与安装绑定 | `GuardContext` / `InstallBinding` | 核心、UI 路径适配 | UI 不自行猜根；显式四根互异且不嵌套 |
| 心跳与代理健康 | 守卫/代理健康模块 | `SwitcherHealth`、面板采集 | 面板只读，不把请求当成功 |
| 维护与恢复记录 | 连续性模块 | 守卫、更新、面板 | 新鲜复查、持久限流、共享锁 |
| 批准清单与封印 | 更新/发布事务 | 准入、启动、UI 配置观察 | 只能按三层顺序重封；失败保持 pending/回滚 |
| Dashboard 快照 | `DashboardPanelProbe` | `SwitcherUI`、测试 | 原子 JSON、有界证据、取消与错误状态明确 |
| Dashboard 卡片定义与判定 | `DashboardPanelModel` | 面板、探针、旧模型兼容入口 | 纯 PowerShell 数据/函数，不依赖 WPF 控件 |
| 账号当前值与存档 | `claude-switch` / 账号服务 | 面板只读 | 切换失败回滚；UI 不直接写存档 |
| 主题与节点视图 | `SwitcherUI` / `DashboardNodes` | 面板 | 原位更新；节点变更需明确确认与原子恢复 |

## 重复实现与技术方案清单

| 语义 | 当前权威实现 | 其他实现/状态 |
|---|---|---|
| Dashboard 定义、快照、汇总、导出、HTTP/DNS 判定 | `DashboardPanelModel.ps1` | `DashboardModel.ps1` 已收敛为 4 行兼容加载入口，无业务函数 |
| Dashboard 采集、取消、发布与错误处理 | `DashboardPanelProbe.ps1` | `DashboardProbe.ps1` 已收敛为 6 行旧参数转发入口，无业务函数 |
| 旧 Edge 公网 WebRTC（Schema 1） | `WebRTCProbe.ps1` | 保留：旧公开入口和回归契约；不与现行 Chrome 本地 ICE 强行合并 |
| 现行 Chrome 本地 ICE + 分离 STUN/UDP/TLS（Schema 2） | `DashboardRtcProbe.ps1` + PanelModel | 与旧 Schema 1 语义不同，需单独退役方案 |
| 四根解析 | `GuardContext.ps1` | `DashboardPaths.ps1` 是 UI 独立部署适配；规范化与包含语义由跨实现一致性门禁约束 |
| 受封印模块加载 | `GuardModuleLoader` / `SwitcherHealth` | UI 已迁移到同一已验流生成 Block；独立入口的首跳验封由一致性门禁约束 |
| 后台进程树与输出上限 | `DashboardWorker.ps1` | 旧 DashboardProbe 的 `Start-Process` 路径已随重复实现删除 |
| JSON 原子写 | `Write-DashboardJson` | 其他 `Write-SwitcherJson` / `Write-CGJson` 有不同信任边界，不能只为形式统一而合并 |
| 测试断言与输出 | `tests/Regression.ps1` | 常规回执测试已迁移；Context、ImportantBatch2B、Buttons、Refresh 的特殊作用域/字段有记录豁免 |

## 规范偏离与优先级

1. **高：核心运行闭环（已收敛）**。守卫、启动、维护、更新之间的反向加载已拆分为单向契约与查询模块，并由 `Architecture.ps1` 防回归门禁守护。
2. **高：UI 双模型/双探针（已收敛）**。已删除 23 个重复模型函数和 7 个重复探针函数，保留有证据的旧文件名兼容入口（见 [ADR-0001](adr-0001-canonical-dashboard.md)）。
3. **中：旧 WebRTC 双协议（待决策）**。涉及多模块与旧部署封印契约，须在确认无外部调用方后作为独立破坏性迁移批次决策（见 [ADR-0006](adr-0006-webrtc-schema1-retirement.md)）。
4. **中：UI 验封与路径算法重复（已收敛）**。UI 已使用已验流生成 Block；独立部署的路径与首跳验封实现由一致性门禁约束，不强行跨脚本共享隐式状态。
5. **中：测试命名按事故轮次累积（已决：保留历史命名、统一共享契约）**。已通过 `tests/Regression.ps1` 统一断言与回执契约，保留历史文件名以维持可追溯性（见 [task-pool.md](task-pool.md) `TEST-002`）。
6. **中：固定运行文件数量多处硬编码（已收敛）**。schema、Project、Tooling 和 Context 由 source map 推导并保留必需成员约束；文档按当前 map 同步。
7. **低：文档计数和兼容说明漂移**。每批同步架构、README、CHANGELOG 与验证回执。

## 每批闭环门禁

- 调用方清单来自 `git grep` 与 AST，不以文件名猜测。
- 至少比较“保留双实现 / 兼容收敛 / 完全删除”三种方案，选择总复杂度最低者。
- 先跑基线，再跑受影响测试，最后全量 `Test-Source`、Build、`Test-Package`、`Test.ps1`。
- 新兼容层必须证明真实契约；无调用方且无公开契约的旧实现应删除，不得永久保留。
- 防回归检查验证行为与依赖方向，不只匹配一段容易绕过的文本。
- 记录未测范围：生产安装、真实升级、重启、TUN 故障、长时稳定和 Cowork VM 仍不由离线测试证明。
