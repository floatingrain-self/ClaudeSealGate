# ADR-0006：旧 WebRTC Schema 1 的保留、弃用兼容与完整退役

日期：2026-11-30
状态：proposed
任务状态：RTC-001 继续保持 decision；本草案不构成删除、生产重封或已安装代迁移授权。

## 背景

仓库同时存在两种不同证明语义的 WebRTC 实现：

1. 旧实现 `src/proxy/WebRTCProbe.ps1` 输出 `Schema=1`，使用隔离 Edge 和公网 STUN。
2. 现行实现 `src/ui/DashboardRtcProbe.ps1` 输出 `Schema=2`，使用隔离 Chrome 本机 ICE，并将 STUN/UDP、代理 STUN/TLS 分层判定。

RTC-001 当前仍为 `decision`，任务池明确禁止为减少文件数而合并两种证明语义（见 `docs/governance/task-pool.md` 中 `RTC-001` 与“不实施清单”）。

本 ADR 只决定旧 Schema 1 的生命周期，不扩大为 Dashboard 快照、其他 STUN 实现或全部旧兼容文件的删除。

## 当前实现、入口与调用方

### Schema 1 的真实实现和公开入口

`src/proxy/WebRTCProbe.ps1:1-5` 是完整脚本实现，公开参数为必填 `OutputFile`、必填 `RunDirectory`、可选 `StunAddress`。初始结果为扁平的 `Schema=1` 结构，包含 `Completed`、`TimedOut`、`Candidates`、`Error`、`Browser='隔离 Edge'`、`GatheringState`、`EndedBy`、`ElapsedMs` 和 `IceErrors`。

该脚本通过 `config/source-map.json:78-84` 进入平级运行包；`scripts/Build.ps1:28` 对每个映射文件复制并复核 SHA-256。因此其公开入口是运行包中的 `WebRTCProbe.ps1` 文件名及上述参数契约，不是当前 UI 的内部函数。

脚本在第 3 行加载 `DashboardModel.ps1`；后者在 `src/ui/DashboardModel.ps1:1-4` 仅转发到 `DashboardPanelModel.ps1`。Schema 1 实际复用：

- `Test-DashboardPublicAddress`：`WebRTCProbe.ps1:9`，实现位于 `DashboardPanelModel.ps1:261-268`。
- `Test-DashboardCandidates`：`WebRTCProbe.ps1:85`，实现位于 `DashboardPanelModel.ps1:252-260`。
- `Write-DashboardJson`：`WebRTCProbe.ps1:116`，实现位于 `DashboardPanelModel.ps1:223-243`。

### 当前生产调用关系

当前 `src/`、`scripts/` 中未发现执行 `WebRTCProbe.ps1` 的生产调用方。白名单、封印项和注释不是执行调用。

当前 UI 调用链是：

- `SwitcherUI.ps1:321-327` 启动 `DashboardPanelProbe.ps1`。
- `DashboardPanelProbe.ps1:302-325` 在 `webrtc` 卡片中启动 `DashboardRtcProbe.ps1`。
- `DashboardRtcProbe.ps1:347-352` 生成固定的 `webrtc-result.json`。

旧 `DashboardProbe.ps1` 也不是 Schema 1 调用方；它在 `src/ui/DashboardProbe.ps1:1-5` 只把旧 `Full/Local/Guard` 参数转发给 PanelProbe。`tests/regression/CardModel.ps1:123-124` 还明确禁止该兼容入口重新引用 `WebRTCProbe.ps1`。

“当前树内无生产调用方”不等于可以证明不存在旧部署、手工命令或仓库外调用方。

### 真实测试调用方

只有两组测试直接执行 Schema 1：

1. `tests/regression/MinorFixes.ps1:247-272` 复制真实闭包，编译快速退出的 Edge 替身，以公开参数调用，验证提前退出时进程返回 0、耗时小于 12 秒、`Completed=false` 且记录“隔离浏览器提前退出”。
2. `tests/regression/Round2ImpB.ps1:151-204` 复制同一真实闭包，编译发送非法候选 POST 的 Edge 替身（`:163-189`），调用公开入口并验证 15 秒内失败、`Completed=false`、`TimedOut=false`，错误为“浏览器候选数据未通过校验”。

其他 RTC 命中不是 Schema 1 调用方：

- `MinorFixes.ps1:136-215` 测的是 `claude-switch.ps1` 的独立 `Get-StunPublicIP`。
- `MinorFixes.ps1:344-365` 测 DashboardProbe 转发和 PanelProbe 语言读取。
- `Round2ImpB.ps1:391-449` 测现行 PanelProbe/RtcProbe。
- `RtcModel.ps1:7-18`、`RtcAdmission.ps1:7-12`、`StunProtocol.ps1:13-27` 均属于现行 Schema 2。

## 构建、封印和文档契约

### Source map 与封印

Schema 1 当前登记于：

- `config/source-map.json:78-84`：当前 SHA-256 `0548BB82EF3EE45F4A98F396AF9EF63FD4AAB6611B8871160F8588461030959E`，OriginalSha256 `E9F717B3C9C5FEA26D94B8CEBE53E700DD75205F501317E00C49A554D07F2995`，Transform 为 `byte-identical`。
- `config/seal-manifest.json`：`Layer2.ModuleHashes` 第 54 行、`Layer2.Sources` 第 97 行、`LegacyStateModules.Names` 第 142 行。
- `src/core/GuardContext.ps1`：Code 成员白名单第 14 行；strict StateRoot 可执行模块拒绝清单第 305-313 行，名称位于第 308 行。

`Resolve-ClaudeGuardPath` 在 `GuardContext.ps1:476-498` 强制成员白名单，但当前未发现它解析 WebRTCProbe 的生产调用。

`seal-manifest.json:6-27` 的 Layer1 没有 `WebRTCProbeModuleHash` 字段；WebRTCProbe 自身也没有在加载 DashboardModel 前执行封印验证。它的完整性当前由 source map、Layer2 清单和安装/重封流程登记，不能描述成与 Schema 2 核心上下文相同的运行时装载链。

Setup 和 Reseal 对这些条目是硬依赖：

- `scripts/Setup.Legacy.ps1:1357-1397` 遍历 Layer2 Sources/ModuleHashes，缺文件即抛错。
- `scripts/Reseal.ps1:450-464` 要求每个 ModuleHashes 目标存在并更新摘要。
- `scripts/Reseal.ps1:476-503` 要求每个 Sources 目标存在，并移除多余 Sources。
- `src/core/GuardAdmission.ps1:67-80` 通过 `ClaudeHash`/`FirefoxHash` 校验清单代次。

迁移细节：当前 Reseal 会移除多余 Sources（`Reseal.ps1:495-503`），但 ModuleHashes 部分仅遍历配置并新增/更新键（`:450-464`），未见对应的旧键删除逻辑。完整退役不能只删配置后假定旧 `ModuleHashes.WebRTCProbe.ps1` 会自动消失。

一致性门禁包括 `scripts/Test-Source.ps1:26-34` 的 GuardContext strict 清单与 LegacyStateModules 双向一致，以及 `tests/regression/Architecture.ps1:398-451` 的 source map、Context、封印 Sources、Layer1/Layer2、StateRoot 清单闭环。

### 文档引用

- `docs/architecture.md`（“保留的模块关系”章节）：明确旧 WebRTC Schema 1 单独保留，不能与 Schema 2 混并。
- `docs/governance/README.md`（“重复实现与技术方案清单”与“规范偏离与优先级”章节）：分别登记旧 Edge Schema 1 与现行 Chrome Schema 2，并要求同步处理 source map、封印、GuardContext 和测试。
- `docs/governance/adr-0001-canonical-dashboard.md`（“背景”“决策”与“后续退役条件”章节）：保留 Schema 1 另批退役；只有旧 WebRTC 与旧部署契约均完成迁移后，才可继续删除 DashboardModel/DashboardProbe。
- `docs/governance/task-pool.md`（`RTC-001` 与“不实施清单”）：RTC-001 为 decision，禁止强行合并语义。

`README.md`（“核心能力”“架构与目录结构”与“安全模型、边界与非目标”章节）是当前 WebRTC/STUN 能力和非零泄漏声明，没有给出独立 Schema 1 命令，不应误当作旧入口使用文档。`docs/validation.md` 与 `CHANGELOG.md` 中相关内容是历史演进记录，不能代替当前源码调用分析；如实施退役，应追加新记录而非改写历史。

## Schema 1 与 Schema 2 的语义差异

| 维度 | Schema 1：WebRTCProbe | Schema 2：DashboardRtcProbe |
|---|---|---|
| 证明输入 | 仅 `OutputFile`、`RunDirectory`、可选公网 IPv4 `StunAddress`，见 `WebRTCProbe.ps1:1,9`。未发现 guard-settings、准入代次、代理健康、TUN 或 install-binding 输入。 | 公开参数见 `DashboardRtcProbe.ps1:1`；实际运行要求 32 位小写 RunId 和安全目录，见 `:314-335`。读取 guard-settings，并要求 Clash 服务模式及有效代理端口，见 `:146-150`；加载受封印核心模块，见 `:150-165`。 |
| 浏览器与网络证明 | 查找 Edge，见 `:10-12`；默认使用 Cloudflare/Google 公网 STUN，见 `:27`，可用单个已验证公网 IPv4 替换，见 `:42`。启动参数未固定本项目专用代理，见 `:43-45`。 | Chrome 页面 `iceServers:[]`，只采集本机 ICE，见 `:72-75`；候选必须仅为 host 且带合法 Port，见 `:269-273`。UDP 与 TLS 分别执行，见 `:200-229`。 |
| 准入与身份稳定性 | 没有现行 `Resolve-DashboardRtcAdmission` 调用，也没有前后身份比对。 | 准入要求 Guard、Proxy、Stable、TUN、Chrome 策略等，见 `DashboardPanelModel.ps1:24-30`；运行准入采集见 `DashboardRtcProbe.ps1:170-197`。UDP/TLS/浏览器前后均复核身份，见 `:203-229,256-257,281-282`。 |
| 状态转换 | 初始 `Completed=false`；合法 POST 后设置 `Completed=true`，并记录 GatheringState/EndedBy/ElapsedMs/IceErrors，见 `WebRTCProbe.ps1:83-92`。无结果且无错误时才设置 `TimedOut=true`，见 `:103-106`。 | 初始 Stage 为 admission，Browser/UDP/TLS 为 pending，见 `DashboardRtcProbe.ps1:335-336`；依次发布 admission → browser → udp → tls → complete，见 `:338-343`。 |
| 失败语义 | 浏览器、POST 和取消异常多数被捕获到 `Error`，最后在 finally 写结果，见 `:93-116`；两个直接测试均期待这类失败仍返回进程 0。模块装载或最终写文件失败不在此保证内。 | 采集异常形成 `ErrorCode='rtc-collection-error'`，pending 层改为 `rtc-worker-error`，见 `:343`。父 PanelProbe 将子进程非零、超时、取消分别处理为 `rtc-worker-error`、`rtc-timeout`、`cancelled`，见 `DashboardPanelProbe.ps1:313-325`。 |
| 输出数据结构 | 调用方指定 OutputFile；扁平 Schema 1，无 RunId、Scope、Stage、StartedUtc/CompletedUtc，候选输出只有 Type/Address/Protocol，见 `WebRTCProbe.ps1:5,86,116`。 | 固定写 `RunDirectory\webrtc-result.json`；嵌套 Schema 2，含 RunId、Scope、Stage、时间戳、Browser、Stun.Udp、Stun.TLS、ErrorCode，见 `DashboardRtcProbe.ps1:335-352`。 |
| 当前读取兼容性 | 未发现将 Schema 1 JSON 转换为现行结果的读取器。 | `Test-DashboardRtcResult` 要求 Schema=2、匹配 RunId 和固定 Scope，见 `DashboardPanelModel.ps1:31-40`；`Resolve-DashboardRtcCard` 对非 Schema 2 返回“结果未能验证”，见 `:50-51`。 |

因此，Schema 1 输出不能直接放入现行 `webrtc-result.json`，也不能把 `Completed=true` 与 Schema 2 的 `local-ice-complete` 或 UDP/TLS 成功混为一谈。Schema 2 的 UI 也明确限定证明范围：隔离 Chrome 本机 ICE、UDP、TLS 分别记录，空候选或超时不代表零泄漏，见 `DashboardPanelModel.ps1:15,53-75`。

## 方案比较

### 方案 A：保留现状

保留 WebRTCProbe、公开参数、source map、封印、GuardContext 和两组直接行为测试；当前 UI 继续只使用 Schema 2。

优点：不破坏旧公开入口和旧结果消费者；保留提前退出、非法 POST 快速失败的真实回归；无需已安装代迁移、重封或维护窗口；符合 RTC-001 尚未有产品决策的现状。

缺点：继续携带独立 Edge/公网 STUN 实现及维护成本；运行包仍暴露一个不具备 Schema 2 准入与身份复核语义的入口；两种结果容易因名称相近而被误用，需要文档持续明确边界。

### 方案 B：弃用但保持兼容

由产品明确弃用声明、过渡期限和退出条件；过渡期内保持 Schema 1 文件、参数和输出不变，继续运行其直接测试，并提供迁移到 Schema 2 的说明。

优点：给仓库外旧调用方和旧部署留下迁移时间；能逐步停止新调用，而不立即破坏现有消费者；可在退役前补充调用方/旧部署盘点。

缺点：过渡期内并不降低运行实现数量；需要额外版本与文档治理；若没有明确期限，会退化为永久兼容层。

不得通过静默把 Schema 1 输出改写成 Schema 2 来制造“兼容”；两者证明输入和状态含义不同。若兼容入口仅保留名称却改变输出或成功语义，也必须作为新的破坏性版本单独决策。

### 方案 C：完整退役

在产品明确不再支持 Schema 1 后，以独立破坏性迁移批次删除实现并同步全部契约。

优点：删除独立 Edge/公网 STUN 实现及其直接测试维护成本；运行包只保留当前受准入、分层判定的 Schema 2 证明路径；避免旧结果被误接入当前卡片。

缺点与风险：破坏旧公开文件名、参数和 Schema 1 JSON 消费者；两组直接回归必须迁移或按批准删除，不能留下失败引用；source map、三层封印、GuardContext 和 Architecture/Test-Source 闭环必须同步；已安装代的文件、清单和准入摘要不能由“删除源码”自动视为完成迁移；需要处理旧 ModuleHashes 残留及第三层摘要，生产操作仍受 SEC-001 授权、备份和维护窗口约束。

## 决策草案

当前没有足够的产品决策和仓库外调用方证据选择 B 或 C。因此本草案建议暂时采用方案 A：

1. RTC-001 保持 `decision`。
2. 不删除或修改 WebRTCProbe、DashboardModel、DashboardProbe、PanelModel、source map、封印清单和现有测试。
3. 不新增第三套统一抽象，不把 Schema 1 与 Schema 2 合并。
4. 不执行生产重封或已安装代清理。
5. 若产品确认需要过渡期，再选择 B，并先确定弃用版本、期限和退出条件。
6. 若产品明确不再支持 Schema 1，则选择 C，并按下列独立迁移清单实施；不得把本草案当作删除授权。

## 方案 C 的条件化实施清单

只有产品批准完整退役后才执行：

1. 删除 `src/proxy/WebRTCProbe.ps1`。
2. 同步移除 `config/source-map.json:78-84`、`config/seal-manifest.json` 第 54、97、142 行对应项、`src/core/GuardContext.ps1` 第 14、308 行对应项。
3. 测试只迁移 Schema 1 部分：`MinorFixes.ps1:247-272` 的 WebRTC 部分，保留同用例中 FirefoxProxy 的 MIN-08 断言（`:274-278`）；`Round2ImpB.ps1:151-204` 的 REV-IMP-12。保留 RtcModel、RtcAdmission、StunProtocol 及现行 PanelProbe/RtcProbe 测试。
4. 更新当前架构与治理文档；在 `CHANGELOG.md` 与 `docs/validation.md` 追加退役记录，不改写历史。
5. 在 ADR 或迁移记录中保留被删除文件的当前 SHA-256 与 OriginalSha256，维持来源可追溯性。
6. 明确处理已安装代：新 source map/封印定义与现有 TrustRoot 的差异、Sources 移除、ModuleHashes 旧键清理、protected-claude 字节变化后的第三层 ClaudeHash/准入代次、备份、回滚、授权维护窗口和生产验收。
7. 验收至少包括 Test-Source、Build、Test-Package、受影响测试和完整 Test.ps1，并增加“旧文件及映射/封印/白名单均不存在、Schema 2 仍可用”的负对照。当前草案阶段未执行这些操作。

DashboardModel 和 DashboardProbe 不随 Schema 1 自动删除。ADR-0001 要求旧 WebRTC 与旧部署契约均完成迁移后才能删除这两个兼容文件；它们仍有独立测试和旧文件名契约。

## 容易误删但不属于 RTC-001 的内容

- `src/entry/claude-switch.ps1:116-166` 另有 `Get-StunPublicIP`/`Test-WebRTC`，不是 `WebRTCProbe.ps1` 的 Schema 1 实现。当前 `Invoke-CheckDetail` 在第 209 行只报告“未进行 UDP 探测”，没有调用 `Test-WebRTC`。对应测试是 `MinorFixes.ps1:136-215` 和 `Round2Batch3.ps1:347-405`，应与 RTC-001 分开处理。
- `DashboardPanelModel.ps1:269-275,305-308,334-337` 仍有旧 Edge 语义纯函数；当前 `src/`、`tests/` 检索仅发现定义、未发现调用。它们不是 WebRTCProbe 的直接依赖，可另立孤儿清理任务，不应借本草案顺手删除。
- `DashboardPanelModel.ps1:202-215` 的 Dashboard 快照也使用 `Schema=1`，这是另一种数据结构，不能用全局搜索 `Schema=1` 作为退役依据。
- `config/reason-codes.json:17-18` 只登记现行 RtcProbe/PanelProbe，没有 WebRTCProbe owner；旧 Schema 1 主要使用自由文本 `Error`，不是现行原因码协议。

## Deletion Test

删除 WebRTCProbe 可以消除一套独立 Edge/公网 STUN 实现，但不能证明 DashboardPanelModel、DashboardRtcProbe 或其他 STUN 代码也成为孤儿。

当前直接可证明的删除闭包仅包括 WebRTCProbe 自身、其 source-map/封印/白名单条目和两组直接行为测试。DashboardModel/DashboardProbe 是否继续删除必须另做旧部署契约评估。

在产品决策缺失时，完整退役不通过 Deletion Test；保留是当前阶段唯一不引入破坏性变更的选择。

## 未证明范围

- 未证明仓库外没有 Schema 1 调用方或旧 JSON 消费者。
- 未执行真实 Edge/Chrome、公网 STUN、生产安装、升级或重封验收。
- 未以历史测试回执替代当前源码分析。
- 本 ADR 不涵盖 Dashboard 快照自身的 `Schema=1`，也不涵盖 `claude-switch.ps1` 的独立 STUN 函数。
