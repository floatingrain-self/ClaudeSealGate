# 验证说明

在工程根使用 Windows PowerShell 5.1：

```powershell
.\scripts\Test-Source.ps1
.\scripts\Test.ps1
```

所有完整回执在 `.artifacts/suites/<id>/summary.json`，失败输出保留。重复执行使用新 ID；命名批次不得覆盖。最近一次干净临时副本全量回归（64 位 Windows PowerShell 5.1，授权本地用户上下文，批次 `boost-fixes-verify`）：**`402` 项断言、全部 `27/27` 测试组通过、`InputsStable = true`**。

| 分组 | 实际验证内容 |
|---|---|
| Source (`Test-Source.ps1`) | 源码白名单/摘要、PS5 语法、Unicode BOM、JSON/XML、GuardContext 与封印清单同步、已知本机路径及凭据模式（`91` 公开文件 / `70` PS1 / `70` 带 BOM / `KnownPrivatePatterns = 0`） |
| Tooling / ReviewFixes | 实际编译、平级邻接、遗漏/篡改/重复/逃逸/链接拒绝、真实宿主绑定、排他创建、改名前后并发编辑、恢复槽被占用、环境注入及公开树边界 |
| Continuity / Context / InstallBinding | 心跳/卡死复核、维护意图、持久限流、未知历史、四根嵌套/尾随反斜杠/硬链接与 `install-binding.json` 摘要校验 |
| CardModel / RtcModel / StunProtocol / RtcAdmission | 卡片动作、ICE/UDP/TUN/TLS 分层判定、STUN cookie/nonce/XOR/长度/保留字节解析、准入战略与代次判定 |
| Worker / Refresh / Buttons / NodeModel | 真实无控制台子进程、离屏 WPF 原位更新与事件、YAML 节点/策略组解析与单行改写、Clash Verge 防护与 BOM/换行保持 |
| CriticalFixes / ImportantBatch2A–2C / ImportantBatch3 / MinorFixes | 一轮 65 项修复的离线行为回归（流固定验封、跨会话实例锁、入口契约、升级/回滚、工具链 `Setup`/`Reseal`/`Install`/`Package-Atomic` 与边界加固） |
| Round2Critical / Round2ImpA–ImpB / Round2Batch3 | 二轮 32 项审阅修复的行为回归（UI 作用域四根探针、账号切换原子回滚、全 listener 语法拒绝、`-Param:Value`/`@splat` 解析、`proxy_providers:`/`- proxies:` YAML、工具链原子/回滚及 8 处流锁定复用） |
| Round3Critical / Round3Remaining | 三轮 26 项修复及 9 Minor/工具链收尾项的行为回归（路由恢复信封三字段、`current.txt` 存在后的账号切换、RTC 分离判定、`CanLaunch` 与 TUN 卡片动作、节点页签主题刷新保持选中、绑定并发读、`Null Reasons` 序列化、`Invoke-ClaudeGuardRuntime` 负例校验、`ExpectedCount` 与大小写判定） |
| Round4Fixes | 第四轮回归复审的 9 项断言（YAML 监听器与根键大小写、忽略外部未封印清单且在空 `$PSScriptRoot` 下存活、legacy 小写 hex、绑定单句柄并发读与目录 `binding-invalid`、`DashboardPaths` 盘符根、`Test-SwitcherLaunch -Context`、`Setup` YAML 与 Step 8 回滚、`Install` 盘符根嵌套与 `bodyguard` `v2rayN`、`Reseal` 幂等预演与 `source-map.json` 2 空格格式） |
| AuditFixes | 公开前终审及复核修复回归的 7 项断言（`Setup` Step 6b 加载 `ClaudeEntry.ps1`、`Script.js.example` 精确组过滤与 `Setup` 剥离注释后按 `rule`/`global` 模式校验 `find-process-mode: strict` 及进程置顶、`Setup` 严格 RDN 解析抵御发布者前缀冒充/引号注入/大小写变体、`ClashService` 运行期控制器 `secret:` 缓存命中/轮换/失败清空/空缺与防回显、`GuardContext` 忽略外部未封印 `seal-manifest.json`、驱动器根归一化与 `SwitcherUI`/`DashboardPanelProbe`/`QuietHost.cs` 反斜杠转义、行为级验证 `Update-GuardProtection` 快照根/`Save-DashboardTheme` 目录钉住与硬链接拒绝/`Start-ClaudeFirefox` 非空边界/`claude-switch` 国家与 `-StateRoot` 修复） |

这些是离线或本机隔离验证。STUN 测试解析构造字节，不向公网发包；WPF 使用构造快照，按钮路由用测试替身接收，不执行修复、账号或网络动作。离屏测试不等于用户物理桌面视觉验收。

`SwitcherUI.ps1` 自带 `-RenderOnly` 离屏渲染入口，可配合 `-Theme light|dark` 与 `-CapturePath` 输出 PNG 及 `.layout.json`。它按**平铺运行时布局**解析同级模块（`SwitcherHealth.ps1`、`Dashboard.xaml` 等），因此必须从构建产物的 `runtime/` 目录或按 `config/source-map.json` 还原的平铺目录运行，不能直接在 `src/ui/` 分类目录里执行。本机实测两套主题均渲染成功（1120×820，7 个受检控件几何完全一致、无零尺寸），像素采样确认浅色背景 `#F8F9FA`/卡片 `#FFFFFF`、深色背景 `#111215`/卡片 `#17191E`。这仍是离屏渲染，不等于真实显示器上的视觉验收。

`Setup.ps1` 与 `Reseal.ps1` 默认即 DRY-RUN，已在本机只读/合成目录复测：`Setup.ps1` 不加 `-Execute`（本地用户上下文）扫描到 6 项依赖（`Clash 服务模式` 因非管理员无读取权限标为可选缺失），输出路径规划并返回 `Ready=True; Reason=dry-run`，未创建 `InstallRoot`；`Reseal.ps1` 不加 `-Apply` 在合成目录完成三层预演，对存在差异的夹具返回 `Applied=False; Reason=dry-run; Changes=1`（`TrustRoot` 字节未变、零备份目录），对无尾随 CRLF 的已封印夹具返回 `Applied=False; Reason=already-current; Changes=0`。两者均未触及生产目录、计划任务或系统代理。`Package-Atomic.ps1` 已通过（`34` 文件、`HostGui=True`、`PerchRestored=True`）。

工具测试会创建本任务自己的目录联接以验证拒绝行为。受限沙箱可能阻止创建联接；这种情况必须保留失败并标注环境限制。普通 Windows 用户上下文通常可创建 junction，本工程工具不请求管理员提升。

离线自动化回归集尚未覆盖生产安装/回退、真实升级、跨版本首连接、TUN 故障、登录重启、长时稳定和 Cowork VM。现有环境的健康状态不能替代这些验收。

`Test-Source.ps1` 的模式扫描只是已知类型检查，不能证明不存在一切敏感数据。公开前仍需人工审核候选内容、许可和完整 Git 历史。

完整性验证以本工程受控来源映射和实际包文件为准，宿主常量通过 reflection-only 元数据读取核对，不执行入口。它不为可任意重写全部源码及证据的同用户攻击者提供独立发布签名信任锚。构建 CPU/峰值字段是进程生命周期口径，属于保留的测量限制。
