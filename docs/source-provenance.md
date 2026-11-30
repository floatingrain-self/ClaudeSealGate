# 来源与转换

本工程源码按受控构建白名单整理收口，以清单显式映射的文件与摘要为准，不依赖历史备份或候选目录的修改时间。公开 `config/source-map.json` 记录相对源文件、平级运行文件、当前 SHA256、初始原件 SHA256 和转换方式；历史原件、本机绝对来源和现场回执保留在仓库外。

| 内容 | 来源处理 |
|---|---|
| 28 项既有运行时文件（27 个 PS1 + `Dashboard.xaml`，按基线归类为 `byte-identical` 23、`current-user-path-expression` 3、`known-folder-bound-current-user` 2） | 来自冻结原件基线；经四根状态解耦与多轮安全/行为加固后当前 `Sha256` 已更新，`OriginalSha256` 严格保留初始基线来源摘要不变 |
| ClashService.ps1 / GuardBoundary.ps1 | 代理配置根与 worker/证明根绑定当前 Windows 身份 Known Folder，拒绝环境变量注入，支持显式分离根覆盖 |
| GuardContext.ps1 / GuardRuntime.ps1 | M1 状态根解耦新增模块，无原件；`OriginalSha256` 为首版摘要 |
| InstallBinding.ps1 | M3 安装绑定新增模块，无原件；`OriginalSha256` 为首版摘要 |
| DashboardPaths.ps1 / DashboardNodes.ps1 | UI 四根路径解析与 YAML 节点扫描编辑新增模块，无原件；`OriginalSha256` 为首版摘要 |
| 14 项分层解耦模块（`GuardContracts`、`GuardStateStore`、`GuardModuleLoader`、`GuardCoordination`、`GuardQuery`、`GuardEntryQuery`、`GuardStateQuery`、`GuardProxyQuery`、`GuardTaskControl`、`GuardTrustPublisher`、`Get-DependencyEvidence`、`GuardBoundaryQuery`、`GuardMaintenanceQuery`、`GuardBoundaryEvidence`） | 分层职责解耦新增模块，无历史原件；`OriginalSha256` 为首版摘要；连同以上 33 项共构成 `config/source-map.json` 当前全部 47 项运行源映射（加上编译宿主共 48 个运行文件） |
| QuietHost.cs | 收集并加固本项目的 C# 宿主实现（`IsProcessInJob`、共享冲突重试、线程安全环形缓冲、分离根传参），以源码摘要绑定；原安装 EXE 只记录摘要，不复制入公开工程 |
| Bindings.cs | 每次构建生成于被忽略产物，包含 `CodeRoot`、`StateRoot`、当次 `Watch-ClaudeGuard.ps1` 摘要和 44 秒预算 |
| 回归测试 | 当前共 32 组离线行为回归测试（其中 7 项历史迁移来源摘要见 `config/test-origins.json`，其余为构建边界、四根解耦及多轮审阅新增回归）；全部使用隔离输入/输出目录、构造快照或回环 fixture |
| 首次运行部署工具 | `scripts/Setup.*.ps1`、`SetupUI.*` 与 `config/dependency-sources.json` 为首次运行改造新增；仅在部署工具与公开来源目录，不进入运行时白名单，不复制第三方二进制或私有配置 |
| README/公开文档/配置样例 | 新编写并随构建与审阅变更同步，不复制本机旧记录或运行配置 |

`OriginalSha256` 只代表初始基线时的源码原件摘要。以后修改源码时更新当前摘要并说明功能变化；不能把历史摘要覆盖成新版本来掩盖来源差异。

C# 原件与历史安装 EXE 的关系保留为本项目来源记录；构建流程会重新编译源码并校验 GUI 子系统头字段，不声称新 EXE 与旧 EXE 字节相同或具有发布签名。

构建器使用系统 .NET Framework 编译器，没有新增第三方运行库。系统编译器版本与生成绑定摘要进入私有构建回执；EXE 的时间戳等导致逐字节可复现性尚未验收。
