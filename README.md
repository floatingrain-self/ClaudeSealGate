# ClaudeSealGate

面向 Windows 11 的本地安全守卫与受控代理边界工程，覆盖 **Claude Desktop**、**原生 Claude CLI** 与 **Firefox 专用网页入口** 的受保护启动、三层完整性封印、代理/TUN 出站边界核验、静默无窗看护与 Material 3 可视化面板。

> **零私有数据声明**：本仓库仅提供可审计源码、构建/部署工具链与离线回归套件，**不包含**任何代理订阅、节点信息、凭据、本机准入清单或第三方运行二进制。所有本机配置与信任清单均须由部署者在本地自行生成与保管。  
> **当前阶段说明**：本源码包不是可直接覆盖安装的发布包。目前已完成离线源码合规、平级构建、包完整性校验、32 组（488 项断言）离线行为回归与回环 HTTP 夹具验收；真实公网下载、第三方安装、生产环境防火墙/计划任务变更、生产重封与升级、登录重启及 Cowork VM 实机验收尚未执行（详见 [docs/validation.md](docs/validation.md) 与 [docs/publication.md](docs/publication.md)）。  
> 为保证与现役部署、封印契约及 32 组回归测试兼容，内部运行脚本、静默宿主文件名（`ClaudeGuardWatchdogHost.exe`）与计划任务默认名（`ClaudeBodyguard` / `ClaudeGuardWatchdog`）保留原标识。

---

## 核心能力

- **Fail-Closed 受保护启动与准入核验**  
  启动客户端前校验批准清单代次、二进制 SHA-256 与 Authenticode 签名、Windows 防火墙 `ActiveStore` 出站阻断规则、系统过滤服务（`MpsSvc` / `BFE`）以及专用回环代理与严格 TUN 状态；任一前提未确认即拒绝放行。
- **四根隔离上下文（Four-Root Decoupling）**  
  通过 `GuardContext.ps1` 将运行时布局严格拆分为互异、互不包含且拒绝重解析点/硬链接的四个本地目录：
  - `CodeRoot`：只读核验脚本与静默宿主；
  - `TrustRoot`：策略、设置、批准清单与封印摘要；
  - `StateRoot`：安装绑定（`install-binding.json`）、心跳、日志、路由证明与跨会话实例锁（`.claude-admission.lock`）；
  - `UserDataRoot`：受守卫托管的账户存档等用户数据（构建/安装备份存放在 `StateRoot\backup-*`，重封备份存放在 `TrustRoot\reseal-backup-*`）。
- **三层封印级联与流锁定装载**  
  核心模块在读取流持锁（`FileShare.Read`）下先验 SHA-256 再装载；`scripts/Reseal.ps1` 将模块封印、清单摘要与准入门三层级联固化为默认只读预演（DRY-RUN）、写前自动备份与失败中断的原子事务。
- **静默无窗看护与连续性恢复**  
  C# 静默宿主 `ClaudeGuardWatchdogHost.exe`（GUI 子系统，无控制台窗口）在构建期静态绑定 `CodeRoot`、`StateRoot` 与 `Watch-ClaudeGuard.ps1` 摘要，通过 Win32 Job Object 与 44 秒预算约束看护进程树，内置限流冷却与显式维护模式（`Set-GuardMaintenance.ps1`）。
- **Material 3 浅/深双主题 WPF 面板**  
  `SwitcherUI.ps1` 提供状态卡片原位刷新、按需定向探测、Clash 节点扫描与安全切换、WebRTC/STUN/TUN 分层诊断，以及 `-RenderOnly` 离屏渲染验证入口。

---

## 架构与目录结构

```text
src/ (分类源码 + C# 静默宿主源码)
   │
   ├──► scripts/Build.ps1                  展开平级 runtime/（47 源映射文件）+ 编译宿主（共 48 文件）
   │       │
   │       ├──► scripts/Test-Package.ps1   离线校验包完整性与宿主编译期绑定
   │       ├──► scripts/Stage.ps1 / Rollback.ps1   隔离副本暂存与撤销（仅作用于 .artifacts/）
   │       └──► scripts/Install.ps1        受控四根安装 + 生成 StateRoot\install-binding.json
   │
   └──► scripts/Setup.ps1 & Reseal.ps1     依赖扫描 / 清单生成 / 防火墙规则 / 三层封印级联事务
```

| 路径 | 说明 |
|---|---|
| `src/core/` | 主守卫（`claude-bodyguard.ps1`）、四根上下文与绑定（`GuardContext.ps1`、`GuardRuntime.ps1`、`InstallBinding.ps1`）、准入/边界/路由恢复与健康检查 |
| `src/proxy/` | Clash 配置校验（`ClashProxy.ps1`）、Clash Verge 命名管道桥接（`ClashService.ps1`）、Firefox 代理检查与 WebRTC 探针 |
| `src/continuity/` | 连续性恢复（`GuardContinuity.ps1`）、看护脚本（`Watch-ClaudeGuard.ps1`）、维护模式（`Set-GuardMaintenance.ps1`）与静默宿主源码（`QuietHost.cs`） |
| `src/entry/` | 受保护启动入口（`Start-ClaudeProtected.ps1`、`Start-ClaudeFirefox.ps1`）、账号/诊断 CLI（`claude-switch.ps1`）与路由复验（`Verify-ClaudeClashRoute.ps1`） |
| `src/updates/` | 人工审阅式保护更新规划与准入提交事务（`GuardEnrollment.ps1`、`Update-GuardProtection.ps1`） |
| `src/ui/` | Material 3 浅/深双主题 WPF 面板（`SwitcherUI.ps1` / `Dashboard.xaml`）、路径解析（`DashboardPaths.ps1`）、YAML 节点编辑与后台探针 |
| `config/` | 构建白名单（`source-map.json`）、三层封印契约（`seal-manifest.json`）、公开依赖目录（`dependency-sources.json`）、原因码目录（`reason-codes.json`）、回归来源说明与示例配置（`examples/`） |
| `scripts/` | 源码合规扫描、构建、包校验、离线回归测试、隔离暂存、装配/安装与重封工具 |
| `tests/` | 离线构建边界测试与行为回归套件（当前 32 组 / 488 项断言；实测口径以最新本地回执为准） |
| `docs/` | 部署前置条件、架构边界、验证口径、来源说明与开源发布合规清单；`governance/` 保存架构地图、ADR 与优化任务池 |

---

## 运行环境要求

- **操作系统**：Windows 11（64 位）
- **脚本与编译环境**：系统自带 64 位 **Windows PowerShell 5.1** 与 **.NET Framework 4.x 编译器**（`csc.exe`），无需安装 Node.js、npm 或第三方 PowerShell 模块
- **部署期外部组件**（仅实际部署运行需要，离线构建与回归测试不依赖）：
  - **Claude Desktop**（Appx 包 `Claude_pzs8sxrjxfjjc`）与 **原生 Claude CLI**（`claude.exe`）
  - **Firefox**（官方签名版）
  - **Clash Verge**（建议开启服务模式 `clash-verge-service` 与严格 TUN）及部署者自行维护的 `profiles\Script.js`（结构模板见 [config/examples/Script.js.example](config/examples/Script.js.example)）

> **路径长度提示**：`.NET Framework` 编译器受传统 260 字符路径限制，请将源码仓库与部署四根都放在短本地路径（例如源码 `D:\ClaudeSealGate`，运行四根 `D:\cg\code`、`D:\cg\trust`、`D:\cg\state`、`D:\cg\user`），不要放在超长路径下，也不要把任何根目录建在符号链接/联接上。

---

## 快速开始：离线构建与回归测试（不触碰系统配置）

克隆仓库并在**仓库根目录**打开 **64 位 Windows PowerShell 5.1**（`%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe`）：

```powershell
git clone https://github.com/floatingrain-self/ClaudeSealGate.git D:\ClaudeSealGate
Set-Location D:\ClaudeSealGate

# 1. 源码合规检查（白名单、PS5 语法、UTF-8 BOM、JSON/XML、已知敏感模式）
.\scripts\Test-Source.ps1

# 2. 构建平级运行时与静默宿主（输出至 .artifacts\packages\<PackageId>\，不修改本机）
$package = .\scripts\Build.ps1

# 3. 校验产物全部 48 个文件摘要与宿主内嵌绑定
.\scripts\Test-Package.ps1 -PackagePath $package.PackagePath

# 4. 运行全部 32 组离线回归测试（仅使用 .artifacts\suites\ 隔离目录，无公网请求）
.\scripts\Test.ps1
```

如需构建绑定指定四根路径的发布包，或演练隔离暂存/撤销（仅写入 `.artifacts\`）：

```powershell
$package = .\scripts\Build.ps1 -CodeRoot 'D:\cg\code' -StateRoot 'D:\cg\state'
$stage = .\scripts\Stage.ps1 -PackagePath $package.PackagePath
.\scripts\Rollback.ps1 -StageId $stage.StageId
```

> 说明：部分安全测试会创建隔离的本地目录联接（junction）以验证拒绝逻辑，请在允许创建联接的普通本地用户上下文中运行 `Test.ps1`；若工作目录含本地临时暂存目录（如 `.perch/`），可参考 [scripts/Package-Atomic.ps1](scripts/Package-Atomic.ps1) 先隔离暂存再运行。

---

## 完整部署指南（从零到可用）

本工程的所有部署工具**默认处于只读预演（DRY-RUN）模式**，不会静默改动代理配置、注册表或系统服务。请按以下 5 步顺序操作。

### 步骤 1：完成 3 项外部前置配置

在执行 `Setup.ps1` 之前，必须先就位以下三项外部策略——否则后续准入生成或启动会直接 fail-closed 拒绝：

#### 1.1 Clash Verge 受管脚本与服务模式
1. 参考 [config/examples/Script.js.example](config/examples/Script.js.example) 编写自己的脚本，保存为 `%APPDATA%\io.github.clash-verge-rev.clash-verge-rev\profiles\Script.js`（当前仅支持 `%APPDATA%` 下的标准 Clash Verge 配置目录）。
2. 确保脚本满足以下硬性契约：
   - 定义 `function main(config, profileName)`；
   - 定义字符串常量 `groupName`、`listenerName` 与整数常量 `listenerPort`（例如 `17897`）；
   - 生成的代理组 `proxies` 数组仅包含**唯一 1 个**当前批准的 `vless` 节点，并包含 `"empty-fallback": "REJECT"`；
   - 在 Clash 默认 `rule` 模式下，设置 `config["find-process-mode"] = "strict"`，并将 `PROCESS-NAME,claude.exe,<groupName>` 置顶于 `config.rules` 首条（或紧随单条 `AND,((NETWORK,udp),(DST-PORT,443)),REJECT` 之后）；
   - 创建监听 `127.0.0.1:<listenerPort>` 的专用 `http` listener，端口不得与其它 listener 冲突。
3. 在 Clash Verge 中启用该脚本为全局扩展脚本并重新应用配置，开启 **服务模式（`clash-verge-service`）** 与 **严格 TUN 模式**，并确认该代理组当前选中的正是唯一的批准节点。

#### 1.2 Claude Desktop 固定代理注册表策略（管理员 PowerShell）
[ClaudeEntry.ps1](src/core/ClaudeEntry.ps1) 强制校验 `HKLM:\SOFTWARE\Policies\Claude` 下的 `egressProxyUrl` 与代理端口完全一致且不存在 `egressProxyPacUrl`（`Setup.ps1` 不会写入注册表）。以管理员身份运行（端口需与 `Script.js` 的 `listenerPort` 一致）：

```powershell
$regPath = 'HKLM:\SOFTWARE\Policies\Claude'
New-Item -Path $regPath -Force | Out-Null
New-ItemProperty -Path $regPath -Name 'egressProxyUrl' -PropertyType String -Value 'http://127.0.0.1:17897' -Force | Out-Null
Remove-ItemProperty -Path $regPath -Name 'egressProxyPacUrl' -ErrorAction SilentlyContinue
```

#### 1.3 Firefox 企业策略（须在 `Setup.ps1` 前就位）
[Start-ClaudeFirefox.ps1](src/entry/Start-ClaudeFirefox.ps1) 会校验 `<Firefox安装目录>\distribution\policies.json` 的存在性与 SHA-256 摘要。请先以管理员身份创建 `<Firefox安装目录>\distribution\policies.json`（端口同样与 `listenerPort` 一致）：

```json
{
  "policies": {
    "Proxy": {
      "Mode": "manual",
      "Locked": true,
      "HTTPProxy": "127.0.0.1:17897",
      "UseHTTPProxyForAllProtocols": true,
      "Passthrough": "localhost, 127.0.0.1"
    }
  }
}
```

> 若在执行过 `Setup.ps1` 后才修改 `policies.json`，`protected-firefox.json` 记录的 `PolicyHash` 会过期，需要重跑 `.\scripts\Setup.ps1 -InstallRoot 'D:\cg' -Force -Execute` 与 `.\scripts\Reseal.ps1 -CodeRoot 'D:\cg\code' -TrustRoot 'D:\cg\trust' -Apply` 重新计算。

---

### 步骤 2：检测、审阅计划并执行四根装配（`Setup.ps1`）

```powershell
# 1) 只读检测：不创建安装目录、不联网、不改任务/防火墙
.\scripts\Setup.ps1 -Operation Detect -InstallRoot 'D:\cg'

# 2) 生成供审阅的计划；父目录需先存在，计划文件不得已存在
.\scripts\Setup.ps1 -Operation Plan -InstallRoot 'D:\cg' -PlanPath 'D:\setup-plan.json'

# 3) 或使用独立首次运行向导（下载与部署分别确认）
.\scripts\SetupUI.ps1 -InstallRoot 'D:\cg'
```

默认 `config/dependency-sources.json` 只列官方资料，所有来源均为 `AutoInstallSupported=false`，因此缺失第三方软件先给手动步骤。只有审阅并固定具体版本、HTTPS 来源、大小、SHA256 和所需签名发布者后，才可显式批准下载。下载与部署是两个独立批准，旧 `Setup -Execute` 不会隐式联网。

非交互下载/部署必须提供 `-ApprovalPath`（或精确 `-ApprovedPlanSha256`）与 `-Execute`。计划绑定用户、源码摘要、安装根和依赖状态；漂移即失效。缺依赖、取消、离线、哈希/签名失败均返回非零，不进入部署。

`Setup.ps1 -Execute` 保留为**不联网**的兼容部署入口。新部署应使用已审阅计划，执行阶段会完成：
- 生成互异、互不包含的四根：`D:\cg\code`、`D:\cg\trust`、`D:\cg\state`、`D:\cg\user`；
- 扫描本机组件，在 `TrustRoot` 生成 `admission-policy.json`、`protected-claude.json`、`protected-firefox.json`、`protection-admission.json`、`guard-settings.json` 与 `guard-continuity-policy.json`；
- 构建并安装运行时与静默宿主至 `CodeRoot`，并在 `StateRoot` 生成 `install-binding.json`；
- 在 Windows 防火墙持久策略库为本实例派生组（`ClaudeNoDirect-<InstallId前8位>` 与 `Firefox-<Generation前8位>`）创建出站阻断规则；
- 完成三层初始封印，并注册交互式主守卫计划任务 `\ClaudeBodyguard`。

---

### 步骤 3：补全待填字段并执行三层重封（`Reseal.ps1`）

检查 `Setup.ps1` 结尾是否输出了黄色提示（例如 `ClashNodeName`、`ClashManagedScriptSha256`、`ClashServiceCoreSha256`、`RequireClashTun`）。若你确认或调整了 `D:\cg\trust\guard-settings.json` 中的任何字段，**必须**按序重封：

```powershell
# 先只读预演差异，确认无误再加 -Apply 写入（会自动备份到 D:\cg\trust\reseal-backup-*）
.\scripts\Reseal.ps1 -CodeRoot 'D:\cg\code' -TrustRoot 'D:\cg\trust'
.\scripts\Reseal.ps1 -CodeRoot 'D:\cg\code' -TrustRoot 'D:\cg\trust' -Apply
```

> 注意：封印后不要直接手工用文本编辑器修改清单或运行时脚本而不重新运行 `Reseal.ps1`，否则会触发 `Module seal differs` 或 `Manifest generation mismatch`。

---

### 步骤 4：注册静默无窗看护任务（`\ClaudeGuardWatchdog`）

`Setup.ps1` 第 8 步只注册主守卫任务 `\ClaudeBodyguard`；为实现主守卫意外中断后的 3 分钟周期静默看护，请用构建到 `CodeRoot` 的 `ClaudeGuardWatchdogHost.exe` 注册 `\ClaudeGuardWatchdog`（交互式有限权限即可）：

```powershell
$user = [Security.Principal.WindowsIdentity]::GetCurrent().Name
$action = New-ScheduledTaskAction -Execute 'D:\cg\code\ClaudeGuardWatchdogHost.exe' -WorkingDirectory 'D:\cg\code'
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $user
$trigger.Repetition = (New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 3)).Repetition
$principal = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Limited
$settings = New-ScheduledTaskSettingsSet `
    -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable `
    -Hidden -ExecutionTimeLimit (New-TimeSpan -Seconds 45)

Register-ScheduledTask -TaskName 'ClaudeGuardWatchdog' -TaskPath '\' `
    -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force
```

---

### 步骤 5：启动守卫并完成首次路由与入口验收

```powershell
# 1. 启动主守卫后台任务，并等待 5–10 秒确认心跳就绪
Start-ScheduledTask -TaskPath '\' -TaskName 'ClaudeBodyguard'
Start-Sleep -Seconds 6
Get-Content 'D:\cg\state\guard-heartbeat.json'

# 2. 若已开启 Clash 服务模式（ClashServiceMode = true），生成并验证自有路由证明（写入 StateRoot\clash-route-proof.json）；非服务模式下可跳过此步
$ps5 = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
& $ps5 -NoProfile -ExecutionPolicy Bypass -File 'D:\cg\code\Verify-ClaudeClashRoute.ps1' `
    -CodeRoot 'D:\cg\code' -TrustRoot 'D:\cg\trust' -StateRoot 'D:\cg\state' -UserDataRoot 'D:\cg\user'

# 3. 无副作用预检三大受保护入口（仅核验，不启动实际应用）
& $ps5 -NoProfile -ExecutionPolicy Bypass -File 'D:\cg\code\Start-ClaudeProtected.ps1' -Role Desktop -ValidateOnly `
    -CodeRoot 'D:\cg\code' -TrustRoot 'D:\cg\trust' -StateRoot 'D:\cg\state' -UserDataRoot 'D:\cg\user'
& $ps5 -NoProfile -ExecutionPolicy Bypass -File 'D:\cg\code\Start-ClaudeProtected.ps1' -Role CLI -ValidateOnly `
    -CodeRoot 'D:\cg\code' -TrustRoot 'D:\cg\trust' -StateRoot 'D:\cg\state' -UserDataRoot 'D:\cg\user'
& $ps5 -NoProfile -ExecutionPolicy Bypass -File 'D:\cg\code\Start-ClaudeFirefox.ps1' -ValidateOnly `
    -CodeRoot 'D:\cg\code' -TrustRoot 'D:\cg\trust' -StateRoot 'D:\cg\state' -UserDataRoot 'D:\cg\user'
```

当 `guard-heartbeat.json` 中 `Healthy` 为 `true`、`Verify-ClaudeClashRoute.ps1` 返回 `Healthy = True`，且 Desktop / CLI 的 `-ValidateOnly` 返回 `Allowed = True`、Firefox 的 `-ValidateOnly` 返回 `Status = 'pass'`（`Guard = 'ok'`、`Proxy = True`）后，部署完成。

---

## 日常使用手册

以下示例默认你已在部署完成后使用 `D:\cg\code` / `trust` / `state` / `user`。为避免 PowerShell 5.1 参数前缀匹配劫持 Claude CLI 自身的参数（如 `-v`、`-r`、`-b`），在 PowerShell 中调用时请使用带引号的 `'--'` 分隔透传参数（避免外层 PowerShell 吞掉裸 `--`）。

### 1. 受保护启动与面板命令行

| 场景 | 命令示例 |
|---|---|
| **启动 Claude Desktop** | `powershell.exe -NoProfile -ExecutionPolicy Bypass -File 'D:\cg\code\Start-ClaudeProtected.ps1' -Role Desktop -CodeRoot 'D:\cg\code' -TrustRoot 'D:\cg\trust' -StateRoot 'D:\cg\state' -UserDataRoot 'D:\cg\user'` |
| **启动原生 Claude CLI** | `powershell.exe -NoProfile -ExecutionPolicy Bypass -File 'D:\cg\code\Start-ClaudeProtected.ps1' -Role CLI -CodeRoot 'D:\cg\code' -TrustRoot 'D:\cg\trust' -StateRoot 'D:\cg\state' -UserDataRoot 'D:\cg\user' '--' --version` |
| **启动受保护 Firefox** | `powershell.exe -NoProfile -ExecutionPolicy Bypass -File 'D:\cg\code\Start-ClaudeFirefox.ps1' -CodeRoot 'D:\cg\code' -TrustRoot 'D:\cg\trust' -StateRoot 'D:\cg\state' -UserDataRoot 'D:\cg\user'` |
| **打开 Material 3 状态面板** | `powershell.exe -NoProfile -STA -ExecutionPolicy Bypass -File 'D:\cg\code\SwitcherUI.ps1' -CodeRoot 'D:\cg\code' -TrustRoot 'D:\cg\trust' -StateRoot 'D:\cg\state' -UserDataRoot 'D:\cg\user'` |
| **离屏预览面板（浅/深双主题）** | `powershell.exe -NoProfile -STA -ExecutionPolicy Bypass -File 'D:\cg\code\SwitcherUI.ps1' -CodeRoot 'D:\cg\code' -TrustRoot 'D:\cg\trust' -StateRoot 'D:\cg\state' -UserDataRoot 'D:\cg\user' -RenderOnly -Theme Dark -CapturePath '.\preview-dark.png'` |

> 启动面板建议加 `-STA`，确保 WPF UI 线程模型兼容；仅点击“重新检测 / 节点扫描 / 状态查看”等不会自动改动系统。

### 2. `claude-switch.ps1` CLI 诊断与多账号切换

```powershell
$roots = @('-CodeRoot','D:\cg\code','-TrustRoot','D:\cg\trust','-StateRoot','D:\cg\state','-UserDataRoot','D:\cg\user')

# 快速本地健康与守卫状态 JSON 检查
powershell.exe -NoProfile -ExecutionPolicy Bypass -File 'D:\cg\code\claude-switch.ps1' localcheck @roots

# 完整细节检查（输出并写入 StateRoot\last-check.txt）
powershell.exe -NoProfile -ExecutionPolicy Bypass -File 'D:\cg\code\claude-switch.ps1' checkdetail @roots

# 查看当前存档槽位与状态
powershell.exe -NoProfile -ExecutionPolicy Bypass -File 'D:\cg\code\claude-switch.ps1' status @roots

# 按保护策略修复/重查运行状态
powershell.exe -NoProfile -ExecutionPolicy Bypass -File 'D:\cg\code\claude-switch.ps1' fix @roots

# 在 A / B 账号存档之间原子切换并重启受保护桌面客户端（先保存旧档，失败自动回滚）
powershell.exe -NoProfile -ExecutionPolicy Bypass -File 'D:\cg\code\claude-switch.ps1' switch A @roots
```

### 3. PowerShell `$PROFILE` 快捷封装模板（推荐）

把下面函数放入你的 PowerShell `$PROFILE`，日常只需输入短命令：

```powershell
$script:CgRoots = @{
    CodeRoot     = 'D:\cg\code'
    TrustRoot    = 'D:\cg\trust'
    StateRoot    = 'D:\cg\state'
    UserDataRoot = 'D:\cg\user'
}
function Invoke-CgFile([string]$Name, [string[]]$ExtraArgs, [switch]$Sta) {
    $ps = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
    $rootArgs = @('-CodeRoot', $script:CgRoots.CodeRoot, '-TrustRoot', $script:CgRoots.TrustRoot, '-StateRoot', $script:CgRoots.StateRoot, '-UserDataRoot', $script:CgRoots.UserDataRoot)
    $all = @('-NoProfile', '-ExecutionPolicy', 'Bypass') + $(if ($Sta) { @('-STA') } else { @() }) + @('-File', (Join-Path $script:CgRoots.CodeRoot $Name)) + $ExtraArgs + $rootArgs
    & $ps @all
}
function cg-desk  { Invoke-CgFile 'Start-ClaudeProtected.ps1' (@('-Role', 'Desktop') + $args) }
function cg-fx    { Invoke-CgFile 'Start-ClaudeFirefox.ps1' $args }
function cg-ui    { Invoke-CgFile 'SwitcherUI.ps1' $args -Sta }
function cg-check { Invoke-CgFile 'claude-switch.ps1' @('localcheck') }
function cg-cli {
    # 显式把四根放在带引号的 '--' 之前，避免外层 PowerShell 吞掉裸 '--' 并防止 -v/-r/-b 被参数前缀匹配劫持
    & "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass `
        -File "$($script:CgRoots.CodeRoot)\Start-ClaudeProtected.ps1" -Role CLI `
        -CodeRoot $script:CgRoots.CodeRoot -TrustRoot $script:CgRoots.TrustRoot `
        -StateRoot $script:CgRoots.StateRoot -UserDataRoot $script:CgRoots.UserDataRoot `
        '--' @args
}
```

---

## 日常运维指南（Day-2 Operations）

### 1. 计划维护模式（暂停 / 恢复看护自动拉起）

升级组件或调试 Clash 前，可先显式进入维护模式，防止 `\ClaudeGuardWatchdog` 在你关闭主守卫后自动拉起：

```powershell
$ps5 = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
& $ps5 -NoProfile -ExecutionPolicy Bypass -File 'D:\cg\code\Set-GuardMaintenance.ps1' -Action Status -CodeRoot 'D:\cg\code' -TrustRoot 'D:\cg\trust' -StateRoot 'D:\cg\state' -UserDataRoot 'D:\cg\user'
& $ps5 -NoProfile -ExecutionPolicy Bypass -File 'D:\cg\code\Set-GuardMaintenance.ps1' -Action Pause  -CodeRoot 'D:\cg\code' -TrustRoot 'D:\cg\trust' -StateRoot 'D:\cg\state' -UserDataRoot 'D:\cg\user'
# ...完成维护并重启主守卫后...
& $ps5 -NoProfile -ExecutionPolicy Bypass -File 'D:\cg\code\Set-GuardMaintenance.ps1' -Action Resume -CodeRoot 'D:\cg\code' -TrustRoot 'D:\cg\trust' -StateRoot 'D:\cg\state' -UserDataRoot 'D:\cg\user'
```

### 2. 安全切换代理节点

- **独立 YAML 配置文件模式**：可在 `SwitcherUI.ps1` 的“节点”页签扫描并选中新节点，面板会对目标行执行保留 BOM/换行的单行改写并要求确认风险；随后建议运行 `Verify-ClaudeClashRoute.ps1` 刷新路由证明。
- **Clash Verge + `profiles\Script.js` 受管模式**（[DashboardNodes.ps1](src/ui/DashboardNodes.ps1) 会保护自动生成的 `clash-verge.yaml` 禁止直接手改）：
  1. 编辑 `%APPDATA%\io.github.clash-verge-rev.clash-verge-rev\profiles\Script.js` 中的 `approvedNode`（必要时同步 `pinnedNodeServer`），在 Clash Verge 重新应用配置并选中该节点；
  2. 更新 `D:\cg\trust\guard-settings.json` 中的 `ClashNodeName` 与 `ClashManagedScriptSha256`（新 `Script.js` 的 SHA-256）；
  3. 从仓库根目录执行 `.\scripts\Reseal.ps1 -CodeRoot 'D:\cg\code' -TrustRoot 'D:\cg\trust' -Apply`；
  4. 执行 `Verify-ClaudeClashRoute.ps1` 重新确认路由证明。

### 3. Claude / Firefox 客户端升级后刷新准入清单

当 Claude Desktop、Claude CLI 或 Firefox 更新后，旧签名/哈希失效会触发准入拒绝，不会自动放行，请走 [Update-GuardProtection.ps1](src/updates/Update-GuardProtection.ps1) 四步人工审阅流程：

```powershell
$ps5 = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
$roots = @('-CodeRoot','D:\cg\code','-TrustRoot','D:\cg\trust','-StateRoot','D:\cg\state','-UserDataRoot','D:\cg\user')

# 1. 查看当前准入代次与健康状态
& $ps5 -NoProfile -ExecutionPolicy Bypass -File 'D:\cg\code\Update-GuardProtection.ps1' -Action Status @roots

# 2. 生成升级预演计划（写入 StateRoot\upgrade-plans\plan-*.json，记下输出的 Plan 与 Sha256，30 分钟内有效）
$plan = & $ps5 -NoProfile -ExecutionPolicy Bypass -File 'D:\cg\code\Update-GuardProtection.ps1' -Action Preview @roots | ConvertFrom-Json
$plan

# 3. 手工核对 Added / Changed / Removed 无异常后，关闭全部 Claude Desktop / CLI / Firefox 进程，
#    并以管理员身份提交（会同步更新 TrustRoot 三份清单与 ActiveStore 防火墙规则，并输出 Recovery journal 路径）：
& $ps5 -NoProfile -ExecutionPolicy Bypass -File 'D:\cg\code\Update-GuardProtection.ps1' -Action Apply `
    -PlanPath $plan.Plan -ReviewedSha256 $plan.Sha256 @roots

# 4. 如需回退到本次更新前的快照（管理员，传入 Apply 输出的 JournalPath）：
& $ps5 -NoProfile -ExecutionPolicy Bypass -File 'D:\cg\code\Update-GuardProtection.ps1' -Action Rollback `
    -JournalPath 'D:\cg\state\upgrade-maintenance\<generation>\journal.json' @roots
```

### 4. 代码更新与手工回退

- **代码升级**：暂停守卫或停用计划任务 → 仓库内 `Build.ps1 -CodeRoot 'D:\cg\code' -StateRoot 'D:\cg\state'` → `Install.ps1 -PackagePath $package.PackagePath -CodeRoot 'D:\cg\code' -TrustRoot 'D:\cg\trust' -StateRoot 'D:\cg\state' -UserDataRoot 'D:\cg\user' -ReleaseId '<tag>' -Execute` → `Reseal.ps1 -CodeRoot 'D:\cg\code' -TrustRoot 'D:\cg\trust' -Apply` → 启动 `\ClaudeBodyguard`。
- **回退依据**：`Install.ps1 -Execute` 会将旧 `CodeRoot` 备份至 `StateRoot\backup-<yyyyMMdd-HHmmssfff>-<8hex>`，`Reseal.ps1 -Apply` 会将旧清单备份至 `TrustRoot\reseal-backup-<utc>`。

### 5. 卸载与清理

1. 停止并注销计划任务：`Stop-ScheduledTask` / `Unregister-ScheduledTask` 移除 `\ClaudeBodyguard` 与 `\ClaudeGuardWatchdog`；
2. 管理员清理本实例防火墙规则组：查询 `TrustRoot\protected-claude.json` 与 `protected-firefox.json` 中的 `Group` 字段并用 `Remove-NetFirewallRule -PolicyStore PersistentStore -Group '<GroupName>'` 删除；
3. 删除 `D:\cg\code`、`D:\cg\trust`、`D:\cg\state`、`D:\cg\user`（注意保留你需要迁移的 `user\accounts` 存档）；
4. 按需移除 `HKLM:\SOFTWARE\Policies\Claude\egressProxyUrl` 与 `<Firefox目录>\distribution\policies.json`。

---

## 常见 Fail-Closed 报错与排障速查

| 报错 / 状态码 | 常见原因 | 处理方式 |
|---|---|---|
| `The fixed Desktop proxy policy changed` | 未配置 `HKLM:\SOFTWARE\Policies\Claude\egressProxyUrl`，或与 `ProxyPort` 不一致，或残留 `egressProxyPacUrl` | 按“步骤 1.2”以管理员重建策略并移除 `egressProxyPacUrl` |
| `Firefox 专用策略缺失或改变` | 缺少 `<Firefox>\distribution\policies.json`，或写入时间晚于 `Setup.ps1` 导致 `PolicyHash` 不一致 | 放置正确 `policies.json` 后重跑 `Setup.ps1 -InstallRoot ... -Force -Execute` 或更新清单并 `Reseal.ps1 -CodeRoot ... -TrustRoot ... -Apply` |
| `The guard heartbeat is not confirmed` | `\ClaudeBodyguard` 未启动、心跳超时，或与当前安装四根不匹配 | 启动 `\ClaudeBodyguard`，查看 `D:\cg\state\guard-heartbeat.json` 与 `bodyguard.log` |
| `managed-script-changed` / `listener-binding-unverified` | 修改了 Clash `Script.js` 但未重新生成或重封 `ClashManagedScriptSha256`，或 Clash Verge 未重启加载脚本 | 重新应用 Clash 脚本并更新 `guard-settings.json` 哈希后执行 `Reseal.ps1 -CodeRoot ... -TrustRoot ... -Apply` |
| `Upgrade admission refused` / `Claude executable changed` | Claude Desktop / CLI 或 Firefox 已自动升级，旧准入摘要失效 | 运行“运维 3”的 `Update-GuardProtection.ps1` `Preview` → `Apply` 流程 |
| `coordination-busy` | 另一个启动/切换/升级事务正在持有 `.claude-admission.lock` | 等待前序入口事务或升级退出后重试 |
| `Module seal differs` / `Manifest generation mismatch` | 直接手改了运行时 `.ps1` 或 `TrustRoot` 清单而未运行三层级联重封 | 运行 `Reseal.ps1 -CodeRoot ... -TrustRoot ... -Apply`（注意不要用无签名/未审阅代码覆盖） |
| `Build path too long for the system compiler` | 源码仓库路径或编译产物路径接近或超过 260 字符 | 将仓库移到短本地路径（如 `D:\ClaudeSealGate`）后重新构建 |

---

## 安全模型、边界与非目标

ClaudeSealGate 遵循**最小声明与显式失效关闭（Fail-Closed）**原则，以下是明确的能力边界与非目标：

- **不承诺绝对零泄漏**：守卫核验本地防火墙出站阻断规则、专用回环代理入口与严格 TUN 路由前提；上游节点安全、实际 DNS/IPv6/UDP 行为及浏览器公网 WebRTC 暴露属于独立观测维度，心跳健康不代表所有网络流量绝对无泄漏。
- **不覆盖 Cowork VM 与任意外部工具**：受保护入口仅覆盖批准清单中的 Claude Desktop、原生 CLI 主程序与 Firefox 主程序，不覆盖虚拟机网络栈、任意 MCP 服务、SSH 或外部命令行工具。
- **未内置跨版本自动接管**：客户端升级后不会自动放行新二进制；须由用户显式审阅差异并刷新准入清单与防火墙规则。
- **同用户权限边界**：本仓库构建工具依赖本机源码与系统编译器，不提供独立代码签名信任锚，无法防御能够任意改写当前用户全部源码、配置与回执的同权限攻击者；用户可写脚本不得注册为 `SYSTEM` 高权限任务。
- **零私有配置分发**：仓库不含任何订阅链接、节点列表、凭据、本机准入清单或第三方可执行文件；示例文件仅作结构参考，不能直接用于运行。

---

## 文档导航

| 文档 | 内容 |
|---|---|
| [docs/prerequisites.md](docs/prerequisites.md) | 外部依赖、`profiles/Script.js` 契约、私有状态清单与权限要求 |
| [docs/architecture.md](docs/architecture.md) | 平级展开布局、模块依赖边界、可移植性范围与性能口径 |
| [docs/validation.md](docs/validation.md) | 32 组离线回归覆盖项、离屏 UI 验证与已知未测边界 |
| [docs/source-provenance.md](docs/source-provenance.md) | 源码映射、原始摘要保留策略与静默宿主构建说明 |
| [docs/publication.md](docs/publication.md) | 开源发布边界、敏感信息排除与提交审查清单 |
| [docs/governance/README.md](docs/governance/README.md) | 架构治理工作台、状态所有权地图、ADR 决策记录（ADR-0001–0006）与任务池 |
| [config/README.md](config/README.md) | 构建白名单、三层封印、公开依赖目录、原因码与示例配置说明 |
| [CHANGELOG.md](CHANGELOG.md) | 详细版本演进与安全加固变更记录 |
| [AGENTS.md](AGENTS.md) | 贡献者与自动化工具开发、编码与验证约束 |

---

## 许可证与免责声明

本项目基于 [Apache License 2.0](LICENSE) 开源，第三方引用声明详见 [NOTICE](NOTICE)。

本项目与 Anthropic、Mozilla 或 Clash Verge 项目无任何隶属、合作或背书关系；Claude、Firefox、Clash Verge 均为其各自所有者的商标。本软件按“现状（AS IS）”提供，不附带任何明示或暗示的担保，部署与使用风险由使用者自行承担。
