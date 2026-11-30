# SEC-001 生产重封与真实升级验收运行手册（草案）

- **状态：`decision/blocked`**
- **阻塞原因：** 尚未取得生产授权、可恢复快照、完整备份、维护窗口及回滚负责人；当前证据只证明离线/隔离验证，不证明生产重封、真实升级或真实机器保护验收通过。
- **适用源码：** 仓库主干（实际执行前以检出提交与受控包摘要为准）。
- **执行环境：** Windows 11 x64、64 位 Windows PowerShell 5.1。
- **本草案中的所有生产命令均为“仅获授权后执行”，本仓库离线维护阶段未在生产环境执行。**

> 不得将本草案中的示例路径、计划哈希、包 ID、任务名或证据路径直接当作生产值。执行人必须根据已审阅授权单替换，并核对脚本输出。

## 1. 已验证依据与未覆盖范围

当前离线验证基线（2026-11-30，本地 `.artifacts/` 产物默认被 `.gitignore` 忽略、不随公开仓库分发）：

- 离线全量回归（`scripts/Test.ps1`）：32/32 组、488 断言全部通过、`InputsStable=true`、`PublicRequests=0`、`ProductionActions=0`。
- 隔离取消守卫变异负对照：未变异对照 35/35 通过，移除 `$State.CancelPending` 后变异体按预期被 `Architecture.ps1` 拒绝。

以上记录详见 `docs/validation.md`，均**不是生产证据**。若后续离线基线更新，执行前必须以最新实际回执为准，不得沿用旧数量或路径。

`docs/validation.md` 的“首次运行分层验收”与“完整性验证”章节明确：回环 HTTP 不是公网验收；离屏 UI 不是物理桌面验收；未执行真实公网下载、第三方安装、生产防火墙/任务变更、重启或受保护运行验收；生产安装/回退、真实升级、跨版本首连接、TUN 故障、登录重启、长时稳定和 Cowork VM 仍未覆盖。（此处按章节引用，避免行号漂移。）

`docs/governance/adr-0005-maintenance-composition-and-evidence-lifecycle.md:18-23,34` 要求显式生产 `TrustRoot` 严格验封，取消、失败、Stopped 结果不得作为健康完成证据，并明确生产重封和真实升级仍属 SEC-001。

## 2. 三种执行层级，严禁混用结论

| 层级 | 允许范围 | 可以证明 | 不能证明 |
|---|---|---|---|
| A. Dry-run / 只读预检 | `Setup Detect`、`Install` 不加 `-Execute`、`Reseal` 不加 `-Apply`、更新 `Status`；`Plan/Preview` 只写明确指定的新计划文件 | 参数、依赖状态、计划差异、封印差异、预检拒绝行为 | 生产安装成功、生产封印成功、真实网络或保护通过 |
| B. 隔离临时安装 | 专用临时四根、测试任务名、合成配置、隔离包和独立证据目录 | 安装事务、绑定、三层重封、回滚替身及隔离入口行为 | 生产任务、防火墙、第三方服务、TUN、重启和真实用户数据安全 |
| C. 真实机器验收 | 经授权的生产四根、真实账号、真实依赖、真实网络及系统边界 | 对应实际执行且有完整证据的项目 | 未执行矩阵项；不得以 A/B 层结果替代 |

`Stage.ps1`/`Rollback.ps1` 只处理 `.artifacts` 下的隔离副本，**不是现有安装的就地升级/回退工具**，见 `docs/architecture.md:23`。

## 3. 授权单与开工门禁

### 3.1 必须填写

| 字段 | 批准内容 | 实际填写 |
|---|---|---|
| 授权编号 | `<AUTH-ID>` | 待填写 |
| 授权人/时间 | 姓名、角色、UTC 与本地时间 | 待填写 |
| 目标机器 | 机器标识、Windows 版本、是否生产 | 待填写 |
| 目标账号 | 普通用户 SID、管理员执行账号；不得记录密码 | 待填写 |
| 变更范围 | 首装/代码安装/保护代次升级/重封/回滚；明确不包含项 | 待填写 |
| 四根 | `CodeRoot`、`TrustRoot`、`StateRoot`、`UserDataRoot` | 待填写 |
| 候选包 | `PackagePath`、`PackageId`、包清单 SHA256、来源 | 待填写 |
| 快照 | 快照 ID、创建时间、可恢复验证人 | 待填写 |
| 备份 | 四根、清单、绑定、任务/防火墙导出及私有配置备份位置 | 待填写 |
| 维护窗口 | 开始、最晚结束、最晚必须启动回滚的时间 | 待填写 |
| 执行人/复核人 | 两人姓名及联系方式 | 待填写 |
| **回滚负责人** | 唯一当班负责人、替补、授权范围 | 待填写 |
| 网络范围 | 公网/CDN/代理/断网/弱网分别是否获准 | 待填写 |
| 系统范围 | 防火墙、计划任务、第三方服务、重启、TUN、Cowork VM 分别是否获准 | 待填写 |
| 证据根 | 私有访问控制目录，例如 `<EvidenceRoot>` | 待填写 |
| 停止条件 | 采用第 4 节，另加现场条件 | 待填写 |

任一项缺失、含糊或未经授权，相关步骤保持 **`decision/blocked`**。

### 3.2 快照和备份验收

1. 快照必须覆盖系统配置及生产四根所在卷；记录快照 ID，并由非执行人确认可恢复。
2. 备份至少包括：`TrustRoot` 的 `guard-settings.json`、`protected-claude.json`、`protected-firefox.json`、`protection-admission.json`、`admission-policy.json`、`guard-continuity-policy.json`；`StateRoot` 的 `install-binding.json`、现有升级/安装事务 journal；`CodeRoot` 全量运行文件；`UserDataRoot` 中授权范围内的用户数据；自有计划任务、防火墙规则及第三方服务当前状态。
3. 私有清单、SID、任务 XML、订阅、节点、凭据和原始日志只能进入受控私有证据区，不得复制到公开仓库，见 `docs/prerequisites.md:44-56`。
4. `Install.ps1` 自身只备份部分绑定、清单和代码，见 `scripts/Install.ps1:187-230`；它**不能替代整机快照和完整备份**。
5. 生产重封禁止 `-SkipBackup`；该参数仅用于可丢弃合成目录，见 `scripts/Reseal.ps1:30-34`。

## 4. 全局停止条件

出现以下任一情况，立即停止后续变更，保留现场并通知回滚负责人：

1. 授权、快照、备份、维护窗口或回滚负责人任一无效。
2. 实际机器、账号、四根、包 ID、包摘要、计划哈希与授权单不符。
3. 四根存在嵌套、重解析点、硬链接、绑定所有者不符或包绑定不符。
4. 检测到非本工程所有的防火墙规则、计划任务或恢复 journal，脚本拒绝继续。
5. 计划过期、输入漂移、源码变化、摘要不符、签名不符或审批边界不符。
6. 安装绑定、三层封印、准入代次、路由或 `ValidateOnly` 任一失败。
7. 出现未授权公网请求、第三方安装、生产任务/服务/防火墙修改或进程终止。
8. UAC 取消、权限不足、普通用户意外获得生产写权限。
9. 证据无法落盘、时间超过最晚回滚点、自动回滚失败或回滚后仍不健康。
10. 真实结果未知、被取消、Stopped、超时或无法判定时，不得记为通过。

**不得通过结束进程、删除目录、删除任务或降低保护来“修复”失败。** `Update-GuardProtection.ps1` 自身明确不会终止受保护进程，见 `src/updates/Update-GuardProtection.ps1:104-111`。

## 5. 通用输入和证据记录模板

```powershell
$Project       = '<已审阅源码根>'
$InstallRoot   = '<Setup 安装根>'
$PackagePath   = '<已验证候选包路径>'
$CodeRoot      = '<生产或隔离 CodeRoot>'
$TrustRoot     = '<生产或隔离 TrustRoot>'
$StateRoot     = '<生产或隔离 StateRoot>'
$UserDataRoot  = '<生产或隔离 UserDataRoot>'
$PlanPath      = '<新的私有计划文件路径>'
$ApprovalPath  = '<私有批准文件路径>'
$DownloadRoot  = '<非源码目录的私有下载根>'
$JournalPath   = '<脚本实际返回的事务 journal>'
$ReviewedSha256 = '<人工复核后的计划 SHA256>'
$EvidenceRoot  = '<私有证据根>'
```

每一步统一记录：

| 字段 | 内容 |
|---|---|
| 步骤/场景/层级 | 例如 `REAL-UPGRADE-03` |
| 输入 | 机器、账号、四根、包、计划、网络及系统前置状态 |
| 命令 | 本文对应命令及实际替换后的完整参数 |
| 预期结果 | 下列步骤中的预期结果 |
| **实际结果** | **待执行填写；未知不得留空为“通过”** |
| 退出码/输出 | 原始退出码、JSON 摘要及错误原因 |
| 证据路径 | `<EvidenceRoot>\<步骤ID>\...` |
| 开始/结束时间 | UTC 和本地时间 |
| 回滚动作 | 对应第 6—10 节 |
| 执行人/复核人 | 签名和时间 |

## 6. A 层：Dry-run 与只读准备

### A1. 依赖检测

- **输入：** `$InstallRoot`；默认任务名 `ClaudeBodyguard`。
- **命令：**

```powershell
Set-Location $Project
.\scripts\Setup.ps1 -Operation Detect -InstallRoot $InstallRoot
```

- **预期：** 返回逐项依赖状态；不下载、不创建安装目录。默认 `Detect` 为只读，见 `scripts/Setup.ps1:1-7,52-58`。
- **实际结果：** 待执行填写；当前 `blocked`。
- **证据：** `<EvidenceRoot>\A1-detect.json`、控制台转录、四根变更前后快照。
- **回滚：** 无脚本内生产回滚；若出现任何意外写入，停止并按快照/备份流程处理。

### A2. 生成计划

- **输入：** 全新 `$PlanPath`、同一 `$InstallRoot`。
- **命令：**

```powershell
.\scripts\Setup.ps1 -Operation Plan `
  -InstallRoot $InstallRoot -PlanPath $PlanPath
```

- **预期：** 只创建指定计划；返回 `PlanSha256`、依赖和四根。`Plan` 会写计划文件，不能称为完全无写入，见 `scripts/Setup.ps1:59-72`。
- **证据：** `<EvidenceRoot>\A1-plan.json`、控制台回执、计划文件 SHA256。
- **回滚：** 不执行部署；计划文件按私有证据保留策略处理，不得覆盖旧计划。

### A3. 安装预检

- **输入：** 已验证包及四个显式根。
- **命令：**

```powershell
.\scripts\Install.ps1 `
  -PackagePath $PackagePath `
  -CodeRoot $CodeRoot -TrustRoot $TrustRoot `
  -StateRoot $StateRoot -UserDataRoot $UserDataRoot `
  -ReleaseId '<授权发布标识>'
```

- **预期：** 返回 `Installed=False; Code=preflight-ok; ProductionActions=0`，不写文件、不启停任务。
- **依据：** `scripts/Install.ps1:21-30,176-185`。
- **回滚：** 无需系统回滚；若预检失败，不添加 `-Execute` 重试，先调查。

### A4. 三层重封预演

- **输入：** 当前 `CodeRoot`、`TrustRoot`。
- **命令：**

```powershell
.\scripts\Reseal.ps1 -CodeRoot $CodeRoot -TrustRoot $TrustRoot
```

- **预期：** 有差异时 `Applied=False; Reason=dry-run; Changes=<n>`；无差异时 `Applied=False; Reason=already-current; Changes=0`；不写清单、不创建重封备份。
- **证据：** `<EvidenceRoot>\A4-reseal-dry-run.txt`，保存 Before/After 摘要报告。
- **回滚：** 无写入则无需回滚；摘要不符或 `ExpectedCount` 不匹配则停止。脚本不会用重封掩盖清单内容变化，见 `scripts/Reseal.ps1:567-574,591-613`。

### A5. 当前保护状态与升级计划预览

```powershell
& "$CodeRoot\Update-GuardProtection.ps1" -Action Status `
  -CodeRoot $CodeRoot -TrustRoot $TrustRoot `
  -StateRoot $StateRoot -UserDataRoot $UserDataRoot

& "$CodeRoot\Update-GuardProtection.ps1" -Action Preview `
  -PlanPath $PlanPath `
  -CodeRoot $CodeRoot -TrustRoot $TrustRoot `
  -StateRoot $StateRoot -UserDataRoot $UserDataRoot
```

- **预期：** `Status` 返回准入代次和健康状态；`Preview` 只写新计划并返回 SHA256、Added/Changed/Removed 和 30 分钟有效期。
- **注意：** `Preview` 会写计划文件；不是完全只读，见 `src/updates/Update-GuardProtection.ps1:52-60`。
- **回滚：** 不执行 `Apply`；保留计划供审阅，过期后重新生成，不能修改哈希继续沿用。

## 7. B 层：隔离临时安装与回滚演练

### 7.1 隔离前提

- 使用专用临时四根，不能包含或指向生产四根。
- 使用合成配置和可丢弃数据。
- 若演练计划任务，只能使用符合脚本约束的 `ClaudeGuardFixture-<32位小写hex>`，见 `scripts/Setup.ps1:34-35`。
- 防火墙、第三方程序发现、签名和服务边界应使用经审阅的测试替身；不得把替身结果写成真实机器通过。
- 本草案不臆造临时目录创建、ACL、快照或替身命令；这些须由隔离测试方案另行批准。

### 7.2 候选包构建、验证和 Stage 演练

**以下是构建/写 `.artifacts` 操作，本任务未执行；只能在获批的隔离准备环境运行。**

```powershell
Set-Location $Project
$package = .\scripts\Build.ps1 `
  -CodeRoot $CodeRoot -StateRoot $StateRoot

.\scripts\Test-Package.ps1 -PackagePath $package.PackagePath

$stage = .\scripts\Stage.ps1 -PackagePath $package.PackagePath

.\scripts\Rollback.ps1 -StageId $stage.StageId
```

- **参数依据：** `Build.ps1:1-18`、`Test-Package.ps1:1-5`、`Stage.ps1:1-11`、`Rollback.ps1:1-20`。
- **预期：** 包文件及宿主绑定验证通过；Stage 位于 `.artifacts/staging/<id>`；Rollback 将其保留到 `.artifacts/retired/<id>`。
- **证据：** `package.json`、包验证输出、`.claude-guard-stage.json`、Stage/Rollback 回执。
- **回滚边界：** 此 `Rollback` 只撤销 Stage 副本，不能回退生产安装。

### 7.3 隔离安装预检与执行

```powershell
.\scripts\Install.ps1 `
  -PackagePath $PackagePath `
  -CodeRoot $CodeRoot -TrustRoot $TrustRoot `
  -StateRoot $StateRoot -UserDataRoot $UserDataRoot `
  -ReleaseId '<隔离 ReleaseId>'

# 仅在隔离安装方案批准后执行：
.\scripts\Install.ps1 `
  -PackagePath $PackagePath `
  -CodeRoot $CodeRoot -TrustRoot $TrustRoot `
  -StateRoot $StateRoot -UserDataRoot $UserDataRoot `
  -ReleaseId '<隔离 ReleaseId>' -Execute
```

- **预期：** 预检返回 `preflight-ok`；执行后返回 `code-and-binding-installed`，绑定读回有效。
- **证据：** 安装输出、`StateRoot\install-binding.json`、脚本返回的 `BackupPath`。
- **边界：** 不修改任务、快捷方式、代理、TUN、DNS、防火墙，见 `scripts/Install.ps1:18-19,376-399`。
- **回滚：** 安装中失败时脚本尝试恢复旧代码和绑定，见 `scripts/Install.ps1:232-312,335-372`；若报告回滚警告，保留现场并恢复快照，不得手工猜测删除。

### 7.4 隔离重封

```powershell
.\scripts\Reseal.ps1 -CodeRoot $CodeRoot -TrustRoot $TrustRoot

# 仅在隔离重封方案批准后执行：
.\scripts\Reseal.ps1 -CodeRoot $CodeRoot -TrustRoot $TrustRoot -Apply
```

- **预期：** 严格按模块封印 → 清单摘要 → 准入门顺序写入；逐层回读，最终 `Applied=True; Reason=applied`。
- **证据：** 返回的 `Backup`、`Before`、`After`，以及 `TrustRoot\reseal-backup-<utc>\backup-index.json`。
- **回滚：** 写盘失败时脚本自动逆序恢复已写清单，见 `scripts/Reseal.ps1:643-787`；若自动恢复失败，使用快照/备份，由回滚负责人按 `backup-index.json` 核验后恢复，禁止跳过备份。

## 8. C 层：真实机器首装、重封、升级与回滚

> **本节全部命令：仅获授权后执行。当前状态均为 `decision/blocked`，实际结果和证据路径待填写。**

### 8.1 生产维护暂停

使用**当前已安装且验封有效**的运行时脚本：

```powershell
& "$CodeRoot\Set-GuardMaintenance.ps1" -Action Status `
  -CodeRoot $CodeRoot -TrustRoot $TrustRoot `
  -StateRoot $StateRoot -UserDataRoot $UserDataRoot

& "$CodeRoot\Set-GuardMaintenance.ps1" -Action Pause `
  -CodeRoot $CodeRoot -TrustRoot $TrustRoot `
  -StateRoot $StateRoot -UserDataRoot $UserDataRoot
```

- **预期：** 返回明确维护状态；无绑定所有者、四根或封印错误。
- **实际结果：** 待填写。
- **证据：** `<EvidenceRoot>\C1-maintenance-before.json`、`C1-pause.json`。
- **回滚：** 若后续不再变更，使用相同四根执行 `-Action Resume`；若 Pause 自身失败，不继续替换代码或清单。
- **依据：** `Set-GuardMaintenance.ps1:1,49-110`。

### 8.2 无依赖、部分依赖、已有依赖首装矩阵

统一先执行 A1/A2，人工审阅计划哈希。默认 `config/dependency-sources.json` 不允许自动安装；下载、第三方安装、部署和 `ProtectedReady` 是不同状态，见 `docs/prerequisites.md:16-22`。

| 场景 | 输入与操作 | 预期 | 实际/证据 | 回滚 |
|---|---|---|---|---|
| 无依赖 | `Detect` 显示必需项缺失；先生成计划 | 不得直接 `Deploy`；缺依赖必须停止 | 待填写；`C2-none-detect.json` | 不部署，保留缺失报告 |
| 部分依赖 | 人工安装/准备缺项，或仅对明确批准的来源执行 Acquire；随后重新 Detect/Plan | 下载成功不等于安装成功；必需项未齐则 Deploy 拒绝 | 待填写；逐项版本、签名、哈希 | 不继续 Deploy；第三方项按其获批卸载/恢复方案处理 |
| 已有依赖 | Detect 确认必需项及私有配置就绪 | 可进入计划审阅和部署，但仍需独立验收 | 待填写；`C2-present-detect.json` | 使用实际部署 journal |

受控下载命令，仅在来源已固定版本、HTTPS 主机、大小、SHA256 和签名发布者且单独获批后使用：

```powershell
.\scripts\Setup.ps1 -Operation Acquire `
  -InstallRoot $InstallRoot -PlanPath $PlanPath `
  -DownloadRoot $DownloadRoot `
  -ApprovedPlanSha256 $ReviewedSha256 -Execute
```

离线缓存验收：

```powershell
.\scripts\Setup.ps1 -Operation Acquire `
  -InstallRoot $InstallRoot -PlanPath $PlanPath `
  -DownloadRoot $DownloadRoot -Offline `
  -ApprovedPlanSha256 $ReviewedSha256 -Execute
```

- **预期：** 缓存也重新验哈希/签名；缺包返回 `offline-package-missing`，不得伪造成功。
- **证据：** `<DownloadRoot>\<PlanId>\*.receipt.json`、控制台结果、`PublicRequests`。
- **回滚：** 不进入 Deploy；保留 `.partial` 和回执供调查，不用未知缓存重试。

生产 Deploy：

```powershell
.\scripts\Setup.ps1 -Operation Deploy `
  -InstallRoot $InstallRoot -PlanPath $PlanPath `
  -ApprovedPlanSha256 $ReviewedSha256 -Execute
```

- **预期：** 仅在重新检测依赖和配置完整、计划未漂移后执行；已有绑定不会被当作普通首装覆盖。
- **证据：** 返回的 `RecoveryPath`、`StateRoot\setup-transactions\<PlanId>\journal.json`。
- **回滚：**

```powershell
.\scripts\Setup.ps1 -Operation Rollback `
  -InstallRoot $InstallRoot -JournalPath $JournalPath -Execute
```

- **注意：** `Deploy` 需要显式管理员 PowerShell，且不负责获取依赖或安装第三方，见 `scripts/Setup.Deploy.ps1:1,12-13`；已有安装要求单独审阅 `Update-GuardProtection` 计划，见 `scripts/Setup.Deploy.ps1:24-40`。

### 8.3 生产代码安装/替换

```powershell
.\scripts\Install.ps1 `
  -PackagePath $PackagePath `
  -CodeRoot $CodeRoot -TrustRoot $TrustRoot `
  -StateRoot $StateRoot -UserDataRoot $UserDataRoot `
  -ReleaseId '<已授权 ReleaseId>'
```

预检与包绑定完全一致后，才允许重复同一命令并添加 `-Execute`。

- **预期：** 候选包、四根和绑定校验通过；旧代码/绑定可恢复；安装后绑定有效。
- **实际结果：** 待填写。
- **证据：** `<EvidenceRoot>\C3-install-preflight.txt`、`C3-install-execute.txt`、返回的 `BackupPath`。
- **回滚：** 优先使用脚本自动恢复结果；已完成安装后的反向迁移没有单独的一键 `Install -Rollback` 参数，必须按授权快照/备份和实际 `BackupPath` 制定恢复步骤。**不得把 `scripts\Rollback.ps1` 用于此处。**

### 8.4 生产三层重封

先按 A4 对生产根预演，复核变更字段，再执行：

```powershell
.\scripts\Reseal.ps1 -CodeRoot $CodeRoot -TrustRoot $TrustRoot -Apply
```

- **输入：** 已安装目标代码、当前生产清单、完整快照和备份。
- **预期：** 三层顺序正确、逐层回读通过；`admission-policy.json` 和不应变化的连续性策略保持原摘要。
- **实际结果：** 待填写。
- **证据：** `<EvidenceRoot>\C4-reseal-before.txt`、`C4-reseal-apply.txt`、实际 `reseal-backup-<utc>\backup-index.json`。
- **回滚：** 自动回滚失败或终检失败时立即停止；由回滚负责人依据备份索引和快照恢复。生产禁止 `-SkipBackup`。
- **边界：** Reseal 不修改 `StateRoot`、任务或守卫进程，见 `scripts/Reseal.ps1:16-22`。

### 8.5 真实保护代次升级

先执行 A5，人工审阅 Added/Changed/Removed、ExpectedBefore 和 SHA256；在 30 分钟有效期内：

```powershell
& "$CodeRoot\Update-GuardProtection.ps1" -Action Apply `
  -PlanPath $PlanPath -ReviewedSha256 $ReviewedSha256 `
  -CodeRoot $CodeRoot -TrustRoot $TrustRoot `
  -StateRoot $StateRoot -UserDataRoot $UserDataRoot
```

- **预期：** 管理员同意、计划未过期、输入未漂移、无受保护进程运行；输出提交结果及 `Maintenance` journal 路径。
- **实际结果：** 待填写。
- **证据：** `<EvidenceRoot>\C5-update-plan.json`、`C5-update-apply.json`、脚本输出的维护 journal。
- **回滚：**

```powershell
& "$CodeRoot\Update-GuardProtection.ps1" -Action Rollback `
  -JournalPath $JournalPath `
  -CodeRoot $CodeRoot -TrustRoot $TrustRoot `
  -StateRoot $StateRoot -UserDataRoot $UserDataRoot
```

- **预期：** 只接受本工程所有的精确恢复 journal；恢复旧准入代次和任务维护状态。
- **停止条件：** journal 外来、摘要不符、输入已变化、准入门非 active 或恢复失败，均不得强行 Resume。
- **依据：** `Update-GuardProtection.ps1:62-138`。

**重要决策点：** 当前源码分别提供代码/绑定安装、三层重封和准入代次更新，但没有经真实生产验收的一键“代码升级＋重封＋代次升级＋系统边界迁移”命令。不得自行拼接后宣称完整升级已验证。完整生产升级编排及跨版本顺序仍为 **`decision/blocked`**，须在隔离同版本/跨版本 fixture 中先证明计划不会失效、维护可暂停/恢复、绑定与封印始终匹配。

### 8.6 验证、恢复维护和路由

```powershell
.\scripts\Setup.ps1 -Operation Validate -InstallRoot $InstallRoot

& "$CodeRoot\Start-ClaudeProtected.ps1" -Role Desktop -ValidateOnly `
  -CodeRoot $CodeRoot -TrustRoot $TrustRoot `
  -StateRoot $StateRoot -UserDataRoot $UserDataRoot

& "$CodeRoot\Start-ClaudeProtected.ps1" -Role CLI -ValidateOnly `
  -CodeRoot $CodeRoot -TrustRoot $TrustRoot `
  -StateRoot $StateRoot -UserDataRoot $UserDataRoot

& "$CodeRoot\Start-ClaudeFirefox.ps1" -ValidateOnly `
  -CodeRoot $CodeRoot -TrustRoot $TrustRoot `
  -StateRoot $StateRoot -UserDataRoot $UserDataRoot

& "$CodeRoot\Verify-ClaudeClashRoute.ps1" `
  -CodeRoot $CodeRoot -TrustRoot $TrustRoot `
  -StateRoot $StateRoot -UserDataRoot $UserDataRoot
```

- **预期：** 部署验证及三入口均成功；路由结果 `Healthy=True`，并记录 `Code`、`Tun`、`ObservedUtc`。
- **证据：** `<EvidenceRoot>\C6-validate.json`、三个入口输出、`C6-route.json`。
- **回滚：** 任一失败，不 Resume 为正常生产；回到对应 Install/Setup/Update journal 或快照恢复。
- **边界：** 路由脚本只声明当前自有 TLS 路由和 TUN 前提观察，不证明 VM 或永久路由，见 `Verify-ClaudeClashRoute.ps1:54-59`。

全部通过并由复核人签字后：

```powershell
& "$CodeRoot\Set-GuardMaintenance.ps1" -Action Resume `
  -CodeRoot $CodeRoot -TrustRoot $TrustRoot `
  -StateRoot $StateRoot -UserDataRoot $UserDataRoot
```

记录 Resume 后再次 `Status`；失败则保持维护并启动回滚决策。

## 9. 权限、网络及系统边界验收矩阵

以下每项都必须单独填写“输入/命令或人工操作/预期/实际/证据/回滚”。没有已核实项目命令的项目不得臆造。

| 场景 | 已核实操作或命令 | 预期结果 | 实际结果与证据路径 | 回滚动作 |
|---|---|---|---|---|
| 普通用户 | 在普通用户 PowerShell 执行 A1、A3、A4 | 只读/预检可用；生产 Deploy/Apply 不得静默提升 | 待填写；`M-permission-standard.txt` | 不变更系统；若出现意外写入立即停止 |
| 管理员 | 使用显式提升的 Windows PowerShell 5.1 执行获批 Deploy/Apply | 管理员检查通过，操作仍受计划和 journal 约束 | 待填写；`M-permission-admin.txt` | 对应 Setup/Update journal |
| UAC 取消 | 人工在 UAC 提示选择取消 | 视为未授权/未完成，不得记为通过或自动重试 | **`decision/blocked`**；项目无自动 UAC 提升命令 | 确认无部分变更；必要时检查 journal/快照 |
| 公网 | 获批后执行 Acquire，保存 receipt | 仅批准 HTTPS 主机、固定哈希和大小预算；结果可追溯 | 待填写；`M-network-public.json` | 不部署失败载荷；保留回执 |
| CDN/重定向 | 使用已审阅来源执行 Acquire | 重定向目标仍在允许主机且不超过预算，否则拒绝 | 待填写；`M-network-cdn.json` | 不使用未批准重定向载荷 |
| 代理 | 记录系统代理后执行同一 Acquire | 当前实现 `HttpClientHandler.UseProxy=$false`，见 `Setup.Acquire.ps1:49-52`；不得宣称支持自动走代理 | **`decision/blocked`**，若环境必须代理则来源/实现需另行决策 | 不修改系统代理绕过限制 |
| 断网 | 获批隔离网络后使用 `-Offline` 和已有缓存 | 有有效缓存可复验；无缓存返回 `offline-package-missing` | 待填写；`M-network-offline.json` | 不进入 Deploy |
| 弱网 | 在获批准网络损伤环境重复 Acquire | 超时/重试有界，无无限等待或未完成载荷被接受 | **`decision/blocked`**；无专用弱网参数，人工网络方案待批准 | 保留 `.partial`/receipt，不部署 |
| 防火墙 | Setup Deploy/Validate；检查事务 journal | 只修改本工程自有规则；发现外来规则即拒绝 | 待填写；`M-firewall-journal.json` | `Setup -Operation Rollback ... -Execute` |
| 计划任务 | 使用授权任务名；生产默认 `ClaudeBodyguard` | 只注册/恢复自有任务；普通用户不得越权 | 待填写；任务前后私有导出及 journal | 同一 Setup journal 精确恢复 |
| 第三方服务 | 人工记录 Clash Verge/`clash-verge-service` 状态并做路由验证 | 服务真实健康；下载或部署成功不代替服务验收 | **`decision/blocked`**；无通用第三方服务启停验收命令 | 按单独获批的服务恢复方案，不臆造 `Restart-Service` |
| 重启 | 授权窗口内人工重启，之后重复 Status、三入口和路由验证 | 登录后绑定、任务、封印、路由均健康 | **`decision/blocked`**；不得由本草案自动重启 | 启动失败则维护/快照恢复，保留启动证据 |
| TUN 正常/故障 | `Verify-ClaudeClashRoute.ps1`，故障注入方案另批 | 正常时 Healthy；故障时 fail-closed，不伪造通过 | **`decision/blocked`**；无自动 TUN 故障注入命令 | 恢复获批 TUN 配置并复验 |
| Cowork VM | VM 快照、四根和真实边界方案另批 | 独立 VM 内完成同等安装、升级、回滚、重启和路由验收 | **`decision/blocked`**；当前路由证明明确不含 VM 断言 | 恢复 VM 快照，保留私有证据 |

## 10. 首装、升级、重封、回滚完成判定

只有同时满足以下条件，才能把对应单项从 `decision/blocked` 改为 `passed`：

1. 授权单、快照、备份、维护窗口和回滚负责人完整。
2. 使用当前脚本真实参数执行，输入、命令、退出码和输出完整保存。
3. 实际结果与预期一致，无取消、未知、Stopped 或缺失证据。
4. 包、四根、安装绑定、三层封印、准入代次和计划哈希一致。
5. 三入口 `ValidateOnly`、部署 Validate、路由及维护 Resume 后 Status 均通过。
6. 回滚至少在实际目标环境完成一次获批演练，并证明恢复后同样健康。
7. 普通用户/管理员/UAC、依赖、网络和系统矩阵中未执行的项目仍明确标为 `blocked/not-tested`，不得写成整体生产验收通过。

## 11. 当前结论

- 离线回归和变异负对照可保留为准备证据，但不能替代真实机器结果。
- **生产重封：`decision/blocked`。**
- **真实代码升级及完整组合升级：`decision/blocked`。**
- **真实准入代次 Apply/Rollback：`decision/blocked`。**
- **公网/CDN/代理/弱网、UAC 取消、第三方服务、重启、TUN 故障和 Cowork VM：`decision/blocked`。**
- 本草案不构成生产授权，也未产生任何真实机器验收结果。
