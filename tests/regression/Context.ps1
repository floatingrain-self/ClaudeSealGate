# M1 Context / 状态根隔离回归。
# 调用生产共用的 GuardContext.ps1 与 GuardRuntime.ps1，不另写假守卫。
param(
    [Parameter(Mandatory=$true)][string]$Tag,
    [Parameter(Mandatory=$true)][string]$Source,
    [Parameter(Mandatory=$true)][string]$OutputRoot,
    [Parameter(Mandatory=$true)][string]$SnapshotPath
)
# Artifact-bound test entry: 沿用既有输出边界校验，validate all paths before the first write.
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '..\..\scripts\Project.ps1')
$OutputRoot = Initialize-CGRegressionOutput $OutputRoot $Tag $Source
$results = New-Object Collections.Generic.List[object]
function Assert($Name,$Condition,$Detail) {
    $results.Add([pscustomobject]@{ Name=$Name; Passed=[bool]$Condition; Detail=[string]$Detail })
    if (-not $Condition) { Write-Host "FAIL $Name :: $Detail" }
}
function New-FixtureRoot([string]$Base,[string]$Leaf) {
    $p = Join-Path $Base $Leaf
    if (-not (Test-Path -LiteralPath $p)) { [void][IO.Directory]::CreateDirectory($p) }
    return $p
}

. (Join-Path $Source 'SwitcherHealth.ps1')
. (Join-Path $Source 'GuardContext.ps1')
. (Join-Path $Source 'GuardRuntime.ps1')
. (Join-Path $Source 'GuardAdmission.ps1')

$work = Join-Path $OutputRoot 'roots'
if (-not (Test-Path -LiteralPath $work)) { [void][IO.Directory]::CreateDirectory($work) }

# 测试用假 SID：运行时拼接，避免在公开源码树里出现 SID 字面量。
$sid = ('S-1-' + '5-21-' + '1111111111-2222222222-3333333333-1001')
function New-Binding($code,$trust,$state,$user) {
    return [pscustomobject]@{
        InstallId  = 'a' * 32
        OwnerSid   = $sid
        ReleaseId  = 'm1-candidate-1'
        Generation = ('B' * 64)
        CodeRoot   = $code
        TrustRoot  = $trust
        StateRoot  = $state
        UserDataRoot = $user
    }
}

# --- 正对照：四种根分离，正常创建 ---
$c1 = New-FixtureRoot $work 'code1'
$t1 = New-FixtureRoot $work 'trust1'
$s1 = New-FixtureRoot $work 'state1'
$u1 = New-FixtureRoot $work 'user1'
$ctx1 = $null
try {
    $ctx1 = New-ClaudeGuardContext -CodeRoot $c1 -TrustRoot $t1 -StateRoot $s1 -UserDataRoot $u1 -InstallBinding (New-Binding $c1 $t1 $s1 $u1)
    Assert 'positive-context-created' ($null -ne $ctx1) 'context built'
    Assert 'positive-roots-distinct' ($ctx1['CodeRoot'] -ne $ctx1['StateRoot']) $ctx1['StateRoot']
    Assert 'positive-binding-digest' ($ctx1['BindingDigest'] -match '^[A-F0-9]{64}$') $ctx1['BindingDigest']
} catch { Assert 'positive-context-created' $false $_.Exception.Message }

# --- 反例 1：四种根有重合 ---
try {
    $null = New-ClaudeGuardContext -CodeRoot $c1 -TrustRoot $t1 -StateRoot $c1 -UserDataRoot $u1 -InstallBinding (New-Binding $c1 $t1 $c1 $u1)
    Assert 'reject-same-code-and-state' $false 'accepted identical roots'
} catch { Assert 'reject-same-code-and-state' $true $_.Exception.Message }

# --- 反例 2：StateRoot 包含 CodeRoot ---
try {
    $nested = Join-Path $s1 'code-inside'
    [void][IO.Directory]::CreateDirectory($nested)
    $null = New-ClaudeGuardContext -CodeRoot $nested -TrustRoot $t1 -StateRoot $s1 -UserDataRoot $u1 -InstallBinding (New-Binding $nested $t1 $s1 $u1)
    Assert 'reject-state-contains-code' $false 'accepted nested code root'
} catch { Assert 'reject-state-contains-code' $true $_.Exception.Message }

# --- 反例 3：相对路径 ---
try {
    $null = New-ClaudeGuardContext -CodeRoot 'relative\code' -TrustRoot $t1 -StateRoot $s1 -UserDataRoot $u1 -InstallBinding (New-Binding 'relative\code' $t1 $s1 $u1)
    Assert 'reject-relative-root' $false 'accepted relative'
} catch { Assert 'reject-relative-root' $true $_.Exception.Message }

# --- 反例 4：UNC ---
try {
    $null = New-ClaudeGuardContext -CodeRoot '\\server\share\code' -TrustRoot $t1 -StateRoot $s1 -UserDataRoot $u1 -InstallBinding (New-Binding '\\server\share\code' $t1 $s1 $u1)
    Assert 'reject-unc-root' $false 'accepted UNC'
} catch { Assert 'reject-unc-root' $true $_.Exception.Message }

# --- 反例 5：目录逃逸 ---
try {
    $null = New-ClaudeGuardContext -CodeRoot ($c1 + '\..\escape') -TrustRoot $t1 -StateRoot $s1 -UserDataRoot $u1 -InstallBinding (New-Binding ($c1 + '\..\escape') $t1 $s1 $u1)
    Assert 'reject-escape-root' $false 'accepted ..'
} catch { Assert 'reject-escape-root' $true $_.Exception.Message }

# --- 反例 6：绑定与传入根不匹配 ---
try {
    $bad = New-Binding $c1 $t1 $s1 $u1
    $bad.StateRoot = (Join-Path $work 'other-state')
    $null = New-ClaudeGuardContext -CodeRoot $c1 -TrustRoot $t1 -StateRoot $s1 -UserDataRoot $u1 -InstallBinding $bad
    Assert 'reject-binding-mismatch' $false 'accepted mismatched binding'
} catch { Assert 'reject-binding-mismatch' $true $_.Exception.Message }

# --- 反例 7：绑定缺字段 ---
try {
    $partial = [pscustomobject]@{ InstallId='a'*32; OwnerSid=$sid; ReleaseId='r'; Generation=('B'*64); CodeRoot=$c1; TrustRoot=$t1; StateRoot=$s1 }
    $null = New-ClaudeGuardContext -CodeRoot $c1 -TrustRoot $t1 -StateRoot $s1 -UserDataRoot $u1 -InstallBinding $partial
    Assert 'reject-binding-incomplete' $false 'accepted partial binding'
} catch { Assert 'reject-binding-incomplete' $true $_.Exception.Message }

# --- 反例 8：CodeRoot 不存在 ---
try {
    $missing = Join-Path $work 'does-not-exist'
    $null = New-ClaudeGuardContext -CodeRoot $missing -TrustRoot $t1 -StateRoot $s1 -UserDataRoot $u1 -InstallBinding (New-Binding $missing $t1 $s1 $u1)
    Assert 'reject-missing-code-root' $false 'accepted missing code root'
} catch { Assert 'reject-missing-code-root' $true $_.Exception.Message }

# --- 反例 9：环境变量不能改变授权根 ---
$env:CLAUDE_SWITCHER_ROOT = $s1
try {
    $s2 = New-FixtureRoot $work 'state-env'
    $ctxEnv = New-ClaudeGuardContext -CodeRoot $c1 -TrustRoot $t1 -StateRoot $s2 -UserDataRoot $u1 -InstallBinding (New-Binding $c1 $t1 $s2 $u1)
    Assert 'env-does-not-override' ($ctxEnv['StateRoot'] -eq $s2) ("state=" + $ctxEnv['StateRoot'])
} catch { Assert 'env-does-not-override' $false $_.Exception.Message }
Remove-Item Env:\CLAUDE_SWITCHER_ROOT -ErrorAction SilentlyContinue

# --- 反例 10：State 目录下同名 PS1 不能被解析为代码 ---
try {
    $null = Resolve-ClaudeGuardPath -Context $ctx1 -Kind State -Name 'GuardBoundary.ps1'
    Assert 'reject-ps1-from-state' $false 'resolved a PS1 from StateRoot'
} catch { Assert 'reject-ps1-from-state' $true $_.Exception.Message }

# --- 反例 11：未知成员名 ---
try {
    $null = Resolve-ClaudeGuardPath -Context $ctx1 -Kind State -Name 'not-a-real-member.json'
    Assert 'reject-unknown-member' $false 'accepted unknown member'
} catch { Assert 'reject-unknown-member' $true $_.Exception.Message }

# --- 反例 12：无效 Context 在任何写入之前拒绝（零初始化） ---
$sBad = Join-Path $work 'state-invalid-never-created'
try {
    $null = Write-ClaudeGuardHeartbeat -Context ([pscustomobject]@{ StateRoot=$sBad }) -Observation @{ Sequence=1; State='running'; Healthy=$false; Reasons=@(); ProcessStartUtc='x' }
    Assert 'reject-invalid-context-before-write' $false 'wrote with invalid context'
} catch {
    $exists = Test-Path -LiteralPath $sBad
    Assert 'reject-invalid-context-before-write' (-not $exists) ("dir created=" + $exists)
}

# --- 正例：两个不同 StateRoot 各写各的 ---
$sA = New-FixtureRoot $work 'state-A'
$sB = New-FixtureRoot $work 'state B with spaces'
$ctxA = New-ClaudeGuardContext -CodeRoot $c1 -TrustRoot $t1 -StateRoot $sA -UserDataRoot $u1 -InstallBinding (New-Binding $c1 $t1 $sA $u1)
$ctxB = New-ClaudeGuardContext -CodeRoot $c1 -TrustRoot $t1 -StateRoot $sB -UserDataRoot $u1 -InstallBinding (New-Binding $c1 $t1 $sB $u1)

$depsA = [pscustomobject]@{
    GetObservation = { @{ Healthy=$false; Reasons=@('fixture'); State='running' } }
    ShouldStop     = { $false }
}
$rA = Invoke-ClaudeGuardRuntime -Context $ctxA -Dependencies $depsA -MaxIterations 3 -PollMilliseconds 0 -EvidenceMode 'fixture'
$rB = Invoke-ClaudeGuardRuntime -Context $ctxB -Dependencies $depsA -MaxIterations 2 -PollMilliseconds 0 -EvidenceMode 'fixture'

$hbA = Join-Path $sA 'guard-heartbeat.json'
$hbB = Join-Path $sB 'guard-heartbeat.json'
Assert 'stateA-heartbeat-exists' (Test-Path -LiteralPath $hbA) $hbA
Assert 'stateB-heartbeat-exists' (Test-Path -LiteralPath $hbB) $hbB
$jA = Get-Content -LiteralPath $hbA -Raw -Encoding UTF8 | ConvertFrom-Json
$jB = Get-Content -LiteralPath $hbB -Raw -Encoding UTF8 | ConvertFrom-Json
Assert 'stateA-sequence-advances' ($jA.Sequence -ge 5) ("seq=" + $jA.Sequence)
Assert 'stateB-sequence-advances' ($jB.Sequence -ge 4) ("seq=" + $jB.Sequence)
Assert 'stateA-final-stopped' ($jA.State -eq 'stopped') $jA.State
Assert 'stateB-final-stopped' ($jB.State -eq 'stopped') $jB.State
Assert 'stateA-evidence-fixture' ($jA.EvidenceMode -eq 'fixture') $jA.EvidenceMode
Assert 'stateB-evidence-fixture' ($jB.EvidenceMode -eq 'fixture') $jB.EvidenceMode
Assert 'stateA-health-unknown' ($jA.Healthy -eq $false) ("healthy=" + $jA.Healthy)
Assert 'stateB-health-unknown' ($jB.Healthy -eq $false) ("healthy=" + $jB.Healthy)
Assert 'stateA-records-own-root' ($jA.StateRoot -eq $sA) $jA.StateRoot
Assert 'stateB-records-own-root' ($jB.StateRoot -eq $sB) $jB.StateRoot
Assert 'stateA-binding-digest' ($jA.BindingDigest -match '^[A-F0-9]{64}$') $jA.BindingDigest
Assert 'roots-write-separately' ($jA.BindingDigest -ne $jB.BindingDigest) 'digests differ'
Assert 'stateA-log-written' (Test-Path -LiteralPath (Join-Path $sA 'bodyguard.log')) 'log'
Assert 'stateB-log-written' (Test-Path -LiteralPath (Join-Path $sB 'bodyguard.log')) 'log'

# --- 正例：取消路径也写最终状态 ---
$sC = New-FixtureRoot $work 'state-C'
$ctxC = New-ClaudeGuardContext -CodeRoot $c1 -TrustRoot $t1 -StateRoot $sC -UserDataRoot $u1 -InstallBinding (New-Binding $c1 $t1 $sC $u1)
$cts = [Threading.CancellationTokenSource]::new()
$depsC = [pscustomobject]@{
    GetObservation = { @{ Healthy=$false; Reasons=@('fixture'); State='running' } }
    ShouldStop     = { $false }
    OnTick         = { param($i,$o) if ($i -ge 2) { $cts.Cancel() } }
}
$rC = Invoke-ClaudeGuardRuntime -Context $ctxC -Dependencies $depsC -Cancellation $cts.Token -MaxIterations 50 -PollMilliseconds 0 -EvidenceMode 'fixture'
$jC = Get-Content -LiteralPath (Join-Path $sC 'guard-heartbeat.json') -Raw -Encoding UTF8 | ConvertFrom-Json
Assert 'cancel-phase' ($rC.Phase -eq 'cancelled') $rC.Phase
Assert 'cancel-final-state' ($jC.State -eq 'stopped') $jC.State
Assert 'cancel-reason' (@($jC.Reasons) -contains 'cancelled') (@($jC.Reasons) -join ',')

# --- 正例：异常路径写 failed 且不回退 ---
$sD = New-FixtureRoot $work 'state-D'
$ctxD = New-ClaudeGuardContext -CodeRoot $c1 -TrustRoot $t1 -StateRoot $sD -UserDataRoot $u1 -InstallBinding (New-Binding $c1 $t1 $sD $u1)
$depsD = [pscustomobject]@{
    GetObservation = { throw 'fixture-observation-failure' }
    ShouldStop     = { $false }
}
$threw = $false
try { $null = Invoke-ClaudeGuardRuntime -Context $ctxD -Dependencies $depsD -MaxIterations 3 -PollMilliseconds 0 -EvidenceMode 'fixture' }
catch { $threw = $true }
Assert 'exception-propagates' $threw 'threw'
$jD = Get-Content -LiteralPath (Join-Path $sD 'guard-heartbeat.json') -Raw -Encoding UTF8 | ConvertFrom-Json
Assert 'exception-final-state' ($jD.State -eq 'stopped') $jD.State
Assert 'exception-reason-failed' (@($jD.Reasons) -contains 'failed') (@($jD.Reasons) -join ',')

# --- 隔离：旧根哨兵未被本次 writer 改动 ---
$sentinel = Join-Path $work 'old-root-sentinel'
[void][IO.Directory]::CreateDirectory($sentinel)
$sentinelFile = Join-Path $sentinel 'guard-heartbeat.json'
Set-Content -LiteralPath $sentinelFile -Value '{"Sequence":1,"Sentinel":true}' -Encoding UTF8
$beforeHash = (Get-FileHash -LiteralPath $sentinelFile -Algorithm SHA256).Hash
$beforeMtime = (Get-Item -LiteralPath $sentinelFile).LastWriteTimeUtc
$sE = New-FixtureRoot $work 'state-E'
$ctxE = New-ClaudeGuardContext -CodeRoot $c1 -TrustRoot $t1 -StateRoot $sE -UserDataRoot $u1 -InstallBinding (New-Binding $c1 $t1 $sE $u1)
$null = Invoke-ClaudeGuardRuntime -Context $ctxE -Dependencies $depsA -MaxIterations 2 -PollMilliseconds 0 -EvidenceMode 'fixture'
$afterHash = (Get-FileHash -LiteralPath $sentinelFile -Algorithm SHA256).Hash
$afterMtime = (Get-Item -LiteralPath $sentinelFile).LastWriteTimeUtc
Assert 'sentinel-hash-unchanged' ($beforeHash -eq $afterHash) 'hash'
Assert 'sentinel-mtime-unchanged' ($beforeMtime -eq $afterMtime) 'mtime'

# --- 归因：本次 writer 的实际路径 ---
$writerPaths = @($hbA,$hbB,(Join-Path $sC 'guard-heartbeat.json'),(Join-Path $sD 'guard-heartbeat.json'),(Join-Path $sE 'guard-heartbeat.json'))
$allUnderWork = $true
foreach ($p in $writerPaths) { if (-not $p.StartsWith($work, [StringComparison]::OrdinalIgnoreCase)) { $allUnderWork = $false } }
Assert 'writer-paths-under-fixture-root' $allUnderWork ($writerPaths -join '; ')

# ============ 复核修复验证（对应 REVIEW.md 的 3 P1 + 4 P2） ============

# --- P1-2: 伪造只读 Context 必须被拒绝 ---
try {
    $forged = New-Object 'System.Collections.Generic.Dictionary[string,object]' ([StringComparer]::Ordinal)
    $forged['Schema'] = 1
    $forged['CodeRoot'] = $c1
    $forged['TrustRoot'] = $t1
    $forged['StateRoot'] = $c1          # 故意等于 CodeRoot
    $forged['UserDataRoot'] = $u1
    $forged['InstallId'] = ('a' * 32)
    $forged['OwnerSid'] = $sid
    $forged['ReleaseId'] = 'forged'
    $forged['Generation'] = ('B' * 64)
    $forged['BindingDigest'] = ('C' * 64)   # 故意错误
    $forged['Validated'] = $true
    $forgedRo = [System.Collections.ObjectModel.ReadOnlyDictionary[string,object]]::new($forged)
    $null = Write-ClaudeGuardHeartbeat -Context $forgedRo -Observation ([pscustomobject]@{ ProcessStartUtc='x'; Sequence=1; State='running'; Healthy=$false; Reasons=@() })
    Assert 'P1-2-forged-context-rejected' $false 'accepted forged context'
} catch {
    $leaked = Test-Path -LiteralPath (Join-Path $c1 'guard-heartbeat.json')
    Assert 'P1-2-forged-context-rejected' (-not $leaked) ("rejected; leaked=" + $leaked)
}

# --- P1-3: 验证后把 StateRoot 换成 junction 必须被拒绝 ---
$sJ = New-FixtureRoot $work 'state-junction'
$ctxJ = New-ClaudeGuardContext -CodeRoot $c1 -TrustRoot $t1 -StateRoot $sJ -UserDataRoot $u1 -InstallBinding (New-Binding $c1 $t1 $sJ $u1)
# 工厂验证后：删掉空目录，建成指向 TrustRoot 的 junction
Remove-Item -LiteralPath $sJ -ErrorAction SilentlyContinue
$jTarget = New-FixtureRoot $work 'junction-target'
$jCreated = $false
try { New-Item -ItemType Junction -Path $sJ -Target $jTarget -ErrorAction Stop | Out-Null; $jCreated = $true } catch {}
$jThrew = $false; $jMsg = ''
try {
    $null = Write-ClaudeGuardHeartbeat -Context $ctxJ -Observation ([pscustomobject]@{ ProcessStartUtc='x'; Sequence=1; State='running'; Healthy=$false; Reasons=@() })
} catch {
    $jThrew = $true; $jMsg = $_.Exception.Message
}
$wrote = Test-Path -LiteralPath (Join-Path $jTarget 'guard-heartbeat.json')
Assert 'P1-3-junction-swap-rejected' ($jCreated -and $jThrew -and (-not $wrote)) ("created=$jCreated threw=$jThrew targetWritten=$wrote msg=$jMsg")

# --- P2-4: 最终写入失败必须反映在返回值 ---
$sF = New-FixtureRoot $work 'state-finalfail'
$ctxF = New-ClaudeGuardContext -CodeRoot $c1 -TrustRoot $t1 -StateRoot $sF -UserDataRoot $u1 -InstallBinding (New-Binding $c1 $t1 $sF $u1)
$depsF = [pscustomobject]@{
    GetObservation = { @{ Healthy=$false; Reasons=@('fixture'); State='running' } }
    ShouldStop     = { $false }
    OnTick         = { param($i,$o) if ($i -eq 1) { Set-Content -LiteralPath (Join-Path $sF 'guard-heartbeat.json') -Value 'LOCKED' -Encoding UTF8; $f = [IO.File]::Open((Join-Path $sF 'guard-heartbeat.json'),'Open','Read','None'); $script:heldLock = $f } }
}
try {
    $rF = Invoke-ClaudeGuardRuntime -Context $ctxF -Dependencies $depsF -MaxIterations 1 -PollMilliseconds 0 -EvidenceMode 'fixture'
    Assert 'P2-4-final-failure-reported' ($rF.FinalPersisted -eq $false -and $rF.ExitCode -eq 1 -and -not [string]::IsNullOrWhiteSpace($rF.FinalError)) ("persisted=" + $rF.FinalPersisted + " exit=" + $rF.ExitCode + " err=" + $rF.FinalError)
} catch {
    Assert 'P2-4-final-failure-reported' $false ('unexpected throw: ' + $_.Exception.Message)
} finally {
    if ($script:heldLock) { $script:heldLock.Dispose(); $script:heldLock = $null }
}

# --- P2-5: User 用途必须能正常解析 ---
try {
    $userPath = Resolve-ClaudeGuardPath -Context $ctx1 -Kind User -Name 'accounts'
    Assert 'P2-5-user-resolves' ($userPath -eq (Join-Path $u1 'accounts')) $userPath
} catch {
    Assert 'P2-5-user-resolves' $false $_.Exception.Message
}

# --- P2-5b: 四种用途都有有效正例 ---
$kindOk = $true; $kindDetail = @()
foreach ($pair in @(@('Code','claude-bodyguard.ps1'),@('Trust','guard-settings.json'),@('State','guard-heartbeat.json'),@('User','accounts'))) {
    try { $p = Resolve-ClaudeGuardPath -Context $ctx1 -Kind $pair[0] -Name $pair[1]; $kindDetail += "$($pair[0])=ok" }
    catch { $kindOk = $false; $kindDetail += "$($pair[0])=FAIL:$($_.Exception.Message)" }
}
Assert 'P2-5b-all-four-kinds-resolve' $kindOk ($kindDetail -join '; ')

# ============ 第二轮复核修复验证（F1-F6） ============

# --- F1: legacy 身份必须能被工厂接受（行为测试，不是源码正则） ---
$legacyRoot = New-FixtureRoot $work 'legacy-root'
$legacySid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$legacySeed = 'legacy-install|' + $legacyRoot.ToLowerInvariant() + '|' + $legacySid
$lsha = [Security.Cryptography.SHA256]::Create()
try {
    $legacyId = ([BitConverter]::ToString($lsha.ComputeHash([Text.Encoding]::UTF8.GetBytes($legacySeed)))).Replace('-','').Substring(0,32)
    $legacyGen = ([BitConverter]::ToString($lsha.ComputeHash([Text.Encoding]::UTF8.GetBytes($legacySeed + '|generation')))).Replace('-','')
} finally { $lsha.Dispose() }
try {
    $legacyBinding = [pscustomobject]@{
        InstallId=$legacyId; OwnerSid=$legacySid; ReleaseId='legacy-install'; Generation=$legacyGen
        CodeRoot=$legacyRoot; TrustRoot=$legacyRoot; StateRoot=$legacyRoot; UserDataRoot=$legacyRoot
    }
    $legacyCtx = New-ClaudeGuardContext -CodeRoot $legacyRoot -TrustRoot $legacyRoot -StateRoot $legacyRoot `
        -UserDataRoot $legacyRoot -InstallBinding $legacyBinding -Mode 'legacy'
    Assert 'F1-legacy-context-accepted' ($null -ne $legacyCtx) 'legacy context built'
    Assert 'F1-legacy-installid-hex32' ($legacyCtx['InstallId'] -match '^[A-Fa-f0-9]{32}$') $legacyCtx['InstallId']
    Assert 'F1-legacy-mode-recorded' ($legacyCtx['Mode'] -eq 'legacy') $legacyCtx['Mode']
} catch {
    Assert 'F1-legacy-context-accepted' $false $_.Exception.Message
    Assert 'F1-legacy-installid-hex32' $false 'n/a'
    Assert 'F1-legacy-mode-recorded' $false 'n/a'
}
# 稳定性：同一路径+SID 派生同一 InstallId
$lsha2 = [Security.Cryptography.SHA256]::Create()
try { $legacyId2 = ([BitConverter]::ToString($lsha2.ComputeHash([Text.Encoding]::UTF8.GetBytes($legacySeed)))).Replace('-','').Substring(0,32) } finally { $lsha2.Dispose() }
Assert 'F1-legacy-installid-stable' ($legacyId -eq $legacyId2) 'same seed -> same id'

# --- F2: 入口完整 Observation（含 HealthScope）必须能落盘 ---
$sH = New-FixtureRoot $work 'state-hs'
$ctxH = New-ClaudeGuardContext -CodeRoot $c1 -TrustRoot $t1 -StateRoot $sH -UserDataRoot $u1 -InstallBinding (New-Binding $c1 $t1 $sH $u1)
$entryObs = [pscustomobject]@{
    ProcessStartUtc = '2026-11-12T00:00:00Z'; Sequence = 1; State = 'running'
    Healthy = $false; Reasons = @('fixture')
    HealthScope = 'Clash 专用入口、监听归属与所选单节点；未代表上游可达'
    Extra = [ordered]@{
        AdmissionGeneration='0123456789abcdef0123456789abcdef'; ApprovedCount=24
        Version='clash-boundary-optimized-20261028'; ProxyMode='Clash'; TunRequired=$true
        IntegrityVerified=$true; WatcherReliable=$true
        Entries=@{Firefox='main-program-configured';Desktop='main-program-configured';CLI='main-program-configured';CoworkVM='unverified'}
    }
}
try {
    $null = Write-ClaudeGuardHeartbeat -Context $ctxH -EvidenceMode 'fixture' -Observation $entryObs
    $jH = Get-Content -LiteralPath (Join-Path $sH 'guard-heartbeat.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    Assert 'F2-entry-observation-persists' $true 'written'
    Assert 'F2-healthscope-from-caller' ($jH.HealthScope -eq $entryObs.HealthScope) $jH.HealthScope
    Assert 'F2-extra-fields-kept' ($jH.ApprovedCount -eq 24 -and $jH.ProxyMode -eq 'Clash') ('ApprovedCount=' + $jH.ApprovedCount)
    Assert 'F2-entries-kept' ($jH.Entries.CoworkVM -eq 'unverified') $jH.Entries.CoworkVM
} catch {
    Assert 'F2-entry-observation-persists' $false $_.Exception.Message
    Assert 'F2-healthscope-from-caller' $false 'n/a'
    Assert 'F2-extra-fields-kept' $false 'n/a'
    Assert 'F2-entries-kept' $false 'n/a'
}
# 保留字段仍不可被 Extra 覆盖
try {
    $badObs = [pscustomobject]@{ ProcessStartUtc='x'; Sequence=1; State='running'; Healthy=$false; Reasons=@(); Extra=[ordered]@{ StateRoot='C:\evil' } }
    $null = Write-ClaudeGuardHeartbeat -Context $ctxH -EvidenceMode 'fixture' -Observation $badObs
    Assert 'F2-reserved-field-protected' $false 'accepted reserved override'
} catch { Assert 'F2-reserved-field-protected' $true $_.Exception.Message }

# --- F3: 日志 writer 也必须拒绝被替换的目录 ---
$sL = New-FixtureRoot $work 'state-logjunction'
$ctxL = New-ClaudeGuardContext -CodeRoot $c1 -TrustRoot $t1 -StateRoot $sL -UserDataRoot $u1 -InstallBinding (New-Binding $c1 $t1 $sL $u1)
$logTarget = New-FixtureRoot $work 'log-junction-target'
Remove-Item -LiteralPath $sL -ErrorAction SilentlyContinue
$logJCreated = $false
try { New-Item -ItemType Junction -Path $sL -Target $logTarget -ErrorAction Stop | Out-Null; $logJCreated = $true } catch {}
$logThrew = $false; $logMsg = ''
try {
    Write-ClaudeGuardRuntimeLog -Context $ctxL -Event 'probe' -Data @{x=1}
} catch {
    $logThrew = $true; $logMsg = $_.Exception.Message
}
$leaked = Test-Path -LiteralPath (Join-Path $logTarget 'bodyguard.log')
Assert 'F3-log-junction-rejected' ($logJCreated -and $logThrew -and (-not $leaked)) ("created=$logJCreated threw=$logThrew leaked=$leaked msg=$logMsg")

# --- F4: 生产入口 bootstrap 共用函数（生产与测试同一份代码） ---
# 调用 New-ClaudeGuardBootstrapContext —— 入口 L20 调用的正是这个函数。
$f4Base = Join-Path $work 'f4-old-basepath'
$f4Code = New-FixtureRoot $work 'f4-code'
$f4Trust = New-FixtureRoot $work 'f4-trust'
$f4State = New-FixtureRoot $work 'f4-state'
$f4User = New-FixtureRoot $work 'f4-user'
$f4Binding = New-Binding $f4Code $f4Trust $f4State $f4User
try {
    $bs = New-ClaudeGuardBootstrapContext -BasePath $f4Base -CodeRoot $f4Code -TrustRoot $f4Trust `
        -StateRoot $f4State -UserDataRoot $f4User -InstallBinding $f4Binding
    Write-ClaudeGuardRuntimeLog -Context $bs.Context -Event 'f4-probe' -Data @{x=1}
    $oldRootCreated = Test-Path -LiteralPath $f4Base
    $stateLog = Test-Path -LiteralPath (Join-Path $f4State 'bodyguard.log')
    Assert 'F4-bootstrap-old-basepath-not-created' (-not $oldRootCreated) ('old basepath created=' + $oldRootCreated)
    Assert 'F4-bootstrap-log-in-stateroot' $stateLog ('state log=' + $stateLog)
    Assert 'F4-bootstrap-stateroot-matches' ($bs.StateRoot -eq $f4State) $bs.StateRoot
} catch {
    Assert 'F4-bootstrap-old-basepath-not-created' $false $_.Exception.Message
    Assert 'F4-bootstrap-log-in-stateroot' $false $_.Exception.Message
    Assert 'F4-bootstrap-stateroot-matches' $false $_.Exception.Message
}
# 负对照：部分显式根必须在任何 IO 之前被拒绝
$f4PartialBase = Join-Path $work 'f4-partial-base'
try {
    $null = New-ClaudeGuardBootstrapContext -BasePath $f4PartialBase -CodeRoot $f4Code
    Assert 'F4-bootstrap-partial-roots-rejected' $false 'accepted partial roots'
} catch {
    $created = Test-Path -LiteralPath $f4PartialBase
    Assert 'F4-bootstrap-partial-roots-rejected' (-not $created) ('rejected; basepath created=' + $created)
}

# --- F5: 生产入口 finalize 共用函数（生产与测试同一份代码） ---
# 调用 Invoke-ClaudeGuardFinalize —— 入口 finally L174 调用的正是这个函数。
$f5State = New-FixtureRoot $work 'f5-state'
$ctxF5 = New-ClaudeGuardContext -CodeRoot $c1 -TrustRoot $t1 -StateRoot $f5State -UserDataRoot $u1 -InstallBinding (New-Binding $c1 $t1 $f5State $u1)
# 正对照：正常收尾应成功
$finOk = Invoke-ClaudeGuardFinalize -Context $ctxF5 -ProcessStartUtc 'x' -Sequence 10 -ExitCode 0 -EvidenceMode 'fixture'
Assert 'F5-finalize-success' ($finOk.ExitCode -eq 0 -and $finOk.FinalPersisted) ('exit=' + $finOk.ExitCode + ' persisted=' + $finOk.FinalPersisted)
# 负对照：收尾写入失败必须 exitCode=1 且 FinalPersisted=false
$f5Target = New-FixtureRoot $work 'f5-target'
if (Test-Path -LiteralPath $f5State) { [IO.Directory]::Delete($f5State, $true) }
$f5JunctionMade = $false
try { New-Item -ItemType Junction -Path $f5State -Target $f5Target -ErrorAction Stop | Out-Null; $f5JunctionMade = $true } catch {}
if ($f5JunctionMade) {
    $finBad = Invoke-ClaudeGuardFinalize -Context $ctxF5 -ProcessStartUtc 'x' -Sequence 11 -ExitCode 0 -EvidenceMode 'fixture'
    Assert 'F5-finalize-failure-sets-exitcode' ($finBad.ExitCode -eq 1 -and -not $finBad.FinalPersisted) ('exit=' + $finBad.ExitCode + ' persisted=' + $finBad.FinalPersisted)
    Assert 'F5-finalize-error-visible' (-not [string]::IsNullOrWhiteSpace($finBad.FinalError)) ('error=' + $finBad.FinalError)
} else {
    Assert 'F5-finalize-failure-sets-exitcode' $false 'junction fixture could not be created'
    Assert 'F5-finalize-error-visible' $false 'junction fixture could not be created'
}

# --- F6: schema 类型/常量必须被实际校验 ---
try {
    $badMap = [pscustomobject]@{ Schema='1'; RuntimeLayout='flat-neighbors'; RuntimeFiles=@(); Host=[pscustomobject]@{Source='x';Runtime='y';Sha256=('A'*64);GeneratedBindings=$true;BudgetMs=44000} }
    Assert-CGSchemaValue -Value $badMap -Schema ([pscustomobject]@{
        type='object'; required=@('Schema','RuntimeLayout','RuntimeFiles','Host')
        properties=[pscustomobject]@{
            Schema=[pscustomobject]@{const=1}
            RuntimeLayout=[pscustomobject]@{const='flat-neighbors'}
            RuntimeFiles=[pscustomobject]@{type='array';minItems=30;maxItems=30}
            Host=[pscustomobject]@{type='object'}
        }
    }) -Path 'probe'
    Assert 'F6-schema-rejects-string-const' $false 'accepted Schema="1"'
} catch { Assert 'F6-schema-rejects-string-const' $true $_.Exception.Message }

# 正对照：合法 map 通过
try {
    $goodMap = [pscustomobject]@{ Schema=1; RuntimeLayout='flat-neighbors'; RuntimeFiles=@(1..30 | ForEach-Object { [pscustomobject]@{a=1} }); Host=[pscustomobject]@{Source='x'} }
    Assert-CGSchemaValue -Value $goodMap -Schema ([pscustomobject]@{
        type='object'; required=@('Schema','RuntimeLayout','RuntimeFiles','Host')
        properties=[pscustomobject]@{
            Schema=[pscustomobject]@{const=1}
            RuntimeLayout=[pscustomobject]@{const='flat-neighbors'}
            RuntimeFiles=[pscustomobject]@{type='array';minItems=30;maxItems=30}
            Host=[pscustomobject]@{type='object'}
        }
    }) -Path 'probe'
    Assert 'F6-schema-accepts-valid' $true 'valid map accepted'
} catch { Assert 'F6-schema-accepts-valid' $false $_.Exception.Message }

# --- Stage/Rollback 回执字段不再硬编码 29 ---
$stageText = Get-Content -LiteralPath (Join-Path $Source '..\scripts\Stage.ps1') -Raw -Encoding UTF8 -ErrorAction SilentlyContinue
$rollText  = Get-Content -LiteralPath (Join-Path $Source '..\scripts\Rollback.ps1') -Raw -Encoding UTF8 -ErrorAction SilentlyContinue
if (-not $stageText) { $stageText = Get-Content -LiteralPath (Join-Path $PSScriptRoot '..\..\scripts\Stage.ps1') -Raw -Encoding UTF8 }
if (-not $rollText)  { $rollText  = Get-Content -LiteralPath (Join-Path $PSScriptRoot '..\..\scripts\Rollback.ps1') -Raw -Encoding UTF8 }
Assert 'R1-stage-files-not-hardcoded' (-not ($stageText -match 'Files=29')) 'Stage Files not 29'
Assert 'R1-rollback-files-not-hardcoded' (-not ($rollText -match 'FilesPreserved=29')) 'Rollback FilesPreserved not 29'
Assert 'R1-stage-files-from-manifest' ($stageText -match 'Files=@\(\$package\.Manifest\.Files\)\.Count') 'Stage counts manifest'
Assert 'R1-rollback-files-from-manifest' ($rollText -match 'FilesPreserved=@\(\$package\.Manifest\.Files\)\.Count') 'Rollback counts manifest'

# --- P2-6: source-map 必须符合 schema 约束 ---
# Source 是已验证 package 的 runtime 目录；config 在 package 根。
$pkgRoot = [IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($Source))
$mapPath = Join-Path $pkgRoot 'config\source-map.json'
$schemaPath = Join-Path $pkgRoot 'config\schema\source-map.schema.json'
# package 里没有 config 时，回退到项目根（测试夹具目录）。
if (-not (Test-Path $mapPath)) {
    $projRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
    $mapPath = Join-Path $projRoot 'config\source-map.json'
    $schemaPath = Join-Path $projRoot 'config\schema\source-map.schema.json'
}
if ((Test-Path $mapPath) -and (Test-Path $schemaPath)) {
    $mapJ = Get-Content $mapPath -Raw -Encoding UTF8 | ConvertFrom-Json
    $schJ = Get-Content $schemaPath -Raw -Encoding UTF8 | ConvertFrom-Json
    $min = $schJ.properties.RuntimeFiles.minItems
    $max = $schJ.properties.RuntimeFiles.maxItems
    $withinBounds = ($mapJ.RuntimeFiles.Count -ge $min -and ($null -eq $max -or $mapJ.RuntimeFiles.Count -le $max))
    Assert 'P2-6-schema-count-matches' ($withinBounds -and @($mapJ.RuntimeFiles | Where-Object Runtime -ceq 'Dashboard.xaml').Count -eq 1) ("map=" + $mapJ.RuntimeFiles.Count + " schemaMin=" + $min + " schemaMax=" + $max)
    $allowed = @($schJ.properties.RuntimeFiles.items.properties.Transform.enum)
    $badT = @($mapJ.RuntimeFiles | Where-Object { $allowed -notcontains $_.Transform })
    Assert 'P2-6-schema-transform-enum' ($badT.Count -eq 0) ("disallowed transforms=" + $badT.Count)
} else {
    Assert 'P2-6-schema-count-matches' $false 'schema or map not found'
    Assert 'P2-6-schema-transform-enum' $false 'schema or map not found'
}

# ============ 第三轮复核修复验证（D1/D2/S1） ============

# --- D1: 持有句柄期间目录不能被改名/替换 ---
$sPin = New-FixtureRoot $work 'state-pin'
$ctxPin = New-ClaudeGuardContext -CodeRoot $c1 -TrustRoot $t1 -StateRoot $sPin -UserDataRoot $u1 -InstallBinding (New-Binding $c1 $t1 $sPin $u1)
$pinObj = Open-CGVerifiedStateDirectory -Context $ctxPin -Directory $sPin
try {
    $renamed = $false; $renameErr = ''
    try { [IO.Directory]::Move($sPin, $sPin + '-moved'); $renamed = $true }
    catch { $renameErr = $_.Exception.GetBaseException().Message }
    Assert 'D1-rename-blocked-while-pinned' (-not $renamed) $(if($renamed){'rename succeeded'}else{'blocked: '+$renameErr})
} finally {
    if ($pinObj -and $pinObj.Handle) { $pinObj.Handle.Dispose() }
    if (Test-Path ($sPin + '-moved')) { Remove-Item ($sPin + '-moved') -ErrorAction SilentlyContinue }
}

# --- D1b: 核验与 pin 用同一句柄（Physical 必须来自该句柄） ---
$sPin2 = New-FixtureRoot $work 'state-pin2'
$ctxPin2 = New-ClaudeGuardContext -CodeRoot $c1 -TrustRoot $t1 -StateRoot $sPin2 -UserDataRoot $u1 -InstallBinding (New-Binding $c1 $t1 $sPin2 $u1)
$pinObj2 = Open-CGVerifiedStateDirectory -Context $ctxPin2 -Directory $sPin2
try {
    $fromHandle = [ClaudeGuardPathProbe]::PhysicalFromHandle($pinObj2.Handle)
    Assert 'D1b-physical-from-same-handle' ($fromHandle -ieq $pinObj2.Physical) ('handle=' + $fromHandle)
} finally {
    if ($pinObj2 -and $pinObj2.Handle) { $pinObj2.Handle.Dispose() }
}

# --- D2a: bodyguard.log 被硬链接到哨兵时，日志写入必须拒绝 ---
$sHL = New-FixtureRoot $work 'state-hardlink'
$ctxHL = New-ClaudeGuardContext -CodeRoot $c1 -TrustRoot $t1 -StateRoot $sHL -UserDataRoot $u1 -InstallBinding (New-Binding $c1 $t1 $sHL $u1)
$sentinel = Join-Path $work 'hardlink-sentinel.txt'
Set-Content -LiteralPath $sentinel -Value 'sentinel-must-stay-unchanged' -Encoding UTF8
$beforeHash = (Get-FileHash $sentinel -Algorithm SHA256).Hash
$logLink = Join-Path $sHL 'bodyguard.log'
$created = $false
try {
    New-Item -ItemType HardLink -Path $logLink -Target $sentinel -ErrorAction Stop | Out-Null
    $created = $true
} catch { }
if ($created) {
    $d2aThrew = $false; $d2aMsg = ''
    try {
        Write-ClaudeGuardRuntimeLog -Context $ctxHL -Event 'probe' -Data @{x=1}
    } catch {
        $d2aThrew = $true; $d2aMsg = $_.Exception.Message
    }
    $afterHash = (Get-FileHash $sentinel -Algorithm SHA256).Hash
    Assert 'D2a-hardlinked-log-rejected' ($d2aThrew -and ($afterHash -eq $beforeHash)) ("threw=$d2aThrew sameHash=$($afterHash -eq $beforeHash) msg=$d2aMsg")
} else {
    Assert 'D2a-hardlinked-log-rejected' $false 'hardlink fixture could not be created (environment)'
}

# --- D2b: 预置的 guard-heartbeat.json.<PID>.tmp 硬链接不能改写哨兵 ---
$sHT = New-FixtureRoot $work 'state-tmplink'
$ctxHT = New-ClaudeGuardContext -CodeRoot $c1 -TrustRoot $t1 -StateRoot $sHT -UserDataRoot $u1 -InstallBinding (New-Binding $c1 $t1 $sHT $u1)
$sentinel2 = Join-Path $work 'tmplink-sentinel.txt'
Set-Content -LiteralPath $sentinel2 -Value 'tmp-sentinel-must-stay' -Encoding UTF8
$beforeHash2 = (Get-FileHash $sentinel2 -Algorithm SHA256).Hash
$tmpLink = Join-Path $sHT ('guard-heartbeat.json.' + $PID + '.tmp')
$created2 = $false
try {
    New-Item -ItemType HardLink -Path $tmpLink -Target $sentinel2 -ErrorAction Stop | Out-Null
    $created2 = $true
} catch { }
if ($created2) {
    $d2bWriteOk = $false; $d2bErr = ''
    try {
        $null = Write-ClaudeGuardHeartbeat -Context $ctxHT -EvidenceMode 'fixture' -Observation ([pscustomobject]@{
            ProcessStartUtc='x'; Sequence=1; State='running'; Healthy=$false; Reasons=@('fixture') })
        $d2bWriteOk = $true
    } catch {
        $d2bErr = $_.Exception.Message
    }
    $afterHash2 = (Get-FileHash $sentinel2 -Algorithm SHA256).Hash
    $hbWritten2 = Test-Path -LiteralPath (Join-Path $sHT 'guard-heartbeat.json') -PathType Leaf
    Assert 'D2b-preset-temp-hardlink-safe' ($d2bWriteOk -and $hbWritten2 -and ($afterHash2 -eq $beforeHash2)) ("writeOk=$d2bWriteOk hb=$hbWritten2 sameHash=$($afterHash2 -eq $beforeHash2) err=$d2bErr")
} else {
    Assert 'D2b-preset-temp-hardlink-safe' $false 'temp hardlink fixture could not be created (environment)'
}

# --- D2c: 正常写入仍成功（正对照） ---
$sOK = New-FixtureRoot $work 'state-normalwrite'
$ctxOK = New-ClaudeGuardContext -CodeRoot $c1 -TrustRoot $t1 -StateRoot $sOK -UserDataRoot $u1 -InstallBinding (New-Binding $c1 $t1 $sOK $u1)
try {
    $null = Write-ClaudeGuardHeartbeat -Context $ctxOK -EvidenceMode 'fixture' -Observation ([pscustomobject]@{
        ProcessStartUtc='x'; Sequence=1; State='running'; Healthy=$false; Reasons=@('fixture') })
    Write-ClaudeGuardRuntimeLog -Context $ctxOK -Event 'probe' -Data @{x=1}
    $hbOk = Test-Path -LiteralPath (Join-Path $sOK 'guard-heartbeat.json')
    $logOk = Test-Path -LiteralPath (Join-Path $sOK 'bodyguard.log')
    Assert 'D2c-normal-write-still-works' ($hbOk -and $logOk) ('hb=' + $hbOk + ' log=' + $logOk)
} catch {
    Assert 'D2c-normal-write-still-works' $false $_.Exception.Message
}

# --- S1a: Schema=true 必须被拒绝（布尔不等于数值 1） ---
try {
    $v = [pscustomobject]@{ Schema=$true }
    Assert-CGSchemaValue -Value $v -Schema ([pscustomobject]@{ properties=[pscustomobject]@{ Schema=[pscustomobject]@{const=1} } }) -Path 'p'
    Assert 'S1a-schema-rejects-bool-true' $false 'accepted Schema=true'
} catch { Assert 'S1a-schema-rejects-bool-true' $true $_.Exception.Message }

# --- S1b: Transform=null 必须被拒绝（present-null 不能跳过） ---
try {
    $v = [pscustomobject]@{ Transform=$null }
    Assert-CGSchemaValue -Value $v -Schema ([pscustomobject]@{
        properties=[pscustomobject]@{ Transform=[pscustomobject]@{ type='string'; enum=@('byte-identical','new-module') } } }) -Path 'p'
    Assert 'S1b-schema-rejects-null-transform' $false 'accepted Transform=null'
} catch { Assert 'S1b-schema-rejects-null-transform' $true $_.Exception.Message }

# --- S1c: 枚举大小写必须区分 ---
try {
    $v = [pscustomobject]@{ Transform='BYTE-IDENTICAL' }
    Assert-CGSchemaValue -Value $v -Schema ([pscustomobject]@{
        properties=[pscustomobject]@{ Transform=[pscustomobject]@{ type='string'; enum=@('byte-identical','new-module') } } }) -Path 'p'
    Assert 'S1c-schema-enum-case-sensitive' $false 'accepted uppercase enum'
} catch { Assert 'S1c-schema-enum-case-sensitive' $true $_.Exception.Message }

# --- S1d: 合法值仍通过（正对照） ---
try {
    $v = [pscustomobject]@{ Schema=1; Transform='byte-identical' }
    Assert-CGSchemaValue -Value $v -Schema ([pscustomobject]@{
        properties=[pscustomobject]@{
            Schema=[pscustomobject]@{const=1}
            Transform=[pscustomobject]@{ type='string'; enum=@('byte-identical','new-module') } } }) -Path 'p'
    Assert 'S1d-schema-accepts-valid' $true 'valid accepted'
} catch { Assert 'S1d-schema-accepts-valid' $false $_.Exception.Message }

# --- R1: 静态检查通过后替换成员，writer 仍必须拒绝（精确交错） ---
$sRace = New-FixtureRoot $work 'state-race'
$ctxRace = New-ClaudeGuardContext -CodeRoot $c1 -TrustRoot $t1 -StateRoot $sRace -UserDataRoot $u1 -InstallBinding (New-Binding $c1 $t1 $sRace $u1)
$raceSentinel = Join-Path $work 'race-sentinel.txt'
Set-Content -LiteralPath $raceSentinel -Value 'owned-sentinel' -NoNewline -Encoding UTF8
$raceBefore = (Get-FileHash $raceSentinel -Algorithm SHA256).Hash
$raceLog = Join-Path $sRace 'bodyguard.log'
Set-Content -LiteralPath $raceLog -Value 'seed' -NoNewline -Encoding UTF8
# 1) 让静态检查通过
$raceCheckPassed = $false
try { Assert-CGMemberNotLinked -Path $raceLog -Label 'bodyguard.log'; $raceCheckPassed = $true } catch { }
# 2) 检查返回后立即替换为指向哨兵的硬链接
$raceInjected = $false
if ($raceCheckPassed) {
    [IO.File]::Delete($raceLog)
    $null = New-Item -ItemType HardLink -Path $raceLog -Target $raceSentinel -ErrorAction SilentlyContinue
    if (Test-Path $raceLog) { $raceInjected = $true }
}
# 3) 真实 writer 必须拒绝
$raceWriterReturned = $false
try { Write-ClaudeGuardRuntimeLog -Context $ctxRace -Event 'after-check-fixture' -Data @{Owned=$true}; $raceWriterReturned = $true } catch { }
$raceAfter = (Get-FileHash $raceSentinel -Algorithm SHA256).Hash
Assert 'R1-injection-fixture-succeeded' $raceInjected ('injected=' + $raceInjected)
Assert 'R1-writer-rejects-after-check-swap' (-not $raceWriterReturned) ('writer returned=' + $raceWriterReturned)
Assert 'R1-sentinel-unchanged' ($raceBefore -eq $raceAfter) ('sentinel changed=' + ($raceBefore -ne $raceAfter))


# --- 缺 Settings 必须报独立 Code，不能伪装成「准入未验证」 ---
$sAdm = New-FixtureRoot $work 'state-adm'
$tAdm = New-FixtureRoot $work 'trust-adm'
$ctxAdm = New-ClaudeGuardContext -CodeRoot $c1 -TrustRoot $tAdm -StateRoot $sAdm -UserDataRoot $u1 -InstallBinding (New-Binding $c1 $tAdm $sAdm $u1)
$gNoSet = Get-ClaudeAdmissionGenerationStatus -Context $ctxAdm
Assert 'AdmissionGeneration-without-settings-is-explicit' ($gNoSet.Code -ceq 'admission-settings-missing') ('code=' + $gNoSet.Code)
Assert 'AdmissionGeneration-without-settings-not-unverified' ($gNoSet.Code -cne 'admission-unverified') ('code=' + $gNoSet.Code)
$iNoSet = Get-ClaudeAdmissionInventoryStatus -Context $ctxAdm
Assert 'AdmissionInventory-without-settings-is-explicit' ($iNoSet.Code -ceq 'admission-settings-missing') ('code=' + $iNoSet.Code)
Assert 'AdmissionInventory-without-settings-not-needs-review' ($iNoSet.Code -cne 'admission-inventory-needs-review') ('code=' + $iNoSet.Code)
$gNoSetBase = Get-ClaudeAdmissionGenerationStatus $tAdm
Assert 'AdmissionGeneration-base-without-settings-is-explicit' ($gNoSetBase.Code -ceq 'admission-settings-missing') ('code=' + $gNoSetBase.Code)
# 有 Settings 时必须走原逻辑（不是新 Code）
[pscustomobject]@{Schema=1;Mode='Clash';ProxyPort=17897} | ConvertTo-Json | Set-Content (Join-Path $tAdm 'guard-settings.json') -Encoding UTF8
$stAdm = Get-Content (Join-Path $tAdm 'guard-settings.json') -Raw -Encoding UTF8 | ConvertFrom-Json
$gWithSet = Get-ClaudeAdmissionGenerationStatus -Context $ctxAdm -Settings $stAdm
Assert 'AdmissionGeneration-with-settings-uses-real-path' ($gWithSet.Code -cne 'admission-settings-missing') ('code=' + $gWithSet.Code)

$passed = (@($results | Where-Object { -not $_.Passed }).Count -eq 0)
$out = [pscustomobject]@{
    Schema = 1
    Tag = $Tag
    Passed = $passed
    Assertions = $results.ToArray()
    Count = $results.Count
    EvidenceMode = 'fixture'
    WriterPaths = $writerPaths
    Note = 'M1 isolation: lifecycle and heartbeat writer are the production modules; observations are fixtures; protection health fixed false.'
}
$outPath = Join-Path $OutputRoot ($Tag + '.json')
if (-not $outPath.StartsWith($OutputRoot + '\', [StringComparison]::OrdinalIgnoreCase)) { throw 'Receipt path escaped output root' }
$out | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $outPath -Encoding UTF8
Write-Host ("Context: {0}/{1} passed" -f (@($results|Where-Object{$_.Passed}).Count), $results.Count)
if (-not $passed) { exit 1 }
