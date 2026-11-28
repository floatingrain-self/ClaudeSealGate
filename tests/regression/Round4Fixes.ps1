param([Parameter(Mandatory=$true)][string]$Source,[Parameter(Mandatory=$true)][string]$OutputRoot,[string]$Tag='round4',[string]$SnapshotPath='')
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot '..\..\scripts\Project.ps1')
$OutputRoot=Initialize-CGRegressionOutput $OutputRoot $Tag $Source

$work=Join-Path $OutputRoot 'work'
New-Item -ItemType Directory -Path $work -Force|Out-Null

$rows=New-Object Collections.Generic.List[object]
function Assert($Ok,$Message){if(-not $Ok){throw $Message}}
function Check($Name,[scriptblock]$Body){try{& $Body;$rows.Add([pscustomobject]@{Name=$Name;Passed=$true;Error=''})}catch{$rows.Add([pscustomobject]@{Name=$Name;Passed=$false;Error=$_.Exception.Message})}}
function New-IsoDir([string]$Name){$p=Join-Path $work $Name;New-Item -ItemType Directory -Path $p -Force|Out-Null;$p}

# --- R4-01: YAML 键必须区分大小写 ---
# 解析器用 -match 时，`Proxy:` 会被当作受管监听器的 proxy 字段，而核心的 YAML
# 解码器（大小写敏感）看到的是一个完全不同的键，于是"专用监听器走 CG"的检查
# 通过、实际生效的是另一份映射。根键重复检测同样不能把 Port:/port: 当重复。
Check 'R4-01: ClashProxy rejects case-variant listener keys and keeps case-distinct root keys' {
    . (Join-Path $Source 'ClashProxy.ps1')
    $S=[pscustomobject]@{ProxyPort=17897;ClashListenerName='ClaudeGuard';ClashGroupName='CG';ClashServiceMode=$true}
    $hdr=@('mode: rule','external-controller-pipe: \\.\pipe\verge-mihomo-sidecar-release-abc123','find-process-mode: strict')
    $rules=@('rules:','  - PROCESS-NAME,claude.exe,CG')
    $good=($hdr+@('listeners:','  - name: ClaudeGuard','    type: http','    listen: 127.0.0.1','    port: 17897','    proxy: CG','    users: []')+$rules) -join "`n"
    $r=Get-ClaudeClashConfigSpec $good $S
    Assert ($r.Valid -and $r.RuleProcessPinValid) ('R4-01: baseline config rejected: '+$r.Code)

    # 每个受管字段的大写变体都必须被拒绝。
    foreach($pair in @(@('    proxy: CG','    Proxy: CG'),@('    port: 17897','    Port: 17897'),@('    type: http','    Type: http'),@('    listen: 127.0.0.1','    Listen: 127.0.0.1'))){
        $bad=($good -replace [regex]::Escape($pair[0]),$pair[1])
        $rb=Get-ClaudeClashConfigSpec $bad $S
        Assert (-not $rb.Valid) ('R4-01: accepted case-variant listener key: '+$pair[1].Trim())
    }
    # 列表项首键大写同样必须被拒绝。
    $badItem=($good -replace '  - name: ClaudeGuard','  - Name: ClaudeGuard')
    Assert (-not (Get-ClaudeClashConfigSpec $badItem $S).Valid) 'R4-01: accepted case-variant first listener key'

    # 根键 Port:/port: 是合法 YAML 的两个不同键，不能被误判为重复。
    $distinct=($good -replace 'mode: rule',"mode: rule`nPort: 1`nport: 2")
    Assert ((Get-ClaudeClashConfigSpec $distinct $S).Valid) 'R4-01: rejected case-distinct root keys as duplicates'
    # 同一个键重复出现仍必须拒绝。
    $dup=($good -replace 'mode: rule',"mode: rule`nport: 1`nport: 2")
    Assert (-not (Get-ClaudeClashConfigSpec $dup $S).Valid) 'R4-01: accepted a duplicated root key'

    # 根键大小写变体（Mode / Listeners / External-Controller-Pipe / Rules）同样必须被拒绝。
    foreach($pair in @(
        @('mode: rule','Mode: rule'),
        @('listeners:','Listeners:'),
        @('external-controller-pipe:','External-Controller-Pipe:')
    )){
        $badRoot=($good -replace [regex]::Escape($pair[0]),$pair[1])
        Assert (-not (Get-ClaudeClashConfigSpec $badRoot $S).Valid) ('R4-01: accepted case-variant root key: '+$pair[1])
    }
    $badRules=($good -replace 'rules:','Rules:')
    $rBadRules=Get-ClaudeClashConfigSpec $badRules $S
    Assert (-not $rBadRules.RuleProcessPinValid) 'R4-01: accepted capitalized Rules: header'
}

# --- R4-02: GuardContext 不依赖 $PSScriptRoot 读外部清单，从空作用域加载也不能抛 ---
# 运行期不得动态读取未封印的外部 seal-manifest.json，也不得对可能为空的 $PSScriptRoot 调用 Split-Path。
# 否则从 -Command / Invoke-Expression / 模块作用域 dot-source 时既可能崩溃，又可能被外部文件绕过隔离检查。
Check 'R4-02: Assert-CGDistinctRoots survives an empty PSScriptRoot and ignores external seal-manifest' {
    $ctxPath=Join-Path $Source 'GuardContext.ps1'
    $text=[IO.File]::ReadAllText($ctxPath,[Text.Encoding]::UTF8)
    Assert ($text -notmatch 'Join-Path[^\r\n]*seal-manifest\.json' -and $text -notmatch 'Split-Path\s+\$PSScriptRoot') 'R4-02: GuardContext.ps1 still reads external seal-manifest.json or calls Split-Path $PSScriptRoot'

    # 行为验证：把模块文本装进 scriptblock 执行，此时 $PSScriptRoot 为空。
    # 这正是 -Command / 模块作用域 / AST 抽取函数的真实形态。
    $c=New-IsoDir 'r402-c';$t=New-IsoDir 'r402-t';$s=New-IsoDir 'r402-s';$u=New-IsoDir 'r402-u'
    $probe=@"
`$ErrorActionPreference='Continue'
`$text=[IO.File]::ReadAllText('$ctxPath',[Text.Encoding]::UTF8)
`$sb=[scriptblock]::Create(`$text)
. `$sb
try { Assert-CGDistinctRoots -Code '$c' -Trust '$t' -State '$s' -User '$u' -Mode 'strict'; 'PROBE-COMPLETED' } catch { 'PROBE-THREW: ' + `$_.Exception.Message }
"@
    $probePath=Join-Path $work 'r402-probe.ps1'
    [IO.File]::WriteAllText($probePath,$probe,(New-Object Text.UTF8Encoding($true)))
    $native=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $out=& $native -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "& '$probePath'" 2>&1
    $joined=($out -join "`n")
    Assert ($joined -match 'PROBE-COMPLETED') ('R4-02: empty-PSScriptRoot run failed: '+$joined)
    Assert ($joined -notmatch 'Cannot bind argument to parameter') ('R4-02: Split-Path still bound an empty Path: '+$joined)
}

# --- R4-03: legacy 绑定摘要必须与严格校验的大小写约定一致 ---
# BitConverter.ToString 输出大写，而 Test-CGInstallBinding 只接受小写 hex。
# 不一致时同一绑定对象能过 Assert-CGInstallBinding，却在 Write-CGInstallBinding 处被判 malformed。
Check 'R4-03: legacy binding ids are lowercase so strict validation accepts them' {
    . (Join-Path $Source 'GuardContext.ps1')
    . (Join-Path $Source 'InstallBinding.ps1')
    $rtText=[IO.File]::ReadAllText((Join-Path $Source 'GuardRuntime.ps1'),[Text.Encoding]::UTF8)
    Assert ($rtText -match 'Substring\(0,32\)\.ToLowerInvariant\(\)') 'R4-03: legacy InstallId is not lowercased'
    Assert ($rtText -match "Replace\('-',''\)\.ToLowerInvariant\(\)") 'R4-03: legacy Generation is not lowercased'

    # 行为验证：按 legacy 派生规则生成，严格校验必须接受 hex 形式。
    $sid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $root=New-IsoDir 'r403-root'
    $seed='legacy-install|'+$root.ToLowerInvariant()+'|'+$sid
    $sha=[Security.Cryptography.SHA256]::Create()
    try{
        $iid=([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($seed)))).Replace('-','').Substring(0,32).ToLowerInvariant()
        $gen=([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($seed+'|generation')))).Replace('-','').ToLowerInvariant()
    }finally{$sha.Dispose()}
    $reI='^[a-f0-9]{32}'+[char]36
    $reG='^[a-f0-9]{64}'+[char]36
    Assert ($iid -cmatch $reI) ('R4-03: legacy InstallId not lowercase hex: '+$iid)
    Assert ($gen -cmatch $reG) ('R4-03: legacy Generation not lowercase hex: '+$gen)
    # 大写形式必须被严格校验拒绝，证明这条断言不是空转。
    $bUp=[pscustomobject]@{Schema=1;InstallId=$iid.ToUpperInvariant();OwnerSid=$sid;ReleaseId='legacy-install';PackageId=('a'*32);Generation=$gen.ToUpperInvariant();CodeRoot=$root;TrustRoot=$root;StateRoot=$root;UserDataRoot=$root;BindingDigest=''}
    $bUp.BindingDigest=Get-CGInstallBindingDigest -Binding $bUp
    $rUp=Test-CGInstallBinding -Binding $bUp
    Assert (-not $rUp.Valid -and $rUp.Code -ceq 'binding-installid') ('R4-03: strict validation accepted uppercase hex: '+$rUp.Code)
    # 同一绑定的全小写形式必须通过，否则上面的拒绝可能只是别的字段坏了。
    $bLo=$bUp.PSObject.Copy()
    $bLo.InstallId=$iid; $bLo.Generation=$gen
    $bLo.BindingDigest=Get-CGInstallBindingDigest -Binding $bLo
    $rLo=Test-CGInstallBinding -Binding $bLo
    Assert ($rLo.Code -cne 'binding-installid' -and $rLo.Code -cne 'binding-generation') ('R4-03: lowercase hex still rejected: '+$rLo.Code+' '+$rLo.Reason)
}

# --- R4-04: 绑定读取必须把属性核验、长度上界与读取绑到同一句柄 ---
# 分三次按路径打开时，成员可在检查与读取之间被换成硬链接或超大文件，
# 长度上界也会读到过期的 FileInfo 快照。
Check 'R4-04: Read-CGInstallBinding validates and reads through one bounded handle' {
    . (Join-Path $Source 'GuardContext.ps1')
    . (Join-Path $Source 'InstallBinding.ps1')
    $ibText=[IO.File]::ReadAllText((Join-Path $Source 'InstallBinding.ps1'),[Text.Encoding]::UTF8)
    Assert ($ibText -match 'ReadRegularFileBounded') 'R4-04: no single-handle bounded reader'
    # 读取路径不得再依赖 Get-Item 的 Length 快照。
    $readFn=[regex]::Match($ibText,'(?s)function Read-CGInstallBinding.*?\n\}')
    Assert $readFn.Success 'R4-04: Read-CGInstallBinding not found'
    Assert ($readFn.Value -notmatch '\$item\.Length') 'R4-04: Read-CGInstallBinding still trusts a FileInfo length snapshot'
    Assert ($readFn.Value -notmatch '\[IO\.File\]::Open') 'R4-04: Read-CGInstallBinding still opens the path a second time'

    $s=New-IsoDir 'r404-s'
    $p=Join-Path $s 'install-binding.json'
    # 缺失
    $rMiss=Read-CGInstallBinding -StateRoot $s
    Assert (-not $rMiss.Valid -and $rMiss.Code -ceq 'binding-missing') ('R4-04: missing binding code: '+$rMiss.Code)
    # 超大：必须由句柄上的长度判定拒绝，且不把内容读进内存。
    [IO.File]::WriteAllText($p,('x'*70000))
    $rBig=Read-CGInstallBinding -StateRoot $s
    Assert (-not $rBig.Valid -and $rBig.Code -ceq 'binding-oversized') ('R4-04: oversized binding code: '+$rBig.Code)
    Assert ($null -eq $rBig.Binding) 'R4-04: oversized binding still returned a Binding object'
    # 正常往返 + BOM 前缀
    $c=New-IsoDir 'r404-c';$t=New-IsoDir 'r404-t';$st=New-IsoDir 'r404-st';$u=New-IsoDir 'r404-u'
    $b=New-CGInstallBinding -CodeRoot $c -TrustRoot $t -StateRoot $st -UserDataRoot $u -PackageId ('b'*32) -ReleaseId 'rel'
    Write-CGInstallBinding -StateRoot $st -Binding $b
    $rOk=Read-CGInstallBinding -StateRoot $st
    Assert ($rOk.Valid) ('R4-04: valid binding rejected: '+$rOk.Code+' '+$rOk.Reason)
    $bp=Join-Path $st 'install-binding.json'
    $bytes=[IO.File]::ReadAllBytes($bp)
    [IO.File]::WriteAllBytes($bp,(@([byte]239,[byte]187,[byte]191)+$bytes))
    $rBom=Read-CGInstallBinding -StateRoot $st
    Assert ($rBom.Valid) ('R4-04: BOM-prefixed binding rejected: '+$rBom.Code)

    # 并发读写句柄打开期间仍必须可正常读取。
    $rw=[IO.File]::Open($bp,[IO.FileMode]::Open,[IO.FileAccess]::ReadWrite,[IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete)
    try{
        $rConc=Read-CGInstallBinding -StateRoot $st
        Assert ($rConc.Valid) ('R4-04: concurrent ReadWrite handle blocked Read-CGInstallBinding: '+$rConc.Code+' '+$rConc.Reason)
    }finally{$rw.Dispose()}

    # 目录占用 install-binding.json 必须返回 binding-invalid，而非 AccessDenied/unparsable。
    $sDir=New-IsoDir 'r404-dir'
    New-Item -ItemType Directory -Path (Join-Path $sDir 'install-binding.json') -Force|Out-Null
    $rDir=Read-CGInstallBinding -StateRoot $sDir
    Assert (-not $rDir.Valid -and $rDir.Code -ceq 'binding-invalid') ('R4-04: directory target returned wrong code: '+$rDir.Code+' '+$rDir.Reason)
}

# --- R4-05: DashboardPaths 盘符根 containment 与嵌套校验 ---
Check 'R4-05: DashboardPaths handles drive roots cleanly and rejects nested drive roots' {
    . (Join-Path $Source 'DashboardPaths.ps1')
    $dp=New-DashboardPaths -InstallBase 'C:\'
    $resolved=Resolve-DashboardPath $dp 'guard-settings.json'
    Assert ($resolved -ceq 'C:\guard-settings.json') ('R4-05: drive-root Resolve-DashboardPath failed: '+$resolved)

    $s1=New-IsoDir 'r405-s1';$s2=New-IsoDir 'r405-s2'
    $threw=$false
    try{
        New-DashboardPaths -CodeRoot 'C:\' -TrustRoot 'C:\Windows' -StateRoot $s1 -UserDataRoot $s2 | Out-Null
    }catch{
        $threw=($_.Exception.Message -match 'overlap or nest')
    }
    Assert $threw 'R4-05: New-DashboardPaths accepted C:\Windows nested under C:\'
}

# --- R4-06: Test-SwitcherLaunch 四根分离上下文支持 ---
Check 'R4-06: Test-SwitcherLaunch requires -Context for separated roots and forwards -Context cleanly' {
    . (Join-Path $Source 'GuardContext.ps1')
    . (Join-Path $Source 'InstallBinding.ps1')
    . (Join-Path $Source 'SwitcherHealth.ps1')
    $c=New-IsoDir 'r406-c';$t=New-IsoDir 'r406-t';$s=New-IsoDir 'r406-s';$u=New-IsoDir 'r406-u'
    $b=New-CGInstallBinding -CodeRoot $c -TrustRoot $t -StateRoot $s -UserDataRoot $u -PackageId ('c'*32) -ReleaseId 'rel-1'
    $ctx=New-ClaudeGuardContext -CodeRoot $c -TrustRoot $t -StateRoot $s -UserDataRoot $u -InstallBinding $b -Mode 'strict'

    $rSepNoCtx=Test-SwitcherLaunch -Base $c -TrustRoot $t -StateRoot $s
    Assert (-not $rSepNoCtx.Allowed -and $rSepNoCtx.Reason -match '-Context') ('R4-06: separated Test-SwitcherLaunch without -Context returned: '+$rSepNoCtx.Reason)

    @{Mode='Clash'}|ConvertTo-Json|Set-Content -LiteralPath (Join-Path $t 'guard-settings.json') -Encoding UTF8
    $script:seenCtx=$null;$script:seenTrust='';$script:seenState=''
    function Get-GuardStatus {
        param([Parameter(ParameterSetName='Base',Position=0)][string]$Base,[Parameter(ParameterSetName='Context',Mandatory=$true)]$Context)
        $script:seenCtx=$Context
        return @{code='ok';detail='ok'}
    }
    function Get-ProxyHealth($Settings,[string]$TrustRoot='',[string]$StateRoot=''){
        $script:seenTrust=$TrustRoot;$script:seenState=$StateRoot
        return [pscustomobject]@{Healthy=$true;Reasons=@()}
    }
    $rCtx=Test-SwitcherLaunch -Context $ctx
    Assert ($rCtx.Allowed -and $null -ne $script:seenCtx -and $script:seenTrust -ceq $t -and $script:seenState -ceq $s) ('R4-06: Test-SwitcherLaunch -Context did not forward Context/TrustRoot/StateRoot: '+$rCtx.Reason)
}

# --- R4-07: Setup YAML 解析边界与 Step 8 回滚保护 ---
Check 'R4-07: Setup YAML helpers handle quoted comments, now-before-name, flow #/commas, and safe task rollback' {
    $setupPath=Join-Path $PSScriptRoot '..\..\scripts\Setup.ps1'
    $tokens=$null;$errors=$null
    $ast=[Management.Automation.Language.Parser]::ParseFile($setupPath,[ref]$tokens,[ref]$errors)
    Assert ($errors.Count -eq 0) 'R4-07: Setup.ps1 parse error'
    foreach($fn in @('Remove-SetupYamlComment','Split-SetupYamlFlowList','Unquote-SetupYamlScalar','Get-ClashSelectedNode','Get-ClashGroupMembers','Invoke-SetupRollback')){
        $def=$ast.FindAll({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $fn},$true) | Select-Object -First 1
        Assert ($null -ne $def) ('R4-07: Missing function '+$fn)
        if($fn -ne 'Invoke-SetupRollback'){ Invoke-Expression ($def.Extent.Text -replace '^function\s+','function script:') }
        else{
            # 若已有任务但 Export-ScheduledTask 失败（$setupPriorTaskXml 为空），回滚不得注销既有任务。
            Assert ($def.Extent.Text -match '(?s)if\s*\(\$setupTaskExisted\)\s*\{.*?if\s*\(\$setupPriorTaskXml\).*?\}\s*else\s*\{\s*Unregister-ScheduledTask') 'R4-07: Invoke-SetupRollback still unregisters pre-existing task when PriorTaskXml is null'
        }
    }
    Assert ((Unquote-SetupYamlScalar '"ClaudeFixed" # comment') -ceq 'ClaudeFixed') 'R4-07: double-quoted scalar with trailing comment failed'
    Assert ((Unquote-SetupYamlScalar "'Claude #1' # comment") -ceq 'Claude #1') 'R4-07: single-quoted scalar with # and trailing comment failed'

    $iso=New-IsoDir 'r407-yaml'
    @'
items:
  - uid: p1
    file: p1.yaml
    selected:
      - now: JP01
        name: ClaudeFixed
      - name: OtherGroup
        now: WRONG_NODE
current: p1
'@ | Set-Content -LiteralPath (Join-Path $iso 'profiles.yaml') -Encoding UTF8
    $sel=Get-ClashSelectedNode -ProfileDir $iso -GroupName 'ClaudeFixed'
    Assert ($sel -ceq 'JP01') ('R4-07: now-before-name + current-after-items returned: '+$sel)

    @'
proxy-groups:
  - name: ClaudeFixed
    type: select
    proxies: ["US #1", "US, LA", "JP02"] # trailing comment
'@ | Set-Content -LiteralPath (Join-Path $iso 'clash.yaml') -Encoding UTF8
    $mem=@(Get-ClashGroupMembers -YamlPath (Join-Path $iso 'clash.yaml') -GroupName 'ClaudeFixed')
    Assert ($mem.Count -eq 3 -and $mem[0] -ceq 'US #1' -and $mem[1] -ceq 'US, LA' -and $mem[2] -ceq 'JP02') ('R4-07: flow list parse got: '+($mem -join '|'))
}

# --- R4-08: Install.ps1 盘符根嵌套拒绝与 bodyguard v2rayN stamp ---
Check 'R4-08: Install.ps1 rejects drive-root nesting and Get-ClaudeGuardProxyStamp ignores ClashServiceMode in v2rayN' {
    $installPath=Join-Path $PSScriptRoot '..\..\scripts\Install.ps1'
    $pkgPath=Split-Path $Source -Parent
    $s1=New-IsoDir 'r408-s1';$u1=New-IsoDir 'r408-u1'
    $rNest=& $installPath -PackagePath $pkgPath -CodeRoot 'C:\' -TrustRoot 'C:\Windows' -StateRoot $s1 -UserDataRoot $u1
    Assert (-not $rNest.Installed -and $rNest.Code -ceq 'roots-invalid') ('R4-08: Install.ps1 accepted C:\ + C:\Windows: '+$rNest.Code)

    $bgPath=Join-Path $Source 'claude-bodyguard.ps1'
    $tokens=$null;$errors=$null
    $ast=[Management.Automation.Language.Parser]::ParseFile($bgPath,[ref]$tokens,[ref]$errors)
    $fn=$ast.FindAll({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Get-ClaudeGuardProxyStamp'},$true) | Select-Object -First 1
    Assert ($null -ne $fn) 'R4-08: Get-ClaudeGuardProxyStamp not found'
    Invoke-Expression ($fn.Extent.Text -replace '^function\s+','function script:')
    function script:Get-ClaudeServiceProofPath([string]$S){ throw 'Should not be called in v2rayN mode' }
    $vDir=New-IsoDir 'r408-v2ray'
    New-Item -ItemType Directory -Path (Join-Path $vDir 'binConfigs') -Force|Out-Null
    '{}'|Set-Content -LiteralPath (Join-Path $vDir 'binConfigs\config.json') -Encoding UTF8
    $st=Get-ClaudeGuardProxyStamp ([pscustomobject]@{Mode='v2rayN';V2rayRoot=$vDir;ClashServiceMode=$true})
    Assert (-not [string]::IsNullOrWhiteSpace($st)) 'R4-08: Get-ClaudeGuardProxyStamp returned empty in v2rayN mode'
}

# --- R4-09: Reseal 幂等预演与 source-map.json 严格 2 空格缩进 ---
Check 'R4-09: Reseal dry-run reports already-current on GuardEnrollment format and source-map uses true 2-space indent' {
    $resealPath=Join-Path $PSScriptRoot '..\..\scripts\Reseal.ps1'
    $smPath=Join-Path $PSScriptRoot '..\..\config\source-map.json'
    $smBytes=[IO.File]::ReadAllBytes($smPath)
    Assert (-not ($smBytes.Length -ge 3 -and $smBytes[0] -eq 0xEF -and $smBytes[1] -eq 0xBB -and $smBytes[2] -eq 0xBF)) 'R4-09: source-map.json must not have UTF-8 BOM'
    $smRaw=[Text.Encoding]::UTF8.GetString($smBytes)
    Assert ($smRaw -match '(?m)^  "RuntimeFiles": \[\r?$') 'R4-09: source-map RuntimeFiles indent wrong'
    Assert ($smRaw -match '(?m)^    \{\r?$') 'R4-09: source-map RuntimeFiles item indent is not 4 spaces'
    Assert ($smRaw -match '(?m)^      "Source": "') 'R4-09: source-map RuntimeFiles field indent is not 6 spaces'
    Assert ($smRaw -match '(?m)^    "Source": "') 'R4-09: source-map Host field indent is not 4 spaces'
    Assert (-not ($smRaw -match '":  ')) 'R4-09: source-map has double-space colons'

    $sealManifest=Get-Content -LiteralPath (Join-Path $PSScriptRoot '..\..\config\seal-manifest.json') -Raw -Encoding UTF8|ConvertFrom-Json
    $iso=New-IsoDir 'r409-reseal'
    $tDir=Join-Path $iso 'trust'
    New-Item -ItemType Directory -Path $tDir -Force|Out-Null
    $utf8NoBom=New-Object Text.UTF8Encoding($false)
    [IO.File]::WriteAllBytes((Join-Path $tDir 'admission-policy.json'),$utf8NoBom.GetBytes((@{Schema=1}|ConvertTo-Json -Depth 4)))
    $polHash=(Get-FileHash -LiteralPath (Join-Path $tDir 'admission-policy.json')).Hash
    $set=[ordered]@{AdmissionPolicyHash=$polHash}
    foreach($p in $sealManifest.Layer1.Fields.PSObject.Properties){$set[$p.Name]=(Get-FileHash -LiteralPath (Join-Path $Source ([string]$p.Value))).Hash}
    [IO.File]::WriteAllBytes((Join-Path $tDir 'guard-settings.json'),$utf8NoBom.GetBytes(($set|ConvertTo-Json -Depth 10)))
    $mH=[ordered]@{};foreach($n in $sealManifest.Layer2.ModuleHashes){$mH[$n]=(Get-FileHash -LiteralPath (Join-Path $Source $n)).Hash}
    $srcs=@();foreach($n in $sealManifest.Layer2.Sources){$srcs+=[ordered]@{Name=$n;Hash=(Get-FileHash -LiteralPath (Join-Path $Source $n)).Hash}}
    $man=[ordered]@{Schema=1;Programs=@(@{Role='Desktop';Path='C:\a.exe';Hash=('A'*64);RuleName='r1'},@{Role='CLI';Path='C:\b.exe';Hash=('B'*64);RuleName='r2'});ModuleHashes=$mH;Sources=$srcs}
    [IO.File]::WriteAllBytes((Join-Path $tDir 'protected-claude.json'),$utf8NoBom.GetBytes(($man|ConvertTo-Json -Depth 24)))
    $fx=[ordered]@{Schema=1;ProxyModuleHash=(Get-FileHash -LiteralPath (Join-Path $Source 'FirefoxProxy.ps1')).Hash;Rules=@(@{Role='Browser';Program='C:\f.exe';Name='rf'})}
    [IO.File]::WriteAllBytes((Join-Path $tDir 'protected-firefox.json'),$utf8NoBom.GetBytes(($fx|ConvertTo-Json -Depth 24)))
    $gate=[ordered]@{Schema=1;Status='active';ExpectedCount=3;PolicyHash=$polHash;ClaudeHash=(Get-FileHash -LiteralPath (Join-Path $tDir 'protected-claude.json')).Hash;FirefoxHash=(Get-FileHash -LiteralPath (Join-Path $tDir 'protected-firefox.json')).Hash}
    [IO.File]::WriteAllBytes((Join-Path $tDir 'protection-admission.json'),$utf8NoBom.GetBytes(($gate|ConvertTo-Json -Depth 10)))
    $res=& $resealPath -CodeRoot $Source -TrustRoot $tDir 6>$null
    Assert (-not $res.Applied -and $res.Reason -ceq 'already-current' -and $res.Changes -eq 0) ('R4-09: Reseal dry-run reported false drift: '+$res.Reason+' Changes='+$res.Changes)
}

$result=@{Passed=(@($rows|Where-Object {-not $_.Passed}).Count -eq 0);Assertions=$rows.ToArray();PublicRequests=0;ProductionActions=0}
$result|ConvertTo-Json -Depth 8|Set-Content -LiteralPath (Join-Path $OutputRoot ($Tag+'.json')) -Encoding UTF8
$result|Select-Object Passed,@{n='Count';e={$rows.Count}}|ConvertTo-Json -Compress
if(-not $result.Passed){$rows|Where-Object {-not $_.Passed}|ForEach-Object {Write-Output ($_.Name+': '+$_.Error)};exit 1}
