param([Parameter(Mandatory=$true)][string]$Source,[Parameter(Mandatory=$true)][string]$OutputRoot,[string]$Tag='round3rem',[string]$SnapshotPath='')
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot '..\..\scripts\Project.ps1')
$OutputRoot=Initialize-CGRegressionOutput $OutputRoot $Tag $Source

$scriptsRoot=Join-Path $PSScriptRoot '..\..\scripts'
$work=Join-Path $OutputRoot 'work'
New-Item -ItemType Directory -Path $work -Force|Out-Null
$native=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'

. (Join-Path $PSScriptRoot '..\Regression.ps1')
$rows=New-Object Collections.Generic.List[object]
function New-IsoDir([string]$Name){$p=Join-Path $work $Name;New-Item -ItemType Directory -Path $p -Force|Out-Null;$p}
function Import-AstFunctions([string]$FilePath,[string[]]$Names){
    $tokens=$null;$errors=$null
    $ast=[Management.Automation.Language.Parser]::ParseFile($FilePath,[ref]$tokens,[ref]$errors)
    Assert ($errors.Count -eq 0) ('Parse error in '+$FilePath)
    foreach($fn in $Names){
        $def=$ast.FindAll({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $fn},$true) | Select-Object -First 1
        Assert ($null -ne $def) ('Function not found: '+$fn+' in '+$FilePath)
        $scoped=($def.Extent.Text -replace '^function\s+','function script:')
        Invoke-Expression $scoped
    }
}

# --- I2: Node tab theme refresh preserves selection ---
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'I2: SwitcherUI node colors refresh on theme change without resetting NodeList.ItemsSource' {
    $uiPath=Join-Path $Source 'SwitcherUI.ps1'
    $tokens=$null;$errors=$null
    $ast=[Management.Automation.Language.Parser]::ParseFile($uiPath,[ref]$tokens,[ref]$errors)
    Assert ($errors.Count -eq 0) 'SwitcherUI parse error'
    $fnSet=$ast.FindAll({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Set-NodeChangeResult'},$true) | Select-Object -First 1
    $fnRef=$ast.FindAll({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Refresh-NodeThemeColors'},$true) | Select-Object -First 1
    $fnApp=$ast.FindAll({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Apply-Theme'},$true) | Select-Object -First 1
    Assert ($null -ne $fnSet -and $null -ne $fnRef -and $null -ne $fnApp) 'Missing node theme refresh helpers'
    Assert ($fnApp.Extent.Text -match 'Refresh-NodeThemeColors') 'Apply-Theme does not call Refresh-NodeThemeColors'
    Assert ($fnApp.Extent.Text -notmatch '(?m)^[^#\r\n]*\bUpdate-NodePanel\b') 'Apply-Theme must not call Update-NodePanel directly'
    Assert ($fnRef.Extent.Text -notmatch '\.ItemsSource\s*=') 'Refresh-NodeThemeColors must not replace ItemsSource'
}

# --- I9: Startup dashboard-theme.txt hardened read ---
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'I9: Read-DashboardTheme enforces size bound and reads valid theme cleanly' {
    $uiPath=Join-Path $Source 'SwitcherUI.ps1'
    $iso=New-IsoDir 'i9-theme'
    Import-AstFunctions $uiPath @('Read-DashboardTheme')
    $ctx=$null;$BASE=$iso
    Assert ((Read-DashboardTheme) -eq '') 'Missing theme file should return empty string'

    [IO.File]::WriteAllText((Join-Path $iso 'dashboard-theme.txt'),'dark',(New-Object Text.UTF8Encoding($false)))
    Assert ((Read-DashboardTheme) -ceq 'dark') 'Valid dark theme was not returned'

    [IO.File]::WriteAllText((Join-Path $iso 'dashboard-theme.txt'),('x'*128),(New-Object Text.UTF8Encoding($false)))
    $threw=$false
    try{ Read-DashboardTheme | Out-Null }catch{ $threw=$_.Exception.Message -match 'size bound' }
    Assert $threw 'Oversized dashboard-theme.txt was not rejected'
}

# --- I10: SwitcherHealth & GuardRouteRecovery StateRoot defaults ---
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'I10: Test-SwitcherLaunch supports separated Context and GuardRouteRecovery honors StateRoot defaults' {
    $shPath=Join-Path $Source 'SwitcherHealth.ps1'
    $grPath=Join-Path $Source 'GuardRouteRecovery.ps1'
    $tokens=$null;$errors=$null
    $astSh=[Management.Automation.Language.Parser]::ParseFile($shPath,[ref]$tokens,[ref]$errors)
    $fnLaunch=$astSh.FindAll({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Test-SwitcherLaunch'},$true) | Select-Object -First 1
    Assert ($null -ne $fnLaunch -and $fnLaunch.Extent.Text -match '\$Context' -and $fnLaunch.Extent.Text -match 'Get-GuardStatus\s+-Context\s+\$Context') 'Test-SwitcherLaunch missing -Context support for Get-GuardStatus'

    $astGr=[Management.Automation.Language.Parser]::ParseFile($grPath,[ref]$tokens,[ref]$errors)
    foreach($fn in @('Start-ClaudeRouteRecoveryJob','Publish-ClaudeRouteRecoveryCandidate','Update-ClaudeRouteRecovery')){
        $def=$astGr.FindAll({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $fn},$true) | Select-Object -First 1
        Assert ($null -ne $def -and $def.Extent.Text -match 'if\s*\(-not\s+\$StateRoot\)\s*\{\s*\$StateRoot\s*=\s*\$Base\s*\}') ($fn+' missing StateRoot default fallback')
    }
}

# --- I14: ClashProxy rejects non-decimal / hex / octal sibling ports ---
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'I14: Get-ClaudeClashConfigSpec rejects non-decimal sibling listener ports' {
    . (Join-Path $Source 'ClashProxy.ps1')
    $settings=[pscustomobject]@{ClashListenerName='claude-http';ProxyPort=17899;ClashGroupName='ClaudeFixed';ClashServiceMode=$false}
    $mkYaml={param([string]$ExtraPort) @"
mode: rule
external-controller-pipe: \\.\pipe\verge-mihomo-sidecar-release-abc123
secret: s1
listeners:
  - name: claude-http
    type: http
    listen: 127.0.0.1
    port: 17899
    proxy: ClaudeFixed
  - name: aux
    type: http
    listen: 127.0.0.1
    port: $ExtraPort
    proxy: DIRECT
rules:
  - PROCESS-NAME,claude.exe,ClaudeFixed
"@}
    Assert (Get-ClaudeClashConfigSpec (& $mkYaml '18000') $settings).Valid 'Valid distinct decimal port rejected'
    Assert (-not (Get-ClaudeClashConfigSpec (& $mkYaml '17899') $settings).Valid) 'Duplicate decimal port accepted'
    Assert (-not (Get-ClaudeClashConfigSpec (& $mkYaml '0x45eb') $settings).Valid) 'Hex sibling port bypassed check'
    Assert (-not (Get-ClaudeClashConfigSpec (& $mkYaml '042753') $settings).Valid) 'Octal sibling port bypassed check'
}

# --- I18 & M9a: Setup Write-JsonAtomic, task rollback & -join ---
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'I18+M9a: Setup Write-JsonAtomic is atomic, Step 8 records task rollback, and foreign rules use comma join' {
    $setupPath=Join-Path $scriptsRoot 'Setup.Legacy.ps1'
    $text=[IO.File]::ReadAllText($setupPath,[Text.Encoding]::UTF8)
    Assert ($text -notmatch '-join\s+""\s*,\s*""') 'Setup.ps1 still contains malformed -join "", ""'
    Assert ($text -match '\$setupTaskTouched\s*=\s*\$true' -and $text -match 'Register-ScheduledTask[^\r\n]*-Xml\s+\$setupPriorTaskXml') 'Setup.ps1 missing Step 8 scheduled task rollback'

    Import-AstFunctions $setupPath @('Write-JsonAtomic')
    $iso=New-IsoDir 'i18-atomic'
    $target=Join-Path $iso 'sample.json'
    Write-JsonAtomic $target @{Step=1}
    Write-JsonAtomic $target @{Step=2}
    $obj=(Get-Content -LiteralPath $target -Raw -Encoding UTF8) | ConvertFrom-Json
    Assert ($obj.Step -eq 2) 'Write-JsonAtomic failed on overwrite'
    Assert (@(Get-ChildItem -LiteralPath $iso -Filter '*.tmp').Count -eq 0) 'Write-JsonAtomic left tmp file'
}

# --- I19: Setup Get-ClashSelectedNode & Get-ClashGroupMembers ---
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'I19: Setup YAML helpers honor current profile, quoted scalars, and 2-space indented proxy-groups' {
    $setupPath=Join-Path $scriptsRoot 'Setup.Legacy.ps1'
    Import-AstFunctions $setupPath @('Remove-SetupYamlComment','Split-SetupYamlFlowList','Unquote-SetupYamlScalar','Get-ClashSelectedNode','Get-ClashGroupMembers')
    $iso=New-IsoDir 'i19-yaml'
    @'
current: second.yaml
items:
  - uid: first
    file: first.yaml
    extra:
      selected:
        - name: 'ClaudeFixed'
          now: 'WrongFirst'
  - uid: second
    file: second.yaml
    extra:
      selected:
        - name: 'ClaudeFixed'
          now: 'RightSecond'
'@ | Set-Content -LiteralPath (Join-Path $iso 'profiles.yaml') -Encoding UTF8

    @'
proxy-groups:
  - name: 'ClaudeFixed'
    type: select
    proxies:
      - SG01
      - 'JP02'
    other-list:
      - SHOULD_NOT_INCLUDE
'@ | Set-Content -LiteralPath (Join-Path $iso 'clash.yaml') -Encoding UTF8

    $sel=Get-ClashSelectedNode -ProfileDir $iso -GroupName 'ClaudeFixed'
    Assert ($sel -ceq 'RightSecond') ("Expected 'RightSecond', got '$sel'")
    $mem=@(Get-ClashGroupMembers -YamlPath (Join-Path $iso 'clash.yaml') -GroupName 'ClaudeFixed')
    Assert ($mem.Count -eq 2 -and $mem[0] -ceq 'SG01' -and $mem[1] -ceq 'JP02') ("Unexpected members: $($mem -join ',')")
}

# --- I20 & M9b: Reseal in-memory preview, Browser filter & null ModuleHashes guard ---
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'I20+M9b: Reseal computes preview hashes in memory, filters Browser rules, and guards null ModuleHashes' {
    $resealPath=Join-Path $scriptsRoot 'Reseal.ps1'
    $text=[IO.File]::ReadAllText($resealPath,[Text.Encoding]::UTF8)
    Assert ($text -notmatch '\$env:TEMP') 'Reseal.ps1 still references $env:TEMP'
    Assert ($text -match 'Where-Object\s*\{\s*\$_\.Role\s*-eq\s*''Browser''\s*\}') 'Reseal.ps1 missing Browser role filter on Firefox ExpectedCount'
    Assert ($text -match '\$null\s*-eq\s*\$manifest\.ModuleHashes') 'Reseal.ps1 missing null ModuleHashes guard'

    Import-AstFunctions $resealPath @('Test-ResealFileHasBom','ConvertTo-ResealJsonBytes','Get-ResealBytesSha256')
    $b1=ConvertTo-ResealJsonBytes ([pscustomobject]@{A=1}) $true
    $b2=ConvertTo-ResealJsonBytes ([pscustomobject]@{A=1}) $false
    Assert ($b1[0] -eq 0xEF -and $b1[1] -eq 0xBB -and $b1[2] -eq 0xBF) 'BOM missing when UseBom=$true'
    Assert ($b2[0] -ne 0xEF) 'Unexpected BOM when UseBom=$false'
    Assert ((Get-ResealBytesSha256 $b1) -cmatch '^[A-F0-9]{64}$') 'Invalid hash format'
}

# --- I21: Install preflight validates relative paths, ReleaseId & all-4-roots leaf files ---
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'I21: Install.ps1 preflight rejects relative roots, invalid ReleaseId, and leaf file roots' {
    $installPath=Join-Path $scriptsRoot 'Install.ps1'
    $pkgPath=Split-Path $Source -Parent
    $iso=New-IsoDir 'i21-install'
    $c=Join-Path $iso 'code';$t=Join-Path $iso 'trust';$s=Join-Path $iso 'state';$u=Join-Path $iso 'user'

    $rRel=& $installPath -PackagePath $pkgPath -CodeRoot 'rel\code' -TrustRoot $t -StateRoot $s -UserDataRoot $u
    Assert (-not $rRel.Installed -and $rRel.Code -ceq 'roots-invalid') ("Relative root not rejected: $($rRel.Code)")

    $rId=& $installPath -PackagePath $pkgPath -CodeRoot $c -TrustRoot $t -StateRoot $s -UserDataRoot $u -ReleaseId 'bad/rel'
    Assert (-not $rId.Installed -and $rId.Code -ceq 'release-invalid') ("Bad ReleaseId not rejected: $($rId.Code)")

    $pkgId=[guid]::NewGuid().ToString('N').ToLowerInvariant()
    $builtPkg=$null
    try{
        $bRes=& (Join-Path $scriptsRoot 'Build.ps1') -PackageId $pkgId -RuntimeRoot $c -CodeRoot $c -StateRoot $s
        $builtPkg=$bRes.PackagePath
        $leafTrust=Join-Path $iso 'trust-leaf'
        'occupied' | Set-Content -LiteralPath $leafTrust -Encoding UTF8
        $rLeaf=& $installPath -PackagePath $builtPkg -CodeRoot $c -TrustRoot $leafTrust -StateRoot $s -UserDataRoot $u -ReleaseId 'rel-1'
        Assert (-not $rLeaf.Installed -and $rLeaf.Code -ceq 'target-unsafe') ("Leaf TrustRoot not rejected: $($rLeaf.Code)")
    }finally{
        if($builtPkg -and (Test-Path -LiteralPath $builtPkg)){Remove-Item -LiteralPath $builtPkg -Recurse -Force -ErrorAction SilentlyContinue}
    }
}

# --- I22: Package-Atomic merge restore, Project trailing slash, Build/Test case sensitivity ---
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'I22: Package-Atomic merges existing perch subdirs, Get-CGPackage accepts trailing slash, Build/Test reject uppercase' {
    $pkgPath=Split-Path $Source -Parent
    $got=Get-CGPackage ($pkgPath+'\')
    Assert ($got.Manifest.PackageId -ceq ([IO.Path]::GetFileName($pkgPath))) 'Get-CGPackage failed on trailing backslash'

    $paPath=Join-Path $scriptsRoot 'Package-Atomic.ps1'
    Import-AstFunctions $paPath @('Test-AtomicUnderPrefix','Move-PerchTree')
    Assert (-not (Test-AtomicUnderPrefix (Join-Path $work '.artifacts2\.perch') (Join-Path $work '.artifacts'))) 'Exact prefix matched sibling .artifacts2'

    $iso=New-IsoDir 'i22-merge'
    $orig=Join-Path $iso 'orig\.perch';$hold=Join-Path $iso 'hold'
    New-Item -ItemType Directory -Path (Join-Path $orig 'sub'),(Join-Path $hold 'sub') -Force|Out-Null
    'old' | Set-Content -LiteralPath (Join-Path $hold 'sub\a.txt') -Encoding UTF8
    'new' | Set-Content -LiteralPath (Join-Path $orig 'sub\b.txt') -Encoding UTF8
    Move-PerchTree $hold $orig
    Assert ((Test-Path -LiteralPath (Join-Path $orig 'sub\a.txt')) -and (Test-Path -LiteralPath (Join-Path $orig 'sub\b.txt')) -and -not (Test-Path -LiteralPath (Join-Path $orig 'sub\sub'))) 'Move-PerchTree nested instead of merging'

    $nulOut=Join-Path $iso 'null-out.txt';$nulErr=Join-Path $iso 'null-err.txt'
    $pb=Start-Process -FilePath $native -ArgumentList ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "'+(Join-Path $scriptsRoot 'Build.ps1')+'" -PackageId '+('A'*32)) -NoNewWindow -Wait -PassThru -RedirectStandardOutput $nulOut -RedirectStandardError $nulErr
    Assert ($pb.ExitCode -ne 0) 'Build.ps1 accepted uppercase PackageId'
    $pt=Start-Process -FilePath $native -ArgumentList ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "'+(Join-Path $scriptsRoot 'Test.ps1')+'" -Tag BADTAG') -NoNewWindow -Wait -PassThru -RedirectStandardOutput $nulOut -RedirectStandardError $nulErr
    Assert ($pt.ExitCode -ne 0) 'Test.ps1 accepted uppercase Tag'
}

# --- M1..M8: Core, Proxy & UI minor hardening ---
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'M1..M8: Minor hardening across bodyguard, runtime, admission, binding, context, updates, ClashService, and UI' {
    # M1
    Import-AstFunctions (Join-Path $Source 'claude-bodyguard.ps1') @('Get-ClaudeGuardProxyStamp')
    function script:Get-ClaudeServiceProofPath([string]$S){ Join-Path $S 'clash-route-proof.json' }
    $m1Dir=New-IsoDir 'm1'
    $fCfg=Join-Path $m1Dir 'cfg.yaml';$fScr=Join-Path $m1Dir 'scr.js';$fCore=Join-Path $m1Dir 'core.exe'
    'c'|Set-Content -LiteralPath $fCfg;'s'|Set-Content -LiteralPath $fScr;'b'|Set-Content -LiteralPath $fCore
    $st1=Get-ClaudeGuardProxyStamp ([pscustomobject]@{Mode='Clash';ClashConfigPath=$fCfg;ClashManagedScriptPath=$fScr;ClashCorePath=$fCore;ClashServiceMode=$false})
    'b2'|Set-Content -LiteralPath $fCore
    $st2=Get-ClaudeGuardProxyStamp ([pscustomobject]@{Mode='Clash';ClashConfigPath=$fCfg;ClashManagedScriptPath=$fScr;ClashCorePath=$fCore;ClashServiceMode=$false})
    Assert ($st1 -cne $st2) 'Get-ClaudeGuardProxyStamp did not track ClashCorePath changes'
    $badMode=$false;try{Get-ClaudeGuardProxyStamp ([pscustomobject]@{Mode='clash'})|Out-Null}catch{$badMode=$true}
    Assert $badMode 'Lowercase clash mode accepted'

    # M2 & M4 & M5
    . (Join-Path $Source 'GuardContext.ps1')
    . (Join-Path $Source 'InstallBinding.ps1')
    . (Join-Path $Source 'GuardRuntime.ps1')
    $iso=New-IsoDir 'm2m4'
    $c=Join-Path $iso 'c';$t=Join-Path $iso 't';$s=Join-Path $iso 's';$u=Join-Path $iso 'u'
    foreach($d in @($c,$t,$s,$u)){New-Item -ItemType Directory -Path $d -Force|Out-Null}
    $pkg='a'*32
    $b1=New-CGInstallBinding -CodeRoot $c -TrustRoot $t -StateRoot $s -UserDataRoot $u -PackageId $pkg -ReleaseId 'rel-1'
    $b2=New-CGInstallBinding -CodeRoot $c -TrustRoot $t -StateRoot $s -UserDataRoot $u -PackageId $pkg -ReleaseId 'rel-2'
    Assert ($b1.Generation -cne $b2.Generation) 'M4: ReleaseId did not affect Generation'
    $bp=Write-CGInstallBinding -StateRoot $s -Binding $b1
    $lockRead=[IO.File]::Open($bp,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete)
    try{
        $rb=Read-CGInstallBinding -StateRoot $s
        Assert $rb.Valid 'M4: Read-CGInstallBinding failed with concurrent FileShare reader'
    }finally{$lockRead.Dispose()}

    $ctx=New-ClaudeGuardContext -CodeRoot $c -TrustRoot $t -StateRoot $s -UserDataRoot $u -InstallBinding $b1 -Mode 'strict'
    [void](Write-ClaudeGuardHeartbeat -Context $ctx -Observation @{ProcessStartUtc='2026-01-01T00:00:00Z';Sequence=1;State='running';Healthy=$true;Reasons=$null})
    $hbRaw=[IO.File]::ReadAllText((Join-Path $s 'guard-heartbeat.json'),[Text.Encoding]::UTF8)
    Assert ($hbRaw -match '"Reasons":\s*\[\s*\]') ("M2: Null Reasons serialized incorrectly: $hbRaw")
    $rtOk=Invoke-ClaudeGuardRuntime -Context $ctx -Dependencies @{GetObservation={@{Healthy=$true;Reasons=@()}};ShouldStop={$true}} -MaxIterations 0 -PollMilliseconds 0
    Assert ($rtOk.Phase -ceq 'stopped-by-dependency' -and $rtOk.ExitCode -eq 0) 'M2: Baseline Invoke-ClaudeGuardRuntime failed'
    $negIt=$false;try{Invoke-ClaudeGuardRuntime -Context $ctx -Dependencies @{GetObservation={};ShouldStop={$true}} -MaxIterations -1|Out-Null}catch{$negIt=($_.Exception.Message -match 'MaxIterations must be non-negative')}
    Assert $negIt 'M2: Negative MaxIterations not rejected'
    $negPoll=$false;try{Invoke-ClaudeGuardRuntime -Context $ctx -Dependencies @{GetObservation={};ShouldStop={$true}} -PollMilliseconds -1|Out-Null}catch{$negPoll=($_.Exception.Message -match 'PollMilliseconds must be non-negative')}
    Assert $negPoll 'M2: Negative PollMilliseconds not rejected'

    # M3 & M6
    $admText=[IO.File]::ReadAllText((Join-Path $Source 'GuardAdmission.ps1'),[Text.Encoding]::UTF8)
    Assert ($admText -match '\(Get-FileHash -LiteralPath \$policyPath\)\.Hash -cne \$policyHash') 'M3: GuardAdmission missing policyHash TOCTOU recheck'
    $updText=[IO.File]::ReadAllText((Join-Path $Source 'Update-GuardProtection.ps1'),[Text.Encoding]::UTF8)
    Assert (@([regex]::Matches($updText,'Assert-NoProtectedProcessRunning')).Count -ge 3) 'M6: Update-GuardProtection missing second process check'

    # M7
    . (Join-Path $Source 'ClashService.ps1')
    $csPath=Join-Path $Source 'ClashService.ps1'
    $csText=[IO.File]::ReadAllText($csPath,[Text.Encoding]::UTF8)
    Assert ($csText -match '\$Settings\.ClashServiceCoreSha256 -cnotmatch') 'M7: ClashServiceCoreSha256 still accepts lowercase'
    Assert ($csText -match '\$pItem\.Length -gt 262144') 'M7: ClashService proof read missing size bound'

    # M8a, M8b, M8c
    . (Join-Path $Source 'DashboardPaths.ps1')
    . (Join-Path $Source 'DashboardNodes.ps1')
    $driveRoot=[IO.Path]::GetPathRoot($OutputRoot)
    Assert ((Test-DashboardPlainPath $driveRoot 'Drive') -ceq $driveRoot) 'M8a: Drive root trailing slash was stripped'
    $uiText=[IO.File]::ReadAllText((Join-Path $Source 'SwitcherUI.ps1'),[Text.Encoding]::UTF8)
    Assert ($uiText -match 'BtnExport\.Add_Click\([\s\S]*?try\{Write-DashboardJson[\s\S]*?catch\{') 'M8b: BtnExport missing try/catch'
    $inv=[pscustomobject]@{
        Nodes=@([pscustomobject]@{Name='SG01';Type='vless';Server='127.0.0.1';Port=443})
        Groups=@([pscustomobject]@{Name='ClaudeFixed';Type='select';Members=@('sg01')})
    }
    $fitCase=Test-DashboardClashGroupFit -Inventory $inv -GroupName 'ClaudeFixed' -NodeName 'SG01'
    Assert (-not $fitCase.NodeInGroup -and -not $fitCase.GuardCompatible) 'M8c: Case-mismatched member accepted'
}

Complete-CGRegression -Tag $Tag -OutputRoot $OutputRoot -Rows $rows.ToArray() -Metadata ([ordered]@{PublicRequests=0;ProductionActions=0}) -Depth 8 -SummaryTag None -OmitReceiptTag
