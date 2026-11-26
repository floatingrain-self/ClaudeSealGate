param([Parameter(Mandatory=$true)][string]$Source,[Parameter(Mandatory=$true)][string]$OutputRoot,[string]$Tag='round2crit',[string]$SnapshotPath='')
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot '..\..\scripts\Project.ps1')
$OutputRoot=Initialize-CGRegressionOutput $OutputRoot $Tag $Source

$work=Join-Path $OutputRoot 'work'
New-Item -ItemType Directory -Path $work -Force|Out-Null
$native=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'

$rows=New-Object Collections.Generic.List[object]
function Assert($Ok,$Message){if(-not $Ok){throw $Message}}
function Check($Name,[scriptblock]$Body){try{& $Body;$rows.Add([pscustomobject]@{Name=$Name;Passed=$true;Error=''})}catch{$rows.Add([pscustomobject]@{Name=$Name;Passed=$false;Error=$_.Exception.Message})}}
function New-IsoDir([string]$Name){$p=Join-Path $work $Name;New-Item -ItemType Directory -Path $p -Force|Out-Null;$p}
function Get-Sha([string]$Path){(Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash}
function Run-PsChild([string[]]$ArgList){
    $tmpOut=Join-Path $work ('out-'+[guid]::NewGuid().ToString('N')+'.txt')
    $tmpErr=Join-Path $work ('err-'+[guid]::NewGuid().ToString('N')+'.txt')
    $quoted=@($ArgList|ForEach-Object {if($_ -match '[\s"]'){'"{0}"' -f ($_ -replace '"','\"')}else{$_}}) -join ' '
    $p=Start-Process -FilePath $native -ArgumentList $quoted -NoNewWindow -Wait -PassThru -RedirectStandardOutput $tmpOut -RedirectStandardError $tmpErr
    try{
        $stdout=if(Test-Path -LiteralPath $tmpOut){[IO.File]::ReadAllText($tmpOut,[Text.Encoding]::UTF8)}else{''}
        $stderr=if(Test-Path -LiteralPath $tmpErr){[IO.File]::ReadAllText($tmpErr,[Text.Encoding]::UTF8)}else{''}
        [pscustomobject]@{ExitCode=$p.ExitCode;Stdout=$stdout;Stderr=$stderr}
    }finally{
        Remove-Item -LiteralPath $tmpOut,$tmpErr -Force -ErrorAction SilentlyContinue
    }
}

# --- REV-CRIT-01: Separated DashboardPanelProbe loads GuardContext at script scope and enforces module seals ---
Check 'REV-CRIT-01: DashboardPanelProbe loads Context modules in script scope and rejects tampered seal in separated mode' {
    $base01=New-IsoDir 'rc01'
    $c01=Join-Path $base01 'code'; $t01=Join-Path $base01 'trust'; $s01=Join-Path $base01 'state'; $u01=Join-Path $base01 'user'
    foreach($d in @($c01,$t01,$s01,$u01)){New-Item -ItemType Directory -Path $d -Force|Out-Null}
    Get-ChildItem -LiteralPath $Source -File|Copy-Item -Destination $c01 -Force

    . (Join-Path $c01 'GuardContext.ps1')
    . (Join-Path $c01 'GuardRuntime.ps1')
    . (Join-Path $c01 'InstallBinding.ps1')
    $b01=New-CGInstallBinding -CodeRoot $c01 -TrustRoot $t01 -StateRoot $s01 -UserDataRoot $u01 -ReleaseId 'rc01' -PackageId ('a'*32)
    $null=Write-CGInstallBinding -StateRoot $s01 -Binding $b01

    $settingsObj=[pscustomobject]@{
        Schema=1; Mode='v2rayN'; ProxyPort=17897
        SwitcherHealthModuleHash=(Get-Sha (Join-Path $c01 'SwitcherHealth.ps1'))
        GuardContextModuleHash=(Get-Sha (Join-Path $c01 'GuardContext.ps1'))
        GuardRuntimeModuleHash=(Get-Sha (Join-Path $c01 'GuardRuntime.ps1'))
        InstallBindingModuleHash=(Get-Sha (Join-Path $c01 'InstallBinding.ps1'))
    }
    [IO.File]::WriteAllText((Join-Path $t01 'guard-settings.json'),($settingsObj|ConvertTo-Json -Depth 6),(New-Object Text.UTF8Encoding($false)))

    $run1=New-IsoDir 'rc01-run1'
    $rid1=('1'*32)
    $r1=Run-PsChild @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',(Join-Path $c01 'DashboardPanelProbe.ps1'),'-RunId',$rid1,'-RunDirectory',$run1,'-Mode','Guard','-CodeRoot',$c01,'-TrustRoot',$t01,'-StateRoot',$s01,'-UserDataRoot',$u01)
    Assert ($r1.ExitCode -eq 0) ('PanelProbe exited non-zero: '+$r1.Stderr+' '+$r1.Stdout)
    $snap1=Get-Content -LiteralPath (Join-Path $run1 'snapshot.json') -Raw -Encoding UTF8|ConvertFrom-Json
    $g1=@($snap1.Records|Where-Object Id -eq 'guard')[0]
    Assert ($snap1.Status -ceq 'completed') ('Unexpected snapshot status: '+$snap1.Status)
    Assert ($g1.Value -ceq '升级准入代次未确认或正在变更') ('GuardContext lost scope or failed collection: '+$g1.Value)

    # Now tamper GuardContextModuleHash in TrustRoot -> separated probe must fail closed with context seal message
    $settingsObj.GuardContextModuleHash=('0'*64)
    [IO.File]::WriteAllText((Join-Path $t01 'guard-settings.json'),($settingsObj|ConvertTo-Json -Depth 6),(New-Object Text.UTF8Encoding($false)))
    $run2=New-IsoDir 'rc01-run2'
    $rid2=('2'*32)
    $null=Run-PsChild @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',(Join-Path $c01 'DashboardPanelProbe.ps1'),'-RunId',$rid2,'-RunDirectory',$run2,'-Mode','Guard','-CodeRoot',$c01,'-TrustRoot',$t01,'-StateRoot',$s01,'-UserDataRoot',$u01)
    $snap2=Get-Content -LiteralPath (Join-Path $run2 'snapshot.json') -Raw -Encoding UTF8|ConvertFrom-Json
    $g2=@($snap2.Records|Where-Object Id -eq 'guard')[0]
    Assert ($g2.State -ceq 'fail' -and $g2.Value -match '守护上下文未确认') ('Tampered context module seal was not rejected: '+$g2.Value)
}

# --- REV-CRIT-02: Invoke-Switch refuses reparse $DATA and preserves $DATA + backup across failed switch + retry ---
Check 'REV-CRIT-02: claude-switch Invoke-Switch stages safely and rolls back $DATA before updating current.txt' {
    $swBase=New-IsoDir 'rc02'
    $code02=Join-Path $swBase 'code'; $appdata02=Join-Path $swBase 'appdata'; $outside02=Join-Path $swBase 'outside'
    foreach($d in @($code02,$appdata02,$outside02)){New-Item -ItemType Directory -Path $d -Force|Out-Null}
    [IO.File]::WriteAllText((Join-Path $outside02 'keep.txt'),'do-not-delete')
    New-Item -ItemType Junction -Path (Join-Path $appdata02 'Claude') -Target $outside02|Out-Null

    $accA=Join-Path $swBase 'accounts\A'; $accB=Join-Path $swBase 'accounts\B'
    New-Item -ItemType Directory -Path $accA,$accB -Force|Out-Null
    [IO.File]::WriteAllText((Join-Path $accA 'acct.txt'),'account-A')
    [IO.File]::WriteAllText((Join-Path $accB 'acct.txt'),'account-B')

    $swRaw=[IO.File]::ReadAllText((Join-Path $Source 'claude-switch.ps1'),[Text.Encoding]::UTF8)
    $swPatched=$swRaw.Replace('$DATA = Join-Path $knownAppData "Claude"','$DATA = '''+$appdata02.Replace('''','''''')+'\Claude''')
    Assert ($swPatched.Contains($appdata02)) 'Failed to redirect $DATA inside isolated claude-switch harness'
    $idxSw=$swPatched.IndexOf("switch (`$Command)")
    Assert ($idxSw -gt 0) 'claude-switch main dispatcher not found'
    $libPart=$swPatched.Substring(0,$idxSw)
    $harness02=Join-Path $code02 'claude-switch-lib.ps1'
    [IO.File]::WriteAllText($harness02,$libPart,(New-Object Text.UTF8Encoding($true)))

    foreach($n in @('GuardContext.ps1','GuardRuntime.ps1','InstallBinding.ps1','SwitcherHealth.ps1','FirefoxProxy.ps1','ClaudeEntry.ps1')){
        Copy-Item -LiteralPath (Join-Path $Source $n) -Destination $swBase -Force
    }
    $gs02=[pscustomobject]@{
        Schema=1
        GuardContextModuleHash=(Get-Sha (Join-Path $swBase 'GuardContext.ps1'))
        GuardRuntimeModuleHash=(Get-Sha (Join-Path $swBase 'GuardRuntime.ps1'))
        InstallBindingModuleHash=(Get-Sha (Join-Path $swBase 'InstallBinding.ps1'))
        SwitcherHealthModuleHash=(Get-Sha (Join-Path $swBase 'SwitcherHealth.ps1'))
        FirefoxProxyModuleHash=(Get-Sha (Join-Path $swBase 'FirefoxProxy.ps1'))
        ClaudeEntryModuleHash=(Get-Sha (Join-Path $swBase 'ClaudeEntry.ps1'))
    }
    [IO.File]::WriteAllText((Join-Path $swBase 'guard-settings.json'),($gs02|ConvertTo-Json -Depth 6),(New-Object Text.UTF8Encoding($false)))

    $runner02=Join-Path $work 'rc02-run.ps1'
    $codeSnippet=@'
param($H,$B,$App,$OutFile)
$ErrorActionPreference='Stop'
$r=@{}
. $H -Command 'status' -Base $B
$ErrorActionPreference='Stop'
function Test-ClaudeEntryLaunch { param($a,$b,[string]$Role='Desktop',$Context) @{Allowed=$true;Reason='';Manifest=@{Programs=@()}} }
function Stop-ClaudeApp { $true }
function Start-ClaudeApp { @{Started=$true;Reason=''} }
function Get-SwitchEntryModuleSpecs { @() }

# 1. Reparse point $DATA must be refused without deleting outside target
$jOut = @(Invoke-Switch 'B') -join '|'
$r.ReparseOut = $jOut
$r.OutsideSurvived = ([IO.File]::ReadAllText((Join-Path $App '..\outside\keep.txt')) -ceq 'do-not-delete')

# Replace junction with real dir for Account A
cmd /c rmdir (Join-Path $App 'Claude') | Out-Null
$realData = Join-Path $App 'Claude'
New-Item -ItemType Directory -Path $realData -Force | Out-Null
[IO.File]::WriteAllText((Join-Path $realData 'acct.txt'),'account-A')
[IO.File]::WriteAllText((Join-Path $B 'current.txt'),'A',(New-Object Text.UTF8Encoding($false)))

# 2. Inject failure inside Write-CurrentAccount; verify $DATA & accounts\A are preserved
function Write-CurrentAccount([string]$Account) { throw 'injected write failure' }
$failOut = @(Invoke-Switch 'B') -join '|'
$r.FailOut = $failOut
$r.CurAfterFail = ([IO.File]::ReadAllText((Join-Path $B 'current.txt'))).Trim()
$r.DataAfterFail = ([IO.File]::ReadAllText((Join-Path $realData 'acct.txt')))

# 3. Restore real Write-CurrentAccount and retry switch B; verify accounts\A stays account-A and switch succeeds
function Write-CurrentAccount([string]$Account) {
    [IO.File]::WriteAllText($CURRENT_FILE, $Account, (New-Object Text.UTF8Encoding($false)))
}
$okOut = @(Invoke-Switch 'B') -join '|'
$r.RetryOut = $okOut
$r.CurAfterRetry = ([IO.File]::ReadAllText((Join-Path $B 'current.txt'))).Trim()
$r.DataAfterRetry = ([IO.File]::ReadAllText((Join-Path $realData 'acct.txt')))
$r.SavedAAfterRetry = ([IO.File]::ReadAllText((Join-Path $B 'accounts\A\acct.txt')))
$r | ConvertTo-Json -Compress | Set-Content -LiteralPath $OutFile -Encoding UTF8
'@
    [IO.File]::WriteAllText($runner02,$codeSnippet,(New-Object Text.UTF8Encoding($true)))

    $out02=Join-Path $work 'rc02-res.json'
    $c02res=Run-PsChild @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',$runner02,'-H',$harness02,'-B',$swBase,'-App',$appdata02,'-OutFile',$out02)
    Assert ($c02res.ExitCode -eq 0) ('rc02 runner failed: '+$c02res.Stderr+' '+$c02res.Stdout)
    $ro=Get-Content -LiteralPath $out02 -Raw -Encoding UTF8|ConvertFrom-Json
    Assert ($ro.ReparseOut -match 'FAIL:.*Refusing reparse point') ('Junction $DATA was not refused: '+$ro.ReparseOut)
    Assert $ro.OutsideSurvived 'Outside junction target deleted!'
    Assert ($ro.FailOut -match 'FAIL:injected write failure') ('Failed switch unexpected output: '+$ro.FailOut)
    Assert ($ro.CurAfterFail -ceq 'A' -and $ro.DataAfterFail -ceq 'account-A') ('Mid-switch failure corrupted state: cur='+$ro.CurAfterFail+' data='+$ro.DataAfterFail)
    Assert ($ro.RetryOut -match 'OK:已切换到账号B' -and $ro.CurAfterRetry -ceq 'B' -and $ro.DataAfterRetry -ceq 'account-B' -and $ro.SavedAAfterRetry -ceq 'account-A') ('Retry switch corrupted backup or failed: '+($ro|ConvertTo-Json -Compress))
}

# --- REV-CRIT-03: Get-ClaudeClashConfigSpec rejects non-owned dup port / flow item / missing port ---
Check 'REV-CRIT-03: Get-ClaudeClashConfigSpec rejects non-owned duplicate port, flow mapping, and missing port' {
    . (Join-Path $Source 'ClashProxy.ps1')
    $s=[pscustomobject]@{ClashServiceMode=$true;ClashListenerName='ClaudeGuard';ProxyPort=17897;ClashGroupName='CG'}

    $dupKeyYaml=@"
mode: rule
external-controller-pipe: \\.\pipe\verge-mihomo-sidecar-release-dup1
listeners:
  - name: ClaudeGuard
    type: http
    listen: 127.0.0.1
    port: 17897
    proxy: CG
  - name: rogue
    type: http
    listen: 0.0.0.0
    port: 17898
    port: 17897
    proxy: DIRECT
"@
    Assert (-not (Get-ClaudeClashConfigSpec $dupKeyYaml $s).Valid) 'Duplicate port key on non-owned listener bypassed validation'

    $flowItemYaml=@"
mode: rule
external-controller-pipe: \\.\pipe\verge-mihomo-sidecar-release-dup2
listeners:
  - name: ClaudeGuard
    type: http
    listen: 127.0.0.1
    port: 17897
    proxy: CG
  - name: spacer
    type: socks
    port: 17899
  - { name: rogue, type: http, port: 17897, proxy: DIRECT }
"@
    Assert (-not (Get-ClaudeClashConfigSpec $flowItemYaml $s).Valid) 'Flow mapping rogue listener bypassed validation'

    $missingPortYaml=@"
mode: rule
external-controller-pipe: \\.\pipe\verge-mihomo-sidecar-release-dup3
listeners:
  - name: ClaudeGuard
    type: http
    listen: 127.0.0.1
    port: 17897
    proxy: CG
  - name: noport
    type: socks
"@
    Assert (-not (Get-ClaudeClashConfigSpec $missingPortYaml $s).Valid) 'Listener missing port was accepted'

    $zeroIndentValid=@"
mode: rule
external-controller-pipe: \\.\pipe\verge-mihomo-sidecar-release-ok01
listeners:
- name: foreign-socks
  type: socks
  port: 7899
  users:
  - username: alice
    password: pw
- name: ClaudeGuard
  type: http
  listen: 127.0.0.1
  port: 17897
  proxy: CG
  users: []
rules:
- PROCESS-NAME,claude.exe,CG
"@
    Assert (Get-ClaudeClashConfigSpec $zeroIndentValid $s).Valid 'Valid 0-indent listener with nested users was rejected'
}

# --- REV-CRIT-04: Start-ClaudeProtected.ps1 handles -Role:CLI, -Base:$path, -ValidateOnly:false, and @splat ---
Check 'REV-CRIT-04: Start-ClaudeProtected parses -Param:Value and @splat parameters without falling back to UserProfile' {
    $b04=New-IsoDir 'rc04'
    foreach($n in @('GuardContext.ps1','GuardRuntime.ps1','InstallBinding.ps1','SwitcherHealth.ps1','FirefoxProxy.ps1','ClaudeEntry.ps1','Start-ClaudeProtected.ps1')){
        Copy-Item -LiteralPath (Join-Path $Source $n) -Destination (Join-Path $b04 $n) -Force
    }
    $gs04=[pscustomobject]@{
        Schema=1
        GuardContextModuleHash=(Get-Sha (Join-Path $b04 'GuardContext.ps1'))
        GuardRuntimeModuleHash=(Get-Sha (Join-Path $b04 'GuardRuntime.ps1'))
        InstallBindingModuleHash=(Get-Sha (Join-Path $b04 'InstallBinding.ps1'))
        SwitcherHealthModuleHash=(Get-Sha (Join-Path $b04 'SwitcherHealth.ps1'))
        FirefoxProxyModuleHash=(Get-Sha (Join-Path $b04 'FirefoxProxy.ps1'))
        ClaudeEntryModuleHash=(Get-Sha (Join-Path $b04 'ClaudeEntry.ps1'))
    }
    [IO.File]::WriteAllText((Join-Path $b04 'guard-settings.json'),($gs04|ConvertTo-Json -Depth 6),(New-Object Text.UTF8Encoding($false)))

    $driver04=Join-Path $work 'rc04-driver.ps1'
    $driverBody=@'
param($Entry,$Base)
$r1 = @(& $Entry -Role:CLI -ValidateOnly:$true -Base:$Base -v --help) | Select-Object -First 1
$sp = @{ Role='CLI'; ValidateOnly=$true; Base=$Base; ClaudeArguments=@('-v','--help') }
$r2 = @(& $Entry @sp) | Select-Object -First 1
[pscustomobject]@{ R1=$r1; R2=$r2 } | ConvertTo-Json -Compress
'@
    [IO.File]::WriteAllText($driver04,$driverBody,(New-Object Text.UTF8Encoding($false)))
    $c04=Run-PsChild @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',$driver04,'-Entry',(Join-Path $b04 'Start-ClaudeProtected.ps1'),'-Base',$b04)
    $res04=$c04.Stdout|ConvertFrom-Json
    Assert ($res04.R1.Role -ceq 'CLI' -and $res04.R2.Role -ceq 'CLI') ('Role parsing failed for -Role:CLI or @splat: '+$c04.Stdout+' '+$c04.Stderr)

    $driver04b=Join-Path $work 'rc04b-driver.ps1'
    [IO.File]::WriteAllText($driver04b,@'
param($Entry,$Base)
$sp = @{ Role='CLI'; ValidateOnly='false'; Base=$Base }
& $Entry @sp
'@,(New-Object Text.UTF8Encoding($false)))
    $c04b=Run-PsChild @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',$driver04b,'-Entry',(Join-Path $b04 'Start-ClaudeProtected.ps1'),'-Base',$b04)
    Assert ($c04b.Stdout -match '启动被阻止：' -and $c04b.Stderr -notmatch 'Unsupported -Role') ('-ValidateOnly:false did not disable ValidateOnly: '+$c04b.Stdout+' / '+$c04b.Stderr)
}

# --- REV-CRIT-05: DashboardNodes handles underscored top-level sections and leading "- proxies: [...]" flow rewrites ---
Check 'REV-CRIT-05: DashboardNodes isolates proxy_providers/rule_providers and preserves leading dash when rewriting flow proxies' {
    . (Join-Path $Source 'DashboardNodes.ps1')
    $d05=New-IsoDir 'rc05'
    $cfg05=Join-Path $d05 'nodes.yaml'
    $yaml05=@(
        'proxies:'
        '  - name: Node1'
        '    type: vless'
        '    server: a.example'
        '    port: 443'
        'proxy_providers:'
        '  p1:'
        '    type: http'
        'proxy-groups:'
        '  - proxies: [Node1, DIRECT]'
        '    name: ClaudeGroup'
        '    type: select'
        'rule_providers:'
        '  rp1:'
        '    type: http'
    ) -join "`r`n"
    [IO.File]::WriteAllText($cfg05,$yaml05+"`r`n",(New-Object Text.UTF8Encoding($false)))

    $parsedBefore=Read-DashboardClashConfig -Path $cfg05
    Assert ($parsedBefore.Nodes.Count -eq 1 -and $parsedBefore.Nodes[0].Type -ceq 'vless') ('proxy_providers clobbered Node1.Type: '+($parsedBefore.Nodes|ConvertTo-Json -Compress))
    Assert ($parsedBefore.Groups.Count -eq 1 -and $parsedBefore.Groups[0].Type -ceq 'select') ('rule_providers clobbered Group.Type: '+($parsedBefore.Groups|ConvertTo-Json -Compress))

    $setRes=Set-DashboardClashGroupMember -ConfigPath $cfg05 -GroupName 'ClaudeGroup' -NodeName 'Node1' -RequireVless -Apply
    Assert $setRes.Applied 'Set-DashboardClashGroupMember failed'
    $rewritten=[IO.File]::ReadAllText($cfg05,[Text.Encoding]::UTF8)
    Assert ($rewritten -match '(?m)^  - proxies:\r?$') ('Leading list dash was stripped on rewrite:`n'+$rewritten)
    $parsedAfter=Read-DashboardClashConfig -Path $cfg05
    $cg=@($parsedAfter.Groups|Where-Object {$_.Name -ceq 'ClaudeGroup'})
    Assert ($cg.Count -eq 1 -and $cg[0].Type -ceq 'select' -and @($cg[0].Members).Count -eq 1 -and $cg[0].Members[0] -ceq 'Node1') ('Rewritten leading - proxies config failed round-trip parse: '+($parsedAfter.Groups|ConvertTo-Json -Compress))
}

# --- REV-CRIT-06: Set-GuardMaintenance locks CodeRoot to $PSScriptRoot and Watch-ClaudeGuard refuses unverified/linked StateRoot writes ---
Check 'REV-CRIT-06: Set-GuardMaintenance enforces CodeRoot == $PSScriptRoot and Watch-ClaudeGuard refuses linked/non-existent fallback writes' {
    $b06=New-IsoDir 'rc06'
    $c06=Join-Path $b06 'code'; $evil06=Join-Path $b06 'evil'; $t06=Join-Path $b06 'trust'; $s06=Join-Path $b06 'state'; $u06=Join-Path $b06 'user'
    foreach($d in @($c06,$evil06,$t06,$s06,$u06)){New-Item -ItemType Directory -Path $d -Force|Out-Null}
    foreach($n in @('Set-GuardMaintenance.ps1','Watch-ClaudeGuard.ps1','GuardContext.ps1','GuardRuntime.ps1','InstallBinding.ps1','SwitcherHealth.ps1','GuardContinuity.ps1')){
        Copy-Item -LiteralPath (Join-Path $Source $n) -Destination (Join-Path $c06 $n) -Force
    }
    . (Join-Path $c06 'GuardContext.ps1')
    . (Join-Path $c06 'GuardRuntime.ps1')
    . (Join-Path $c06 'InstallBinding.ps1')
    $sid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $evilBind=[pscustomobject]@{
        Schema=1; InstallId=('e'*32); OwnerSid=$sid; ReleaseId='r'; Generation=('f'*64); PackageId=('d'*32)
        CodeRoot=$evil06; TrustRoot=$t06; StateRoot=$s06; UserDataRoot=$u06; BindingDigest=('0'*64)
    }
    [IO.File]::WriteAllText((Join-Path $s06 'install-binding.json'),($evilBind|ConvertTo-Json -Depth 6),(New-Object Text.UTF8Encoding($false)))

    $mRes=Run-PsChild @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',(Join-Path $c06 'Set-GuardMaintenance.ps1'),'-Action','Status','-StateRoot',$s06)
    Assert ($mRes.ExitCode -ne 0 -and ($mRes.Stderr+$mRes.Stdout) -match 'CodeRoot does not match script location') ('Set-GuardMaintenance allowed StateRoot binding to redirect CodeRoot: '+$mRes.Stderr+' '+$mRes.Stdout)

    # Watch-ClaudeGuard must never create directories or write fallback status through a linked/non-existent StateRoot
    $jTarget06=New-IsoDir 'rc06-jtarget'
    $jLink06=Join-Path $b06 'state-link'
    New-Item -ItemType Junction -Path $jLink06 -Target $jTarget06|Out-Null
    $badState06=Join-Path $jLink06 'nested-missing'
    $wRes=Run-PsChild @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',(Join-Path $c06 'Watch-ClaudeGuard.ps1'),'-CodeRoot',$c06,'-TrustRoot',$t06,'-StateRoot',$badState06,'-UserDataRoot',$u06)
    Assert ($wRes.ExitCode -ne 0) 'Watch-ClaudeGuard accepted linked StateRoot'
    Assert (@(Get-ChildItem -LiteralPath $jTarget06 -Force).Count -eq 0) 'Watch-ClaudeGuard created directory or status file through junction StateRoot'
}

$result=@{Passed=(@($rows|Where-Object {-not $_.Passed}).Count -eq 0);Assertions=$rows.ToArray();PublicRequests=0;ProductionActions=0}
$result|ConvertTo-Json -Depth 8|Set-Content -LiteralPath (Join-Path $OutputRoot ($Tag+'.json')) -Encoding UTF8
$result|Select-Object Passed,@{n='Count';e={$rows.Count}}|ConvertTo-Json -Compress
if(-not $result.Passed){$rows|Where-Object {-not $_.Passed}|ForEach-Object {Write-Output ($_.Name+': '+$_.Error)};exit 1}
