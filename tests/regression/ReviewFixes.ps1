param([Parameter(Mandatory=$true)][string]$Source,[Parameter(Mandatory=$true)][string]$OutputRoot,[string]$Tag='review',[string]$SnapshotPath='')
# Artifact-bound test entry: validate all paths before the first write.
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot '..\..\scripts\Project.ps1')
$OutputRoot=Initialize-CGRegressionOutput $OutputRoot $Tag $Source

$ErrorActionPreference='Stop';$root=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
. (Join-Path $root 'scripts\Project.ps1');. (Join-Path $Source 'DashboardWorker.ps1')
. (Join-Path $PSScriptRoot '..\Regression.ps1')
$rows=New-Object Collections.Generic.List[object]
function Reject([scriptblock]$Body){$bad=$false;try{& $Body|Out-Null}catch{$bad=$true};Assert $bad 'Unsafe operation accepted'}
function Run-Child([string]$Script,[string]$Arguments){
 $native=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
 $p=Start-DashboardProcess -FilePath $native -NoNewWindow -PassThru -ArgumentList ('-NoProfile -NonInteractive -STA -ExecutionPolicy Bypass -File "'+$Script+'" '+$Arguments)
 try{$clock=[Diagnostics.Stopwatch]::StartNew();while(-not $p.HasExited -and $clock.Elapsed.TotalSeconds -lt 45){Start-Sleep -Milliseconds 50};Assert $p.HasExited 'Child timeout';$exitCode=$p.ExitCode;$p.Complete();[pscustomobject]@{ExitCode=$exitCode;Output=$p.OutputTail}}finally{$p.Dispose()}
}
# Keep the real nested-build fixture short enough for the system csc.exe.
$fixture=Resolve-CGChild $root ('.artifacts/r/'+[guid]::NewGuid().ToString('N'));New-CGExclusiveDirectory $fixture|Out-Null
foreach($dir in @('src','scripts','tests','config','docs')){Copy-Item -LiteralPath (Join-Path $root $dir) -Destination $fixture -Recurse}
Get-ChildItem -LiteralPath $root -File -Force|Copy-Item -Destination $fixture
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Tooling rejects linked output ancestors before first write' {
 $outside=Join-Path $OutputRoot 'linked-target';New-Item -ItemType Directory -Path $outside|Out-Null
 $art=Join-Path $fixture '.artifacts';New-Item -ItemType Directory -Path $art|Out-Null
 New-Item -ItemType Junction -Path (Join-Path $art 'tests') -Target $outside|Out-Null
 $r=Run-Child (Join-Path $fixture 'tests\Tooling.ps1') '-Tag linked-output'
 Assert ($r.ExitCode -ne 0 -and @(Get-ChildItem -LiteralPath $outside -Force).Count -eq 0) 'Independent test wrote through linked ancestor'
}
$script:pkg=$null
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Review fixture has an independently valid package' {$script:pkg=& (Join-Path $fixture 'scripts\Build.ps1') -RuntimeRoot (Join-Path $OutputRoot 'bound-runtime');$r=& (Join-Path $fixture 'scripts\Test-Package.ps1') -PackagePath $pkg.PackagePath;Assert $r.Passed 'Baseline invalid'}
foreach($field in @('RuntimeRoot','SourceMapSha256','HostSourceSha256','BindingsSha256')){
 Invoke-CGRegressionCase -Rows $rows -SuccessError -Name ('Package rejects altered '+$field) {
  Assert ($null -ne $pkg) 'Package prerequisite';$p=Join-Path $pkg.PackagePath 'package.json';$bytes=[IO.File]::ReadAllBytes($p)
  try{$m=Get-Content -LiteralPath $p -Raw -Encoding UTF8|ConvertFrom-Json;$m.$field=if($field -eq 'RuntimeRoot'){Join-Path $OutputRoot 'different-root'}else{'0'*64};$m|ConvertTo-Json -Depth 10|Set-Content -LiteralPath $p -Encoding UTF8;Reject {& (Join-Path $fixture 'scripts\Test-Package.ps1') -PackagePath $pkg.PackagePath}}finally{[IO.File]::WriteAllBytes($p,$bytes)}
 }
}
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Actual compiled host binding is verified independently of editable receipt' {
 Assert ($null -ne $pkg) 'Package prerequisite';$p=Join-Path $pkg.PackagePath 'package.json';$binding=Join-Path $pkg.PackagePath 'build\Bindings.cs';$bytes=[IO.File]::ReadAllBytes($p);$b=[IO.File]::ReadAllBytes($binding)
 try{$m=Get-Content -LiteralPath $p -Raw -Encoding UTF8|ConvertFrom-Json;$text=[Text.Encoding]::UTF8.GetString($b);$other=Join-Path $OutputRoot 'forged-binding';$text=$text.Replace($m.RuntimeRoot,$other);[IO.File]::WriteAllText($binding,$text.TrimStart([char]65279),(New-Object Text.UTF8Encoding $true));$m.RuntimeRoot=$other;$m.BindingsSha256=(Get-FileHash -LiteralPath $binding).Hash;$m|ConvertTo-Json -Depth 10|Set-Content -LiteralPath $p -Encoding UTF8;Reject {& (Join-Path $fixture 'scripts\Test-Package.ps1') -PackagePath $pkg.PackagePath}}finally{[IO.File]::WriteAllBytes($p,$bytes);[IO.File]::WriteAllBytes($binding,$b)}
}
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Stage rejects non-PE host even when file inventory is edited' {
 Assert ($null -ne $pkg) 'Package prerequisite';$p=Join-Path $pkg.PackagePath 'package.json';$exe=Join-Path $pkg.PackagePath 'runtime\ClaudeGuardWatchdogHost.exe';$bytes=[IO.File]::ReadAllBytes($p);$b=[IO.File]::ReadAllBytes($exe)
 try{[IO.File]::WriteAllText($exe,'synthetic non executable');$m=Get-Content -LiteralPath $p -Raw -Encoding UTF8|ConvertFrom-Json;($m.Files|Where-Object Name -ceq 'ClaudeGuardWatchdogHost.exe').Sha256=(Get-FileHash -LiteralPath $exe).Hash;$m|ConvertTo-Json -Depth 10|Set-Content -LiteralPath $p -Encoding UTF8;Reject {& (Join-Path $fixture 'scripts\Stage.ps1') -PackagePath $pkg.PackagePath}}finally{[IO.File]::WriteAllBytes($p,$bytes);[IO.File]::WriteAllBytes($exe,$b)}
}
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Build competing for the same id cannot overwrite the winner' {
 $scriptPath=Join-Path $fixture 'scripts\Build.ps1';$lines=Get-Content -LiteralPath $scriptPath;$line=0
 for($i=0;$i -lt $lines.Count;$i++){if($lines[$i] -match '^(\$runtime=New-CGDirectory|New-CGExclusiveDirectory \$output)'){$line=$i+1;break}}
 Assert ($line -gt 0) 'Allocation timing anchor missing';$id=[guid]::NewGuid().ToString('N');$global:CGReviewRaceTarget=Join-Path $fixture ('.artifacts\packages\'+$id);$global:CGReviewRaceInjected=$false
 $bp=Set-PSBreakpoint -Script $scriptPath -Line $line -Action {if(-not $global:CGReviewRaceInjected){$global:CGReviewRaceInjected=$true;New-Item -ItemType Directory -Path (Join-Path $global:CGReviewRaceTarget 'runtime') -Force|Out-Null;[IO.File]::WriteAllText((Join-Path $global:CGReviewRaceTarget 'runtime\Watch-ClaudeGuard.ps1'),'winner bytes');[IO.File]::WriteAllText((Join-Path $global:CGReviewRaceTarget 'package.json'),'winner receipt')}}
 try{Reject {& $scriptPath -PackageId $id -RuntimeRoot (Join-Path $OutputRoot 'race-bound')};Assert ((Get-Content -LiteralPath (Join-Path $global:CGReviewRaceTarget 'runtime\Watch-ClaudeGuard.ps1') -Raw) -ceq 'winner bytes') 'Competing payload was overwritten'}finally{Remove-PSBreakpoint -Breakpoint $bp}
}
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Immutable receipt refuses a writer arriving after the existence check' {
 $p=Join-Path $OutputRoot 'receipt-race.json';$global:CGReviewReceipt=$p;$global:CGReviewReceiptInjected=$false
 $scriptPath=Join-Path $root 'scripts\Project.ps1';$lines=Get-Content -LiteralPath $scriptPath;$line=0
 for($i=0;$i -lt $lines.Count;$i++){if($lines[$i] -match '^ \$Value\|ConvertTo-Json|^ \$stream=\[IO.File\]::Open\(\$plain'){$line=$i+1;break}}
 Assert ($line -gt 0) 'Receipt timing anchor missing';$bp=Set-PSBreakpoint -Script $scriptPath -Line $line -Action {if(-not $global:CGReviewReceiptInjected){$global:CGReviewReceiptInjected=$true;[IO.File]::WriteAllText($global:CGReviewReceipt,'winner receipt')}}
 try{Reject {Write-CGJson $p @{Loser=$true}};Assert ((Get-Content -LiteralPath $p -Raw) -ceq 'winner receipt') 'Concurrent receipt overwritten'}finally{Remove-PSBreakpoint -Breakpoint $bp}
}
foreach($occupied in @($false,$true)){
 Invoke-CGRegressionCase -Rows $rows -SuccessError -Name ('Rollback detects edit at rename; occupied restore slot='+$occupied) {
  Assert ($null -ne $pkg) 'Package prerequisite';$stage=& (Join-Path $fixture 'scripts\Stage.ps1') -PackagePath $pkg.PackagePath
  $global:CGReviewStage=$stage.StagePath;$global:CGReviewRetired=Join-Path $fixture ('.artifacts\retired\'+$stage.StageId);$global:CGReviewRollbackInjected=$false;$global:CGReviewOccupied=$occupied
  $scriptPath=Join-Path $fixture 'scripts\Rollback.ps1';$lines=Get-Content -LiteralPath $scriptPath;$line=0
  for($i=0;$i -lt $lines.Count;$i++){if($lines[$i] -match '^\[IO.Directory\]::Move\(\$stage,\$retired\)'){$line=$i+1;break}}
  Assert ($line -gt 0) 'Rename timing anchor missing'
  $bp=Set-PSBreakpoint -Script $scriptPath -Line $line -Action {if(-not $global:CGReviewRollbackInjected){$global:CGReviewRollbackInjected=$true;[IO.File]::AppendAllText((Join-Path $global:CGReviewStage 'Dashboard.xaml'),' concurrent-marker')}}
  $post=$null
  if($occupied){$post=Set-PSBreakpoint -Script $scriptPath -Line ($line+1) -Action {New-Item -ItemType Directory -Path $global:CGReviewStage -Force|Out-Null;[IO.File]::WriteAllText((Join-Path $global:CGReviewStage 'concurrent.txt'),'new occupant')}}
  try{Reject {& $scriptPath -StageId $stage.StageId};if($occupied){Assert ((Get-Content -LiteralPath (Join-Path $stage.StagePath 'concurrent.txt') -Raw) -ceq 'new occupant') 'New occupant altered';Assert (Test-Path -LiteralPath (Join-Path $global:CGReviewRetired 'Dashboard.xaml')) 'Retired edited file lost'}else{Assert ((Get-Content -LiteralPath (Join-Path $stage.StagePath 'Dashboard.xaml') -Raw).EndsWith(' concurrent-marker')) 'Edited stage not restored'}}finally{Remove-PSBreakpoint -Breakpoint $bp;if($post){Remove-PSBreakpoint -Breakpoint $post}}
 }
}
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Public-tree check rejects unexpected top-level private directory' {
 $extra=Join-Path $fixture 'unexpected-private';New-Item -ItemType Directory -Path $extra|Out-Null;[IO.File]::WriteAllText((Join-Path $extra 'private.pfx'),'synthetic secret fixture')
 Reject {& (Join-Path $fixture 'scripts\Test-Source.ps1')}
}
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Independent regression refuses an output root outside project artifacts' {
 Assert ($null -ne $pkg) 'Package prerequisite';$outside=Join-Path $OutputRoot 'outside-regression';New-Item -ItemType Directory -Path $outside|Out-Null
 $r=Run-Child (Join-Path $fixture 'tests\regression\StunProtocol.ps1') ('-Source "'+(Join-Path $pkg.PackagePath 'runtime')+'" -OutputRoot "'+$outside+'" -Tag outside')
 Assert ($r.ExitCode -ne 0 -and @(Get-ChildItem -LiteralPath $outside -Force).Count -eq 0) 'Regression wrote outside artifact boundary'
}
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Independent regression rejects escaping receipt tag before writing' {
 Assert ($null -ne $pkg) 'Package prerequisite';$out=Join-Path $fixture '.artifacts\suites\manual\one';New-Item -ItemType Directory -Path $out -Force|Out-Null
 $r=Run-Child (Join-Path $fixture 'tests\regression\StunProtocol.ps1') ('-Source "'+(Join-Path $pkg.PackagePath 'runtime')+'" -OutputRoot "'+$out+'" -Tag "..\..\..\..\escaped-tag"')
 Assert ($r.ExitCode -ne 0 -and -not(Test-Path -LiteralPath (Join-Path $fixture 'escaped-tag.json'))) 'Escaping tag wrote a receipt'
}
. (Join-Path $Source 'ClashService.ps1');. (Join-Path $Source 'GuardBoundaryQuery.ps1');. (Join-Path $Source 'GuardBoundary.ps1')
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'USERPROFILE injection cannot redirect service proof' {$saved=$env:USERPROFILE;try{$env:USERPROFILE=Join-Path $OutputRoot 'injected-profile';$blocked=$false;try{Get-ClaudeServiceProofPath|Out-Null}catch{$blocked=$_.Exception.Message -match 'current-user-folder-unverified'};Assert $blocked 'Caller environment changed proof root'}finally{$env:USERPROFILE=$saved}}
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'APPDATA injection is rejected before service credential IO' {$saved=$env:APPDATA;try{$env:APPDATA=Join-Path $OutputRoot 'injected-appdata';$blocked=$false;try{Get-ClaudeServiceCredentials @{ClashProfilePath=(Join-Path $env:APPDATA 'io.github.clash-verge-rev.clash-verge-rev');ClashServiceCoreSha256=('A'*64)}|Out-Null}catch{$blocked=$_.Exception.Message -match 'current-user-folder-unverified'};Assert $blocked 'Caller environment selected credential root'}finally{$env:APPDATA=$saved}}
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'USERPROFILE injection cannot select a new boundary worker root' {$saved=$env:USERPROFILE;try{$env:USERPROFILE=Join-Path $OutputRoot 'injected-boundary';$blocked=$false;try{Get-ClaudeBoundaryUserRoot|Out-Null}catch{$blocked=$_.Exception.Message -match 'current-user-folder-unverified'};Assert $blocked 'Caller environment selected worker root'}finally{$env:USERPROFILE=$saved}}

# --- 结构性回归：防止已修复的绑定/变量覆盖/根混淆 bug 复发 ---
# 这些 bug 都是源码形态错误，静态检查即可拦截，无需运行时复现。
$srcRoot=Join-Path $root 'src'
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'GuardContinuity resolves guard script from GuardArguments, not Policy.Base' {
 $t=Get-Content -LiteralPath (Join-Path $srcRoot 'core\GuardStateQuery.ps1') -Raw -Encoding UTF8
 Assert ($t -match '\$scriptPath=\[string\]\$Policy\.GuardArguments\[7\]') 'Guard script path must come from -File argument'
 Assert ($t -notmatch "Join-Path \$Policy\.Base 'claude-bodyguard\.ps1'") 'Legacy Base-derived script path must not return'
}
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'GuardContinuity only counts processes whose identity matched' {
 $t=Get-Content -LiteralPath (Join-Path $srcRoot 'core\GuardStateQuery.ps1') -Raw -Encoding UTF8
 Assert ($t -match 'if\(\$same\)\{\$matches\+=') 'Process must be added only when $same is true'
}
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'GuardContinuity Pause dispatches by parameter set' {
 $t=Get-Content -LiteralPath (Join-Path $srcRoot 'continuity\GuardContinuity.ps1') -Raw -Encoding UTF8
 Assert ($t.Contains('Assert-ClaudeContinuityClientQuiescence -Context') ) 'Context branch must pass Context'
 Assert ($t.Contains('Assert-ClaudeContinuityClientQuiescence $Base') ) 'Base branch must pass Base'
}
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'DashboardRtcProbe positional binding and named call are intact' {
 $t=Get-Content -LiteralPath (Join-Path $srcRoot 'ui\DashboardRtcProbe.ps1') -Raw -Encoding UTF8
 Assert ($t -match '\[Parameter\(Mandatory=\$true,Position=0\)\]\[string\]\$Id') 'Id must have Position 0'
 Assert ($t -match '\[Parameter\(Mandatory=\$true,Position=1\)\]\[string\]\$Directory') 'Directory must have Position 1'
 Assert ($t -match 'Invoke-DashboardRtcOnce -Id \$RunId') 'Worker call must use named parameters'
}
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'DashboardRtcProbe keeps registry key separate from trusted path' {
 $t=Get-Content -LiteralPath (Join-Path $srcRoot 'ui\DashboardRtcProbe.ps1') -Raw -Encoding UTF8
 Assert ($t -match '\$policyRoot = if') 'Trusted path must use $policyRoot'
 Assert ($t -match '\$baseKey=\$null') 'Registry key must use $baseKey'
 Assert ($t -notmatch 'Join-Path \$root ''protected-firefox\.json''') 'Old overwritten $root path must not return'
}
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Install backs up manifests from TrustRoot' {
 $t=Get-Content -LiteralPath (Join-Path $root 'scripts\Install.ps1') -Raw -Encoding UTF8
 Assert ($t.Contains('Join-Path $normalized[''TrustRoot''] $name') ) 'Manifests must be backed up from TrustRoot'
}
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Canonical Http-Probe guards short split output and legacy probe delegates' {
 $t=Get-Content -LiteralPath (Join-Path $srcRoot 'ui\DashboardPanelProbe.ps1') -Raw -Encoding UTF8
 Assert ($t -match 'if\(\$parts\.Count -gt 1\)') 'Panel probe must guard ProxyConnect index'
 Assert ($t -match 'if\(\$parts\.Count -gt 3\)') 'Panel probe must guard TlsSeconds index'
 $legacy=Get-Content -LiteralPath (Join-Path $srcRoot 'ui\DashboardProbe.ps1') -Raw -Encoding UTF8
 Assert ($legacy -match '& \(Join-Path \$PSScriptRoot ''DashboardPanelProbe\.ps1''\)') 'Legacy probe must use canonical implementation'
 Assert ($legacy -notmatch 'function Http-Probe') 'Legacy probe must not duplicate HTTP logic'
}
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Panel probe initializes guard/proxy variables before the network section' {
 $t=Get-Content -LiteralPath (Join-Path $srcRoot ('ui\DashboardPanelProbe.ps1')) -Raw -Encoding UTF8
 # The network gate reads $guard.code and $h.Healthy. Both must be assigned in the
 # try block before that gate, otherwise every active probe throws and the whole
 # network section (DNS/WebRTC included) silently dies while pure-function tests stay green.
 $gate='if($guard.code -ne ''ok'' -or -not $h.Healthy)'
 $gateAt=$t.IndexOf($gate)
 Assert ($gateAt -gt 0) 'Network health gate missing'
 $before=$t.Substring(0,$gateAt)
 Assert ($before -match '\$guard=Put-Guard') 'guard not initialized before network gate'
 Assert ($before -match '\$h=Get-ProxyHealth') 'proxy health not initialized before network gate'
 Assert ($before -match '\$settings=Read-SwitcherJson') 'settings not initialized before network gate'
 Assert ($before -match '\$settings=\$null;\$h=\$null;\$guard=\$null') 'network variables not predeclared'
 # Local cards must actually be computed again, not merely hidden by Want().
 foreach($id in @('core','tun','routes','timezone','region','locale','ipv6')){
  Assert ($before -match ("Want '"+$id+"'")) ($id+' local computation missing')
 }
}
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Single-card probe gates expensive proxy health behind needsProxy' {
 $t=Get-Content -LiteralPath (Join-Path $srcRoot ('ui\DashboardPanelProbe.ps1')) -Raw -Encoding UTF8
 Assert ($t -match '\$needsProxy=') 'needsProxy not computed'
 Assert ($t -match 'if\(\$needsProxy\)\{') 'Get-ProxyHealth not gated by needsProxy'
 Assert ($t -match 'if\(\$needsGuard\)\{\$guard=Put-Guard\}') 'guard not gated by needsGuard'
}
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Force flag survives Guard-busy queue and replay' {
 $t=Get-Content -LiteralPath (Join-Path $root 'src\ui\SwitcherUI.ps1') -Raw -Encoding UTF8
 Assert ($t -match 'Force=\[bool\]\$Force') 'Queue does not store Force'
 Assert ($t -match '-Force:\$queued.Force') 'Replay drops Force'
}
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Incremental reuse.json creates parent dir and degrades safely' {
 $t=Get-Content -LiteralPath (Join-Path $root 'src\ui\SwitcherUI.ps1') -Raw -Encoding UTF8
 Assert ($t -match 'New-Item -ItemType Directory -Path \$reuseDir') 'reuse dir not created'
 Assert ($t -match 'catch\{\$reuseIds=@\(\)') 'reuse write failure not degraded'
}
Complete-CGRegression -Tag $Tag -OutputRoot $OutputRoot -Rows $rows.ToArray() -Metadata ([ordered]@{ProductionActions=0;PublicRequests=0}) -Depth 8 -SummaryTag None -OmitReceiptTag
