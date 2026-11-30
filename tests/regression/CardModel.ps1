param([Parameter(Mandatory=$true)][string]$Source,[Parameter(Mandatory=$true)][string]$OutputRoot,[string]$Tag='test',[string]$SnapshotPath='')
# Artifact-bound test entry: validate all paths before the first write.
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot '..\..\scripts\Project.ps1')
$OutputRoot=Initialize-CGRegressionOutput $OutputRoot $Tag $Source

$ErrorActionPreference='Stop';. (Join-Path $Source 'DashboardPanelModel.ps1')
. (Join-Path $Source 'GuardContext.ps1')
Set-StrictMode -Off
. (Join-Path $Source 'DashboardPaths.ps1')
. (Join-Path $PSScriptRoot '..\Regression.ps1')
$rows=New-Object Collections.Generic.List[object]
Invoke-CGRegressionCase -Rows $rows -Name 'All14 card actions use fixed kinds' {foreach($d in Get-DashboardDefinitions){$a=Get-DashboardCardAction $d.Id 'fail';Assert ($a.Id -eq $d.Id -and $a.Kind -in @('Probe','GuardRepair','RouteVerify','OpenProxy','OpenSettings','Guide')) 'Unmapped action'}}
Invoke-CGRegressionCase -Rows $rows -Name 'Guard normal rechecks; abnormal restores' {Assert ((Get-DashboardCardAction 'guard' 'pass').Kind -eq 'Probe') 'Normal action';Assert ((Get-DashboardCardAction 'guard' 'fail').Kind -eq 'GuardRepair') 'Repair action'}
Invoke-CGRegressionCase -Rows $rows -Name 'DNS single selection excludes unrelated active probes' {$ids=@(Get-DashboardProbeIds 'dns');Assert ($ids -contains 'dns' -and $ids -notcontains 'webrtc' -and $ids -notcontains 'asn' -and $ids -notcontains 'egress') 'Unexpected active request'}
Invoke-CGRegressionCase -Rows $rows -Name 'WebRTC dependencies explicit' {$ids=@(Get-DashboardProbeIds 'webrtc');Assert ($ids -contains 'egress' -and $ids -contains 'ipv6' -and $ids -contains 'webrtc') 'Missing comparison input'}
Invoke-CGRegressionCase -Rows $rows -Name 'Unknown action identity refused' {$rejected=$false;try{$null=Get-DashboardCardAction 'arbitrary-command' 'fail'}catch{$rejected=$true};Assert $rejected 'Unknown identity accepted'}
Invoke-CGRegressionCase -Rows $rows -Name 'Single snapshot accepts exact set and refuses extras' {$s=New-DashboardSnapshot 'test' 'Card' 'dns';Assert (Test-DashboardSnapshot $s 'test') 'Valid card shape refused';$s.Records+=New-DashboardRecord 'webrtc' 'pass' 'fake' '';Assert (-not(Test-DashboardSnapshot $s 'test')) 'Extra identity accepted'}
Invoke-CGRegressionCase -Rows $rows -Name 'Partial failure replaces green; unrelated stamp retained' {$old=@(Get-DashboardDefinitions|ForEach-Object {New-DashboardRecord $_.Id 'pass' 'old' ''});$stamp=($old|Where-Object Id -eq 'webrtc').CheckedUtc;$new=New-DashboardRecord 'dns' 'unknown' 'failed' '';$merged=@(Merge-DashboardRows $old @($new) 'Card');Assert (($merged|Where-Object Id -eq 'dns').State -eq 'unknown') 'Old green retained';Assert (($merged|Where-Object Id -eq 'webrtc').CheckedUtc -ceq $stamp) 'Unrelated time refreshed'}
Invoke-CGRegressionCase -Rows $rows -Name 'Start request cannot itself be success' {$r=New-DashboardRecord 'guard' 'fail' 'old' '';$f=Resolve-DashboardRepairFeedback @{Code='start-requested';CheckId='guard';CompletedUtc=[datetime]::UtcNow.ToString('o')} $r;Assert (-not $f.Success) 'Unverified start green'}
Invoke-CGRegressionCase -Rows $rows -Name 'Old green cannot prove repair' {$r=New-DashboardRecord 'guard' 'pass' 'old' '';$r.CheckedUtc=[datetime]::UtcNow.AddMinutes(-2).ToString('o');$f=Resolve-DashboardRepairFeedback @{Code='alive';CheckId='guard';CompletedUtc=[datetime]::UtcNow.ToString('o')} $r;Assert (-not $f.Success) 'Old green accepted'}
Invoke-CGRegressionCase -Rows $rows -Name 'Fresh verified pass allows success' {$action=@{Code='start-requested';CheckId='guard';CompletedUtc=[datetime]::UtcNow.AddSeconds(-1).ToString('o')};$f=Resolve-DashboardRepairFeedback $action (New-DashboardRecord 'guard' 'pass' 'fresh' '');Assert $f.Success 'Fresh pass rejected'}
Invoke-CGRegressionCase -Rows $rows -Name 'Maintenance/cooldown remain distinct' {foreach($code in @('maintenance-active','coordination-busy','cooldown','attempt-limit')){$f=Resolve-DashboardRepairFeedback @{Code=$code;CheckId='guard';CompletedUtc=[datetime]::UtcNow.AddSeconds(-1).ToString('o')} (New-DashboardRecord 'guard' 'pass' 'fresh' '');Assert (-not $f.Success -and $f.Code -ceq $code) 'Suppression disguised'}}
Invoke-CGRegressionCase -Rows $rows -Name 'Pure local cards do not pull proxy-health dependencies' {
 $tz=@(Get-DashboardProbeIds 'timezone');$loc=@(Get-DashboardProbeIds 'locale')
 Assert ($tz.Count -eq 1 -and $tz[0] -ceq 'timezone') 'Timezone pulled unrelated probes'
 Assert ($loc.Count -eq 1 -and $loc[0] -ceq 'locale') 'Locale pulled unrelated probes'
}
Invoke-CGRegressionCase -Rows $rows -Name 'Network cards keep guard prerequisite but not unrelated active probes' {
 $dns=@(Get-DashboardProbeIds 'dns')
 Assert ($dns -contains 'dns' -and $dns -contains 'guard' -and $dns -notcontains 'webrtc' -and $dns -notcontains 'egress') 'DNS dependency set wrong'
}
Invoke-CGRegressionCase -Rows $rows -Name 'Core/tun/routes are independent single-module targets' {
 foreach($id in @('core','tun','routes')){$ids=@(Get-DashboardProbeIds $id);Assert ($ids.Count -eq 1 -and $ids[0] -ceq $id) ($id+' pulled unrelated probes')}
}
Invoke-CGRegressionCase -Rows $rows -Name 'Card mode updates only the target card, keeps prerequisite cards intact' {
 $old=@(Get-DashboardDefinitions|ForEach-Object {New-DashboardRecord $_.Id 'pass' ('old-'+[string]$_.Id) ''})
 $guardStamp=($old|Where-Object Id -eq 'guard').CheckedUtc
 $egressStamp=($old|Where-Object Id -eq 'egress').CheckedUtc
 $dnsNew=New-DashboardRecord 'dns' 'warn' 'dns-fresh' ''
 $guardNew=New-DashboardRecord 'guard' 'fail' 'guard-refreshed' ''
 $egressNew=New-DashboardRecord 'egress' 'fail' 'egress-refreshed' ''
 $merged=@(Merge-DashboardRows $old @($dnsNew,$guardNew,$egressNew) 'Card' 'dns')
 Assert (($merged|Where-Object Id -eq 'dns').Value -ceq 'dns-fresh') 'Target card not updated'
 Assert (($merged|Where-Object Id -eq 'guard').Value -ceq 'old-guard' -and ($merged|Where-Object Id -eq 'guard').CheckedUtc -ceq $guardStamp) 'Guard prerequisite overwritten'
 Assert (($merged|Where-Object Id -eq 'egress').Value -ceq 'old-egress' -and ($merged|Where-Object Id -eq 'egress').CheckedUtc -ceq $egressStamp) 'Egress prerequisite overwritten'
}
Invoke-CGRegressionCase -Rows $rows -Name 'Card mode adopts a prerequisite only when no prior record exists' {
 $old=@(Get-DashboardDefinitions|Where-Object Id -ne 'guard'|ForEach-Object {New-DashboardRecord $_.Id 'pass' 'old' ''})
 $guardNew=New-DashboardRecord 'guard' 'pass' 'guard-first' ''
 $merged=@(Merge-DashboardRows $old @($guardNew) 'Card' 'dns')
 Assert (($merged|Where-Object Id -eq 'guard').Value -ceq 'guard-first') 'Missing prerequisite not adopted'
}
Invoke-CGRegressionCase -Rows $rows -Name 'Incremental reuse excludes stale and non-green records' {
 $now=[datetime]::UtcNow
 $fresh=New-DashboardRecord 'timezone' 'info' 'tz' ''
 $failed=New-DashboardRecord 'core' 'fail' 'bad' ''
 $stale=New-DashboardRecord 'locale' 'info' 'old' '';$stale.CheckedUtc=$now.AddMinutes(-10).ToString('o')
 $net=New-DashboardRecord 'egress' 'pass' 'ip' ''
 $ids=@(Get-DashboardReusableIds @($fresh,$failed,$stale,$net) $now)
 Assert ($ids -contains 'timezone') 'Fresh info not reused'
 Assert ($ids -notcontains 'core') 'Failed record reused'
 Assert ($ids -notcontains 'locale') 'Stale record reused'
 Assert ($ids -notcontains 'egress') 'Network reused without IncludeNetwork'
 $withNet=@(Get-DashboardReusableIds @($fresh,$net) $now -IncludeNetwork)
 Assert ($withNet -contains 'egress') 'Network not reused with IncludeNetwork'
}
Invoke-CGRegressionCase -Rows $rows -Name 'Expiry label reflects remaining freshness' {
 $now=[datetime]::UtcNow
 $r=New-DashboardRecord 'timezone' 'info' 'tz' ''
 $label=Get-DashboardExpiryLabel $r $now
 Assert ($label -match '有效') ('Fresh label wrong: '+$label)
 $r.CheckedUtc=$now.AddMinutes(-10).ToString('o')
 Assert ((Get-DashboardExpiryLabel $r $now) -ceq '已过期') 'Stale label wrong'
}
Invoke-CGRegressionCase -Rows $rows -Name 'Worker supports ReuseFile parameter and Want honors reuse set' {
 $t=Get-Content -LiteralPath (Join-Path $Source 'DashboardPanelProbe.ps1') -Raw -Encoding UTF8
 Assert ($t -match '\[string\]\$ReuseFile=') 'ReuseFile param missing'
 Assert ($t -match '\$Id -in \$reuseIds') 'Want does not honor reuse set'
 Assert ($t -match '\$baseline=Get-Content') 'Reuse baseline not loaded'
}
Invoke-CGRegressionCase -Rows $rows -Name 'DashboardPaths legacy single root maps all members to one root' {
 $fixture=Join-Path $OutputRoot ('paths-legacy-'+[guid]::NewGuid().ToString('N'));New-Item -ItemType Directory -Path $fixture -Force|Out-Null
 $p=New-DashboardPaths -InstallBase $fixture
 Assert ($p['Mode'] -ceq 'legacy') 'Legacy mode not set'
 Assert ((Resolve-DashboardPath $p 'guard-settings.json') -ceq (Join-Path $fixture 'guard-settings.json')) 'Trust member misplaced'
 Assert ((Resolve-DashboardPath $p 'current.txt') -ceq (Join-Path $fixture 'current.txt')) 'State member misplaced'
 Assert ((Resolve-DashboardPath $p 'accounts') -ceq (Join-Path $fixture 'accounts')) 'User member misplaced'
}
Invoke-CGRegressionCase -Rows $rows -Name 'DashboardPaths separated roots map members by purpose' {
 $base=Join-Path $OutputRoot ('paths-sep-'+[guid]::NewGuid().ToString('N'))
 $code=Join-Path $base 'code';$trust=Join-Path $base 'trust';$state=Join-Path $base 'state';$user=Join-Path $base 'user'
 foreach($d in @($code,$trust,$state,$user)){New-Item -ItemType Directory -Path $d -Force|Out-Null}
 $p=New-DashboardPaths -CodeRoot $code -TrustRoot $trust -StateRoot $state -UserDataRoot $user
 Assert ($p['Mode'] -ceq 'separated') 'Separated mode not set'
 Assert ((Resolve-DashboardPath $p 'guard-settings.json') -ceq (Join-Path $trust 'guard-settings.json')) 'Trust member not in TrustRoot'
 Assert ((Resolve-DashboardPath $p 'current.txt') -ceq (Join-Path $state 'current.txt')) 'State member not in StateRoot'
 Assert ((Resolve-DashboardPath $p 'SwitcherHealth.ps1') -ceq (Join-Path $code 'SwitcherHealth.ps1')) 'Code member not in CodeRoot'
 Assert ((Resolve-DashboardPath $p 'accounts') -ceq (Join-Path $user 'accounts')) 'User member not in UserDataRoot'
}
Invoke-CGRegressionCase -Rows $rows -Name 'DashboardPaths refuses unknown members and identical explicit roots' {
 $fixture=Join-Path $OutputRoot ('paths-refuse-'+[guid]::NewGuid().ToString('N'));New-Item -ItemType Directory -Path $fixture -Force|Out-Null
 $p=New-DashboardPaths -InstallBase $fixture
 $rejected=$false;try{$null=Resolve-DashboardPath $p 'arbitrary.ps1'}catch{$rejected=$true};Assert $rejected 'Unknown member accepted'
 $rejected2=$false;try{$null=New-DashboardPaths -CodeRoot $fixture -TrustRoot $fixture -StateRoot $fixture -UserDataRoot $fixture}catch{$rejected2=$true};Assert $rejected2 'Identical explicit roots accepted'
}
Invoke-CGRegressionCase -Rows $rows -Name 'Dashboard model and probe have one canonical implementation with bounded compatibility entrypoints' {
 $modelPath=Join-Path $Source 'DashboardModel.ps1'
 $modelText=Get-Content -LiteralPath $modelPath -Raw -Encoding UTF8
 $tokens=$null;$errors=$null
 $modelAst=[Management.Automation.Language.Parser]::ParseFile($modelPath,[ref]$tokens,[ref]$errors)
 Assert (@($errors).Count -eq 0) 'Legacy model parse failed'
 Assert (@($modelAst.FindAll({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst]},$true)).Count -eq 0) 'Legacy model still owns business functions'
 Assert ($modelText -match '\. \(Join-Path \$PSScriptRoot ''DashboardPanelModel\.ps1''\)') 'Legacy model does not load canonical model'
 . $modelPath
 Assert ((Get-DashboardCardAction 'guard' 'fail').Kind -ceq 'GuardRepair') 'Compatibility model lost panel behavior'
 $probePath=Join-Path $Source 'DashboardProbe.ps1'
 $tokens=$null;$errors=$null
 $probeAst=[Management.Automation.Language.Parser]::ParseFile($probePath,[ref]$tokens,[ref]$errors)
 Assert (@($errors).Count -eq 0) 'Legacy probe parse failed'
 Assert (@($probeAst.FindAll({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst]},$true)).Count -eq 0) 'Legacy probe still owns probe functions'
 $probeText=Get-Content -LiteralPath $probePath -Raw -Encoding UTF8
 Assert ($probeText -match '& \(Join-Path \$PSScriptRoot ''DashboardPanelProbe\.ps1''\)') 'Legacy probe does not invoke canonical probe'
 Assert ($probeText -notmatch 'WebRTCProbe\.ps1') 'Legacy probe unexpectedly retains obsolete browser workflow'
}
Invoke-CGRegressionCase -Rows $rows -Name 'Legacy probe returns success after handled native failures but propagates unhandled script errors' {
 $fixture=Join-Path $OutputRoot ('legacy-exit-'+[guid]::NewGuid().ToString('N'));New-Item -ItemType Directory -Path $fixture -Force|Out-Null
 foreach($name in @('DashboardProbe.ps1','DashboardPanelProbe.ps1','DashboardPanelModel.ps1','DashboardPaths.ps1','DashboardWorker.ps1','DashboardRtcProbe.ps1')){Copy-Item -LiteralPath (Join-Path $Source $name) -Destination $fixture}
 $health=@'
function Get-GuardStatus { [pscustomobject]@{code='ok';detail='fixture';Heartbeat=$null} }
function Read-SwitcherJson { [pscustomobject]@{ProxyPort=17897} }
function Get-ProxyHealth { [pscustomobject]@{Healthy=$true;Observed=[pscustomobject]@{Provider='Clash';ListenerOwnerIsClash=$true;ClashCorePid=1;TunRequired=$false};Config=[pscustomobject]@{Routes=[pscustomobject]@{code='ok';detail='fixture'}}} }
'@
 [IO.File]::WriteAllText((Join-Path $fixture 'SwitcherHealth.ps1'),$health,(New-Object Text.UTF8Encoding($true)))
 $native=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
 $run=Join-Path $fixture 'run';$probe=Join-Path $fixture 'DashboardProbe.ps1'
 & $native -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "cmd /c exit 17; & '$probe' -RunId ('4'*32) -RunDirectory '$run' -Mode Local -InstallBase '$fixture'" | Out-Null
 Assert ($LASTEXITCODE -eq 0) ('Handled native exit leaked through compatibility entry: '+$LASTEXITCODE)
 $snapshot=Get-Content -LiteralPath (Join-Path $run 'snapshot.json') -Raw -Encoding UTF8|ConvertFrom-Json
 Assert ($snapshot.Status -ceq 'completed' -and @($snapshot.Records).Count -eq 14) 'Successful legacy Local snapshot missing'
 $bad=Join-Path $fixture 'bad';New-Item -ItemType Directory -Path $bad -Force|Out-Null
 foreach($name in @('DashboardProbe.ps1','DashboardPanelProbe.ps1')){Copy-Item -LiteralPath (Join-Path $Source $name) -Destination $bad}
 $badRun=Join-Path $bad 'run';$badProbe=Join-Path $bad 'DashboardProbe.ps1'
 $savedPreference=$ErrorActionPreference
 try{$ErrorActionPreference='Continue';& $native -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $badProbe -RunId ('5'*32) -RunDirectory $badRun -Mode Local -InstallBase $bad 2>$null | Out-Null;$badExit=$LASTEXITCODE}finally{$ErrorActionPreference=$savedPreference}
 Assert ($badExit -ne 0) 'Unhandled missing canonical dependency returned success'
}
Invoke-CGRegressionCase -Rows $rows -Name 'Pinned module loader owns hash, syntax and held-stream lifecycle' {
 . (Join-Path $Source 'GuardModuleLoader.ps1')
 $fixture=Join-Path $OutputRoot ('pinned-loader-'+[guid]::NewGuid().ToString('N'));New-Item -ItemType Directory -Path $fixture -Force|Out-Null
 $module=Join-Path $fixture 'module.ps1';[IO.File]::WriteAllText($module,"`$script:PinnedLoaderObserved=42",(New-Object Text.UTF8Encoding($true)))
 $hash=(Get-FileHash -LiteralPath $module -Algorithm SHA256).Hash
 $pinned=Get-ClaudePinnedModuleBlock $module $hash -CaseSensitiveHash
 try{
  . $pinned.Block
  Assert ($script:PinnedLoaderObserved -eq 42) 'Pinned block did not execute'
  $writeBlocked=$false;try{$writer=[IO.File]::Open($module,[IO.FileMode]::Open,[IO.FileAccess]::Write,[IO.FileShare]::None);$writer.Dispose()}catch{$writeBlocked=$true}
  Assert $writeBlocked 'Pinned stream did not block writers'
 }finally{$pinned.Stream.Dispose()}
 $tampered=$false;try{$null=Get-ClaudePinnedModuleBlock $module ('0'*64) -CaseSensitiveHash}catch{$tampered=($_.Exception.Message -ceq 'Module source seal differs')}
 Assert $tampered 'Pinned loader accepted wrong hash'
 $streamModule=Join-Path $fixture 'stream-module.ps1';[IO.File]::WriteAllText($streamModule,"`$script:PinnedStreamObserved=43",(New-Object Text.UTF8Encoding($true)))
 $stream=[IO.File]::Open($streamModule,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
 try{$block=Get-ClaudePinnedModuleBlockFromStream $stream $streamModule;. $block;Assert ($script:PinnedStreamObserved -eq 43) 'Stream block did not execute'}finally{$stream.Dispose()}
 foreach($name in @('DashboardAction.ps1','DashboardPanelProbe.ps1','DashboardRtcProbe.ps1')){
  $text=Get-Content -LiteralPath (Join-Path $Source $name) -Raw -Encoding UTF8
  Assert ($text -notmatch '(?m)^\s*\.\s+\$(path|healthPath|modPath|module)\s*$') ($name+' executes a module by path after verification')
  Assert ($text -match 'Get-ClaudePinnedModuleBlock|GetScriptBlock') ($name+' does not execute verified blocks')
 }
 $action=Get-Content -LiteralPath (Join-Path $Source 'DashboardAction.ps1') -Raw -Encoding UTF8
 Assert ($action -notmatch 'ParseFile') 'DashboardAction retains duplicate AST implementation'
 Assert ($action -match 'Get-ClaudePinnedModuleBlock') 'DashboardAction does not use canonical pinned loader'
}
Invoke-CGRegressionCase -Rows $rows -Name 'DashboardAction bootstrap executes verified SwitcherHealth block rather than an empty stream' {
 $fixture=Join-Path $OutputRoot ('action-bootstrap-'+[guid]::NewGuid().ToString('N'));New-Item -ItemType Directory -Path $fixture -Force|Out-Null
 foreach($name in @('DashboardAction.ps1','DashboardPanelModel.ps1','DashboardPaths.ps1','GuardModuleLoader.ps1','GuardContracts.ps1','GuardStateStore.ps1','GuardCoordination.ps1','GuardQuery.ps1','GuardStateQuery.ps1','GuardMaintenanceQuery.ps1','GuardEntryQuery.ps1','GuardProxyQuery.ps1','GuardBoundaryQuery.ps1','GuardTaskControl.ps1','GuardTrustPublisher.ps1','GuardContinuity.ps1')){Copy-Item -LiteralPath (Join-Path $Source $name) -Destination $fixture}
 $health=@'
foreach($shared in @('GuardContracts.ps1','GuardStateStore.ps1','GuardModuleLoader.ps1','GuardCoordination.ps1','GuardQuery.ps1','GuardStateQuery.ps1','GuardEntryQuery.ps1','GuardProxyQuery.ps1','GuardBoundaryQuery.ps1')){if(Test-Path -LiteralPath (Join-Path $PSScriptRoot $shared)){. (Join-Path $PSScriptRoot $shared)}}
$script:DashboardActionBootstrapObserved=$true
'@
 [IO.File]::WriteAllText((Join-Path $fixture 'SwitcherHealth.ps1'),$health,(New-Object Text.UTF8Encoding($true)))
 $healthHash=(Get-FileHash -LiteralPath (Join-Path $fixture 'SwitcherHealth.ps1') -Algorithm SHA256).Hash
 $continuityMarker="`$script:DashboardActionContinuityObserved=`$true`r`nfunction Invoke-ClaudeContinuityOnce { [pscustomobject]@{Code='guard-observed'} }"
 [IO.File]::WriteAllText((Join-Path $fixture 'GuardContinuity.ps1'),$continuityMarker,(New-Object Text.UTF8Encoding($true)))
 $settings=[pscustomobject]@{Schema=1;Mode='Clash';ProxyPort=17897;ClashGroupName='CG';ClashNodeName='N1';ClashConfigPath=(Join-Path $fixture 'missing.yaml');SwitcherHealthModuleHash=$healthHash;ContinuityModuleHash=(Get-FileHash -LiteralPath (Join-Path $fixture 'GuardContinuity.ps1') -Algorithm SHA256).Hash;GuardModuleLoaderModuleHash=(Get-FileHash -LiteralPath (Join-Path $fixture 'GuardModuleLoader.ps1') -Algorithm SHA256).Hash}
 [IO.File]::WriteAllText((Join-Path $fixture 'guard-settings.json'),($settings|ConvertTo-Json -Depth 5),(New-Object Text.UTF8Encoding($false)))
 $run=Join-Path $fixture 'run';$native=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
 & $native -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $fixture 'DashboardAction.ps1') -RunId ('6'*32) -CheckId guard -RunDirectory $run -InstallBase $fixture | Out-Null
 $result=Get-Content -LiteralPath (Join-Path $run 'action-result.json') -Raw -Encoding UTF8|ConvertFrom-Json
 Assert ($result.Code -ceq 'guard-observed') ('Verified bootstrap did not reach action: '+$result.Code)
}
Invoke-CGRegressionCase -Rows $rows -Name 'UI scripts contain no hardcoded user-profile root guessing' {
 foreach($f in @('SwitcherUI.ps1','DashboardPanelProbe.ps1','DashboardProbe.ps1','DashboardAction.ps1','DashboardRtcProbe.ps1')){
  $t=Get-Content -LiteralPath (Join-Path $Source $f) -Raw -Encoding UTF8
  Assert (-not($t.Contains('USERPROFILE'))) ($f+' still guesses user profile root')
 }
}
Complete-CGRegression -Tag $Tag -OutputRoot $OutputRoot -Rows $rows.ToArray() -Depth 8
