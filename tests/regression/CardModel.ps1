param([Parameter(Mandatory=$true)][string]$Source,[Parameter(Mandatory=$true)][string]$OutputRoot,[string]$Tag='test',[string]$SnapshotPath='')
# Artifact-bound test entry: validate all paths before the first write.
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot '..\..\scripts\Project.ps1')
$OutputRoot=Initialize-CGRegressionOutput $OutputRoot $Tag $Source

$ErrorActionPreference='Stop';. (Join-Path $Source 'DashboardPanelModel.ps1')
. (Join-Path $Source 'GuardContext.ps1')
Set-StrictMode -Off
. (Join-Path $Source 'DashboardPaths.ps1')
$rows=New-Object Collections.Generic.List[object]
function Check([string]$Name,[scriptblock]$Body){try{& $Body;$rows.Add(@{Name=$Name;Passed=$true})}catch{$rows.Add(@{Name=$Name;Passed=$false;Error=$_.Exception.Message})}}
function Assert($Condition,[string]$Text){if(-not $Condition){throw $Text}}
Check 'All14 card actions use fixed kinds' {foreach($d in Get-DashboardDefinitions){$a=Get-DashboardCardAction $d.Id 'fail';Assert ($a.Id -eq $d.Id -and $a.Kind -in @('Probe','GuardRepair','RouteVerify','OpenProxy','OpenSettings','Guide')) 'Unmapped action'}}
Check 'Guard normal rechecks; abnormal restores' {Assert ((Get-DashboardCardAction 'guard' 'pass').Kind -eq 'Probe') 'Normal action';Assert ((Get-DashboardCardAction 'guard' 'fail').Kind -eq 'GuardRepair') 'Repair action'}
Check 'DNS single selection excludes unrelated active probes' {$ids=@(Get-DashboardProbeIds 'dns');Assert ($ids -contains 'dns' -and $ids -notcontains 'webrtc' -and $ids -notcontains 'asn' -and $ids -notcontains 'egress') 'Unexpected active request'}
Check 'WebRTC dependencies explicit' {$ids=@(Get-DashboardProbeIds 'webrtc');Assert ($ids -contains 'egress' -and $ids -contains 'ipv6' -and $ids -contains 'webrtc') 'Missing comparison input'}
Check 'Unknown action identity refused' {$rejected=$false;try{$null=Get-DashboardCardAction 'arbitrary-command' 'fail'}catch{$rejected=$true};Assert $rejected 'Unknown identity accepted'}
Check 'Single snapshot accepts exact set and refuses extras' {$s=New-DashboardSnapshot 'test' 'Card' 'dns';Assert (Test-DashboardSnapshot $s 'test') 'Valid card shape refused';$s.Records+=New-DashboardRecord 'webrtc' 'pass' 'fake' '';Assert (-not(Test-DashboardSnapshot $s 'test')) 'Extra identity accepted'}
Check 'Partial failure replaces green; unrelated stamp retained' {$old=@(Get-DashboardDefinitions|ForEach-Object {New-DashboardRecord $_.Id 'pass' 'old' ''});$stamp=($old|Where-Object Id -eq 'webrtc').CheckedUtc;$new=New-DashboardRecord 'dns' 'unknown' 'failed' '';$merged=@(Merge-DashboardRows $old @($new) 'Card');Assert (($merged|Where-Object Id -eq 'dns').State -eq 'unknown') 'Old green retained';Assert (($merged|Where-Object Id -eq 'webrtc').CheckedUtc -ceq $stamp) 'Unrelated time refreshed'}
Check 'Start request cannot itself be success' {$r=New-DashboardRecord 'guard' 'fail' 'old' '';$f=Resolve-DashboardRepairFeedback @{Code='start-requested';CheckId='guard';CompletedUtc=[datetime]::UtcNow.ToString('o')} $r;Assert (-not $f.Success) 'Unverified start green'}
Check 'Old green cannot prove repair' {$r=New-DashboardRecord 'guard' 'pass' 'old' '';$r.CheckedUtc=[datetime]::UtcNow.AddMinutes(-2).ToString('o');$f=Resolve-DashboardRepairFeedback @{Code='alive';CheckId='guard';CompletedUtc=[datetime]::UtcNow.ToString('o')} $r;Assert (-not $f.Success) 'Old green accepted'}
Check 'Fresh verified pass allows success' {$action=@{Code='start-requested';CheckId='guard';CompletedUtc=[datetime]::UtcNow.AddSeconds(-1).ToString('o')};$f=Resolve-DashboardRepairFeedback $action (New-DashboardRecord 'guard' 'pass' 'fresh' '');Assert $f.Success 'Fresh pass rejected'}
Check 'Maintenance/cooldown remain distinct' {foreach($code in @('maintenance-active','coordination-busy','cooldown','attempt-limit')){$f=Resolve-DashboardRepairFeedback @{Code=$code;CheckId='guard';CompletedUtc=[datetime]::UtcNow.AddSeconds(-1).ToString('o')} (New-DashboardRecord 'guard' 'pass' 'fresh' '');Assert (-not $f.Success -and $f.Code -ceq $code) 'Suppression disguised'}}
Check 'Pure local cards do not pull proxy-health dependencies' {
 $tz=@(Get-DashboardProbeIds 'timezone');$loc=@(Get-DashboardProbeIds 'locale')
 Assert ($tz.Count -eq 1 -and $tz[0] -ceq 'timezone') 'Timezone pulled unrelated probes'
 Assert ($loc.Count -eq 1 -and $loc[0] -ceq 'locale') 'Locale pulled unrelated probes'
}
Check 'Network cards keep guard prerequisite but not unrelated active probes' {
 $dns=@(Get-DashboardProbeIds 'dns')
 Assert ($dns -contains 'dns' -and $dns -contains 'guard' -and $dns -notcontains 'webrtc' -and $dns -notcontains 'egress') 'DNS dependency set wrong'
}
Check 'Core/tun/routes are independent single-module targets' {
 foreach($id in @('core','tun','routes')){$ids=@(Get-DashboardProbeIds $id);Assert ($ids.Count -eq 1 -and $ids[0] -ceq $id) ($id+' pulled unrelated probes')}
}
Check 'Card mode updates only the target card, keeps prerequisite cards intact' {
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
Check 'Card mode adopts a prerequisite only when no prior record exists' {
 $old=@(Get-DashboardDefinitions|Where-Object Id -ne 'guard'|ForEach-Object {New-DashboardRecord $_.Id 'pass' 'old' ''})
 $guardNew=New-DashboardRecord 'guard' 'pass' 'guard-first' ''
 $merged=@(Merge-DashboardRows $old @($guardNew) 'Card' 'dns')
 Assert (($merged|Where-Object Id -eq 'guard').Value -ceq 'guard-first') 'Missing prerequisite not adopted'
}
Check 'Incremental reuse excludes stale and non-green records' {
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
Check 'Expiry label reflects remaining freshness' {
 $now=[datetime]::UtcNow
 $r=New-DashboardRecord 'timezone' 'info' 'tz' ''
 $label=Get-DashboardExpiryLabel $r $now
 Assert ($label -match '有效') ('Fresh label wrong: '+$label)
 $r.CheckedUtc=$now.AddMinutes(-10).ToString('o')
 Assert ((Get-DashboardExpiryLabel $r $now) -ceq '已过期') 'Stale label wrong'
}
Check 'Worker supports ReuseFile parameter and Want honors reuse set' {
 $t=Get-Content -LiteralPath (Join-Path $Source 'DashboardPanelProbe.ps1') -Raw -Encoding UTF8
 Assert ($t -match '\[string\]\$ReuseFile=') 'ReuseFile param missing'
 Assert ($t -match '\$Id -in \$reuseIds') 'Want does not honor reuse set'
 Assert ($t -match '\$baseline=Get-Content') 'Reuse baseline not loaded'
}
Check 'DashboardPaths legacy single root maps all members to one root' {
 $fixture=Join-Path $OutputRoot ('paths-legacy-'+[guid]::NewGuid().ToString('N'));New-Item -ItemType Directory -Path $fixture -Force|Out-Null
 $p=New-DashboardPaths -InstallBase $fixture
 Assert ($p['Mode'] -ceq 'legacy') 'Legacy mode not set'
 Assert ((Resolve-DashboardPath $p 'guard-settings.json') -ceq (Join-Path $fixture 'guard-settings.json')) 'Trust member misplaced'
 Assert ((Resolve-DashboardPath $p 'current.txt') -ceq (Join-Path $fixture 'current.txt')) 'State member misplaced'
 Assert ((Resolve-DashboardPath $p 'accounts') -ceq (Join-Path $fixture 'accounts')) 'User member misplaced'
}
Check 'DashboardPaths separated roots map members by purpose' {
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
Check 'DashboardPaths refuses unknown members and identical explicit roots' {
 $fixture=Join-Path $OutputRoot ('paths-refuse-'+[guid]::NewGuid().ToString('N'));New-Item -ItemType Directory -Path $fixture -Force|Out-Null
 $p=New-DashboardPaths -InstallBase $fixture
 $rejected=$false;try{$null=Resolve-DashboardPath $p 'arbitrary.ps1'}catch{$rejected=$true};Assert $rejected 'Unknown member accepted'
 $rejected2=$false;try{$null=New-DashboardPaths -CodeRoot $fixture -TrustRoot $fixture -StateRoot $fixture -UserDataRoot $fixture}catch{$rejected2=$true};Assert $rejected2 'Identical explicit roots accepted'
}
Check 'UI scripts contain no hardcoded user-profile root guessing' {
 foreach($f in @('SwitcherUI.ps1','DashboardPanelProbe.ps1','DashboardProbe.ps1','DashboardAction.ps1','DashboardRtcProbe.ps1')){
  $t=Get-Content -LiteralPath (Join-Path $Source $f) -Raw -Encoding UTF8
  Assert (-not($t.Contains('USERPROFILE'))) ($f+' still guesses user profile root')
 }
}
$result=@{Tag=$Tag;Passed=@($rows|Where-Object {-not $_.Passed}).Count -eq 0;Assertions=$rows.ToArray()};$result|ConvertTo-Json -Depth 8|Set-Content -LiteralPath (Join-Path $OutputRoot ($Tag+'.json')) -Encoding UTF8
$result|Select-Object Tag,Passed,@{n='Count';e={$rows.Count}}|ConvertTo-Json -Compress;if(-not $result.Passed){$rows|Where-Object {-not $_.Passed}|ForEach-Object {Write-Output ($_.Name+': '+$_.Error)};exit 1}
