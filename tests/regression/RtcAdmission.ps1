param([Parameter(Mandatory=$true)][string]$Source,[Parameter(Mandatory=$true)][string]$OutputRoot,[string]$Tag='test',[string]$SnapshotPath='')
# Artifact-bound test entry: validate all paths before the first write.
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot '..\..\scripts\Project.ps1')
$OutputRoot=Initialize-CGRegressionOutput $OutputRoot $Tag $Source

$ErrorActionPreference='Stop';. (Join-Path $Source 'DashboardRtcProbe.ps1');. (Join-Path $PSScriptRoot '..\Regression.ps1');$rows=New-Object Collections.Generic.List[object]
Invoke-CGRegressionCase -Rows $rows -Name 'No managed proxy settings admits disposable local Chrome' {$r=Resolve-DashboardRtcChromePolicy @() $true;Assert $r.Allowed 'Empty managed policy refused'}
foreach($name in @('ProxyMode','ProxyServer','ProxyPacUrl','ProxyBypassList','ProxySettings','ProxyOverrideRules','ProxyUnknownFutureKey','ExtensionInstallForcelist','ExtensionSettings')){$policyName=$name;Invoke-CGRegressionCase -Rows $rows -Name ('Managed '+$policyName+' blocks runtime') {$r=Resolve-DashboardRtcChromePolicy @($policyName) $true;Assert (-not $r.Allowed -and $r.Code -eq 'browser-policy-blocked') 'Conflicting policy admitted'}}
Invoke-CGRegressionCase -Rows $rows -Name 'Unreadable policy state never guesses defaults' {$r=Resolve-DashboardRtcChromePolicy @() $false;Assert (-not $r.Allowed) 'Unreadable policy admitted'}
Invoke-CGRegressionCase -Rows $rows -Name 'WebRTC configured restriction remains an observation not blanket browser block' {$r=Resolve-DashboardRtcChromePolicy @('WebRtcIPHandling') $true;Assert $r.Allowed 'Non proxy policy incorrectly blocked local collection'}
Invoke-CGRegressionCase -Rows $rows -Name 'Runtime change blocks reuse of previous network admission' {$old=@{GuardPid=1;GuardStart='a';AdmissionGeneration='g';CorePid=2;CoreStart='b';ServiceGeneration=3;DesiredGeneration=3;SettingsHash='s';ConfigHash='c';ScriptHash='h';CoreMode='global';TunGuid='t';TunIndex=17;TunAddress='198.18.0.1'};$now=$old.Clone();Assert (Test-DashboardRtcSameIdentity $old $now) 'Unchanged identity refused';foreach($key in @('CorePid','CoreMode','TunGuid','TunIndex','TunAddress','SettingsHash','ConfigHash','AdmissionGeneration','DesiredGeneration')){$now=$old.Clone();$now[$key]='changed';Assert (-not(Test-DashboardRtcSameIdentity $old $now)) ('Changed field ignored: '+$key)}}
Complete-CGRegression -Tag $Tag -OutputRoot $OutputRoot -Rows $rows.ToArray() -Metadata @{NetworkPackets=0}
