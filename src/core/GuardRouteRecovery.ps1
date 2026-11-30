# Bounded route evidence recovery. The worker never publishes evidence.
function Initialize-ClaudeRouteRecoveryExecutionNative {
 if('ClaudeRouteRecoveryExecution' -as [type]){return}
 Add-Type -ReferencedAssemblies @([System.Management.Automation.Job].Assembly.Location,'System.dll') -TypeDefinition @'
using System;using System.Management.Automation;using System.Threading.Tasks;
public static class ClaudeRouteRecoveryExecution { public static Task StopScanAsync(Job job){return Task.Factory.StartNew(()=>job.StopJob());} }
'@
}
function New-ClaudeRouteRecoveryState {
 [pscustomobject]@{Job=$null;Nonce='';Key='';StartedUtc=[datetime]::MinValue;NextUtc=[datetime]::MinValue;Attempts=0;LastCode='idle';CancelPending=$false;CancelTask=$null;Files=@();SettingsHash='';DeadlineSeconds=45}
}
function Get-ClaudeRouteRecoveryBackoff([int]$Attempts){if($Attempts -le 1){30}elseif($Attempts -eq 2){120}else{300}}
function Get-ClaudeRouteRecoveryContextKey($Context){
 if(-not $Context){return ''}
 $parts=@($Context.CorePid,$Context.CoreStartUtc,$Context.ServicePid,$Context.ServiceGeneration,$Context.DesiredGeneration,$Context.ConfigSha256,$Context.ScriptSha256,$Context.SettingsFingerprint,$Context.ConfigStamp.Length,$Context.ConfigStamp.LastWriteTicks)
 $sha=[Security.Cryptography.SHA256]::Create();try{([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes(($parts -join '|'))))).Replace('-','')}finally{$sha.Dispose()}
}
function Test-ClaudeRouteRecoveryBoundary($Boundary,[bool]$Integrity,[datetime]$Now,[string]$ModuleHash=''){
 try{
  $at=([datetime]$Boundary.CheckedUtc).ToUniversalTime();$age=($Now.ToUniversalTime()-$at).TotalSeconds
  $expProp=$Boundary.PSObject.Properties['ExpectedCount']
  $expected=if($expProp -and $expProp.Value){[int]$expProp.Value}else{24}
  return ($expected -ge 3 -and $expected -le 128 -and $Integrity -and $Boundary.Nonce -and ($ModuleHash -ceq '' -or $Boundary.ModuleHash -ceq $ModuleHash) -and $Boundary.Healthy -eq $true -and $Boundary.Rules.Healthy -eq $true -and $Boundary.Rules.Count -eq $expected -and $Boundary.Inventory.Healthy -eq $true -and $age -ge 0 -and $age -le 90)
 }catch{return $false}
}
function Get-ClaudeRouteRecoveryDecision($State,$Full,$Boundary,[bool]$Integrity,[bool]$SealsVerified,[datetime]$Now,[string]$BoundaryModuleHash=''){
 $recPre=if($Full -and $Full.PSObject.Properties['RecoveryPrerequisites']){$Full.RecoveryPrerequisites}else{$null}
 $fullHealthy=[bool]($Full -and $Full.PSObject.Properties['Healthy'] -and $Full.Healthy)
 $fullCode=if($Full -and $Full.PSObject.Properties['Code']){[string]$Full.Code}else{''}
 $fullCheckedUtc=if($Full -and $Full.PSObject.Properties['CheckedUtc']){$Full.CheckedUtc}else{$null}
 $key=Get-ClaudeRouteRecoveryContextKey $recPre
 if($State.Job){
  if($State.CancelPending){return [pscustomobject]@{Action='wait';Key=$key;Code='cancel-pending'}}
  if($fullHealthy -or $key -cne $State.Key -or -not $Integrity -or -not $SealsVerified -or -not(Test-ClaudeRouteRecoveryBoundary $Boundary $Integrity $Now $BoundaryModuleHash) -or ($Now.ToUniversalTime()-$State.StartedUtc.ToUniversalTime()).TotalSeconds -gt $State.DeadlineSeconds){return [pscustomobject]@{Action='cancel';Key=$key;Code='inflight-prerequisite-or-deadline'}}
  return [pscustomobject]@{Action='poll';Key=$key;Code='pending'}
 }
 if($fullHealthy){return [pscustomobject]@{Action='none';Key=$key;Code='proof-valid'}}
 $fresh=$false;try{$age=($Now.ToUniversalTime()-([datetime]$fullCheckedUtc).ToUniversalTime()).TotalSeconds;$fresh=($age -ge 0 -and $age -le 35)}catch{}
 if(-not $SealsVerified -or -not $fresh -or $fullCode -cne 'listener-binding-unverified' -or -not $recPre -or -not(Test-ClaudeRouteRecoveryBoundary $Boundary $Integrity $Now $BoundaryModuleHash) -or $Now.ToUniversalTime() -lt $State.NextUtc.ToUniversalTime()){return [pscustomobject]@{Action='wait';Key=$key;Code='prerequisite-or-backoff'}}
 [pscustomobject]@{Action='start';Key=$key;Code='proof-recovery-required'}
}
function Test-ClaudeRouteRecoveryResult($Result,[string]$Nonce,[string]$ModuleHash,[string]$Key,[datetime]$Started,[datetime]$Now,[int]$Deadline){
 try{
  $at=([datetime]$Result.CompletedUtc).ToUniversalTime();$begin=([datetime]$Result.StartedUtc).ToUniversalTime()
  return ($Result.Status -ceq 'candidate' -and $Result.Proof.Status -ceq 'observed' -and $Result.Nonce -ceq $Nonce -and $Result.ModuleHash -ceq $ModuleHash -and $Result.ContextKey -ceq $Key -and [math]::Abs(($begin-$Started.ToUniversalTime()).TotalMilliseconds) -lt 1 -and $at -ge $begin -and $at -le $Now.ToUniversalTime().AddSeconds(1) -and ($at-$begin).TotalSeconds -le $Deadline -and ($Now.ToUniversalTime()-$Started.ToUniversalTime()).TotalSeconds -le $Deadline)
 }catch{return $false}
}
function Get-ClaudeRouteRecoveryFileSeals([string]$Base,$Settings,[string]$CodeRoot='',[string]$TrustRoot=''){
 if(-not $CodeRoot){$CodeRoot=$Base}
 if(-not $TrustRoot){$TrustRoot=$Base}
 $names=@('GuardRouteRecovery.ps1','ClashService.ps1','ClashProxy.ps1','GuardBoundaryQuery.ps1','GuardMaintenanceQuery.ps1','SwitcherHealth.ps1','GuardEntryQuery.ps1','protected-claude.json','protected-firefox.json')
 $expected=@{'GuardRouteRecovery.ps1'=$Settings.RouteRecoveryModuleHash;'ClashService.ps1'=$Settings.ClashServiceModuleHash;'ClashProxy.ps1'=$Settings.ClashModuleHash;'GuardBoundaryQuery.ps1'=$Settings.GuardBoundaryQueryModuleHash;'GuardMaintenanceQuery.ps1'=$Settings.GuardMaintenanceQueryModuleHash}
 $isFull=[bool]$Settings.PSObject.Properties['Mode']
 foreach($extra in @(@('GuardMaintenanceQuery.ps1','GuardMaintenanceQueryModuleHash'),@('SwitcherHealth.ps1','SwitcherHealthModuleHash'),@('GuardEntryQuery.ps1','GuardEntryQueryModuleHash'))){
  $ep=$Settings.PSObject.Properties[$extra[1]]
  if($isFull -or $ep){$expected[$extra[0]]=if($ep){[string]$ep.Value}else{''}}
 }
 foreach($name in $names){
  $root=if($name -like '*.json'){$TrustRoot}else{$CodeRoot}
  $actual=(Get-FileHash -LiteralPath (Join-Path $root $name) -ErrorAction Stop).Hash
  if($expected.ContainsKey($name) -and ($expected[$name] -notmatch '^[A-F0-9]{64}$' -or $actual -cne $expected[$name])){throw 'Recovery module seal changed'}
  [pscustomobject]@{Name=$name;Sha256=$actual}
 }
}
function Test-ClaudeRouteRecoveryFileSeals([string]$Base,$Files,[string]$CodeRoot='',[string]$TrustRoot=''){
 if(-not $CodeRoot){$CodeRoot=$Base}
 if(-not $TrustRoot){$TrustRoot=$Base}
 try{foreach($file in $Files){$root=if($file.Name -like '*.json'){$TrustRoot}else{$CodeRoot};if((Get-FileHash -LiteralPath (Join-Path $root $file.Name) -ErrorAction Stop).Hash -cne $file.Sha256){return $false}};return (@($Files).Count -eq 9)}catch{return $false}
}
function Start-ClaudeRouteRecoveryJob([string]$Base,[string]$ModuleHash,[string]$Nonce,[string]$Key,[datetime]$Started,$Files,[string]$SettingsHash,[string]$CodeRoot='',[string]$TrustRoot='',[string]$StateRoot=''){
 if(-not $CodeRoot){$CodeRoot=$Base};if(-not $TrustRoot){$TrustRoot=$Base};if(-not $StateRoot){$StateRoot=$Base}
 Start-Job -ArgumentList @($CodeRoot,$TrustRoot,$ModuleHash,$Nonce,$Key,$Started.ToUniversalTime().ToString('o'),@($Files),$SettingsHash,$StateRoot) -ScriptBlock {
  param($codeRoot,$trustRoot,$moduleHash,$nonce,$key,$started,$files,$settingsHash,$stateRoot)
   # $envelope 必须先初始化：未初始化时给属性赋值会抛
   # "The property 'X' cannot be found on this object"，worker 永远失败。
   # Nonce/ModuleHash/ContextKey 必须在这里就带上 worker 收到的值：
   # Test-ClaudeRouteRecoveryResult 逐项比对这三项，缺任一项即 100% 判失败，
   # 对外只表现为 recovery-failed-closed / "nonce or deadline differs"。
   $envelope=[ordered]@{Schema=1;Status='';Code='';Nonce=$nonce;ModuleHash=$moduleHash;ContextKey=$key;Proof=$null;PriorProofHash='';ErrorType='';StartedUtc=$started;CompletedUtc=''}
  try{
   if((Get-FileHash -LiteralPath (Join-Path $trustRoot 'guard-settings.json')).Hash -cne $settingsHash){throw 'Settings changed'}
   $preSettings=[IO.File]::ReadAllText((Join-Path $trustRoot 'guard-settings.json'),[Text.Encoding]::UTF8).TrimStart([char]0xFEFF)|ConvertFrom-Json
   $hasFullSeals=[bool]$preSettings.PSObject.Properties['Mode']
   $GuardMaintenanceQueryModuleHash=[string]$preSettings.GuardMaintenanceQueryModuleHash
   $sealFieldMap=@{'SwitcherHealth.ps1'='SwitcherHealthModuleHash';'ClashProxy.ps1'='ClashModuleHash';'ClashService.ps1'='ClashServiceModuleHash';'GuardEntryQuery.ps1'='GuardEntryQueryModuleHash';'GuardBoundaryQuery.ps1'='GuardBoundaryQueryModuleHash';'GuardMaintenanceQuery.ps1'='GuardMaintenanceQueryModuleHash';'GuardRouteRecovery.ps1'='RouteRecoveryModuleHash'}
   $fileMap=@{};foreach($file in $files){$root=if($file.Name -like '*.json'){$trustRoot}else{$codeRoot};$fileMap[[string]$file.Name]=[string]$file.Sha256;if((Get-FileHash -LiteralPath (Join-Path $root $file.Name)).Hash -cne $file.Sha256){throw 'Worker input changed'}}
   if((Get-FileHash -LiteralPath (Join-Path $codeRoot 'GuardRouteRecovery.ps1')).Hash -cne $moduleHash){throw 'Worker recovery seal changed'}
   $heldStreams=New-Object Collections.Generic.List[object]
   try{
    foreach($name in @('GuardMaintenanceQuery.ps1','SwitcherHealth.ps1','ClashProxy.ps1','ClashService.ps1','GuardEntryQuery.ps1','GuardBoundaryQuery.ps1','GuardRouteRecovery.ps1')){
     $p=Join-Path $codeRoot $name
     $exp=if($name -ceq 'GuardRouteRecovery.ps1'){$moduleHash}elseif($fileMap.ContainsKey($name)){$fileMap[$name]}else{''}
     if($exp -cnotmatch '^[A-F0-9]{64}$'){throw 'Worker module seal missing'}
     $sField=$sealFieldMap[$name]
     $sp=$preSettings.PSObject.Properties[$sField]
     if($hasFullSeals -or $sp){
      $settingsExp=if($sp){[string]$sp.Value}else{''}
      if($settingsExp -cnotmatch '^[A-F0-9]{64}$' -or $settingsExp -cne $exp){throw ('Worker module seal differs: '+$name)}
     }
     $st=[IO.File]::Open($p,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read);$heldStreams.Add($st)
     $sha=[Security.Cryptography.SHA256]::Create();try{$act=([BitConverter]::ToString($sha.ComputeHash($st))).Replace('-','')}finally{$sha.Dispose()}
     if($act -cne $exp){throw 'Worker module changed'}
     if($name -ceq 'SwitcherHealth.ps1'){. $p -MaintenanceTrustRoot $trustRoot}else{. $p}
    }
   }finally{foreach($st in $heldStreams){$st.Dispose()}}
   $settings=Read-SwitcherJson (Join-Path $trustRoot 'guard-settings.json')
   if($settings.Mode -cne 'Clash' -or -not $settings.ClashServiceMode -or $settings.RequireClashTun -ne $true){throw 'Automatic recovery requires strict TUN service policy'}
   $full=Get-ClaudeServiceFullStatus $settings -StateRoot $stateRoot
   if($full.Healthy){$envelope.Status='not-needed';$envelope.Code='proof-already-valid'}else{
    if($full.Code -cne 'listener-binding-unverified' -or (Get-ClaudeRouteRecoveryContextKey $full.RecoveryPrerequisites) -cne $key){throw 'Current verified prerequisites differ'}
    $tun=Get-ClaudeBoundaryTunStatus $settings $full.RecoveryPrerequisites.LiveTun
    if(-not $tun.Healthy){throw 'Strict TUN not verified'}
    $manifest=Read-SwitcherJson (Join-Path $trustRoot 'protected-claude.json');$firefox=Read-SwitcherJson (Join-Path $trustRoot 'protected-firefox.json')
    $rules=Get-ClaudeBoundaryRuleStatus $manifest $firefox;$inventory=Get-ClaudeBoundaryInventoryStatus $manifest $firefox $false -TrustRoot $trustRoot -CodeRoot $codeRoot
    if(-not $rules.Healthy -or -not $inventory.Healthy){throw 'Current program boundary unverified'}
    $envelope.Code='worker-probe';$proof=Invoke-ClaudeServiceRouteProbe $settings -NoPublish -ExpectedContextKey $key -StateRoot $stateRoot
    if($proof.Status -cne 'observed'){throw 'Owned route probe did not verify'}
    if(-not(Test-ClaudeRouteRecoveryFileSeals $codeRoot $files -CodeRoot $codeRoot -TrustRoot $trustRoot) -or (Get-FileHash -LiteralPath (Join-Path $trustRoot 'guard-settings.json')).Hash -cne $settingsHash){throw 'Worker inputs changed during probe'}
    $envelope.Proof=$proof;$envelope.PriorProofHash=$proof.ExpectedPriorProofSha256;$envelope.Status='candidate';$envelope.Code='candidate-ready'
   }
  }catch{$envelope.Code='worker-failed-closed';$envelope.ErrorType=$_.Exception.GetBaseException().GetType().Name}
  $envelope.CompletedUtc=[datetime]::UtcNow.ToString('o');[pscustomobject]$envelope
 }
}
function Publish-ClaudeRouteRecoveryCandidate([string]$Base,$Settings,$State,$Result,$Full,$Boundary,[bool]$Integrity,[datetime]$Now,[string]$CodeRoot='',[string]$TrustRoot='',[string]$StateRoot=''){
 if(-not $CodeRoot){$CodeRoot=$Base}
 if(-not $TrustRoot){$TrustRoot=$Base}
 if(-not $StateRoot){$StateRoot=$Base}
 if(-not(Test-ClaudeRouteRecoveryResult $Result $State.Nonce $Settings.RouteRecoveryModuleHash $State.Key $State.StartedUtc $Now $State.DeadlineSeconds)){throw 'Recovery result nonce or deadline differs'}
 if(-not(Test-ClaudeRouteRecoveryBoundary $Boundary $Integrity $Now $Settings.BoundaryModuleHash) -or -not(Test-ClaudeRouteRecoveryFileSeals $Base $State.Files -CodeRoot $CodeRoot -TrustRoot $TrustRoot) -or (Get-FileHash -LiteralPath (Join-Path $TrustRoot 'guard-settings.json')).Hash -cne $State.SettingsHash){throw 'Recovery commit prerequisites changed'}
 $fullAge=($Now.ToUniversalTime()-([datetime]$Full.CheckedUtc).ToUniversalTime()).TotalSeconds
 if($Full.Healthy -or $fullAge -lt 0 -or $fullAge -gt 35 -or (Get-ClaudeRouteRecoveryContextKey $Full.RecoveryPrerequisites) -cne $State.Key){throw 'Current recovery identity no longer requires this candidate'}
 # Commit runs on the heartbeat thread: four local IPC reads, each capped at400ms.
 # Any slow/unavailable controller rejects the candidate and preserves fail-closed.
 $current=Get-ClaudeServiceState $Settings 400
 if($current.CorePid -ne $Result.Proof.CorePid -or $current.CoreStartUtc -cne $Result.Proof.CoreStartUtc -or $current.Service.Pid -ne $Result.Proof.ServicePid -or $current.Generation -ne $Result.Proof.ServiceGeneration -or $current.DesiredGeneration -ne $Result.Proof.DesiredGeneration){throw 'Current owner changed before commit'}
 $configHash=(Get-FileHash -LiteralPath $Settings.ClashConfigPath).Hash;$scriptHash=(Get-FileHash -LiteralPath $Settings.ClashManagedScriptPath).Hash
 if(-not(Test-ClaudeServiceRouteProof $Result.Proof $Settings $current $configHash $scriptHash (Get-ClaudeClashFileStamp $Settings.ClashConfigPath))){throw 'Candidate actual TLS chain or inputs differ'}
 $spec=Get-ClaudeClashConfigSpec ([IO.File]::ReadAllText($Settings.ClashConfigPath)) $Settings
 if(-not $spec.Valid){throw 'Current listener intent changed'}
 $live=Invoke-ClaudeServicePipe $current.CorePipe $current.CorePid 'GET' '/configs' '' $spec.Credential 400
  if(-not(Test-ClaudeClashProcessPolicy $live ([bool]$spec.RuleProcessPinValid))){throw 'Current Rule process pin or discovery changed before commit'}
 if(-not (Get-ClaudeBoundaryTunStatus $Settings $live.tun).Healthy){throw 'Current strict TUN boundary changed before commit'}
 $group=Invoke-ClaudeServicePipe $current.CorePipe $current.CorePid 'GET' '/proxies' '' $spec.Credential 400
 if(-not(Test-ClaudeClashModePolicy $live.mode $group $Settings).Valid -or -not(Test-ClaudeServiceSameState $current (Get-ClaudeServiceState $Settings 400))){throw 'Current fixed group or owner changed before commit'}
 if((Get-FileHash -LiteralPath $Settings.ClashConfigPath).Hash -cne $configHash -or (Get-FileHash -LiteralPath $Settings.ClashManagedScriptPath).Hash -cne $scriptHash -or -not(Test-ClaudeClashSameStamp $Result.Proof.ConfigStamp (Get-ClaudeClashFileStamp $Settings.ClashConfigPath)) -or -not(Test-ClaudeRouteRecoveryFileSeals $Base $State.Files -CodeRoot $CodeRoot -TrustRoot $TrustRoot) -or (Get-FileHash -LiteralPath (Join-Path $TrustRoot 'guard-settings.json')).Hash -cne $State.SettingsHash){throw 'Inputs changed during current boundary recheck'}
 $path=Get-ClaudeServiceProofPath $StateRoot;$prior=if(Test-Path -LiteralPath $path){(Get-FileHash -LiteralPath $path).Hash}else{''}
 if($prior -cne $Result.PriorProofHash){throw 'Proof independently changed; preserve it'}
 if(([datetime]::UtcNow-$State.StartedUtc.ToUniversalTime()).TotalSeconds -gt $State.DeadlineSeconds){throw 'Deadline expired during commit inspection'}
 Save-ClaudeServiceRouteProof $Result.Proof $prior -StateRoot $StateRoot
}
function Update-ClaudeRouteRecovery($State,[string]$Base,$Settings,$Full,$Boundary,[bool]$Integrity,[datetime]$Now,[string]$CodeRoot='',[string]$TrustRoot='',[string]$StateRoot='',$EvidenceState=$null,$Context=$null){
 if(-not $CodeRoot){$CodeRoot=$Base};if(-not $TrustRoot){$TrustRoot=$Base};if(-not $StateRoot){$StateRoot=$Base}
 if($EvidenceState -and $Context){
  $evidence=Resolve-ClaudeRouteBoundaryEvidence $EvidenceState $Context $Settings $Boundary $Integrity $Now
  $Boundary=$evidence.Boundary;$Integrity=$evidence.Integrity
 }
 $seals=$false
 try{$seals=($Settings.Mode -ceq 'Clash' -and $Settings.ClashServiceMode -and $Settings.RequireClashTun -eq $true -and (Get-FileHash -LiteralPath (Join-Path $CodeRoot 'GuardRouteRecovery.ps1')).Hash -ceq $Settings.RouteRecoveryModuleHash -and (Test-ClaudeRouteRecoveryBoundary $Boundary $Integrity $Now $Settings.BoundaryModuleHash))}catch{}
 $bHash=if($Settings -and $Settings.PSObject.Properties['BoundaryModuleHash']){[string]$Settings.BoundaryModuleHash}else{''}
 $decision=Get-ClaudeRouteRecoveryDecision $State $Full $Boundary $Integrity $seals $Now $bHash
 if($decision.Action -eq 'none'){$State.LastCode='proof-valid';$State.Attempts=0}
 if($decision.Action -eq 'cancel'){
  $State.Nonce=[guid]::NewGuid().ToString('N');$State.CancelPending=$true;$State.LastCode='cancelled-stale-or-deadline';$State.NextUtc=$Now.AddSeconds((Get-ClaudeRouteRecoveryBackoff $State.Attempts))
  try{$State.CancelTask=[ClaudeRouteRecoveryExecution]::StopScanAsync($State.Job)}catch{}
 }
 if($State.Job -and $State.Job.State -in @('Completed','Failed','Stopped')){
  try{
   $results=@(Receive-Job -Job $State.Job -ErrorAction Stop)
   if($State.CancelPending -or $results.Count -ne 1){throw 'Cancelled or ambiguous recovery result'}
   Publish-ClaudeRouteRecoveryCandidate $Base $Settings $State $results[0] $Full $Boundary $Integrity $Now -CodeRoot $CodeRoot -TrustRoot $TrustRoot -StateRoot $StateRoot
   $State.LastCode='proof-refreshed';$State.Attempts=0;$State.NextUtc=$Now.AddSeconds(30)
  }catch{$State.LastCode='recovery-failed-closed';$State.NextUtc=$Now.AddSeconds((Get-ClaudeRouteRecoveryBackoff $State.Attempts))}
  Remove-Job -Job $State.Job -Force -ErrorAction SilentlyContinue;$State.Job=$null;$State.CancelPending=$false;$State.CancelTask=$null
  return $State
 }
 if($decision.Action -eq 'start'){
  try{
   $State.Files=@(Get-ClaudeRouteRecoveryFileSeals $Base $Settings -CodeRoot $CodeRoot -TrustRoot $TrustRoot);$State.SettingsHash=(Get-FileHash -LiteralPath (Join-Path $TrustRoot 'guard-settings.json')).Hash
   $State.Nonce=[guid]::NewGuid().ToString('N');$State.Key=$decision.Key;$State.StartedUtc=$Now;$State.Attempts++;$State.LastCode='pending';$State.NextUtc=$Now.AddSeconds((Get-ClaudeRouteRecoveryBackoff $State.Attempts))
   $State.Job=Start-ClaudeRouteRecoveryJob $Base $Settings.RouteRecoveryModuleHash $State.Nonce $State.Key $Now $State.Files $State.SettingsHash $CodeRoot $TrustRoot $StateRoot
  }catch{$State.LastCode='start-failed-closed';$State.NextUtc=$Now.AddSeconds((Get-ClaudeRouteRecoveryBackoff $State.Attempts))}
 }
 $State
}
