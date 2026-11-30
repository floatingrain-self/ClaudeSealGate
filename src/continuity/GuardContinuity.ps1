# Continuity decisions and mutations. Read-only state contracts live in GuardStateQuery.ps1.
# Production composes this module after SwitcherHealth. A direct legacy/offline
# load may use the adjacent query only when no composed health facade is present.
$maintenanceComposition=Get-Variable -Name ClaudeMaintenanceQueryComposition -Scope Script -ErrorAction SilentlyContinue
$maintenanceCommand=Get-Item -LiteralPath Function:\Read-ClaudeGuardMaintenance -ErrorAction SilentlyContinue
$maintenanceComposed=$false
if($maintenanceComposition -and $maintenanceComposition.Value -and $maintenanceCommand){
 $composition=$maintenanceComposition.Value
 $maintenanceComposed=($composition.Kind -in @('SwitcherHealth','LegacyUnsealed') -and $composition.CodeRoot -ceq [IO.Path]::GetFullPath($PSScriptRoot) -and ($composition.Kind -cne 'SwitcherHealth' -or $composition.ModuleHash -cmatch '^[A-F0-9]{64}$') -and $composition.Function -eq $maintenanceCommand.ScriptBlock -and $maintenanceCommand.ScriptBlock.Ast.Extent.File -ceq (Join-Path $PSScriptRoot 'GuardMaintenanceQuery.ps1'))
}
if(-not $maintenanceComposed){
 if(Get-Command Get-ClaudePinnedModuleBlock -CommandType Function -ErrorAction SilentlyContinue){throw 'Maintenance query must be composed by SwitcherHealth for this code root'}
 . (Join-Path $PSScriptRoot 'GuardMaintenanceQuery.ps1')
}
. (Join-Path $PSScriptRoot 'GuardStateQuery.ps1')
. (Join-Path $PSScriptRoot 'GuardTaskControl.ps1')
function Get-ClaudeContinuityObservation {
    <#
    采集一次看护观察。两种形式：
      -Base <path>       旧安装：维护记录与心跳都在 Base
      -StateRoot <path>  新安装：维护记录与心跳都在 StateRoot
    任务与进程身份来自系统，与根无关。
    #>
    [CmdletBinding(DefaultParameterSetName='Base')]
    param(
        [Parameter(ParameterSetName='Base',Position=0)][string]$Base,
        [Parameter(ParameterSetName='StateRoot',Mandatory=$true)][string]$StateRoot,
        [Parameter(Mandatory=$true,Position=1)]$Policy
    )
 $root = if ($PSCmdlet.ParameterSetName -eq 'StateRoot') { $StateRoot } else { $Base }
 Assert-ClaudeContinuitySafeAncestors $root 'Continuity StateRoot'
 $task=Get-ScheduledTask -TaskName $Policy.TaskName -TaskPath '\' -ErrorAction Stop
 $xml=Export-ScheduledTask -TaskName $Policy.TaskName -TaskPath '\' -ErrorAction Stop
 $instances=Get-ClaudeContinuityTaskInstances $Policy
 $process=Get-ClaudeContinuityProcesses $Policy $instances.ProcessId
 $maintenance=if ($PSCmdlet.ParameterSetName -eq 'StateRoot') { Read-ClaudeGuardMaintenance -StateRoot $root } else { Read-ClaudeGuardMaintenance $root }
 $beat=$null;try{$beat=Read-ClaudeContinuityJson (Join-Path $root 'guard-heartbeat.json')}catch{}
 [pscustomobject]@{CapturedUtc=[datetime]::UtcNow;TaskEnabled=[bool]$task.Settings.Enabled;TaskState=[string]$task.State;TaskMatches=((Get-ClaudeContinuityTaskShape $xml) -ceq $Policy.TaskShape);IdentityVerified=$process.Verified;Maintenance=$(if($maintenance.Status -in @('none','closed')){'none'}else{$maintenance.Status});TaskInstanceIds=@($instances.Ids);TaskInstanceProcessId=$instances.ProcessId;TaskInstance=$instances.Handle;Processes=@($process.Processes);Beat=$beat}
}
function Get-ClaudeContinuityTaskInstances($Policy){
 $service=New-Object -ComObject Schedule.Service;$service.Connect();$running=$service.GetRunningTasks(1)
 $ids=@();$handle=$null;$engine=0
 for($i=1;$i -le $running.Count;$i++){
  $instance=$running.Item($i)
  if($instance.Path -ine ('\'+$Policy.TaskName)){continue}
  $id=[guid]::Parse([string]$instance.InstanceGuid);$ids+=@($id.ToString('D'));$handle=$instance;$engine=[int]$instance.EnginePID
 }
 [pscustomobject]@{Ids=$ids;Handle=$(if($ids.Count -eq 1){$handle}else{$null});ProcessId=$engine}
}
function Resolve-ClaudeContinuityDecision($Observation,$Previous,[datetime]$NowUtc,$Policy){
 $code='identity-unverified';$reason='Task or process identity is incomplete';$o=$Observation;$count=@($o.Processes).Count
 if($o.TaskEnabled -eq $false){$code='maintenance-disabled';$reason='Main task is disabled; preserve scheduling intent'}
 elseif($o.Maintenance -cne 'none'){$code='maintenance-active';$reason='Explicit maintenance remains active'}
 elseif($o.TaskMatches -ne $true -or $o.IdentityVerified -ne $true -or $count -gt 1){}
 elseif($count -eq 0 -and $o.TaskState -cne 'Ready'){$code='task-transition';$reason='Task has no identified process but is not Ready'}
 # Task state, instances and processes are separate observations. A stopped task
 # with a residual process is a transition, never live evidence or a recovery candidate.
 elseif($count -eq 1 -and $o.TaskState -cne 'Running'){$code='task-transition';$reason='Identified process remains while the task is not Running'}
 elseif(@($o.TaskInstanceIds).Count -ne $count -or ($count -eq 1 -and $o.TaskInstanceProcessId -ne $o.Processes[0].ProcessId)){$code='identity-unverified';$reason='Task instance is not uniquely bound to the guard process'}
 else{
  $candidate=$true
  $nowUtcNorm=[datetime]::MinValue
  try{$nowUtcNorm=ConvertTo-ClaudeContinuityUtc $NowUtc}catch{$code='clock-unverified';$reason='Observation timestamp timezone unverified';$candidate=$false}
  if($candidate -and $count -eq 1){
   try{
    $start=ConvertTo-ClaudeContinuityUtc $o.Processes[0].CreationDate;$processAge=($nowUtcNorm-$start).TotalSeconds
    if($processAge -lt -2){$code='clock-unverified';$reason='Process creation is in the future';$candidate=$false}
    else{
     $b=$o.Beat;$bSchema=Get-ClaudeContinuityProp $b 'Schema';$bPid=Get-ClaudeContinuityProp $b 'Pid';$bState=Get-ClaudeContinuityProp $b 'State';$bSeq=Get-ClaudeContinuityProp $b 'Sequence';$bStart=Get-ClaudeContinuityProp $b 'ProcessStartUtc';$bBeatUtc=Get-ClaudeContinuityProp $b 'HeartbeatUtc';$valid=($b -and $bSchema -eq 1 -and $bPid -eq $o.Processes[0].ProcessId -and $bState -ceq 'running' -and ($bSeq -is [int] -or $bSeq -is [long]) -and $bSeq -gt 0 -and $bStart -and $bBeatUtc)
     if($valid){try{$valid=([math]::Abs(((ConvertTo-ClaudeContinuityUtc $bStart)-$start).TotalSeconds) -le 1);$age=($nowUtcNorm-(ConvertTo-ClaudeContinuityUtc $bBeatUtc)).TotalSeconds}catch{$valid=$false}}
     if($valid -and $age -lt -2){$code='clock-unverified';$reason='Heartbeat is in the future';$candidate=$false}
     elseif($valid -and $age -le $Policy.StaleSeconds){$code='alive';$reason='Fresh identified heartbeat; protection health is evaluated by the guard';$candidate=$false}
     elseif($processAge -lt $Policy.StartupGraceSeconds){$code='startup-grace';$reason='New guard is still within startup grace';$candidate=$false}
    }
   }catch{$code='clock-unverified';$reason='Process or observation timestamp timezone unverified';$candidate=$false}
  }
  if($candidate){
   $code='confirm';$reason='A second unchanged observation is required'
   if($Previous){
    try{
     $nowUtcNorm=ConvertTo-ClaudeContinuityUtc $NowUtc
     $elapsed=($nowUtcNorm-(ConvertTo-ClaudeContinuityUtc $Previous.CapturedUtc)).TotalSeconds
     if($elapsed -ge $Policy.ConfirmSeconds){
      $same=($Previous.TaskEnabled -eq $true -and $Previous.TaskMatches -eq $true -and $Previous.IdentityVerified -eq $true -and $Previous.Maintenance -ceq 'none' -and @($Previous.Processes).Count -eq $count)
      if($same -and $count -eq 1){$pBeat=$Previous.Beat;$oBeat=$o.Beat;$same=($Previous.Processes[0].ProcessId -eq $o.Processes[0].ProcessId -and (ConvertTo-ClaudeContinuityUtc $Previous.Processes[0].CreationDate) -eq (ConvertTo-ClaudeContinuityUtc $o.Processes[0].CreationDate) -and @($Previous.TaskInstanceIds).Count -eq 1 -and $Previous.TaskInstanceIds[0] -ieq $o.TaskInstanceIds[0] -and [string](Get-ClaudeContinuityProp $pBeat 'HeartbeatUtc') -ceq [string](Get-ClaudeContinuityProp $oBeat 'HeartbeatUtc') -and [string](Get-ClaudeContinuityProp $pBeat 'Sequence') -ceq [string](Get-ClaudeContinuityProp $oBeat 'Sequence') -and [string](Get-ClaudeContinuityProp $pBeat 'Pid') -ceq [string](Get-ClaudeContinuityProp $oBeat 'Pid') -and [string](Get-ClaudeContinuityProp $pBeat 'ProcessStartUtc') -ceq [string](Get-ClaudeContinuityProp $oBeat 'ProcessStartUtc') -and [string](Get-ClaudeContinuityProp $pBeat 'State') -ceq [string](Get-ClaudeContinuityProp $oBeat 'State'))}
      if($same -and $count -eq 0){$same=($Previous.TaskState -ceq 'Ready')}
      if($same){$code=$(if($count){'recover-stale'}else{'recover-absent'});$reason='Unchanged, independently confirmed liveness failure'}else{$code='observation-changed';$reason='Identity or heartbeat changed; no stop requested'}
     }
    }catch{$code='clock-unverified';$reason='Previous observation timestamp timezone unverified'}
   }
  }
 }
 [pscustomobject]@{Code=$code;Reason=$reason;Evidence=$(if($code -ceq 'identity-unverified'){@{TaskMatches=$o.TaskMatches;ProcessIdentity=$o.IdentityVerified;ProcessCount=$count;InstanceCount=@($o.TaskInstanceIds).Count;InstanceProcessId=$o.TaskInstanceProcessId}}else{$null})}
}
function Test-ClaudeContinuityRateLimit($State,[datetime]$NowUtc,$Policy){
 try{
  if($State.Schema -ne 1 -or $null -eq $State.Attempts -or @($State.Attempts).Count -gt 64){throw 'Invalid recovery history'}
  $nowUtcNorm=ConvertTo-ClaudeContinuityUtc $NowUtc
  $recent=@();foreach($a in @($State.Attempts)){$age=($nowUtcNorm-(ConvertTo-ClaudeContinuityUtc $a.Utc)).TotalSeconds;if($age -lt -2){throw 'Recovery history is in the future'};if($age -le $Policy.WindowSeconds){$recent+=@($a)}}
  if($recent.Count -ge $Policy.MaxAttempts){return [pscustomobject]@{Allowed=$false;Code='attempt-limit';Recent=$recent}}
  if(@($recent|Where-Object {($nowUtcNorm-(ConvertTo-ClaudeContinuityUtc $_.Utc)).TotalSeconds -lt $Policy.MinAttemptSeconds}).Count){return [pscustomobject]@{Allowed=$false;Code='cooldown';Recent=$recent}}
  [pscustomobject]@{Allowed=$true;Code='allowed';Recent=$recent}
 }catch{[pscustomobject]@{Allowed=$false;Code='history-unverified';Recent=@()}}
}
function Invoke-ClaudeContinuityOnce {
    <#
    看护单次执行。两种形式：
      -Base <path>     旧安装：模块、设置、状态、清单全在 Base
      -Context <ctx>   新安装：模块 CodeRoot，设置/清单 TrustRoot，状态 StateRoot
    #>
    [CmdletBinding(DefaultParameterSetName='Base')]
    param(
        [Parameter(ParameterSetName='Base',Position=0)][string]$Base,
        [Parameter(ParameterSetName='Context',Mandatory=$true)]$Context
    )
    if ($PSCmdlet.ParameterSetName -eq 'Context') {
        Assert-CGContext -Context $Context
        $codePath  = [string]$Context['CodeRoot']
        $trustPath = [string]$Context['TrustRoot']
        $statePath = [string]$Context['StateRoot']
    } else {
        $codePath = $Base; $trustPath = $Base; $statePath = $Base
    }
 $mutex=$null;$timer=[Diagnostics.Stopwatch]::StartNew()
 try{
  try{$mutex=Enter-ClaudeAdmissionLock -StateRoot $statePath}catch{return [pscustomobject]@{Code='coordination-busy';Reason='Upgrade, maintenance or protected entry owns the shared lock'}}
  $policy=Read-ClaudeContinuityPolicy -CodeRoot $codePath -TrustRoot $trustPath;Assert-ClaudeContinuitySources -CodeRoot $codePath -TrustRoot $trustPath
  $first=Get-ClaudeContinuityObservation -StateRoot $statePath -Policy $policy;$decision=Resolve-ClaudeContinuityDecision $first $null ([datetime]::UtcNow) $policy
  if($decision.Code -ceq 'confirm'){
   Start-Sleep -Seconds $policy.ConfirmSeconds
   $second=Get-ClaudeContinuityObservation -StateRoot $statePath -Policy $policy;$decision=Resolve-ClaudeContinuityDecision $second $first ([datetime]::UtcNow) $policy
  }
  if($decision.Code -cnotin @('recover-stale','recover-absent')){return $decision}
  # 恢复记录是文件，StateRoot 是目录。用独立变量，不能覆盖 $statePath：
  # 后续 Get-ClaudeContinuityObservation -StateRoot 需要目录，传文件会让心跳读取失效。
  $recoveryFile=Join-Path $statePath 'guard-recovery-state.json';$state=if(Test-Path -LiteralPath $recoveryFile){Read-ClaudeContinuityJson $recoveryFile}else{[pscustomobject]@{Schema=1;Attempts=@()}}
  $rate=Test-ClaudeContinuityRateLimit $state ([datetime]::UtcNow) $policy;if(-not $rate.Allowed){return [pscustomobject]@{Code=$rate.Code;Reason='Persisted watchdog attempt bound; main-task scheduling remains unchanged'}}
  $final=Get-ClaudeContinuityObservation -StateRoot $statePath -Policy $policy;$recheck=Resolve-ClaudeContinuityDecision $final $first ([datetime]::UtcNow) $policy
  if($recheck.Code -cne $decision.Code){return [pscustomobject]@{Code='preflight-changed';Reason=$recheck.Code}}
  if($timer.Elapsed.TotalSeconds -gt 25 -or ($timer.Elapsed.TotalSeconds+[double]$policy.StopSeconds) -gt 32){throw 'Recovery preflight exceeded its action budget'}
  $attempt=[pscustomobject]@{Id=[guid]::NewGuid().ToString('N');Utc=[datetime]::UtcNow.ToString('o');Reason=$decision.Code;Pid=$(if(@($final.Processes).Count){$final.Processes[0].ProcessId}else{0});Phase='planned-before-stop'}
  $state=[pscustomobject]@{Schema=1;Attempts=@($rate.Recent)+@($attempt)};Write-SwitcherJson $recoveryFile $state
  $beforeStop=Get-ClaudeContinuityObservation -StateRoot $statePath -Policy $policy;$beforeDecision=Resolve-ClaudeContinuityDecision $beforeStop $first ([datetime]::UtcNow) $policy
  if($beforeDecision.Code -cne $decision.Code){return [pscustomobject]@{Code='pre-stop-changed';Reason=$beforeDecision.Code}}
  if($decision.Code -ceq 'recover-stale'){
   # IRunningTask.Stop targets this captured instance, never its replacement.
   # https://learn.microsoft.com/windows/win32/taskschd/runningtask-stop
   if(-not $final.TaskInstance -or $final.TaskInstanceIds[0] -ine $beforeStop.TaskInstanceIds[0]){throw 'Confirmed task instance handle changed'}
   Stop-ClaudeGuardTaskInstance $final.TaskInstance ([string]$final.TaskInstanceIds[0])
   $stopWatch=[Diagnostics.Stopwatch]::StartNew()
   do{
    $remaining=Get-ClaudeContinuityProcesses $policy $attempt.Pid
    if(-not $remaining.Verified){return [pscustomobject]@{Code='stop-unverified';Reason='Cannot independently confirm stopped guard identity'}}
    $old=@($remaining.Processes|Where-Object {$_.ProcessId -eq $final.Processes[0].ProcessId -and (ConvertTo-ClaudeContinuityUtc $_.CreationDate) -eq (ConvertTo-ClaudeContinuityUtc $final.Processes[0].CreationDate)})
    if($old.Count -eq 0){break};if($stopWatch.Elapsed.TotalSeconds -ge $policy.StopSeconds -or $timer.Elapsed.TotalSeconds -ge 34){return [pscustomobject]@{Code='stop-unconfirmed';Reason='Old guard is still present; no new start requested'}}
    Start-Sleep -Milliseconds 200
   }while($true)
  }
  $last=Get-ClaudeContinuityObservation -StateRoot $statePath -Policy $policy
  if(-not $last.TaskEnabled -or $last.Maintenance -cne 'none' -or -not $last.TaskMatches -or -not $last.IdentityVerified){return [pscustomobject]@{Code='restart-suppressed';Reason='Maintenance or task identity changed after stop'}}
  if(@($last.Processes).Count){return [pscustomobject]@{Code='replacement-present';Reason='Another guard is already present; no second start'}}
  if($last.TaskState -cne 'Ready'){return [pscustomobject]@{Code='task-transition';Reason='Stopped task is not yet Ready; normal scheduler retry retained'}}
  Assert-ClaudeContinuitySources -CodeRoot $codePath -TrustRoot $trustPath
  $ready=Get-ClaudeContinuityObservation -StateRoot $statePath -Policy $policy
  if(-not $ready.TaskEnabled -or -not $ready.TaskMatches -or -not $ready.IdentityVerified -or $ready.Maintenance -cne 'none' -or @($ready.Processes).Count -ne 0 -or @($ready.TaskInstanceIds).Count -ne 0 -or $ready.TaskState -cne 'Ready'){return [pscustomobject]@{Code='restart-suppressed';Reason='Final task identity changed before start'}}
  Start-ClaudeGuardTask $policy.TaskName
  $attempt.Phase='start-requested';Write-SwitcherJson $recoveryFile $state
  [pscustomobject]@{Code='start-requested';Reason=$decision.Code;Attempt=$attempt.Id;PreviousPid=$attempt.Pid;DurationMs=[math]::Round($timer.Elapsed.TotalMilliseconds,1)}
 }finally{if($mutex){$mutex.ReleaseMutex();$mutex.Dispose()}}
}
function Assert-ClaudeContinuityClientQuiescence {
    <#
    维护前确认受保护客户端已关闭。两种形式：
      -Base <path>     旧安装
      -Context <ctx>   新安装：模块在 CodeRoot，准入在 TrustRoot
    #>
    [CmdletBinding(DefaultParameterSetName='Base')]
    param(
        [Parameter(ParameterSetName='Base',Position=0)][string]$Base,
        [Parameter(ParameterSetName='Context',Mandatory=$true)]$Context
    )
 if ($PSCmdlet.ParameterSetName -eq 'Context') { Assert-CGContext -Context $Context; $codePath=[string]$Context['CodeRoot']; $trustPath=[string]$Context['TrustRoot'] } else { $codePath=$Base; $trustPath=$Base }
 $state=if ($PSCmdlet.ParameterSetName -eq 'Context') { Invoke-ClaudeAdmissionCheck -Context $Context -Operation 'Generation' } else { Invoke-ClaudeAdmissionCheck $Base 'Generation' }
 if(-not $state.Healthy -or $state.ExpectedCount -lt 3 -or @($state.Gate.Programs).Count -ne $state.ExpectedCount){throw 'Approved client map is unverified; cannot pause protection'}
 $admSet=Read-SwitcherJson (Join-Path $trustPath 'guard-settings.json')
 $admProp=$admSet.PSObject.Properties['AdmissionModuleHash']
 $admExp=if($admProp){[string]$admProp.Value}else{''}
 if($admExp -cnotmatch '^[A-F0-9]{64}$'){throw 'Admission module seal missing or changed'}
 $admPath=Join-Path $codePath 'GuardAdmission.ps1'
 $admSt=[IO.File]::Open($admPath,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
 try{
  $sha=[Security.Cryptography.SHA256]::Create();try{$admAct=([BitConverter]::ToString($sha.ComputeHash($admSt))).Replace('-','')}finally{$sha.Dispose()}
  if($admAct -cne $admExp){throw 'Admission module seal missing or changed'}
  . $admPath
 }finally{$admSt.Dispose()}
 $gate=$state.Gate
 $paths=@(@($gate.Programs|ForEach-Object Path)+@($gate.Programs|ForEach-Object FinalPath)|Where-Object {$_}|Sort-Object -Unique)
 $roots=@($paths|ForEach-Object {Split-Path $_ -Parent}|Sort-Object -Unique)
 $names=@($paths|ForEach-Object {Split-Path $_ -Leaf}|Sort-Object -Unique)
 foreach($p in @(Get-CimInstance Win32_Process -ErrorAction Stop)){
  if(-not $p.ExecutablePath){if($p.Name -in $names){throw 'Approved client or helper identity unreadable'};continue}
  $observed=@($p.ExecutablePath)
  try{$observed+=@(Get-ClaudeAdmissionFinalPath $p.ExecutablePath)}catch{if($p.Name -in $names){throw 'Approved client canonical identity unreadable'}}
  foreach($root in $roots){foreach($path in $observed){if(Test-ClaudeAdmissionContained $path $root){throw 'Close protected clients before planned maintenance; no client was terminated'}}}
 }
}
function Invoke-ClaudeGuardMaintenance {
    <#>
    维护协调。两种形式：
      -Base <path>     旧安装：模块/设置/状态/清单全在 Base
      -Context <ctx>   新安装：模块 CodeRoot，设置/清单 TrustRoot，状态 StateRoot
    维护记录内的 Base 字段写 StateRoot（记录与状态同源）。
    #>
    [CmdletBinding(DefaultParameterSetName='Base')]
    param(
        [Parameter(ParameterSetName='Base',Position=0)][string]$Base,
        [Parameter(ParameterSetName='Context',Mandatory=$true)]$Context,
        [Parameter(Mandatory=$true,Position=1)][ValidateSet('Pause','Resume','Status')][string]$Action
    )
    if ($PSCmdlet.ParameterSetName -eq 'Context') {
        Assert-CGContext -Context $Context
        $codePath  = [string]$Context['CodeRoot']
        $trustPath = [string]$Context['TrustRoot']
        $statePath = [string]$Context['StateRoot']
    } else {
        $codePath = $Base; $trustPath = $Base; $statePath = $Base
    }
 $mutex=$null
 try{
  $mutex=Enter-ClaudeAdmissionLock -StateRoot $statePath;$policy=Read-ClaudeContinuityPolicy -CodeRoot $codePath -TrustRoot $trustPath;Assert-ClaudeContinuitySources -CodeRoot $codePath -TrustRoot $trustPath;Assert-ClaudeContinuitySafeAncestors $statePath 'Continuity StateRoot'
  $record=Read-ClaudeGuardMaintenance -StateRoot $statePath;$path=Join-Path $statePath 'guard-maintenance.json'
  if($Action -ceq 'Status'){return [pscustomobject]@{Status=$record.Status;BeforeEnabled=(Get-ClaudeContinuityProp $record 'BeforeEnabled');Journal=$path}}
  $task=Get-ClaudeGuardTask $policy.TaskName
  $xml=Export-ClaudeGuardTask $policy.TaskName
  if((Get-ClaudeContinuityTaskShape $xml) -cne $policy.TaskShape){throw 'Independent task definition changed; preserve it'}
  if($Action -ceq 'Pause'){
   if($record.Status -ceq 'resuming'){throw 'Finish the interrupted Resume before a new Pause'}
   # 按参数集传参：旧安装（Base）没有 Context，传 $null 给 Mandatory 参数会抛错。
   if($PSCmdlet.ParameterSetName -eq 'Context'){Assert-ClaudeContinuityClientQuiescence -Context $Context}
   else{Assert-ClaudeContinuityClientQuiescence $Base}
   if($record.Status -in @('none','closed')){
    if($record.Status -ceq 'closed'){
     $archive=Join-Path $statePath 'guard-maintenance-history'
     Assert-ClaudeContinuitySafeAncestors $archive 'Maintenance history directory'
     if(Test-Path -LiteralPath $archive){
      $ai=Get-Item -LiteralPath $archive -Force -ErrorAction Stop
      if(-not $ai.PSIsContainer -or ($ai.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'Linked maintenance history refused'}
     }else{
      [void][IO.Directory]::CreateDirectory($archive)
     }
     $archDest=Join-Path $archive ($record.Id+'.json')
     Write-SwitcherJson $archDest $record
    }
    $record=[pscustomobject]@{Schema=1;Base=(Format-ClaudeContinuityRoot $statePath);Id=[guid]::NewGuid().ToString('N');Status='pause-requested';BeforeEnabled=[bool]$task.Settings.Enabled;TaskShape=$policy.TaskShape;TaskXml=$xml;TaskXmlHash=(Get-ClaudeContinuityHash ([Text.Encoding]::Unicode.GetBytes($xml)));StartedUtc=[datetime]::UtcNow.ToString('o')}
    Write-SwitcherJson $path $record
   }
   if($record.TaskShape -cne $policy.TaskShape){throw 'Maintenance belongs to a different task definition'}
   $beforeDisable=Get-ClaudeContinuityObservation -StateRoot $statePath -Policy $policy
   if(-not $beforeDisable.TaskMatches -or -not $beforeDisable.IdentityVerified -or @($beforeDisable.Processes).Count -gt 1 -or @($beforeDisable.TaskInstanceIds).Count -ne @($beforeDisable.Processes).Count -or (@($beforeDisable.Processes).Count -eq 1 -and $beforeDisable.TaskInstanceProcessId -ne $beforeDisable.Processes[0].ProcessId) -or (-not $record.BeforeEnabled -and $beforeDisable.TaskEnabled)){throw 'Task or process changed before maintenance disable; preserve it'}
   Disable-ClaudeGuardTask $policy.TaskName
   $afterDisable=Get-ClaudeContinuityObservation -StateRoot $statePath -Policy $policy
   if(-not $afterDisable.TaskMatches -or $afterDisable.TaskEnabled -or -not $afterDisable.IdentityVerified){throw 'Independent task change after disable; no instance was stopped'}
   if(@($afterDisable.TaskInstanceIds).Count){
    if(@($beforeDisable.TaskInstanceIds).Count -ne 1 -or @($afterDisable.TaskInstanceIds).Count -ne 1 -or $afterDisable.TaskInstanceIds[0] -ine $beforeDisable.TaskInstanceIds[0]){throw 'Replacement appeared during pause; retry explicit Pause without stopping it'}
    Stop-ClaudeGuardTaskInstance $beforeDisable.TaskInstance ([string]$beforeDisable.TaskInstanceIds[0])
   }
   $watch=[Diagnostics.Stopwatch]::StartNew()
   do{
    $process=Get-ClaudeContinuityProcesses $policy $beforeDisable.TaskInstanceProcessId;if(-not $process.Verified){throw 'Maintenance process identity unverified'}
    if(@($process.Processes).Count -eq 0){break}
    if($watch.Elapsed.TotalSeconds -ge $policy.StopSeconds){throw 'Maintenance guard stop not confirmed'}
    Start-Sleep -Milliseconds 200
   }while($true)
   $record.Status='paused';Write-SwitcherJson $path $record
  }else{
   if($record.Status -in @('none','closed')){return [pscustomobject]@{Status=$record.Status;Enabled=[bool]$task.Settings.Enabled;Changed=$false}}
   if($record.TaskShape -cne $policy.TaskShape -or (-not $record.BeforeEnabled -and $task.Settings.Enabled)){throw 'Independent task state changed; preserve it'}
   $record.Status='resuming';Write-SwitcherJson $path $record
   $afterIntent=Get-ClaudeContinuityObservation -StateRoot $statePath -Policy $policy
   if(-not $afterIntent.TaskMatches -or -not $afterIntent.IdentityVerified -or (-not $record.BeforeEnabled -and $afterIntent.TaskEnabled)){throw 'Independent task change after Resume intent; preserve it'}
   if($record.BeforeEnabled){
    Enable-ClaudeGuardTask $policy.TaskName
    $beforeStart=Get-ClaudeContinuityObservation -StateRoot $statePath -Policy $policy
    if(-not $beforeStart.TaskEnabled -or -not $beforeStart.TaskMatches -or -not $beforeStart.IdentityVerified -or @($beforeStart.Processes).Count -gt 1 -or @($beforeStart.TaskInstanceIds).Count -ne @($beforeStart.Processes).Count -or (@($beforeStart.Processes).Count -eq 1 -and $beforeStart.TaskInstanceProcessId -ne $beforeStart.Processes[0].ProcessId)){throw 'Independent task change before Resume start; preserve it'}
    if(@($beforeStart.Processes).Count -eq 0 -and $beforeStart.TaskState -ceq 'Ready'){Start-ClaudeGuardTask $policy.TaskName}
   }
   $record.Status='closed';$record|Add-Member NoteProperty ClosedUtc ([datetime]::UtcNow.ToString('o')) -Force
   Write-SwitcherJson $path $record
  }
  [pscustomobject]@{Status=$record.Status;BeforeEnabled=$record.BeforeEnabled;Journal=$path;Changed=$true}
 }finally{if($mutex){$mutex.ReleaseMutex();$mutex.Dispose()}}
}
