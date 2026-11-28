# Independent liveness recovery. No top-level mutations or network repairs.
function Get-ClaudeContinuityHash([byte[]]$Bytes){$sha=[Security.Cryptography.SHA256]::Create();try{([BitConverter]::ToString($sha.ComputeHash($Bytes))).Replace('-','')}finally{$sha.Dispose()}}
function Get-ClaudeContinuityTaskShape([string]$Xml){
 [xml]$doc=$Xml;$ns=New-Object Xml.XmlNamespaceManager($doc.NameTable);$ns.AddNamespace('t','http://schemas.microsoft.com/windows/2004/02/mit/task')
 foreach($n in @($doc.SelectNodes('/t:Task/t:Settings/t:Enabled',$ns))){[void]$n.ParentNode.RemoveChild($n)}
 Get-ClaudeContinuityHash ((New-Object Text.UTF8Encoding($false)).GetBytes($doc.DocumentElement.OuterXml))
}
function Format-ClaudeContinuityRoot([string]$Path){
 $full=[IO.Path]::GetFullPath($Path)
 if($full -cnotmatch '^[A-Za-z]:\\$'){$full=$full.TrimEnd('\')}
 $full
}
function Assert-ClaudeContinuitySafeAncestors([string]$Path,[string]$Label){
 $cursor=Format-ClaudeContinuityRoot $Path;$guard=0
 while($cursor -and $guard -lt 64){
  $guard++
  if(Test-Path -LiteralPath $cursor){$item=Get-Item -LiteralPath $cursor -Force -ErrorAction Stop;if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw ($Label+' traverses a reparse point: '+$cursor)}}
  $parent=[IO.Path]::GetDirectoryName($cursor);if(-not $parent -or $parent -ceq $cursor){break};$cursor=$parent
 }
}
function ConvertTo-ClaudeContinuityUtc($Value){
 if($Value -is [datetime]){
  if($Value.Kind -eq [DateTimeKind]::Unspecified){throw 'Ambiguous timestamp without timezone'}
  return $Value.ToUniversalTime()
 }
 if($Value -isnot [string] -or [string]::IsNullOrWhiteSpace([string]$Value)){throw 'Missing timestamp'}
 $dt=[datetime]::Parse([string]$Value,[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::RoundtripKind)
 if($dt.Kind -eq [DateTimeKind]::Unspecified){throw 'Ambiguous timestamp without timezone'}
 $dt.ToUniversalTime()
}
function Read-ClaudeContinuityJson([string]$Path){
 $item=Get-Item -LiteralPath $Path -ErrorAction Stop
 if($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $item.Length -gt 131072){throw 'Continuity record is linked or outside size bounds'}
 Read-SwitcherJson $Path
}
function Read-ClaudeContinuityPolicy {
    <#
    读看护策略。两种形式：
      -Base <path>     旧安装：模块、设置、策略全在 Base
      -CodeRoot/-TrustRoot  新安装：模块在 CodeRoot，设置与策略在 TrustRoot
    策略内 Base 字段比对的是 TrustRoot（策略与设置同源）。
    #>
    [CmdletBinding(DefaultParameterSetName='Base')]
    param(
        [Parameter(ParameterSetName='Base',Position=0)][string]$Base,
        [Parameter(ParameterSetName='Roots',Mandatory=$true)][string]$CodeRoot,
        [Parameter(ParameterSetName='Roots',Mandatory=$true)][string]$TrustRoot
    )
 if ($PSCmdlet.ParameterSetName -eq 'Roots') { $codePath=$CodeRoot; $trustPath=$TrustRoot } else { $codePath=$Base; $trustPath=$Base }
 $codeNorm=Format-ClaudeContinuityRoot $codePath
 $baseFull=Format-ClaudeContinuityRoot $trustPath;Assert-ClaudeContinuitySafeAncestors $baseFull 'Continuity TrustRoot';Assert-ClaudeContinuitySafeAncestors $codeNorm 'Continuity CodeRoot'
 $settings=Read-SwitcherJson (Join-Path $trustPath 'guard-settings.json');$path=Join-Path $trustPath 'guard-continuity-policy.json'
 if($settings.ContinuityModuleHash -cnotmatch '^[A-F0-9]{64}$' -or (Get-FileHash -LiteralPath (Join-Path $codeNorm 'GuardContinuity.ps1')).Hash -cne $settings.ContinuityModuleHash -or $settings.ContinuityPolicyHash -cnotmatch '^[A-F0-9]{64}$' -or (Get-FileHash -LiteralPath $path).Hash -cne $settings.ContinuityPolicyHash){throw 'Continuity module or policy seal differs'}
 $p=Read-ClaudeContinuityJson $path
 if($p.Schema -ne 1 -or $p.Base -ine $baseFull -or $p.TaskName -notmatch '^(ClaudeBodyguard|ClaudeGuardFixture-[a-f0-9]{32})$' -or $p.TaskShape -cnotmatch '^[A-F0-9]{64}$' -or $p.PowerShellPath -ine (Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe') -or @($p.GuardArguments).Count -lt 8 -or $p.GuardArguments[6] -ine '-File' -or $p.GuardArguments[7] -ine (Join-Path $codeNorm 'claude-bodyguard.ps1')){throw 'Continuity policy identity differs'}
 foreach($pair in @(@('StaleSeconds',2,300),@('StartupGraceSeconds',2,600),@('ConfirmSeconds',1,10),@('StopSeconds',1,15),@('WindowSeconds',120,3600),@('MinAttemptSeconds',2,600),@('MaxAttempts',1,3))){$v=$p.($pair[0]);if(($v -isnot [int] -and $v -isnot [long]) -or $v -lt $pair[1] -or $v -gt $pair[2]){throw 'Continuity timing outside bounds'}}
 if(([int]$p.ConfirmSeconds+[int]$p.StopSeconds) -gt 18){throw 'Continuity timing exceeds host budget'}
 $p
}
function Assert-ClaudeContinuitySources {
    <#
    校验看护依赖的模块封印。两种形式：
      -Base <path>     旧安装：清单与模块都在 Base
      -CodeRoot/-TrustRoot  新安装：清单在 TrustRoot，模块在 CodeRoot
    #>
    [CmdletBinding(DefaultParameterSetName='Base')]
    param(
        [Parameter(ParameterSetName='Base',Position=0)][string]$Base,
        [Parameter(ParameterSetName='Roots',Mandatory=$true)][string]$CodeRoot,
        [Parameter(ParameterSetName='Roots',Mandatory=$true)][string]$TrustRoot
    )
 if ($PSCmdlet.ParameterSetName -eq 'Roots') { $codePath=$CodeRoot; $trustPath=$TrustRoot } else { $codePath=$Base; $trustPath=$Base }
 $m=Read-SwitcherJson (Join-Path $trustPath 'protected-claude.json')
 foreach($name in @('GuardContext.ps1','GuardRuntime.ps1','InstallBinding.ps1','SwitcherHealth.ps1','GuardContinuity.ps1','Watch-ClaudeGuard.ps1','Set-GuardMaintenance.ps1','claude-bodyguard.ps1')){
  $rows=@($m.Sources|Where-Object Name -ceq $name);if($rows.Count -ne 1 -or $rows[0].Hash -cnotmatch '^[A-F0-9]{64}$' -or (Get-FileHash -LiteralPath (Join-Path $codePath $name)).Hash -cne $rows[0].Hash){throw ('Continuity dependency seal differs: '+$name)}
 }
}
function Split-ClaudeContinuityCommand([string]$Command){
 if(-not('ClaudeContinuityArguments' -as [type])){Add-Type -ErrorAction Stop -TypeDefinition @'
using System;using System.ComponentModel;using System.Runtime.InteropServices;
public static class ClaudeContinuityArguments {
 [DllImport("shell32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern IntPtr CommandLineToArgvW(string command,out int count);
 [DllImport("kernel32.dll")] static extern IntPtr LocalFree(IntPtr memory);
 public static string[] Split(string command){int count;IntPtr p=CommandLineToArgvW(command,out count);if(p==IntPtr.Zero)throw new Win32Exception(Marshal.GetLastWin32Error());try{var a=new string[count];for(int i=0;i<count;i++)a[i]=Marshal.PtrToStringUni(Marshal.ReadIntPtr(p,i*IntPtr.Size));return a;}finally{LocalFree(p);}}
}
'@}
 [ClaudeContinuityArguments]::Split($Command)
}
function Get-ClaudeContinuityProcesses($Policy,[int]$ExpectedEnginePid=0){
 $matches=@();$verified=$true
 $expected=@($Policy.PowerShellPath)+@($Policy.GuardArguments)
  # 脚本路径取 GuardArguments[7]（-File 后的值），它指向 CodeRoot。
  # 不能用 Join-Path $Policy.Base：新安装 Base=TrustRoot，与 CodeRoot 不同，会永远匹配不到守卫进程。
  $scriptPath=[string]$Policy.GuardArguments[7]
 foreach($p in @(Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" -ErrorAction Stop)){
  if(-not $p.CommandLine -or -not $p.ExecutablePath){if($p.ProcessId -eq $ExpectedEnginePid){$verified=$false};continue}
  $args=@(Split-ClaudeContinuityCommand $p.CommandLine)
  if(@($args|Where-Object {$_ -ieq $scriptPath}).Count -eq 0){continue}
  # 前缀匹配：policy 记录的前 8 项必须逐项相符；新安装允许尾部附加四根参数。
  # 不能要求总数相等，否则 strict 安装（12 项）会被判为不匹配。
  $same=($args.Count -ge $expected.Count -and $p.ExecutablePath -ieq $Policy.PowerShellPath)
  if($same){for($i=0;$i -lt $expected.Count;$i++){if($args[$i] -ine $expected[$i]){$same=$false;break}}}
  if($same){$matches+=@($p)}
 }
 [pscustomobject]@{Processes=$matches;Verified=$verified}
}
function Get-ClaudeContinuityProp($Obj,[string]$Name){
 if($null -eq $Obj){return $null}
 if($Obj -is [System.Collections.IDictionary]){if($Obj.Contains($Name)){return $Obj[$Name]};return $null}
 $p=$Obj.PSObject.Properties[$Name];if($p){return $p.Value};return $null
}
function Read-ClaudeGuardMaintenance {
    <#
    读维护记录。两种形式：
      -Base <path>       旧安装：记录在 Base
      -StateRoot <path>  新安装：记录在 StateRoot（记录内 Base 字段仍比对 StateRoot）
    #>
    [CmdletBinding(DefaultParameterSetName='Base')]
    param(
        [Parameter(ParameterSetName='Base',Position=0)][string]$Base,
        [Parameter(ParameterSetName='StateRoot',Mandatory=$true)][string]$StateRoot
    )
 $root = if ($PSCmdlet.ParameterSetName -eq 'StateRoot') { $StateRoot } else { $Base }
 $rootNorm=Format-ClaudeContinuityRoot $root
 Assert-ClaudeContinuitySafeAncestors $rootNorm 'Continuity StateRoot'
 $path=Join-Path $root 'guard-maintenance.json';if(-not(Test-Path -LiteralPath $path)){return [pscustomobject]@{Status='none';BeforeEnabled=$null}}
 $m=Read-ClaudeContinuityJson $path
 if($m.Schema -ne 1 -or $m.Base -ine $rootNorm -or $m.Id -cnotmatch '^[a-f0-9]{32}$' -or $m.Status -cnotin @('pause-requested','paused','resuming','closed') -or $m.BeforeEnabled -isnot [bool] -or $m.TaskShape -cnotmatch '^[A-F0-9]{64}$' -or $m.TaskXmlHash -cnotmatch '^[A-F0-9]{64}$' -or (Get-ClaudeContinuityHash ([Text.Encoding]::Unicode.GetBytes([string]$m.TaskXml))) -cne $m.TaskXmlHash -or (Get-ClaudeContinuityTaskShape $m.TaskXml) -cne $m.TaskShape){throw 'Maintenance record identity differs; explicit review required'}
 $m
}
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
   $final.TaskInstance.Stop()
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
  Start-ScheduledTask -TaskName $policy.TaskName -TaskPath '\' -ErrorAction Stop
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
  $task=Get-ScheduledTask -TaskName $policy.TaskName -TaskPath '\' -ErrorAction Stop
  $xml=Export-ScheduledTask -TaskName $policy.TaskName -TaskPath '\' -ErrorAction Stop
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
   Disable-ScheduledTask -TaskName $policy.TaskName -TaskPath '\' -ErrorAction Stop|Out-Null
   $afterDisable=Get-ClaudeContinuityObservation -StateRoot $statePath -Policy $policy
   if(-not $afterDisable.TaskMatches -or $afterDisable.TaskEnabled -or -not $afterDisable.IdentityVerified){throw 'Independent task change after disable; no instance was stopped'}
   if(@($afterDisable.TaskInstanceIds).Count){
    if(@($beforeDisable.TaskInstanceIds).Count -ne 1 -or @($afterDisable.TaskInstanceIds).Count -ne 1 -or $afterDisable.TaskInstanceIds[0] -ine $beforeDisable.TaskInstanceIds[0]){throw 'Replacement appeared during pause; retry explicit Pause without stopping it'}
    $beforeDisable.TaskInstance.Stop()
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
    Enable-ScheduledTask -TaskName $policy.TaskName -TaskPath '\' -ErrorAction Stop|Out-Null
    $beforeStart=Get-ClaudeContinuityObservation -StateRoot $statePath -Policy $policy
    if(-not $beforeStart.TaskEnabled -or -not $beforeStart.TaskMatches -or -not $beforeStart.IdentityVerified -or @($beforeStart.Processes).Count -gt 1 -or @($beforeStart.TaskInstanceIds).Count -ne @($beforeStart.Processes).Count -or (@($beforeStart.Processes).Count -eq 1 -and $beforeStart.TaskInstanceProcessId -ne $beforeStart.Processes[0].ProcessId)){throw 'Independent task change before Resume start; preserve it'}
    if(@($beforeStart.Processes).Count -eq 0 -and $beforeStart.TaskState -ceq 'Ready'){Start-ScheduledTask -TaskName $policy.TaskName -TaskPath '\' -ErrorAction Stop}
   }
   $record.Status='closed';$record|Add-Member NoteProperty ClosedUtc ([datetime]::UtcNow.ToString('o')) -Force
   Write-SwitcherJson $path $record
  }
  [pscustomobject]@{Status=$record.Status;BeforeEnabled=$record.BeforeEnabled;Journal=$path;Changed=$true}
 }finally{if($mutex){$mutex.ReleaseMutex();$mutex.Dispose()}}
}
