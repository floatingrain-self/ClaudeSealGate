param([Parameter(Mandatory=$true)][string]$Source,[Parameter(Mandatory=$true)][string]$OutputRoot,[string]$Tag='first-run',[string]$SnapshotPath='')
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot '..\..\scripts\Project.ps1')
. (Join-Path $Source 'DashboardWorker.ps1')
$OutputRoot=Initialize-CGRegressionOutput $OutputRoot $Tag $Source
$project=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
$work=Join-Path $OutputRoot 'work';New-Item -ItemType Directory -Path $work -Force|Out-Null
$rows=New-Object Collections.Generic.List[object]
. (Join-Path $PSScriptRoot '..\Regression.ps1')
function Reject([scriptblock]$Body,[string]$Contains=''){ $threw=$false;try{& $Body|Out-Null}catch{$threw=$true;if($Contains){Assert ($_.Exception.Message -like ('*'+$Contains+'*')) ('Wrong refusal: '+$_.Exception.Message)}};Assert $threw 'Unsafe operation accepted' }
. (Join-Path $project 'scripts\Setup.Plan.ps1')

Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Result contract separates deployment and protected readiness' {
 $r=New-CGSetupResult -Phase Deploy -Succeeded $true -Code 'deployed' -ExitCode 0
 Assert ($r.Succeeded -and $r.ProtectedReady -eq $null -and -not $r.NeedsRecovery) 'Result state is ambiguous'
 Assert ((Get-CGSetupExitCode 'required-missing') -eq 21 -and (Get-CGSetupExitCode 'hash-mismatch') -eq 24) 'Exit mapping differs'
}

Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Probe distinguishes missing, ambiguous, permission and unverified' {
 $cases=@(
  @{Message='not found';Status='missing'},
  @{Message='multiple candidates ambiguous';Status='ambiguous'},
  @{Message='Access is denied';Status='permission-denied'},
  @{Message='signature invalid';Status='unverified'}
 )
 foreach($case in $cases){$message=$case.Message;$r=Invoke-CGSetupProbe -Id 'test' -Name 'Test' -Required $true -Probe {throw $message};Assert ($r.Status -ceq $case.Status -and -not $r.Present) ('Probe collapsed state: '+$case.Status)}
}

Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Dependency report is structured and does not create install root' {
 $install=Join-Path $work 'detect-install'
 $r=Get-CGSetupReport -InstallRoot $install
 Assert (@($r.Dependencies).Count -eq 8) 'Dependency inventory incomplete'
 Assert (-not(Test-Path -LiteralPath $install)) 'Detect created install root'
 Assert ($r.PSObject.Properties['DependenciesReady'] -and $r.PSObject.Properties['ConfigurationReady']) 'Readiness fields missing'
}

Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Plan binds source, owner, roots and manual-only unreviewed sources' {
 $install=Join-Path $work 'plan-install';$plan=New-CGSetupPlan -ProjectRoot $project -InstallRoot $install
 Assert ($plan.SourceDigest -cmatch '^[A-F0-9]{64}$' -and $plan.OwnerSid -eq [Security.Principal.WindowsIdentity]::GetCurrent().User.Value) 'Plan identity missing'
 Assert ($plan.InstallRoot -eq $install -and $plan.PlanId -cmatch '^[a-f0-9]{32}$') 'Plan scope missing'
 Assert (@($plan.Actions|Where-Object Operation -ceq 'download-install').Count -eq 0) 'Unreviewed source became automatic'
 Assert (@($plan.Actions|Where-Object Operation -ceq 'manual').Count -gt 0) 'Manual requirements disappeared'
}

Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Canonical plan bytes are stable and approval is operation-specific' {
 $dir=Join-Path $work 'approval';New-Item -ItemType Directory -Path $dir|Out-Null
 $plan=New-CGSetupPlan -ProjectRoot $project -InstallRoot (Join-Path $work 'approved-install')
 $path=Join-Path $dir 'plan.json';$written=Write-CGSetupPlanFile $path $plan
 Assert ($written.Sha256 -ceq (Get-CGSetupCanonicalJson $plan | ForEach-Object {$bytes=(New-Object Text.UTF8Encoding($false)).GetBytes($_);$sha=[Security.Cryptography.SHA256]::Create();try{([BitConverter]::ToString($sha.ComputeHash($bytes))).Replace('-','')}finally{$sha.Dispose()}})) 'Canonical hash differs'
 $approval=Write-CGSetupApproval $path (Join-Path $dir 'acquire.json') Acquire
 $hash=Read-CGSetupApproval $approval $path Acquire
 Assert ($hash -ceq $written.Sha256) 'Approval hash differs'
 Reject {Read-CGSetupApproval $approval $path Deploy} 'Approval identity'
}

Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Plan rejects wrong hash, scope and changed dependency state' {
 $dir=Join-Path $work 'freshness';New-Item -ItemType Directory -Path $dir|Out-Null
 $install=Join-Path $work 'fresh-install';$plan=New-CGSetupPlan -ProjectRoot $project -InstallRoot $install
 $path=Join-Path $dir 'plan.json';$written=Write-CGSetupPlanFile $path $plan
 Reject {Read-CGSetupApprovedPlan $path ('0'*64) $project $install} 'plan bytes changed'
 Reject {Read-CGSetupApprovedPlan $path $written.Sha256 $project (Join-Path $work 'other-install')} 'Plan scope differs'
 $before=@(Get-CGSetupDependencies)
 $script:originalProbe=(Get-Item -LiteralPath function:Get-CGSetupDependencies).ScriptBlock
 try{
  function Get-CGSetupDependencies {$copy=@($before|ForEach-Object {$_|ConvertTo-Json -Depth 10|ConvertFrom-Json});$copy[0].Status='missing';$copy[0].Present=$false;$copy[0].Code='missing';$copy[0].Reason='not found';$copy}
  Reject {Read-CGSetupApprovedPlan $path $written.Sha256 $project $install} 'Dependency state changed'
 }finally{Set-Item -LiteralPath function:Get-CGSetupDependencies -Value $script:originalProbe}
}

Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Plan CLI reports plan readiness and preserves dependency summary' {
 $native=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
 $dir=Join-Path $work 'cli-plan';New-Item -ItemType Directory -Path $dir|Out-Null
 $out=& $native -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $project 'scripts\Setup.ps1') -Operation Plan -InstallRoot (Join-Path $work 'cli-plan-install') -PlanPath (Join-Path $dir 'plan.json') 2>&1|Out-String
 $json=($out -split "`r?`n"|Where-Object {$_ -match '^\{'}|Select-Object -Last 1)
 Assert ($LASTEXITCODE -eq 0 -and $json) 'Plan CLI failed'
 $r=$json|ConvertFrom-Json
 Assert ($r.PlanReady -and @($r.Found).Count -gt 0 -and $r.PlanSha256 -cmatch '^[A-F0-9]{64}$') 'Plan readiness or summary missing'
}

Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Deploy module is loaded and existing installs cannot auto-apply an update' {
 $text=[IO.File]::ReadAllText((Join-Path $project 'scripts\Setup.ps1'),[Text.Encoding]::UTF8)
 Assert ($text.Contains(". (Join-Path `$PSScriptRoot 'Setup.Deploy.ps1')")) 'Deploy module is not loaded'
 $deploy=[IO.File]::ReadAllText((Join-Path $project 'scripts\Setup.Deploy.ps1'),[Text.Encoding]::UTF8)
 Assert ($deploy.Contains('Setup will not auto-preview or apply it')) 'Existing install can auto-generate and apply an update'
 Assert (-not $text.Contains('-Action Preview')) 'Setup still creates an unreviewed update plan'
}

Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'SetupUI re-detects after acquisition and cancellation cannot approve deployment' {
 $driver=Join-Path $work 'ui-acquire-driver.ps1'
 $content=@'
$ErrorActionPreference='Stop'
[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
$script:SetupUiProbe=$true
. (Join-Path $PSScriptRoot '..\..\..\..\..\scripts\SetupUI.ps1')
$script:SetupUiConfirmation={param($Text,$Caption,$Icon) [Windows.MessageBoxResult]::Yes }
$script:CurrentPlan=[pscustomobject]@{PlanId='a'*32}
$script:Busy=$false
$script:childCalls=New-Object Collections.Generic.List[string]
function Invoke-SetupChild {param($Operation,$ApprovalPath,[switch]$Approve,[switch]$Execute) $script:childCalls.Add($Operation+':'+$Approve.IsPresent+':'+$Execute.IsPresent);[pscustomobject]@{ExitCode=0;Stdout='';Stderr=''} }
$script:detectCalls=0
function Invoke-SetupDetect {$script:detectCalls++;$script:CurrentPlan=[pscustomobject]@{PlanId='b'*32};return $true}
[IO.File]::WriteAllText((Join-Path $PSScriptRoot 'ui-acquire-stage.txt'),'before-acquire')
Invoke-SetupAcquire
[IO.File]::WriteAllText((Join-Path $PSScriptRoot 'ui-acquire-stage.txt'),'after-acquire')
$acquireProof=[pscustomobject]@{DetectCalls=$script:detectCalls;PlanId=$script:CurrentPlan.PlanId;Progress=$controls.Progress.Text}
$script:SetupUiConfirmation={param($Text,$Caption,$Icon) [Windows.MessageBoxResult]::No }
$script:childCalls.Clear()
Invoke-SetupDeploy
$proof=[pscustomobject]@{Acquire=$acquireProof;CancelProgress=$controls.Progress.Text;DeployChildCalls=@($script:childCalls)}
$json=$proof|ConvertTo-Json -Compress
$window.Close()
[void][Windows.Threading.Dispatcher]::CurrentDispatcher.InvokeShutdown()
[Console]::Out.WriteLine($json)
[Console]::Out.Flush()
[Environment]::Exit(0)
'@
 [IO.File]::WriteAllText($driver,$content,(New-Object Text.UTF8Encoding($true)))
 $native=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
 $stdout=Join-Path $work 'ui-acquire.stdout';$stderr=Join-Path $work 'ui-acquire.stderr'
 $arguments='-NoProfile -NonInteractive -STA -ExecutionPolicy Bypass -File "'+$driver+'"'
 $process=$null
 try {
  $process=Start-DashboardProcess -FilePath $native -ArgumentList $arguments -NoNewWindow -PassThru -RedirectStandardOutput $stdout -RedirectStandardError $stderr
  $clock=[Diagnostics.Stopwatch]::StartNew()
  while(-not $process.HasExited -and $clock.Elapsed.TotalSeconds -lt 30){Start-Sleep -Milliseconds 50}
  if(-not $process.HasExited){throw 'SetupUI test driver exceeded 30 seconds'}
  $exitCode=$process.ExitCode;$process.Complete()
  $raw=[IO.File]::ReadAllText($stdout);$errors=[IO.File]::ReadAllText($stderr)
  Assert ($exitCode -eq 0) ('SetupUI driver failed: '+$errors+' '+$raw)
  $json=@($raw -split "`r?`n"|Where-Object {$_ -match '^\{'}|Select-Object -Last 1)
  Assert ($json.Count -eq 1) ('SetupUI driver returned no JSON: '+$raw)
  $r=$json[0]|ConvertFrom-Json
 } finally {if($process){$process.Dispose()}}
 Assert ($r.Acquire.DetectCalls -eq 1 -and $r.Acquire.PlanId -ceq ('b'*32) -and $r.Acquire.Progress -like '*已重新检测*') 'Acquisition did not produce a fresh plan'
 Assert ($r.CancelProgress -ceq '已取消部署' -and @($r.DeployChildCalls).Count -eq 0) 'Cancellation approved or invoked deployment'
}

Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'SetupUI production child waits are bounded and recovery is cancellable' {
 $driver=Join-Path $work 'ui-bounded-driver.ps1'
 $content=@'
$ErrorActionPreference='Stop'
[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
$script:SetupUiProbe=$true
. (Join-Path $PSScriptRoot '..\..\..\..\..\scripts\SetupUI.ps1')
$native=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$results=@()
foreach($operation in @('Acquire','Deploy','Rollback')){
 [IO.File]::WriteAllText((Join-Path $PSScriptRoot 'bounded-stage.txt'),('start-'+$operation))
 $stdout=Join-Path $PSScriptRoot ($operation+'.out');$stderr=$stdout+'.err'
 $process=Start-Process -FilePath $native -ArgumentList '-NoProfile','-NonInteractive','-Command','Start-Sleep -Seconds 30' -NoNewWindow -PassThru -RedirectStandardOutput $stdout -RedirectStandardError $stderr
 $script:CancelRequested=$false;$script:SetupChildStopWaitMilliseconds=5000
 $watch=[Diagnostics.Stopwatch]::StartNew()
 try{$result=Wait-SetupChildProcess $process $operation 1 $stdout $stderr;$results+=[pscustomobject]@{Operation=$operation;ExitCode=$result.ExitCode;TimedOut=$result.TimedOut;Cancelled=$result.Cancelled;ExitConfirmed=$result.ExitConfirmed;Exited=$process.HasExited;ElapsedMs=$watch.ElapsedMilliseconds;Stderr=$result.Stderr};[IO.File]::WriteAllText((Join-Path $PSScriptRoot ($operation+'.proof.json')),($result|ConvertTo-Json -Compress))}
 finally{if(-not $process.HasExited){$process.Kill();[void]$process.WaitForExit(5000)};$process.Dispose();$watch.Stop()}
}
$cancelOut=Join-Path $PSScriptRoot 'Cancel.out';$cancelErr=$cancelOut+'.err'
$cancelProcess=Start-Process -FilePath $native -ArgumentList '-NoProfile','-NonInteractive','-Command','Start-Sleep -Seconds 30' -NoNewWindow -PassThru -RedirectStandardOutput $cancelOut -RedirectStandardError $cancelErr
$script:CancelRequested=$true
try{$cancelResult=Wait-SetupChildProcess $cancelProcess 'Deploy' 30 $cancelOut $cancelErr}finally{if(-not $cancelProcess.HasExited){$cancelProcess.Kill();[void]$cancelProcess.WaitForExit(5000)};$cancelProcess.Dispose()}
$script:CurrentPlan=[pscustomobject]@{PlanId='a'*32};$script:Busy=$false;$script:CancelRequested=$false
$script:childCalls=New-Object Collections.Generic.List[string]
function Invoke-SetupChild {param($Operation,$ApprovalPath,[switch]$Approve,[switch]$Execute) $script:childCalls.Add($Operation+':'+$Approve.IsPresent+':'+$Execute.IsPresent);[pscustomobject]@{ExitCode=$(if($Approve){0}else{33});Stdout='';Stderr='操作超过明确时限；结果未确认';TimedOut=(-not $Approve);Cancelled=$false;ExitConfirmed=$true} }
$script:SetupUiConfirmation={param($Text,$Caption,$Icon) [Windows.MessageBoxResult]::Yes }
Invoke-SetupDeploy
[IO.File]::WriteAllText((Join-Path $PSScriptRoot 'deploy.proof.json'),([pscustomobject]@{Calls=@($script:childCalls);Progress=$controls.Progress.Text;Busy=$script:Busy}|ConvertTo-Json -Compress))
$deploy=[pscustomobject]@{Calls=@($script:childCalls);Progress=$controls.Progress.Text;Busy=$script:Busy}
$script:SetupUiConfirmation={param($Text,$Caption,$Icon) [Windows.MessageBoxResult]::Yes }
$script:SetupUiRecoveryJournalPath=Join-Path $PSScriptRoot 'journal.json'
Invoke-SetupRecover
$recovery=[pscustomobject]@{Progress=$controls.Progress.Text;Busy=$script:Busy;ActiveProcess=($null -ne $script:ActiveProcess)}
$proof=[pscustomobject]@{Waits=$results;Cancel=$cancelResult;Deploy=$deploy;Recovery=$recovery}
$json=$proof|ConvertTo-Json -Depth 6 -Compress
$window.Close();[void][Windows.Threading.Dispatcher]::CurrentDispatcher.InvokeShutdown()
[Console]::Out.WriteLine($json);[Console]::Out.Flush();[Environment]::Exit(0)
'@
 [IO.File]::WriteAllText($driver,$content,(New-Object Text.UTF8Encoding($true)))
 $native=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
 $stdout=Join-Path $work 'ui-bounded.stdout';$stderr=Join-Path $work 'ui-bounded.stderr'
 $arguments='-NoProfile -NonInteractive -STA -ExecutionPolicy Bypass -File "'+$driver+'"'
 $process=$null
 try {
  $process=Start-DashboardProcess -FilePath $native -ArgumentList $arguments -NoNewWindow -PassThru -RedirectStandardOutput $stdout -RedirectStandardError $stderr
  $clock=[Diagnostics.Stopwatch]::StartNew()
  while(-not $process.HasExited -and $clock.Elapsed.TotalSeconds -lt 30){Start-Sleep -Milliseconds 50}
  if(-not $process.HasExited){throw 'SetupUI bounded-wait driver exceeded 30 seconds'}
  $exitCode=$process.ExitCode;$process.Complete()
  $raw=[IO.File]::ReadAllText($stdout);$errors=[IO.File]::ReadAllText($stderr)
  Assert ($exitCode -eq 0) ('SetupUI bounded-wait driver failed: '+$errors+' '+$raw)
  $json=@($raw -split "`r?`n"|Where-Object {$_ -match '^\{'}|Select-Object -Last 1)
  Assert ($json.Count -eq 1) ('SetupUI bounded-wait driver returned no JSON: '+$raw)
  $r=$json[0]|ConvertFrom-Json
 } finally {if($process){$process.Dispose()}}
 Assert (@($r.Waits).Count -eq 3) 'Acquire, Deploy and Rollback were not all exercised'
 foreach($wait in @($r.Waits)){Assert ($wait.TimedOut -and -not $wait.Cancelled -and $wait.ExitCode -eq 33 -and $wait.ExitConfirmed -and $wait.Exited -and $wait.ElapsedMs -lt 10000 -and $wait.Stderr -like '*结果未确认*') ('Unbounded or ambiguous child result: '+($wait|ConvertTo-Json -Compress))}
 Assert ($r.Cancel.Cancelled -and -not $r.Cancel.TimedOut -and $r.Cancel.ExitCode -eq 20 -and $r.Cancel.ExitConfirmed -and $r.Cancel.Stderr -like '*不会批准后续部署*') 'Cancellation was not bounded and fail-closed'
 Assert (@($r.Deploy.Calls).Count -eq 2 -and $r.Deploy.Calls[0] -like 'Deploy:True:*' -and $r.Deploy.Calls[1] -like 'Deploy:False:*' -and $r.Deploy.Progress -ceq '部署未完成；请查看恢复状态。' -and -not $r.Deploy.Busy) 'Timed-out deployment was approved or reported as committed'
 Assert ($r.Recovery.Progress -ceq '恢复未完全成功，请保留事务证据。' -and -not $r.Recovery.Busy -and -not $r.Recovery.ActiveProcess) 'Recovery did not restore its busy and active-process state'
 $ui=[IO.File]::ReadAllText((Join-Path $project 'scripts\SetupUI.ps1'),[Text.Encoding]::UTF8)
 Assert ($ui -notmatch 'Start-Process[^\r\n]*-Wait' -and $ui -notmatch 'WaitForExit\(\)') 'Production UI still has an unbounded process wait'
 Assert ($ui.Contains("Set-SetupBusy `$true") -and $ui.Contains("Wait-SetupChildProcess `$process 'Rollback'")) 'Recovery does not use the bounded cancellable path'
}

Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'NonInteractive CLI returns nonzero for missing approved plan' {
 $native=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
 $out=& $native -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $project 'scripts\Setup.ps1') -Operation Acquire -NonInteractive -InstallRoot (Join-Path $work 'cli-install') -PlanPath (Join-Path $work 'absent.json') -DownloadRoot (Join-Path $work 'downloads') 2>&1
 Assert ($LASTEXITCODE -ne 0) 'NonInteractive missing approval returned success'
 Assert (($out|Out-String) -match 'ApprovedPlanSha256|PlanPath') 'Missing actionable failure'
}

Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Force cannot overwrite orphan trust or code' {
 $install=Join-Path $work 'orphan';New-Item -ItemType Directory -Path (Join-Path $install 'trust') -Force|Out-Null
 [IO.File]::WriteAllText((Join-Path $install 'trust\guard-settings.json'),'{"Schema":1}')
 $config=Get-CGSetupConfiguration $install @(Get-CGSetupDependencies)
 Assert (@($config|Where-Object Code -ceq 'trust-without-binding').Count -eq 1) 'Orphan trust was not classified'
}

Complete-CGRegression -Tag $Tag -OutputRoot $OutputRoot -Rows $rows.ToArray() -Metadata ([ordered]@{ProductionActions=0;PublicRequests=0}) -Depth 8 -OmitReceiptTag
