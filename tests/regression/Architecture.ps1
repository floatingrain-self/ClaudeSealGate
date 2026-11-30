param(
 [Parameter(Mandatory=$true)][string]$Tag,
 [Parameter(Mandatory=$true)][string]$Source,
 [Parameter(Mandatory=$true)][string]$OutputRoot,
 [Parameter(Mandatory=$true)][string]$SnapshotPath
)
$ErrorActionPreference='Stop'
. (Join-Path (Join-Path $PSScriptRoot '..\..\scripts') 'Project.ps1')
$OutputRoot=Initialize-CGRegressionOutput $OutputRoot $Tag $Source
. (Join-Path $PSScriptRoot '..\Regression.ps1')
$rows=New-Object Collections.Generic.List[object]
function Read-Source([string]$Name){[IO.File]::ReadAllText((Join-Path $Source $Name),[Text.Encoding]::UTF8)}
function Get-SourceAst([string]$Name){$tokens=$null;$errors=$null;$ast=[Management.Automation.Language.Parser]::ParseInput((Read-Source $Name),$Name,[ref]$tokens,[ref]$errors);Assert ($errors.Count -eq 0) ($Name+' has syntax errors');$ast}
function Get-SourceFunctionExtent([string]$Name,[string]$FunctionName){$found=@((Get-SourceAst $Name).FindAll({param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq $FunctionName},$true));Assert ($found.Count -eq 1) ($Name+' must define exactly one '+$FunctionName);$found[0].Extent.Text}
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Guard runtime does not reference entry or continuity implementations' {
 $text=Read-Source 'claude-bodyguard.ps1'
 Assert ($text -cnotmatch 'ClaudeEntry\.ps1|GuardContinuity\.ps1|Start-ClaudeProtected|Start-ClaudeFirefox') 'Runtime reverse dependency remains'
 Assert ($text -cmatch 'GuardEntryQuery\.ps1') 'Runtime must use the read-only entry query'
}
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Boundary worker uses query contract rather than launch module' {
 $text=Read-Source 'GuardBoundary.ps1'
 Assert ($text -cnotmatch "'ClaudeEntry\.ps1'") 'Boundary worker still loads launch module'
 Assert ($text -cmatch 'GuardEntryQuery\.ps1') 'Boundary worker query module missing'
}
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Shared query modules contain no mutation or launch commands' {
 foreach($name in @('GuardContracts.ps1','GuardStateStore.ps1','GuardModuleLoader.ps1','GuardCoordination.ps1','GuardQuery.ps1','GuardStateQuery.ps1','GuardEntryQuery.ps1','GuardProxyQuery.ps1')){
  $text=Read-Source $name
  Assert ($text -cnotmatch 'Start-ClaudeProtectedDesktop|Start-ScheduledTask|Stop-ScheduledTask|Invoke-ClaudeAdmissionTransaction|Invoke-ClaudeGuardMaintenance') ($name+' contains a command action')
 }
}
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Maintenance query does not load continuity implementation' {
 $text=Read-Source 'GuardStateQuery.ps1'
 Assert ($text -cnotmatch '(?m)^\s*\.\s+\$module|Open-ClaudeSealedModuleStream') 'State query loads executable continuity implementation'
 Assert ($text -cmatch 'function Get-ClaudeGuardMaintenanceStatus') 'Maintenance query facade missing'
}
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Update entry uses trust publisher and task control facades' {
 $text=Read-Source 'Update-GuardProtection.ps1'
 Assert ($text -cmatch 'GuardTrustPublisher\.ps1') 'Trust publisher is not loaded'
 Assert ($text -cmatch 'GuardTaskControl\.ps1') 'Task control is not loaded'
 Assert ($text -cnotmatch 'ClaudeEntry\.ps1') 'Update still loads launch module'
 Assert ($text -cmatch 'Publish-ClaudeTrustGeneration|Restore-ClaudeTrustGeneration') 'Trust publication facade is not used'
}
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Proxy query has no guard execution or launch dependency' {
 $text=Read-Source 'GuardProxyQuery.ps1'
 Assert ($text -cnotmatch 'Get-GuardStatus|Test-ClaudeEntryLaunch|Start-Claude|GuardContinuity|GuardBoundary\.ps1') 'Proxy query depends on runtime or entry'
 Assert ($text -cmatch 'GuardBoundaryQuery\.ps1') 'Proxy query must use the read-only boundary contract'
}
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Route recovery and updates use boundary query rather than guard execution' {
 $recovery=Read-Source 'GuardRouteRecovery.ps1'
 Assert ($recovery -cnotmatch "'GuardBoundary\.ps1'") 'Route recovery still loads guard execution'
 Assert ($recovery -cmatch "GuardBoundaryQuery\.ps1'='GuardBoundaryQueryModuleHash'") 'Route recovery query seal missing'
 $update=Read-Source 'Update-GuardProtection.ps1'
 Assert ($update -cnotmatch "'GuardBoundary\.ps1'") 'Update still loads guard execution'
 Assert ($update -cmatch "'GuardBoundaryQuery\.ps1'") 'Update query module missing'
}
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Boundary query contains observations but no execution or worker scheduling' {
 $text=Read-Source 'GuardBoundaryQuery.ps1'
 Assert ($text -cnotmatch 'function Stop-ClaudeBoundaryProcess|function Start-ClaudeBoundaryScan|Stop-Process|Start-Job|StopScanAsync|StopJob|TerminateProcess') 'Boundary query contains an execution action'
 Assert ($text -cmatch 'function Get-ClaudeBoundaryTunStatus' -and $text -cmatch 'function Get-ClaudeBoundaryRuleStatus') 'Boundary query contracts missing'
}
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Boundary execution has no unsealed query dot-source and route verification uses query only' {
 $boundary=Read-Source 'GuardBoundary.ps1'
 Assert ($boundary -cnotmatch '(?m)^\s*\.\s+.*GuardBoundaryQuery') 'Boundary parent dot-sources query without an independent seal check'
 $route=Read-Source 'Verify-ClaudeClashRoute.ps1'
 Assert ($route -cnotmatch "Name='GuardBoundary\.ps1'") 'Route verification still loads guard execution'
 Assert ($route -cmatch "Name='GuardBoundaryQuery\.ps1';Field='GuardBoundaryQueryModuleHash'") 'Route verification query seal missing'
 $guard=Read-Source 'claude-bodyguard.ps1'
 Assert ($guard -cmatch "GuardBoundaryQuery\.ps1';Hash=.*GuardBoundaryQueryModuleHash") 'Guard does not independently seal query module'
 $firefox=Read-Source 'Start-ClaudeFirefox.ps1'
 Assert ($firefox -cmatch "Name='GuardBoundaryQuery\.ps1';Field='GuardBoundaryQueryModuleHash'") 'Firefox entry does not independently seal query module'
}
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Shared module seal fields match their runtime module names' {
 foreach($name in @('claude-bodyguard.ps1','GuardBoundary.ps1','GuardRouteRecovery.ps1','Update-GuardProtection.ps1')){
  $text=Read-Source $name
  if($text -cmatch 'GuardEntryQuery\.ps1'){Assert ($text -cnotmatch "GuardEntryQuery\.ps1.+ClaudeEntryModuleHash") ($name+' mixes query module with entry seal field')}
 }
 $recovery=Read-Source 'GuardRouteRecovery.ps1'
 Assert ($recovery -cmatch "GuardEntryQuery\.ps1'='GuardEntryQueryModuleHash'") 'Route recovery seal map is not independent'
}
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Maintenance intent is independent from continuity execution' {
 $query=Read-Source 'GuardMaintenanceQuery.ps1'
 Assert ($query -cnotmatch '(?m)^\s*\.\s+.*GuardContinuity|Start-ClaudeGuardTask|Stop-ClaudeGuardTask|Disable-ClaudeGuardTask|Enable-ClaudeGuardTask') 'Maintenance query depends on continuity execution'
 Assert ($query -cmatch 'function Read-ClaudeGuardMaintenance') 'Maintenance record validator missing'
 $state=Read-Source 'GuardStateQuery.ps1'
 $maintenanceStatus=[regex]::Match($state,'(?s)function Get-ClaudeGuardMaintenanceStatus.*').Value
 Assert ($maintenanceStatus -cmatch 'Read-ClaudeContinuityPolicy') 'Guard maintenance status lost query-only policy/seal validation'
 Assert ($state -cnotmatch '(?m)^\s*\.\s+.*GuardMaintenanceQuery') 'State query must not execute an unsealed maintenance query'
 Assert ((Read-Source 'SwitcherHealth.ps1') -cmatch 'Get-ClaudePinnedModuleBlock.*GuardMaintenanceQuery') 'SwitcherHealth does not load maintenance query through its verified loader'
}
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Trust status does not load update execution modules' {
 $update=Read-Source 'Update-GuardProtection.ps1'
 Assert ($update -cmatch "if\(\`$Action -cne 'Status'\)") 'Update execution modules are not action scoped'
 Assert ($update -cmatch "Name='GuardAdmission\.ps1';Field='AdmissionModuleHash'") 'Trust query seal missing'
 $admission=Read-Source 'GuardAdmission.ps1'
 Assert ($admission -cnotmatch 'Invoke-ClaudeAdmissionTransaction|Restore-ClaudeAdmissionTransaction|New-ClaudeUpgradeMaintenance|Disable-ClaudeGuardTask|Stop-ClaudeGuardTask') 'Trust query contains update execution'
}
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Route recovery can own independent boundary evidence' {
 $evidence=Read-Source 'GuardBoundaryEvidence.ps1'
 Assert ($evidence -cmatch 'function Update-ClaudeBoundaryEvidence' -and $evidence -cmatch 'Test-ClaudeBoundaryScanResult') 'Independent boundary evidence coordination missing'
 Assert ($evidence -cmatch 'HashesVerified -ne \$true') 'Independent evidence does not require integrity verification'
 $recovery=Read-Source 'GuardRouteRecovery.ps1'
 Assert ($recovery -cmatch 'Resolve-ClaudeRouteBoundaryEvidence') 'Route recovery cannot acquire independent evidence'
 $guard=Read-Source 'claude-bodyguard.ps1'
 Assert ($guard -cmatch "Name='GuardBoundaryEvidence\.ps1';Hash=.*GuardBoundaryEvidenceModuleHash") 'Guard does not seal boundary evidence module'
}
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Independent evidence starts a bounded scan when guard snapshot is absent' {
 $dir=Join-Path $OutputRoot 'evidence-behavior'
 New-Item -ItemType Directory -Path $dir -Force|Out-Null
 $driver=@'
$ErrorActionPreference='Stop'
. (Join-Path $Source 'GuardBoundaryEvidence.ps1')
function Test-ClaudeRouteRecoveryBoundary { param($Boundary,[bool]$Integrity,[datetime]$Now,[string]$ModuleHash='') return $false }
function Start-ClaudeBoundaryScan { param($Context,[string]$ModuleHash,[string]$Nonce,[bool]$VerifyHashes,[int]$DeadlineSeconds) [pscustomobject]@{State='Running';Nonce=$Nonce;VerifyHashes=$VerifyHashes;DeadlineSeconds=$DeadlineSeconds} }
$state=New-ClaudeBoundaryEvidenceState
$settings=[pscustomobject]@{BoundaryModuleHash=('A'*64)}
$result=Resolve-ClaudeRouteBoundaryEvidence $state ([pscustomobject]@{}) $settings $null $false ([datetime]::UtcNow)
[pscustomobject]@{Started=($null -ne $result.State.Job);Integrity=$result.Integrity;VerifyHashes=$result.State.Job.VerifyHashes;Deadline=$result.State.Job.DeadlineSeconds}|ConvertTo-Json -Compress
'@
 $driver=$driver.Replace('$Source',("'"+$Source.Replace("'","''")+"'"))
 $path=Join-Path $dir 'run.ps1';[IO.File]::WriteAllText($path,$driver,(New-Object Text.UTF8Encoding($true)))
 $raw=& (Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe') -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $path
 $result=($raw|Out-String).Trim()|ConvertFrom-Json
 Assert ($result.Started -eq $true -and $result.Integrity -eq $false -and $result.VerifyHashes -eq $true -and $result.Deadline -eq 90) 'Independent evidence did not fail closed while starting its own integrity scan'
}
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Maintenance query tampering is rejected before execution' {
 $dir=Join-Path $OutputRoot 'maintenance-seal'
 New-Item -ItemType Directory -Path $dir -Force|Out-Null
 foreach($name in @('GuardContracts.ps1','GuardStateStore.ps1','GuardModuleLoader.ps1','GuardCoordination.ps1','GuardQuery.ps1','GuardProxyQuery.ps1','GuardTaskControl.ps1','GuardMaintenanceQuery.ps1','GuardStateQuery.ps1','SwitcherHealth.ps1')){Copy-Item -LiteralPath (Join-Path $Source $name) -Destination $dir}
 $healthPath=Join-Path $dir 'SwitcherHealth.ps1';$maintenancePath=Join-Path $dir 'GuardMaintenanceQuery.ps1'
 $healthHash=(Get-FileHash -LiteralPath $healthPath -Algorithm SHA256).Hash;$maintenanceHash=(Get-FileHash -LiteralPath $maintenancePath -Algorithm SHA256).Hash
 [IO.File]::WriteAllText((Join-Path $dir 'guard-settings.json'),([pscustomobject]@{GuardMaintenanceQueryModuleHash=$maintenanceHash}|ConvertTo-Json -Compress),(New-Object Text.UTF8Encoding($true)))
 $load={param($HealthPath,$HealthHash,$MaintenanceHash) $healthStream=[IO.File]::Open($HealthPath,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read);try{$sha=[Security.Cryptography.SHA256]::Create();try{$actual=([BitConverter]::ToString($sha.ComputeHash($healthStream))).Replace('-','')}finally{$sha.Dispose()};if($actual -cne $HealthHash){throw 'Health seal differs'};$GuardMaintenanceQueryModuleHash=$MaintenanceHash;. $HealthPath}finally{$healthStream.Dispose()}}
 . $load $healthPath $healthHash $maintenanceHash
 Assert ((Get-Command Read-ClaudeGuardMaintenance -CommandType Function -ErrorAction SilentlyContinue)) 'Valid maintenance query was not loaded'
 $original=[IO.File]::ReadAllBytes($maintenancePath)
 try{[IO.File]::AppendAllText($maintenancePath,"`r`n# tamper`r`n");$rejected=$false;try{& $load $healthPath $healthHash $maintenanceHash}catch{$rejected=$true};Assert $rejected 'Tampered maintenance query executed'}finally{[IO.File]::WriteAllBytes($maintenancePath,$original)}
}
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Independent evidence expires and schedules a fresh bounded scan' {
 . (Join-Path $Source 'GuardBoundaryEvidence.ps1')
 $script:scanCount=0
 function Test-ClaudeRouteRecoveryBoundary { param($Boundary,[bool]$Integrity,[datetime]$Now,[string]$ModuleHash='') return ($null -ne $Boundary -and $Integrity -and ($Now.ToUniversalTime()-([datetime]$Boundary.CheckedUtc).ToUniversalTime()).TotalSeconds -le 90) }
 function Start-ClaudeBoundaryScan { param($Context,[string]$ModuleHash,[string]$Nonce,[bool]$VerifyHashes,[int]$DeadlineSeconds) $script:scanCount++;[pscustomobject]@{State='Running';Nonce=$Nonce;VerifyHashes=$VerifyHashes;DeadlineSeconds=$DeadlineSeconds} }
 $state=New-ClaudeBoundaryEvidenceState;$settings=[pscustomobject]@{BoundaryModuleHash=('A'*64)};$now=[datetime]::UtcNow
 $state.Boundary=[pscustomobject]@{CheckedUtc=$now.AddSeconds(-91).ToString('o')};$state.IntegrityVerified=$true
 $result=Resolve-ClaudeRouteBoundaryEvidence $state ([pscustomobject]@{}) $settings $state.Boundary $true $now
 Assert ($null -ne $result.State.Job -and $result.Integrity -eq $false -and $script:scanCount -eq 1 -and $null -eq $result.State.Boundary) 'Expired evidence was not invalidated and rescanned'
}
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Current settings reject missing or malformed maintenance query seals' {
 $dir=Join-Path $OutputRoot 'maintenance-seal-current'
 New-Item -ItemType Directory -Path $dir -Force|Out-Null
 foreach($name in @('GuardContracts.ps1','GuardStateStore.ps1','GuardModuleLoader.ps1','GuardCoordination.ps1','GuardQuery.ps1','GuardProxyQuery.ps1','GuardTaskControl.ps1','GuardMaintenanceQuery.ps1','GuardStateQuery.ps1','SwitcherHealth.ps1')){Copy-Item -LiteralPath (Join-Path $Source $name) -Destination $dir}
 $healthPath=Join-Path $dir 'SwitcherHealth.ps1';$healthHash=(Get-FileHash -LiteralPath $healthPath -Algorithm SHA256).Hash
 foreach($hash in @('','bad',('a'*64))){
  [IO.File]::WriteAllText((Join-Path $dir 'guard-settings.json'),([pscustomobject]@{GuardMaintenanceQueryModuleHash=$hash}|ConvertTo-Json -Compress),(New-Object Text.UTF8Encoding($true)))
  $rejected=$false
  try{$stream=Open-ClaudeSealedModuleStream $healthPath $healthHash -CaseSensitiveHash;try{. $healthPath}finally{$stream.Dispose()}}catch{$rejected=$true}
  Assert $rejected ('Invalid current-settings maintenance seal was accepted: '+$hash)
 }
 [IO.File]::WriteAllText((Join-Path $dir 'guard-settings.json'),'{}',(New-Object Text.UTF8Encoding($true)))
 $rejected=$false;try{. $healthPath}catch{$rejected=$true};Assert (-not $rejected) 'Legacy settings without the maintenance seal field were rejected'
 Remove-Item -LiteralPath (Join-Path $dir 'guard-settings.json') -Force
 $rejected=$false;try{. $healthPath}catch{$rejected=$true};Assert (-not $rejected) 'Explicit no-settings offline compatibility was broken'
}
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Separated trust root seals maintenance query without adjacent settings' {
 $codeDir=Join-Path $OutputRoot 'maintenance-separated-code';$trustDir=Join-Path $OutputRoot 'maintenance-separated-trust'
 New-Item -ItemType Directory -Path $codeDir,$trustDir -Force|Out-Null
 foreach($name in @('GuardContracts.ps1','GuardStateStore.ps1','GuardModuleLoader.ps1','GuardCoordination.ps1','GuardQuery.ps1','GuardProxyQuery.ps1','GuardTaskControl.ps1','GuardMaintenanceQuery.ps1','GuardStateQuery.ps1','SwitcherHealth.ps1')){Copy-Item -LiteralPath (Join-Path $Source $name) -Destination $codeDir}
 $healthPath=Join-Path $codeDir 'SwitcherHealth.ps1';$maintenancePath=Join-Path $codeDir 'GuardMaintenanceQuery.ps1'
 $maintenanceHash=(Get-FileHash -LiteralPath $maintenancePath -Algorithm SHA256).Hash
 $settingsPath=Join-Path $trustDir 'guard-settings.json'
 [IO.File]::WriteAllText($settingsPath,([pscustomobject]@{GuardMaintenanceQueryModuleHash=$maintenanceHash}|ConvertTo-Json -Compress),(New-Object Text.UTF8Encoding($true)))
 . $healthPath -MaintenanceTrustRoot $trustDir
 Assert ((Get-Command Read-ClaudeGuardMaintenance -CommandType Function -ErrorAction SilentlyContinue)) 'Separated trust root did not load the valid maintenance query'
 foreach($hash in @('','bad',('a'*64))){
  [IO.File]::WriteAllText($settingsPath,([pscustomobject]@{GuardMaintenanceQueryModuleHash=$hash}|ConvertTo-Json -Compress),(New-Object Text.UTF8Encoding($true)))
  $rejected=$false;try{. $healthPath -MaintenanceTrustRoot $trustDir}catch{$rejected=$true}
  Assert $rejected ('Separated trust root accepted an invalid maintenance seal: '+$hash)
 }
 [IO.File]::WriteAllText($settingsPath,'{}',(New-Object Text.UTF8Encoding($true)))
 $rejected=$false;try{. $healthPath -MaintenanceTrustRoot $trustDir}catch{$rejected=$true};Assert $rejected 'Explicit trust root accepted a missing maintenance seal field'
 Remove-Item -LiteralPath $settingsPath -Force
 $rejected=$false;try{. $healthPath -MaintenanceTrustRoot $trustDir}catch{$rejected=$true};Assert $rejected 'Explicit trust root accepted missing settings'
}
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Continuity composition does not reload maintenance query by path' {
 . (Join-Path $Source 'GuardModuleLoader.ps1')
 $continuity=Read-Source 'GuardContinuity.ps1'
 Assert ($continuity -cmatch 'ClaudeMaintenanceQueryComposition') 'GuardContinuity lacks an explicit composition contract'
 Assert ($continuity -cmatch "Maintenance query must be composed by SwitcherHealth") 'GuardContinuity lacks a fail-closed mixed-composition guard'
 $dir=Join-Path $OutputRoot 'maintenance-seal'
 $healthPath=Join-Path $dir 'SwitcherHealth.ps1';$maintenancePath=Join-Path $dir 'GuardMaintenanceQuery.ps1'
 $healthHash=(Get-FileHash -LiteralPath $healthPath -Algorithm SHA256).Hash;$maintenanceHash=(Get-FileHash -LiteralPath $maintenancePath -Algorithm SHA256).Hash
 Copy-Item -LiteralPath (Join-Path $Source 'GuardContinuity.ps1') -Destination $dir
 $GuardMaintenanceQueryModuleHash=$maintenanceHash
 $stream=Open-ClaudeSealedModuleStream $healthPath $healthHash -CaseSensitiveHash
 try{. $healthPath}finally{$stream.Dispose()}
 $before=(Get-Command Read-ClaudeGuardMaintenance -CommandType Function).ScriptBlock
 $continuityPath=Join-Path $dir 'GuardContinuity.ps1'
 $continuityStream=Open-ClaudeSealedModuleStream $continuityPath (Get-FileHash -LiteralPath $continuityPath -Algorithm SHA256).Hash -CaseSensitiveHash
 try{. $continuityPath}finally{$continuityStream.Dispose()}
 $after=(Get-Command Read-ClaudeGuardMaintenance -CommandType Function).ScriptBlock
 Assert ($before -eq $after) 'Continuity composition replaced the verified maintenance query function'
 $script:ClaudeMaintenanceQueryComposition=$null
 function Read-ClaudeGuardMaintenance { 'unverified-preexisting-function' }
 $rejected=$false;try{. $continuityPath}catch{$rejected=$true}
 Assert $rejected 'Continuity accepted an unverified preexisting maintenance function'
 $script:ClaudeMaintenanceQueryComposition=[pscustomobject]@{Kind='SwitcherHealth';CodeRoot=[IO.Path]::GetFullPath($dir);TrustRoot=$dir;ModuleHash=$maintenanceHash;Function=(Get-Item -LiteralPath Function:\Read-ClaudeGuardMaintenance).ScriptBlock}
 $rejected=$false;try{. $continuityPath}catch{$rejected=$true}
 Assert $rejected 'Continuity accepted a forged composition marker and function'
 $script:ClaudeMaintenanceQueryComposition=[pscustomobject]@{Kind='LegacyUnsealed';CodeRoot=[IO.Path]::GetFullPath($dir);TrustRoot='';ModuleHash='';Function=(Get-Item -LiteralPath Function:\Read-ClaudeGuardMaintenance).ScriptBlock}
 $rejected=$false;try{. $continuityPath}catch{$rejected=$true}
 Assert $rejected 'Continuity accepted a forged LegacyUnsealed composition and cross-root function'
 Remove-Variable -Name ClaudeMaintenanceQueryComposition -Scope Script -ErrorAction SilentlyContinue
 Remove-Variable -Name GuardMaintenanceQueryModuleHash -Scope Script -ErrorAction SilentlyContinue
}
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Independent evidence reclaims cancelled jobs and rejects cancelled results' {
 . (Join-Path $Source 'GuardBoundaryEvidence.ps1')
 $settings=[pscustomobject]@{BoundaryModuleHash=('A'*64)}
 $now=[datetime]::UtcNow
 function Test-ClaudeRouteRecoveryBoundary { param($Boundary,[bool]$Integrity,[datetime]$Now,[string]$ModuleHash='') return $false }
 function Test-ClaudeBoundaryScanResult { return $true }
 function Get-ClaudeProtectedManifest { param($Context) [pscustomobject]@{Programs=@()} }
 function Read-SwitcherJson { param($Path) [pscustomobject]@{Rules=@()} }
 function Receive-Job { param($Job,[switch]$ErrorAction) @([pscustomobject]@{Healthy=$true;Inventory=[pscustomobject]@{HashesVerified=$true}}) }
 $script:removedJobs=New-Object Collections.Generic.List[object]
 function Remove-ClaudeBoundaryEvidenceJob { param($Job) $script:removedJobs.Add($Job) }
 $script:scanCount=0
 function Start-ClaudeBoundaryScan { param($Context,[string]$ModuleHash,[string]$Nonce,[bool]$VerifyHashes,[int]$DeadlineSeconds) $script:scanCount++;[pscustomobject]@{State='Running';Nonce=$Nonce;VerifyHashes=$VerifyHashes;DeadlineSeconds=$DeadlineSeconds} }
 $state=New-ClaudeBoundaryEvidenceState
 $timedOutJob=[pscustomobject]@{State='Running'}
 $state.Job=$timedOutJob;$state.StartedUtc=$now.AddSeconds(-91);$state.Nonce='old'
 $context=@{TrustRoot=$OutputRoot;BindingDigest='binding';InstallId='install';Generation='generation'}
 $null=Update-ClaudeBoundaryEvidence $state $context $settings $now
 Assert ($state.CancelPending -eq $true -and $null -ne $state.Job) 'Timed-out job did not enter cancellation'
 $null=Update-ClaudeBoundaryEvidence $state $context $settings $now.AddSeconds(4.9)
 Assert ([object]::ReferenceEquals($state.Job,$timedOutJob) -and $script:removedJobs.Count -eq 0) 'Cancellation was reclaimed before the five-second grace'
 $null=Update-ClaudeBoundaryEvidence $state $context $settings $now.AddSeconds(5)
 Assert ([object]::ReferenceEquals($state.Job,$timedOutJob) -and $script:removedJobs.Count -eq 0 -and $script:scanCount -eq 0) 'A still-running cancelled job was reclaimed or duplicated'
 $timedOutJob.State='Stopped'
 $null=Update-ClaudeBoundaryEvidence $state $context $settings $now.AddSeconds(5)
 Assert ($script:removedJobs.Count -eq 1 -and [object]::ReferenceEquals($script:removedJobs[0],$timedOutJob)) 'Reclamation did not receive the timed-out job'
 Assert ($null -ne $state.Job -and $state.Nonce -cne 'old' -and $state.CancelPending -eq $false) 'A fresh identified scan was not scheduled after reclamation'
 $cancelledResultJob=[pscustomobject]@{State='Completed'}
 $state.Job=$cancelledResultJob;$state.CancelPending=$true;$state.CancelStartedUtc=$now
 $null=Update-ClaudeBoundaryEvidence $state $context $settings $now
 Assert ($null -ne $state.Job -and $state.IntegrityVerified -eq $false -and $null -eq $state.Boundary -and $state.CancelPending -eq $false) 'A healthy cancelled terminal result was accepted or not reclaimed'
 Assert ($script:removedJobs.Count -eq 2 -and [object]::ReferenceEquals($script:removedJobs[1],$cancelledResultJob)) 'Cancelled terminal result job was not reclaimed'
 $acceptedState=New-ClaudeBoundaryEvidenceState
 $acceptedState.Job=[pscustomobject]@{State='Completed'};$acceptedState.CancelPending=$true;$acceptedState.CancelStartedUtc=$now
 $null=Update-ClaudeBoundaryEvidence $acceptedState $context $settings $now
 Assert ($acceptedState.IntegrityVerified -eq $false -and $null -eq $acceptedState.Boundary) 'Cancelled result was accepted'
 $stoppedState=New-ClaudeBoundaryEvidenceState
 $stoppedState.Job=[pscustomobject]@{State='Stopped'}
 $null=Update-ClaudeBoundaryEvidence $stoppedState $context $settings $now
 Assert ($stoppedState.IntegrityVerified -eq $false -and $null -eq $stoppedState.Boundary) 'Stopped result was accepted without cancellation'
}
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Maintenance status rejects missing or changed continuity policy' {
 . (Join-Path $Source 'GuardStateStore.ps1')
 . (Join-Path $Source 'GuardMaintenanceQuery.ps1')
 . (Join-Path $Source 'GuardStateQuery.ps1')
 . (Join-Path $Source 'GuardContracts.ps1')
 $dir=Join-Path $OutputRoot 'maintenance-policy'
 New-Item -ItemType Directory -Path $dir -Force|Out-Null
 Copy-Item -LiteralPath (Join-Path $Source 'GuardContinuity.ps1') -Destination $dir
 $settings=[pscustomobject]@{ContinuityModuleHash=(Get-FileHash -LiteralPath (Join-Path $dir 'GuardContinuity.ps1') -Algorithm SHA256).Hash;ContinuityPolicyHash=('B'*64)}
 Write-SwitcherJson (Join-Path $dir 'guard-settings.json') $settings
 $missing='';try{$null=Get-ClaudeGuardMaintenanceStatus -Base $dir -Settings $settings}catch{$missing=$_.Exception.Message}
 Assert ($missing -match 'guard-continuity-policy\.json|Continuity module or policy seal differs') ('Missing policy failed for the wrong reason: '+$missing)
 $policy=[pscustomobject]@{Schema=1;Base=$dir;TaskName='ClaudeBodyguard';TaskShape=('C'*64);PowerShellPath=(Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe');GuardArguments=@('-NoProfile','-NonInteractive','-WindowStyle','Hidden','-ExecutionPolicy','Bypass','-File',(Join-Path $dir 'claude-bodyguard.ps1'));StaleSeconds=15;StartupGraceSeconds=15;ConfirmSeconds=2;StopSeconds=5;WindowSeconds=300;MinAttemptSeconds=10;MaxAttempts=2}
 Write-SwitcherJson (Join-Path $dir 'guard-continuity-policy.json') $policy
 $changed='';try{$null=Get-ClaudeGuardMaintenanceStatus -Base $dir -Settings $settings}catch{$changed=$_.Exception.Message}
 Assert ($changed -ceq 'Continuity module or policy seal differs') ('Changed policy failed for the wrong reason: '+$changed)
 $settings.ContinuityPolicyHash=(Get-FileHash -LiteralPath (Join-Path $dir 'guard-continuity-policy.json') -Algorithm SHA256).Hash
 Write-SwitcherJson (Join-Path $dir 'guard-settings.json') $settings
 $valid=Get-ClaudeGuardMaintenanceStatus -Base $dir -Settings $settings
 Assert ($valid.Mode -ceq 'none') 'Valid continuity policy fixture was rejected'
}
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Fresh guard evidence bounds an independent evidence job' {
 . (Join-Path $Source 'GuardBoundaryEvidence.ps1')
 $job=[pscustomobject]@{State='Running'}
 $state=New-ClaudeBoundaryEvidenceState;$state.Job=$job;$state.StartedUtc=[datetime]::UtcNow
 $settings=[pscustomobject]@{BoundaryModuleHash=('A'*64)}
 function Test-ClaudeRouteRecoveryBoundary { param($Boundary,[bool]$Integrity,[datetime]$Now,[string]$ModuleHash='') return $true }
 function Start-ClaudeBoundaryScan { throw 'Fresh guard evidence must not start another scan' }
 $result=Resolve-ClaudeRouteBoundaryEvidence $state ([pscustomobject]@{}) $settings ([pscustomobject]@{}) $true ([datetime]::UtcNow)
 Assert ($result.Integrity -eq $true -and $result.State.CancelPending -eq $true -and $null -eq $result.State.Boundary) 'Independent job was not cancelled when fresh guard evidence arrived'
}
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Unicode scripts have exactly one leading BOM and no embedded BOM' {
 foreach($name in @('GuardStateQuery.ps1','GuardContinuity.ps1','GuardProxyQuery.ps1','GuardTaskControl.ps1','GuardTrustPublisher.ps1')){
  $bytes=[IO.File]::ReadAllBytes((Join-Path $Source $name))
  Assert ($bytes.Length -gt 3 -and $bytes[0] -eq 239 -and $bytes[1] -eq 187 -and $bytes[2] -eq 191) ($name+' lacks leading BOM')
  $text=[Text.Encoding]::UTF8.GetString($bytes,3,$bytes.Length-3)
  Assert (-not $text.Contains([char]0xFEFF)) ($name+' contains embedded BOM')
 }
}
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'UI and core path normalizers agree on canonical and rejected forms' {
 . (Join-Path $Source 'DashboardPaths.ps1')
 . (Join-Path $Source 'GuardContext.ps1')
 foreach($case in @('C:\','C:\cg','C:\cg\','C:\cg\\','C:\cg\state','C:\cg\state\','C:\cg\state\\','C:\cg\..\cg','C:\cg\.\state','C:/cg/state','\\server\share','relative\path','C:cg','C:\cg:ads','C:\cg\state\file.ps1')){
  $dash=$null;$dashErr='';try{$dash=Test-DashboardPlainPath -Path $case -Label 'P'}catch{$dashErr=$_.Exception.Message}
  $core=$null;$coreErr='';try{$core=Test-CGPlainAbsolutePath -Path $case -Label 'P'}catch{$coreErr=$_.Exception.Message}
  Assert ((($dashErr -ne '') -eq ($coreErr -ne '')) -and ($dash -ceq $core)) ('Path normalization differs for '+$case+': dash='+$dash+'/'+$dashErr+' core='+$core+'/'+$coreErr)
 }
}
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Seal field names used by modules exist in the manifest' {
 $root=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
 $seal=Get-Content -LiteralPath (Join-Path $root 'config\seal-manifest.json') -Raw -Encoding UTF8|ConvertFrom-Json
 $known=@($seal.Layer1.Fields.PSObject.Properties|ForEach-Object {$_.Name})
 foreach($file in Get-ChildItem -LiteralPath (Join-Path $root 'src') -Recurse -Filter '*.ps1'){
  $text=[IO.File]::ReadAllText($file.FullName,[Text.Encoding]::UTF8)
  foreach($m in [regex]::Matches($text,"Field\s*=\s*'([A-Za-z]+ModuleHash)'")){
   Assert ($known -contains $m.Groups[1].Value) ($file.Name+' references an unknown seal field: '+$m.Groups[1].Value)
  }
 }
}
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'UI bootstrap seal checks stay semantically identical across entrypoints' {
 $pattern='\$sha=\[Security\.Cryptography\.SHA256\]::Create\(\);try\{\$actual=\(\[BitConverter\]::ToString\(\$sha\.ComputeHash\(\$healthStream\)\)\)\.Replace\(''-'',''''\)\}finally\{\$sha\.Dispose\(\)\}'
 $rewind='\$healthStream\.Position=0'
 foreach($name in @('DashboardAction.ps1','DashboardPanelProbe.ps1')){
  $text=Read-Source $name
  Assert ($text -match $pattern) ($name+' bootstrap hash check drifted')
  Assert ($text -match $rewind) ($name+' bootstrap does not rewind the verified stream')
 }
 $rtc=Read-Source 'DashboardRtcProbe.ps1'
 Assert ($rtc -match '\$sha=\[Security\.Cryptography\.SHA256\]::Create\(\);try\{\$actual=\(\[BitConverter\]::ToString\(\$sha\.ComputeHash\(\$handle\)\)\)\.Replace\(''-'',''''\)\}finally\{\$sha\.Dispose\(\)\}') 'RTC bootstrap hash check drifted'
 Assert ($rtc -match '\$handle\.Position=0') 'RTC bootstrap does not rewind the verified stream'
 $entryPattern='\$sha\s*=\s*\[Security\.Cryptography\.SHA256\]::Create\(\);\s*try\s*\{\s*\$shAct\s*=\s*\(\[BitConverter\]::ToString\(\$sha\.ComputeHash\(\$shSt\)\)\)\.Replace\(''-'',''''\)\s*\}\s*finally\s*\{\s*\$sha\.Dispose\(\)\s*\}'
 foreach($name in @('Start-ClaudeProtected.ps1','Start-ClaudeFirefox.ps1','Verify-ClaudeClashRoute.ps1','claude-switch.ps1')){
  Assert ((Read-Source $name) -match $entryPattern) ($name+' entry seal hash check drifted')
 }
}
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Test runner lists every regression suite and no missing suite' {
 $root=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
 $runner=[IO.File]::ReadAllText((Join-Path $root 'scripts\Test.ps1'),[Text.Encoding]::UTF8)
 $match=[regex]::Match($runner,'\$names=@\(([^\r\n]*)\)')
 Assert ($match.Success) 'Test runner name list not found'
 $listed=@([regex]::Matches($match.Groups[1].Value,"'([^']+)'")|ForEach-Object {$_.Groups[1].Value})
 $files=@(Get-ChildItem -LiteralPath (Join-Path $root 'tests\regression') -Filter '*.ps1'|ForEach-Object {$_.BaseName})
 foreach($name in $files){Assert ($listed -contains $name) ('Regression suite is not scheduled by Test.ps1: '+$name)}
 foreach($name in $listed){if($name -eq 'Tooling'){continue};Assert ($files -contains $name) ('Test.ps1 schedules a missing regression suite: '+$name)}
}
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Byte-hash helpers stay self-contained in their owning modules' {
 $query=Read-Source 'GuardStateQuery.ps1'
 $maint=Read-Source 'GuardMaintenanceQuery.ps1'
 $enroll=Read-Source 'GuardEnrollment.ps1'
 Assert ($maint -match 'function Get-ClaudeContinuityHash\(\[byte\[\]\]\$Bytes\)') 'Continuity byte-hash helper missing from GuardMaintenanceQuery'
 Assert ($maint -match 'function Get-ClaudeContinuityHash[\s\S]*?SHA256') 'Continuity byte-hash helper is not self-contained'
 Assert ($query -cnotmatch '(?m)^\s*\.\s+.*GuardMaintenanceQuery') 'State query must not execute an unsealed maintenance query'
 foreach($helper in @('Get-ClaudeContinuityHash','Get-ClaudeContinuityTaskShape','Format-ClaudeContinuityRoot','Assert-ClaudeContinuitySafeAncestors','ConvertTo-ClaudeContinuityUtc','Read-ClaudeContinuityJson')){
  $owned=@((Get-SourceAst 'GuardMaintenanceQuery.ps1').FindAll({param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq $helper},$true)).Count
  $duplicated=@((Get-SourceAst 'GuardStateQuery.ps1').FindAll({param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq $helper},$true)).Count
  Assert ($owned -eq 1 -and $duplicated -eq 0) ($helper+' must have GuardMaintenanceQuery as its sole owner')
 }
 Assert ($enroll -match 'function Get-ClaudeUpgradeBytesHash\(\[byte\[\]\]\$Bytes\)') 'Upgrade byte-hash helper missing'
 Assert ($enroll -match 'function Get-ClaudeUpgradeBytesHash[\s\S]*?SHA256') 'Upgrade byte-hash helper is not self-contained'
 Assert ($enroll -cnotmatch 'Get-ClaudeContinuityHash') 'Upgrade module depends on continuity query without loading it'
}
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'UI and core containment checks agree on nesting and sibling boundaries' {
 . (Join-Path $Source 'DashboardPaths.ps1')
 . (Join-Path $Source 'GuardContext.ps1')
 $pairs=@(
  @('C:\a\b','C:\a'),
  @('C:\a','C:\a'),
  @('C:\a','C:\a\b'),
  @('C:\ab','C:\a'),
  @('C:\a','C:\ab'),
  @('C:\','C:\'),
  @('C:\a','C:\'),
  @('C:\','C:\a'),
  @('C:\a\b\','C:\a'),
  @('c:\A\B','C:\a')
 )
 foreach($pair in $pairs){
  $dash=Test-DashboardContainedBy -Child $pair[0] -Parent $pair[1]
  $core=Test-CGContainedBy -Child $pair[0] -Parent $pair[1]
  Assert ($dash -eq $core) ('Containment differs for '+$pair[0]+' under '+$pair[1]+': dash='+$dash+' core='+$core)
 }
}
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Standalone query module keeps its ancestor traversal self-contained' {
 $store=Read-Source 'GuardStateStore.ps1'
 $query=Read-Source 'GuardStateQuery.ps1'
 $maint=Read-Source 'GuardMaintenanceQuery.ps1'
 Assert ($store -match 'function Assert-SwitcherSafeAncestors') 'Core safe-ancestor function missing'
 Assert ($maint -match 'function Assert-ClaudeContinuitySafeAncestors') 'Continuity safe-ancestor function missing from GuardMaintenanceQuery'
 Assert ($maint -match '(?m)^function Assert-ClaudeContinuitySafeAncestors[\s\S]*?while\(') 'Continuity traversal is not self-contained'
 Assert ($query -cnotmatch 'Assert-SwitcherSafeAncestors') 'Continuity query depends on a module it does not load'
 Assert ($query -cnotmatch '(?m)^function Assert-ClaudeContinuitySafeAncestors\(') 'GuardStateQuery redefines ancestor traversal already provided by GuardMaintenanceQuery'
}
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'UI JSON writer stays atomic and does not acquire core trust responsibilities' {
 $model=Read-Source 'DashboardPanelModel.ps1'
 $fn=[regex]::Match($model,'function Write-DashboardJson\([\s\S]*?\n\}').Value
 Assert ($fn.Length -gt 0) 'Write-DashboardJson not found'
 Assert ($fn -match 'IO\.File\]::Replace|IO\.File\]::Move') 'UI writer is not atomic'
 Assert ($fn -match 'Remove-Item.*\$temporary') 'UI writer does not clean its temporary file'
 Assert ($fn -cnotmatch 'OpenPinnedDirectory|Assert-SwitcherSafeAncestors|ClaudeSwitcherFileGuard') 'UI writer must not depend on core trust primitives'
 $store=Read-Source 'GuardStateStore.ps1'
 Assert ($store -match 'OpenPinnedDirectory') 'Core writer lost its pinned-directory guarantee'
}
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Runtime module lists stay consistent across context, state guard, and UI mapping' {
 $root=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
 $ctx=[IO.File]::ReadAllText((Join-Path $root 'src\core\GuardContext.ps1'),[Text.Encoding]::UTF8)
 $dash=[IO.File]::ReadAllText((Join-Path $root 'src\ui\DashboardPaths.ps1'),[Text.Encoding]::UTF8)
 $codeBlock=[regex]::Match($ctx,"Code = @\(([\s\S]*?)\)").Groups[1].Value
 $coreCode=@([regex]::Matches($codeBlock,"'([^']+)'")|ForEach-Object {$_.Groups[1].Value})
 $stateBlock=[regex]::Match($ctx,'\$stateModules = @\(([^\r\n]*)\)').Groups[1].Value
 $stateModules=@([regex]::Matches($stateBlock,"'([^']+)'")|ForEach-Object {$_.Groups[1].Value})
 $dashCode=@([regex]::Matches($dash,"(?m)^\s*'([^']+)'\s*=\s*'Code'")|ForEach-Object {$_.Groups[1].Value})
 $dashTrust=@([regex]::Matches($dash,"(?m)^\s*'([^']+)'\s*=\s*'Trust'")|ForEach-Object {$_.Groups[1].Value})
 $dashState=@([regex]::Matches($dash,"(?m)^\s*'([^']+)'\s*=\s*'State'")|ForEach-Object {$_.Groups[1].Value})
 $dashUser=@([regex]::Matches($dash,"(?m)^\s*'([^']+)'\s*=\s*'User'")|ForEach-Object {$_.Groups[1].Value})
 $trustBlock=[regex]::Match($ctx,"Trust = @\(([\s\S]*?)\)").Groups[1].Value
 $stateBlock=[regex]::Match($ctx,"State = @\(([\s\S]*?)\)").Groups[1].Value
 $userBlock=[regex]::Match($ctx,"User = @\(([\s\S]*?)\)").Groups[1].Value
 $coreTrust=@([regex]::Matches($trustBlock,"'([^']+)'")|ForEach-Object {$_.Groups[1].Value})
 $coreState=@([regex]::Matches($stateBlock,"'([^']+)'")|ForEach-Object {$_.Groups[1].Value})
 $coreUser=@([regex]::Matches($userBlock,"'([^']+)'")|ForEach-Object {$_.Groups[1].Value})
 $coreRuntime=@($coreCode|Where-Object {$_ -like '*.ps1' -or $_ -like '*.exe'})
 Assert ($coreRuntime.Count -ge 1) 'Context runtime list is empty'
 foreach($name in $stateModules){Assert ($coreCode -contains $name) ('State guard lists a module absent from context members: '+$name)}
 foreach($name in $coreRuntime){Assert ($stateModules -contains $name) ('Context module missing from state guard: '+$name)}
 foreach($name in $dashCode){Assert ($coreCode -contains $name) ('UI code mapping names a module absent from context members: '+$name)}
 foreach($name in @('protection-admission.json','admission-policy.json','protected-claude.json','protected-firefox.json')){Assert ($coreTrust -ccontains $name) ('Admission digest input is absent from trust members: '+$name)}
 foreach($name in @('guard-settings.json','guard-continuity-policy.json')){Assert ($coreTrust -ccontains $name) ('Policy input is absent from trust members: '+$name)}
 foreach($name in @('guard-heartbeat.json','install-binding.json')){Assert ($coreState -ccontains $name) ('Runtime state input is absent from state members: '+$name)}
 foreach($name in @('guard-recovery-state.json','guard-maintenance.json','guard-continuity-status.json')){Assert ($coreState -ccontains $name) ('Continuity state input is absent from state members: '+$name)}
 foreach($name in @('clash-route-proof.json','clash-route-proof.json.previous')){Assert ($coreState -ccontains $name) ('Proxy proof state input is absent from state members: '+$name)}
 foreach($name in @('dashboard-history.json','dashboard-last-full.json','dashboard-ui-status.json','dashboard-theme.txt')){Assert ($coreState -ccontains $name) ('Dashboard state input is absent from state members: '+$name)}
 foreach($name in $coreTrust){Assert ($name -cnotmatch '\.(ps1|exe)$') ('Trust members must be data files, not executables: '+$name)}
 foreach($name in $coreState){Assert ($name -cnotmatch '\.(ps1|exe)$') ('State members must be data files, not executables: '+$name)}
 $stateText=Read-Source 'GuardRuntime.ps1'
 foreach($m in [regex]::Matches($stateText,"Name\s+'([^']+\.previous)'")){
  Assert ($coreState -ccontains $m.Groups[1].Value) ('Runtime rotates a state file that is not a member: '+$m.Groups[1].Value)
 }
 foreach($name in $coreUser){Assert ($name -cnotmatch '\.(ps1|exe)$') ('User members must be data paths, not executables: '+$name)}
 foreach($name in $dashTrust){Assert ($coreTrust -contains $name) ('UI trust mapping names a member absent from context trust: '+$name)}
 foreach($name in $dashState){Assert ($coreState -contains $name) ('UI state mapping names a member absent from context state: '+$name)}
 foreach($name in $dashUser){Assert ($coreUser -contains $name) ('UI user mapping names a member absent from context user: '+$name)}
 $seal=Get-Content -LiteralPath (Join-Path $root 'config\seal-manifest.json') -Raw -Encoding UTF8|ConvertFrom-Json
 $sealedSources=@($seal.Layer2.Sources)
 foreach($name in $coreCode){Assert ($sealedSources -contains $name) ('Context member is absent from seal manifest sources: '+$name)}
 foreach($name in $sealedSources){Assert ($coreCode -contains $name) ('Seal manifest source is absent from context members: '+$name)}
 $layer1=@($seal.Layer1.Fields.PSObject.Properties|ForEach-Object {$_.Value})
 $layer2=@($seal.Layer2.ModuleHashes)
 foreach($name in $layer2){Assert ($name -cmatch '\.(ps1|exe)$') ('Layer2 module hashes contain a non-executable entry: '+$name)}
 foreach($name in $layer1){Assert ($layer2 -contains $name) ('Layer1 seal target is absent from Layer2 module hashes: '+$name)}
 $sealed=@($seal.LegacyStateModules.Names)
 foreach($name in $sealed){Assert ($stateModules -contains $name) ('Seal manifest state module absent from context state guard: '+$name)}
 foreach($name in $stateModules){Assert ($sealed -contains $name) ('Context state guard module absent from seal manifest: '+$name)}
 $map=Get-Content -LiteralPath (Join-Path $root 'config\source-map.json') -Raw -Encoding UTF8|ConvertFrom-Json
 $mapped=@($map.RuntimeFiles|ForEach-Object {$_.Runtime})+@($map.Host.Runtime)
 foreach($name in $mapped){Assert ($coreCode -ccontains $name) ('Source map runtime is absent from context members: '+$name)}
 foreach($name in $coreCode){Assert ($mapped -ccontains $name) ('Context member has no source-map runtime: '+$name)}
}
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Reason-code catalog matches emitted codes and stays unique' {
 $root=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
 $catalog=Get-Content -LiteralPath (Join-Path $root 'config\reason-codes.json') -Raw -Encoding UTF8|ConvertFrom-Json
 Assert ($catalog.Schema -eq 1) 'Reason-code catalog schema differs'
 $listed=@{}
 foreach($owner in $catalog.Owners.PSObject.Properties){
  Assert (Test-Path -LiteralPath (Join-Path $Source $owner.Name) -PathType Leaf) ('Catalog owner missing: '+$owner.Name)
  foreach($code in @($owner.Value)){
   Assert ($code -cmatch '^[a-z][a-z0-9-]{1,63}$') ('Catalog code malformed: '+$code)
   if(-not $listed.ContainsKey($code)){$listed[$code]=@()}
   $listed[$code]+=$owner.Name
  }
 }
 $emitted=@{}
 foreach($file in Get-ChildItem -LiteralPath (Join-Path $root 'src') -Recurse -Filter '*.ps1'){
  $text=[IO.File]::ReadAllText($file.FullName,[Text.Encoding]::UTF8)
  foreach($m in [regex]::Matches($text,"Code\s*=\s*'([a-z][a-z0-9-]{1,63})'")){
   $code=$m.Groups[1].Value
   if(-not $emitted.ContainsKey($code)){$emitted[$code]=@()}
   $emitted[$code]+=$file.Name
  }
 }
 foreach($code in $emitted.Keys){
  Assert ($listed.ContainsKey($code)) ('Emitted reason code is not catalogued: '+$code)
 }
 foreach($code in $listed.Keys){
  Assert ($emitted.ContainsKey($code)) ('Catalogued reason code is never emitted: '+$code)
 }
}
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Watch entrypoint helper functions stay identical across independent scripts' {
 foreach($fn in @('Get-WatchNormRoot','Assert-WatchSafeAncestors')){
  $fnA=Get-SourceFunctionExtent 'Set-GuardMaintenance.ps1' $fn
  $fnB=Get-SourceFunctionExtent 'Watch-ClaudeGuard.ps1' $fn
  Assert ($fnA -ceq $fnB) ($fn+' drifted between Set-GuardMaintenance and Watch-ClaudeGuard')
 }
 $watchTypes=@{}
 foreach($name in @('Set-GuardMaintenance.ps1','Watch-ClaudeGuard.ps1')){
  $found=@((Get-SourceAst $name).FindAll({param($node) $node -is [Management.Automation.Language.IfStatementAst] -and $node.Extent.Text.StartsWith("if(-not('ClaudeWatchLinkProbe' -as [type]))",[StringComparison]::Ordinal)},$true))
  Assert ($found.Count -eq 1) ($name+' must contain exactly one ClaudeWatchLinkProbe loader')
  $watchTypes[$name]=$found[0].Extent.Text
 }
 Assert ($watchTypes['Set-GuardMaintenance.ps1'] -ceq $watchTypes['Watch-ClaudeGuard.ps1']) 'ClaudeWatchLinkProbe Add-Type statement drifted between entrypoints'
}
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Regression suites reuse the shared harness except documented special shapes' {
 $root=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
 $allowed=@('Context.ps1','ImportantBatch2B.ps1','Buttons.ps1','Refresh.ps1')
 foreach($file in Get-ChildItem -LiteralPath (Join-Path $root 'tests\regression') -Filter '*.ps1'){
  $text=[IO.File]::ReadAllText($file.FullName,[Text.Encoding]::UTF8)
  if($file.Name -in $allowed){continue}
  Assert ($text -notmatch '(?m)^function\s+(Assert|Check)\s*[\(\{]') ($file.Name+' redefines the shared assertion harness')
  Assert ($text -match 'Regression\.ps1') ($file.Name+' does not load the shared harness')
 }
}
Complete-CGRegression -Tag $Tag -OutputRoot $OutputRoot -Rows $rows.ToArray() -Depth 8
