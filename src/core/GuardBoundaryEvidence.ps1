# Independent boundary evidence coordination for route recovery.
# Owns a bounded scan when no fresh guard snapshot is available; never repairs rules.
$script:ClaudeBoundaryEvidenceDeadlineSeconds=90
function Remove-ClaudeBoundaryEvidenceJob($Job){Remove-Job -Job $Job -Force -ErrorAction Stop}
function New-ClaudeBoundaryEvidenceState {
 [pscustomobject]@{Job=$null;Nonce='';StartedUtc=[datetime]::MinValue;DeadlineSeconds=$script:ClaudeBoundaryEvidenceDeadlineSeconds;Boundary=$null;IntegrityVerified=$false;CancelPending=$false;CancelTask=$null;CancelStartedUtc=[datetime]::MinValue}
}
function Update-ClaudeBoundaryEvidence($State,$Context,$Settings,[datetime]$Now,[bool]$Preserve=$false){
 if($null -eq $State){throw 'Boundary evidence state is required'}
 if($State.Job -and $State.Job.State -in @('Completed','Failed','Stopped')){
  try{
   $values=@(Receive-Job -Job $State.Job -ErrorAction Stop)
   if($State.Job.State -cne 'Completed' -or $State.CancelPending -or $values.Count -ne 1){throw 'Boundary evidence not completed or cancelled or ambiguous'}
   $manifest=Get-ClaudeProtectedManifest -Context $Context
   $fx=Read-SwitcherJson (Join-Path ([string]$Context['TrustRoot']) 'protected-firefox.json')
   $expected=@($manifest.Programs).Count+@($fx.Rules|Where-Object Role -eq Browser).Count
   if(-not(Test-ClaudeBoundaryScanResult $values[0] $State.Nonce $Settings.BoundaryModuleHash $State.StartedUtc $State.DeadlineSeconds $expected -ExpectedBinding ([string]$Context['BindingDigest']) -ExpectedInstallId ([string]$Context['InstallId']) -ExpectedGeneration ([string]$Context['Generation']))){throw 'Boundary evidence identity differs'}
   if(-not $values[0].Healthy -or $values[0].Inventory.HashesVerified -ne $true){throw 'Boundary evidence integrity unverified'}
   $State.Boundary=$values[0];$State.IntegrityVerified=$true
  }catch{$State.Boundary=$null;$State.IntegrityVerified=$false}
  try{Remove-ClaudeBoundaryEvidenceJob $State.Job;$State.Job=$null;$State.CancelPending=$false;$State.CancelTask=$null;$State.CancelStartedUtc=[datetime]::MinValue}catch{$State.Boundary=$null;$State.IntegrityVerified=$false}
 }
 if($State.Job -and -not $State.CancelPending -and (($Now.ToUniversalTime()-$State.StartedUtc.ToUniversalTime()).TotalSeconds -gt $State.DeadlineSeconds -or $Preserve)){
  $State.CancelPending=$true;$State.CancelStartedUtc=$Now.ToUniversalTime();$State.Boundary=$null;$State.IntegrityVerified=$false
  try{$State.CancelTask=[ClaudeBoundaryExecution]::StopScanAsync($State.Job)}catch{}
 }
 if($State.Job -and $State.CancelPending -and $State.Job.State -in @('Completed','Failed','Stopped') -and (($State.CancelTask -and $State.CancelTask.IsCompleted) -or ($Now.ToUniversalTime()-$State.CancelStartedUtc.ToUniversalTime()).TotalSeconds -ge 5)){
  # A terminal cancelled job is never evidence. Reclaim only after the job has
  # actually exited; a completed stop request alone does not prove worker exit.
  try{Remove-ClaudeBoundaryEvidenceJob $State.Job;$State.Job=$null;$State.CancelPending=$false;$State.CancelTask=$null;$State.CancelStartedUtc=[datetime]::MinValue}catch{$State.Boundary=$null;$State.IntegrityVerified=$false}
 }
 if(-not $State.Job -and -not $State.IntegrityVerified -and -not $Preserve){
  $State.Nonce=[guid]::NewGuid().ToString('N');$State.StartedUtc=$Now.ToUniversalTime();$State.DeadlineSeconds=$script:ClaudeBoundaryEvidenceDeadlineSeconds
  try{$State.Job=Start-ClaudeBoundaryScan -Context $Context -ModuleHash $Settings.BoundaryModuleHash -Nonce $State.Nonce -VerifyHashes $true -DeadlineSeconds $script:ClaudeBoundaryEvidenceDeadlineSeconds}catch{$State.Boundary=$null;$State.IntegrityVerified=$false}
 }
 $State
}
function Resolve-ClaudeRouteBoundaryEvidence($State,$Context,$Settings,$Boundary,[bool]$Integrity,[datetime]$Now){
 $fresh=Test-ClaudeRouteRecoveryBoundary $Boundary $Integrity $Now $Settings.BoundaryModuleHash
 if(-not $fresh -and $State.IntegrityVerified){$State.Boundary=$null;$State.IntegrityVerified=$false}
 $next=Update-ClaudeBoundaryEvidence $State $Context $Settings $Now -Preserve:$fresh
 if($fresh){return [pscustomobject]@{State=$next;Boundary=$Boundary;Integrity=$true}}
 [pscustomobject]@{State=$next;Boundary=$next.Boundary;Integrity=[bool]$next.IntegrityVerified}
}
