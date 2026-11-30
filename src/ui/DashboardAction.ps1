param([ValidatePattern('^[a-f0-9]{32}$')][string]$RunId,[ValidateSet('guard','routes')][string]$CheckId,[string]$RunDirectory,[string]$InstallBase='',[string]$CodeRoot='',[string]$TrustRoot='',[string]$StateRoot='',[string]$UserDataRoot='')
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'DashboardPanelModel.ps1')
. (Join-Path $PSScriptRoot 'DashboardPaths.ps1')
Set-StrictMode -Off  # UI models rely on loose script-variable semantics
$ctx=New-DashboardPaths -InstallBase $InstallBase -CodeRoot $CodeRoot -TrustRoot $TrustRoot -StateRoot $StateRoot -UserDataRoot $UserDataRoot
$InstallBase=[string]$ctx['StateRoot']
$started=[datetime]::UtcNow.ToString('o');$code='inspection-failed';$held=New-Object Collections.Generic.List[object];$mutex=$null;$ownsLock=$false
function Read-PinnedDashboardBlock([string]$Name,[string]$Expected){
 if($Expected -cnotmatch '^[A-F0-9]{64}$'){throw 'Unverified module digest'}
 $path=if($Name -in @('SwitcherHealth.ps1','GuardContinuity.ps1','Verify-ClaudeClashRoute.ps1','GuardContext.ps1','GuardRuntime.ps1','InstallBinding.ps1')){Resolve-DashboardPath $ctx $Name}else{Join-Path $InstallBase $Name}
 if(-not(Get-Command Get-ClaudePinnedModuleBlock -CommandType Function -ErrorAction SilentlyContinue)){throw 'Verified module loader unavailable'}
 try{$pinned=Get-ClaudePinnedModuleBlock $path $Expected -CaseSensitiveHash}catch{throw 'Pinned module changed'}
 $held.Add($pinned.Stream)
 $pinned.Block
}
New-Item -ItemType Directory -Path $RunDirectory -Force|Out-Null
try{
 $settings=Get-Content -LiteralPath (Resolve-DashboardPath $ctx 'guard-settings.json') -Raw -Encoding UTF8|ConvertFrom-Json
 $healthPath=Resolve-DashboardPath $ctx 'SwitcherHealth.ps1'
 $healthHash=[string]$settings.SwitcherHealthModuleHash
 if($healthHash -cnotmatch '^[A-F0-9]{64}$'){throw 'Unverified module digest'}
 $healthStream=[IO.File]::Open($healthPath,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
 $held.Add($healthStream)
 $sha=[Security.Cryptography.SHA256]::Create();try{$actual=([BitConverter]::ToString($sha.ComputeHash($healthStream))).Replace('-','')}finally{$sha.Dispose()}
 if($actual -cne $healthHash){throw 'Pinned module changed'}
 $healthStream.Position=0
 $healthReader=New-Object IO.StreamReader($healthStream,[Text.Encoding]::UTF8,$true,$true)
 $healthText=$healthReader.ReadToEnd()
 $healthTokens=$null;$healthErrors=$null
 $healthAst=[Management.Automation.Language.Parser]::ParseInput($healthText,$healthPath,[ref]$healthTokens,[ref]$healthErrors)
 if($healthErrors.Count){throw 'Pinned module changed'}
 $GuardMaintenanceQueryModuleHash=[string]$settings.GuardMaintenanceQueryModuleHash
 . $healthAst.GetScriptBlock() -MaintenanceTrustRoot ([string]$ctx['TrustRoot'])
 if(-not(Get-Command Get-ClaudePinnedModuleBlock -CommandType Function -ErrorAction SilentlyContinue)){throw 'Verified module loader unavailable'}
 . (Read-PinnedDashboardBlock 'GuardContinuity.ps1' $settings.ContinuityModuleHash)
 $guardCtx=$null
 if($ctx['Mode'] -ceq 'separated'){
  . (Read-PinnedDashboardBlock 'GuardContext.ps1' ([string]$settings.GuardContextModuleHash))
  . (Read-PinnedDashboardBlock 'GuardRuntime.ps1' ([string]$settings.GuardRuntimeModuleHash))
  . (Read-PinnedDashboardBlock 'InstallBinding.ps1' ([string]$settings.InstallBindingModuleHash))
  $guardCtx=(New-ClaudeGuardBootstrapContext -CodeRoot ([string]$ctx['CodeRoot']) -TrustRoot ([string]$ctx['TrustRoot']) -StateRoot ([string]$ctx['StateRoot']) -UserDataRoot ([string]$ctx['UserDataRoot'])).Context
 }
 if(Test-Path -LiteralPath (Join-Path $RunDirectory 'cancel')){$code='cancelled'}
 elseif($CheckId -eq 'guard'){$decision=if($ctx['Mode'] -ceq 'separated'){Invoke-ClaudeContinuityOnce -Context $guardCtx}else{Invoke-ClaudeContinuityOnce $InstallBase};$code=[string]$decision.Code}
 else{
  try{$mutex=Enter-ClaudeAdmissionLock -StateRoot $InstallBase;$ownsLock=$true}catch{$code='coordination-busy'}
  if($ownsLock){
   $maintenance=if($ctx['Mode'] -ceq 'separated'){Read-ClaudeGuardMaintenance -StateRoot ([string]$ctx['StateRoot'])}else{Read-ClaudeGuardMaintenance $InstallBase}
   if($maintenance.Status -notin @('none','closed')){$code='maintenance-active'}
   elseif($settings.Mode -ne 'Clash'){$code='route-mode-unavailable'}
   else{$verify=Read-PinnedDashboardBlock 'Verify-ClaudeClashRoute.ps1' $settings.RouteRepairHash;$verified=if($ctx['Mode'] -ceq 'separated'){& $verify -CodeRoot ([string]$ctx['CodeRoot']) -TrustRoot ([string]$ctx['TrustRoot']) -StateRoot ([string]$ctx['StateRoot']) -UserDataRoot ([string]$ctx['UserDataRoot'])}else{& $verify -Base $InstallBase};$code=if($verified.Healthy -eq $true){'route-verified'}else{'route-unverified'}}
  }
 }
}catch [UnauthorizedAccessException]{$code='permission-denied'}catch{$code='inspection-failed'}finally{
 if($ownsLock){try{$mutex.ReleaseMutex()}catch{}};if($mutex){$mutex.Dispose()};foreach($stream in $held){$stream.Dispose()}
}
if($code -cnotmatch '^[a-z][a-z0-9-]{0,63}$'){$code='result-unverified'}
$result=[pscustomobject]@{Schema=1;RunId=$RunId;CheckId=$CheckId;Code=$code;StartedUtc=$started;CompletedUtc=[datetime]::UtcNow.ToString('o')}
Write-DashboardJson (Join-Path $RunDirectory 'action-result.json') $result
