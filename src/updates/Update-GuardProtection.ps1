param([ValidateSet('Status','Preview','Apply','Rollback')][string]$Action='Status',[string]$PlanPath,[string]$ReviewedSha256,[string]$JournalPath,[string]$Base='',[string]$CodeRoot='',[string]$TrustRoot='',[string]$StateRoot='',[string]$UserDataRoot='')
$ErrorActionPreference='Stop'
$hasExplicitRoots=[bool]($CodeRoot -or $TrustRoot -or $StateRoot -or $UserDataRoot)
if($hasExplicitRoots -and -not ($CodeRoot -and $TrustRoot -and $StateRoot -and $UserDataRoot)){throw 'Explicit context requires all four roots'}
if($hasExplicitRoots){
 $codePath=$CodeRoot;$trustPath=$TrustRoot;$statePath=$StateRoot;$userPath=$UserDataRoot
}else{
 if(-not $Base){
  $knownProfile=[Environment]::GetFolderPath([Environment+SpecialFolder]::UserProfile)
  if($knownProfile -cnotmatch '^[A-Za-z]:\\' -or -not [string]::Equals($env:USERPROFILE,$knownProfile,[StringComparison]::OrdinalIgnoreCase)){throw 'UserProfile Known Folder mismatch'}
  $Base=Join-Path $knownProfile '.claude-switcher'
 }
 $codePath=$Base;$trustPath=$Base;$statePath=$Base;$userPath=$Base
}
$base=$Base
$settingsPath=Join-Path $trustPath 'guard-settings.json'
if(-not (Test-Path -LiteralPath $settingsPath -PathType Leaf)){throw ('Guard settings missing: '+$settingsPath)}
$settings=[IO.File]::ReadAllText($settingsPath,[Text.Encoding]::UTF8).TrimStart([char]0xFEFF)|ConvertFrom-Json
$shProp=$settings.PSObject.Properties['SwitcherHealthModuleHash']
$shExp=if($shProp){[string]$shProp.Value}else{''}
if([string]::IsNullOrWhiteSpace($shExp) -or $shExp -cnotmatch '^[A-F0-9]{64}$'){throw ('Missing module seal: '+(Join-Path $codePath 'SwitcherHealth.ps1'))}
$shPath=Join-Path $codePath 'SwitcherHealth.ps1'
$shSt=[IO.File]::Open($shPath,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
try{
 $sha=[Security.Cryptography.SHA256]::Create();try{$shAct=([BitConverter]::ToString($sha.ComputeHash($shSt))).Replace('-','')}finally{$sha.Dispose()}
 if($shAct -cne $shExp){throw ('Module seal differs: '+$shPath)}
 $GuardMaintenanceQueryModuleHash=[string]$settings.GuardMaintenanceQueryModuleHash
 . $shPath -MaintenanceTrustRoot $trustPath
}finally{$shSt.Dispose()}
$moduleEntries=@(
 @{Name='GuardContext.ps1';Field='GuardContextModuleHash'},
 @{Name='GuardRuntime.ps1';Field='GuardRuntimeModuleHash'},
 @{Name='InstallBinding.ps1';Field='InstallBindingModuleHash'},
 @{Name='GuardAdmission.ps1';Field='AdmissionModuleHash'}
)
if($Action -cne 'Status'){
 $moduleEntries+=@(
  @{Name='GuardEnrollment.ps1';Field='EnrollmentModuleHash'},
  @{Name='GuardTrustPublisher.ps1';Field='GuardTrustPublisherModuleHash'},
  @{Name='GuardTaskControl.ps1';Field='GuardTaskControlModuleHash'}
 )
}
foreach($entry in $moduleEntries){
 $prop=$settings.PSObject.Properties[$entry.Field]
 $p=Join-Path $codePath $entry.Name
 $st=Open-ClaudeSealedModuleStream $p $(if($prop){[string]$prop.Value}else{''}) -CaseSensitiveHash
 try{. $p}finally{$st.Dispose()}
}
if($hasExplicitRoots){
 $null=(New-ClaudeGuardBootstrapContext -CodeRoot $codePath -TrustRoot $trustPath -StateRoot $statePath -UserDataRoot $userPath)
}
if($Action -ceq 'Status'){$generation=Get-ClaudeAdmissionGenerationStatus $trustPath $settings;$inventory=Get-ClaudeAdmissionInventoryStatus $trustPath $settings $false;[pscustomobject]@{Admission=$generation.Code;Healthy=$inventory.Healthy;Reason=$inventory.Reason;Generation=$generation.Generation;ApprovedCount=$generation.ExpectedCount;BypassFirstPacket='unverified'}|ConvertTo-Json;exit $(if($inventory.Healthy){0}else{1})}
if($Action -ceq 'Preview'){
 if(-not $PlanPath){$directory=Join-Path $statePath 'upgrade-plans';$null=New-Item -ItemType Directory -Path $directory -Force;$PlanPath=Join-Path $directory ('plan-'+[guid]::NewGuid().ToString('N')+'.json')}
 $plan=New-ClaudeTrustPlan $trustPath $settings
 if(Test-Path -LiteralPath $PlanPath){throw 'Preserve existing plan file; choose a new path'}
 $planBytes=ConvertTo-ClaudeUpgradeBytes $plan
 $fs=[IO.File]::Open($PlanPath,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
 try{$fs.Write($planBytes,0,$planBytes.Length);$fs.Flush($true)}finally{$fs.Dispose()}
 [pscustomobject]@{Plan=$PlanPath;Sha256=(Get-FileHash -LiteralPath $PlanPath).Hash;ApprovedCount=$plan.ExpectedCount;Added=$plan.Added;Changed=$plan.Changed;Removed=$plan.Removed;ExpiresAfterMinutes=30;Writes='plan file only';BypassFirstPacket='unverified'}|ConvertTo-Json -Depth 7;exit 0
}
$principal=New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if(-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Apply/Rollback requires normal administrator consent'}
$mutex=$null;$held=$false;$maintenancePath=$null
try{
 $mutex=Enter-ClaudeAdmissionLock -StateRoot $statePath;$held=$true
 $manifest=Read-SwitcherJson (Join-Path $trustPath 'protected-claude.json')
 foreach($n in @('GuardEntryQuery.ps1','GuardBoundaryQuery.ps1')){$p=Join-Path $codePath $n;$mhProp=if($manifest.PSObject.Properties['ModuleHashes'] -and $manifest.ModuleHashes){$manifest.ModuleHashes.PSObject.Properties[$n]}else{$null};$st=Open-ClaudeSealedModuleStream $p $(if($mhProp){[string]$mhProp.Value}else{''}) -CaseSensitiveHash;try{. $p}finally{$st.Dispose()}}
 $policy=Read-SwitcherJson (Join-Path $trustPath 'admission-policy.json')
 if((Get-FileHash -LiteralPath (Join-Path $trustPath 'admission-policy.json')).Hash -cne $settings.AdmissionPolicyHash){throw 'Scope policy differs'}
 $package=Get-ClaudeAdmissionPackage $policy;$gate=Read-SwitcherJson (Join-Path $trustPath 'protection-admission.json');$roots=Get-ClaudeUpgradeProtectedRoots $manifest $policy $package $gate
 $protectedNames=@('claude.exe','firefox.exe')
 if($gate -and $gate.PSObject.Properties['Programs'] -and $gate.Programs){
  $protectedNames+=@($gate.Programs|Where-Object {$_ -and $_.PSObject.Properties['Path'] -and $_.Path}|ForEach-Object {Split-Path $_.Path -Leaf})
 }
 if($Action -ceq 'Rollback'){
  if(-not $JournalPath){throw 'Exact metadata or maintenance journal is required'}
  $id=Split-Path (Split-Path ([IO.Path]::GetFullPath($JournalPath))) -Leaf;if($id -cnotmatch '^[a-f0-9]{32}$'){throw 'Invalid recovery generation'}
  $ownedMaintenance=Join-Path (Join-Path (Join-Path $statePath 'upgrade-maintenance') $id) 'journal.json';$recovery=Read-ClaudeUpgradeMaintenance $statePath $ownedMaintenance -StateRoot $statePath -TrustRoot $trustPath
  if([IO.Path]::GetFullPath($JournalPath) -ine [IO.Path]::GetFullPath($ownedMaintenance) -and [IO.Path]::GetFullPath($JournalPath) -ine [IO.Path]::GetFullPath($recovery.MetadataJournal)){throw 'Foreign recovery journal refused'}
  if(Test-Path -LiteralPath $recovery.MetadataJournal){
   $j=Read-SwitcherJson $recovery.MetadataJournal;if($j.Schema -ne 1 -or $j.Generation -cne $id -or @($j.Files).Count -ne 3){throw 'Metadata recovery identity differs'}
   $old=@{};foreach($name in @('protected-claude.json','protected-firefox.json','protection-admission.json')){$f=@($j.Files|Where-Object Name -ceq $name);$p=Join-Path (Split-Path $recovery.MetadataJournal) $name;if($f.Count -ne 1 -or (Get-FileHash -LiteralPath $p).Hash -cne $f[0].Before){throw 'Metadata recovery backup differs'};$old[$name]=Read-SwitcherJson $p}
   $roots+=@(Get-ClaudeUpgradeProtectedRoots $old['protected-claude.json'] $policy $package $old['protection-admission.json'])
   $oldGate=$old['protection-admission.json']
   if($oldGate -and $oldGate.PSObject.Properties['Programs'] -and $oldGate.Programs){
    $protectedNames+=@($oldGate.Programs|Where-Object {$_ -and $_.PSObject.Properties['Path'] -and $_.Path}|ForEach-Object {Split-Path $_.Path -Leaf})
   }
  }else{foreach($name in @('protected-claude.json','protected-firefox.json','protection-admission.json')){if((Get-FileHash -LiteralPath (Join-Path $trustPath $name)).Hash -cne $recovery.Journal.BeforeInputs.$name){throw 'No metadata journal and inputs changed; preserve for review'}}}
 }
 $plan=$null;$next=$null
 if($Action -ceq 'Apply'){
  if(-not $PlanPath){throw 'Exact reviewed plan path is required'}
  $plan=Read-ClaudeUpgradeReviewedPlan $PlanPath $ReviewedSha256
  if(-not(Test-ClaudeTrustPlanCurrent $trustPath $plan $settings)){throw 'Plan expired or inputs changed; generate and review a fresh proposal'}
  $state=Get-ClaudeAdmissionGenerationStatus $trustPath $settings;$next=New-ClaudeUpgradeManifests $state.Manifest $state.Firefox $plan.Snapshot $state.Policy $plan.Generation
  $roots+=@(Get-ClaudeUpgradeProtectedRoots $next.Claude $policy $package $plan.Snapshot)
  if($plan.Snapshot -and $plan.Snapshot.PSObject.Properties['Programs'] -and $plan.Snapshot.Programs){
   $protectedNames+=@($plan.Snapshot.Programs|Where-Object {$_ -and $_.PSObject.Properties['Path'] -and $_.Path}|ForEach-Object {Split-Path $_.Path -Leaf})
  }
 }
 $protectedNames=@($protectedNames|Select-Object -Unique)
 $roots=@($roots|Select-Object -Unique)
 function Assert-NoProtectedProcessRunning {
  foreach($process in @(Get-CimInstance Win32_Process -ErrorAction Stop)){
   if(-not $process.ExecutablePath){if($process.Name -in $protectedNames){throw 'Protected process identity unreadable'};continue}
   $paths=@($process.ExecutablePath);try{$paths+=@(Get-ClaudeAdmissionFinalPath $process.ExecutablePath)}catch{if($process.Name -in $protectedNames){throw 'Protected canonical process identity unreadable'}}
   foreach($root in $roots){foreach($path in $paths){if(Test-ClaudeAdmissionContained $path $root){throw 'Close protected programs and services before refresh; no processes are terminated by this command'}}}
  }
 }
 Assert-NoProtectedProcessRunning
 if($Action -ceq 'Apply'){$maintenancePath=New-ClaudeUpgradeMaintenance $statePath $plan.Generation -StateRoot $statePath -TrustRoot $trustPath}else{$maintenancePath=$ownedMaintenance}
 Write-Host ('Recovery journal: '+$maintenancePath)
 Suspend-ClaudeUpgradeMaintenance $statePath $maintenancePath -StateRoot $statePath -CodeRoot $codePath -TrustRoot $trustPath
 Assert-NoProtectedProcessRunning
 if($Action -ceq 'Apply'){$expected=@{};foreach($name in @('protected-claude.json','protected-firefox.json','protection-admission.json')){$expected[$name]=$plan.ExpectedBefore.$name};$result=Publish-ClaudeTrustGeneration $trustPath $next $plan.Snapshot.Programs $settings.AdmissionPolicyHash $expected $plan.Generation}
 else{if(Test-Path -LiteralPath $recovery.MetadataJournal){$result=Restore-ClaudeTrustGeneration $trustPath $recovery.MetadataJournal}else{$result=[pscustomobject]@{Status='metadata-unchanged-task-recovery';Generation=$id}}}
 $result|Add-Member NoteProperty Maintenance $maintenancePath -Force
 $result|ConvertTo-Json -Depth 7
}finally{
 try{
  if($maintenancePath){
   $gateFile=Join-Path $trustPath 'protection-admission.json'
   $gateActive=$false
   try{
    if(Test-Path -LiteralPath $gateFile -PathType Leaf){
     $curGate=Read-SwitcherJson $gateFile
     $gateActive=($curGate -and $curGate.PSObject.Properties['Status'] -and $curGate.Status -ceq 'active')
    }
   }catch{$gateActive=$false}
   if($gateActive){
    Restore-ClaudeUpgradeMaintenance $statePath $maintenancePath -StateRoot $statePath -TrustRoot $trustPath|Out-Null
   }else{
    Write-Warning 'Upgrade admission gate is not active (pending/unverified); skipped restarting guard task. Run Rollback before resuming protection.'
   }
  }
 }finally{if($held){$mutex.ReleaseMutex()};if($mutex){$mutex.Dispose()}}
}
