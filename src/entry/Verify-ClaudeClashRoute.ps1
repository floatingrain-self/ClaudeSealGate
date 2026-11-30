param([string]$Base='',[string]$CodeRoot='',[string]$TrustRoot='',[string]$StateRoot='',[string]$UserDataRoot='')
$ErrorActionPreference='Stop'
$hasExplicitRoots=[bool]($CodeRoot -or $TrustRoot -or $StateRoot -or $UserDataRoot)
if($hasExplicitRoots -and -not ($CodeRoot -and $TrustRoot -and $StateRoot -and $UserDataRoot)){
 throw 'Explicit context requires all four roots'
}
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
$held=New-Object Collections.Generic.List[object]
try{
 $s=[IO.File]::ReadAllText((Join-Path $trustPath 'guard-settings.json'),[Text.Encoding]::UTF8).TrimStart([char]0xFEFF)|ConvertFrom-Json
 if(-not (Get-Command Open-ClaudeSealedModuleStream -CommandType Function -ErrorAction SilentlyContinue)){
  $shProp=$s.PSObject.Properties['SwitcherHealthModuleHash']
  $shExp=if($shProp){[string]$shProp.Value}else{''}
  if(-not $shExp -or $shExp -cnotmatch '^[A-F0-9]{64}$'){throw 'Missing verification seal for SwitcherHealth.ps1'}
  $shPath=Join-Path $codePath 'SwitcherHealth.ps1'
  $shSt=[IO.File]::Open($shPath,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
  try{
   $sha=[Security.Cryptography.SHA256]::Create();try{$shAct=([BitConverter]::ToString($sha.ComputeHash($shSt))).Replace('-','')}finally{$sha.Dispose()}
   if($shAct -cne $shExp){throw 'Pinned verification module changed'}
   $held.Add($shSt)
  }catch{$shSt.Dispose();throw}
  $GuardMaintenanceQueryModuleHash=[string]$s.GuardMaintenanceQueryModuleHash
  . $shPath -MaintenanceTrustRoot $trustPath
 }else{
  $shProp=$s.PSObject.Properties['SwitcherHealthModuleHash']
  $shPath=Join-Path $codePath 'SwitcherHealth.ps1'
  $shSt=Open-ClaudeSealedModuleStream $shPath $(if($shProp){[string]$shProp.Value}else{''}) -CaseSensitiveHash
  $held.Add($shSt)
  $GuardMaintenanceQueryModuleHash=[string]$s.GuardMaintenanceQueryModuleHash
  . $shPath -MaintenanceTrustRoot $trustPath
 }
 if($hasExplicitRoots){
  foreach($ctxMod in @(
   @{Name='GuardContext.ps1';Field='GuardContextModuleHash'},
   @{Name='GuardRuntime.ps1';Field='GuardRuntimeModuleHash'},
   @{Name='InstallBinding.ps1';Field='InstallBindingModuleHash'}
  )){$prop=$s.PSObject.Properties[$ctxMod.Field];$p=Join-Path $codePath $ctxMod.Name;$st=Open-ClaudeSealedModuleStream $p $(if($prop){[string]$prop.Value}else{''}) -CaseSensitiveHash;$held.Add($st);. $p}
  $null=(New-ClaudeGuardBootstrapContext -CodeRoot $codePath -TrustRoot $trustPath -StateRoot $statePath -UserDataRoot $userPath).Context
 }
 foreach($verMod in @(
  @{Name='ClashProxy.ps1';Field='ClashModuleHash';Load=$true},
  @{Name='ClashService.ps1';Field='ClashServiceModuleHash';Load=$false},
  @{Name='GuardBoundaryQuery.ps1';Field='GuardBoundaryQueryModuleHash';Load=$true}
 )){$prop=$s.PSObject.Properties[$verMod.Field];$p=Join-Path $codePath $verMod.Name;$st=Open-ClaudeSealedModuleStream $p $(if($prop){[string]$prop.Value}else{''}) -CaseSensitiveHash;$held.Add($st);if($verMod.Load){. $p}}
 $proof=Invoke-ClaudeClashServiceBridge $s 'Probe' $null -TrustRoot $trustPath -StateRoot $statePath
 if($proof.Status -ne 'observed'){throw ('Owned route probe: '+$proof.Code)}
 $full=Get-ClaudeClashProxyStatus $s -TrustRoot $trustPath -StateRoot $statePath
 $tun=Get-ClaudeBoundaryTunStatus $s $full.LiveTun
 [pscustomobject]@{Healthy=($full.Healthy -and $tun.Healthy);Code=$full.Code;Tun=$tun.Code;ObservedUtc=$proof.ObservedUtc;Scope='explicit owned TLS route observation and current TUN prerequisites; no VM or permanent routing assertion'}
}catch{[pscustomobject]@{Healthy=$false;Code='explicit-verification-failed';Detail=$_.Exception.Message}}
finally{foreach($hs in $held){try{$hs.Dispose()}catch{}}}
