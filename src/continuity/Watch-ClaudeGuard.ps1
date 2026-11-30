param([string]$Base='',[string]$CodeRoot='',[string]$TrustRoot='',[string]$StateRoot='',[string]$UserDataRoot='')
$ErrorActionPreference='Stop'
$timer=[Diagnostics.Stopwatch]::StartNew();$result=$null;$exitCode=0
function Get-WatchNormRoot([string]$p){
 $full=[IO.Path]::GetFullPath($p)
 if($full -cmatch '^[A-Za-z]:\\$'){return $full}
 return $full.TrimEnd('\')
}
function Assert-WatchSafeAncestors([string]$Path,[string]$Label){
 $cursor=Get-WatchNormRoot $Path
 if(-not $cursor){throw ($Label+' is empty')}
 $guard=0
 while($cursor -and $guard -lt 64){
  $guard++
  if(Test-Path -LiteralPath $cursor){
   $it=Get-Item -LiteralPath $cursor -Force -ErrorAction Stop
   if(($it.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){
    throw ($Label+' traverses a reparse point: '+$cursor)
   }
  }
  $parent=[IO.Path]::GetDirectoryName($cursor)
  if(-not $parent -or $parent -ceq $cursor){break}
  $cursor=$parent
 }
}
if(-not('ClaudeWatchLinkProbe' -as [type])){Add-Type -ErrorAction Stop -TypeDefinition @'
using System;using System.IO;using System.Runtime.InteropServices;using Microsoft.Win32.SafeHandles;
public static class ClaudeWatchLinkProbe{
 [StructLayout(LayoutKind.Sequential)] struct FILEINFO{public uint Attr;public System.Runtime.InteropServices.ComTypes.FILETIME CT,AT,WT;public uint Vol,SizeHi,SizeLo,Links,IdxHi,IdxLo;}
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern SafeFileHandle CreateFile(string name,uint access,uint share,IntPtr sa,uint disp,uint flags,IntPtr tpl);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool GetFileInformationByHandle(SafeFileHandle h,out FILEINFO info);
 public static void Check(string path,bool allowMissing,long maxBytes){
  string full=Path.GetFullPath(path);
  using(var h=CreateFile(full,0,7,IntPtr.Zero,3,0x02200000,IntPtr.Zero)){
   if(h.IsInvalid){
    int err=Marshal.GetLastWin32Error();
    if(allowMissing && (err==2 || err==3))return;
    throw new IOException("Unreadable target: "+full,unchecked((int)(0x80070000u|(uint)err)));
   }
   FILEINFO info;if(!GetFileInformationByHandle(h,out info))throw new IOException("Inspect failed: "+full);
   if((info.Attr & 0x400)!=0)throw new InvalidOperationException("Reparse point refused: "+full);
   if((info.Attr & 0x10)!=0)throw new InvalidOperationException("Directory refused where file expected: "+full);
   if(info.Links>1)throw new InvalidOperationException("Hard-linked file refused: "+full);
   long len=(((long)info.SizeHi)<<32)|info.SizeLo;
   if(maxBytes>0 && len>maxBytes)throw new InvalidOperationException("File exceeds size bound: "+full);
  }
 }
}
'@}
# 缺 -StateRoot 时不能回退 $PSScriptRoot：那是 CodeRoot，只读。
# 回退到 CodeRoot 会让看护脚本把状态写进已核验的代码目录，
# 既污染完整性检查，也把只读根当可写根用。
# 这里保持空值，由下面的 separated/legacy 分支显式拒绝或从绑定解析。
$hasAnyRoot=[bool]($CodeRoot -or $TrustRoot -or $StateRoot -or $UserDataRoot)
$codePath=if($CodeRoot){$CodeRoot}elseif($Base -and -not $hasAnyRoot){$Base}else{$PSScriptRoot}
$statePath=if($StateRoot){$StateRoot}elseif($Base -and -not $hasAnyRoot){$Base}else{''}
$trustPath=$TrustRoot;$userPath=$UserDataRoot;$isSeparated=$false
function Open-WatchModuleStream([string]$Path,[string]$Expected){
 if([string]::IsNullOrWhiteSpace($Expected) -or $Expected -cnotmatch '^[A-F0-9]{64}$'){throw ('Missing module seal: '+$Path)}
 $stream=[IO.File]::Open($Path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
 try{
  $sha=[Security.Cryptography.SHA256]::Create();try{$actual=([BitConverter]::ToString($sha.ComputeHash($stream))).Replace('-','')}finally{$sha.Dispose()}
  if($actual -cne $Expected){throw ('Module seal differs: '+$Path)}
  return $stream
 }catch{$stream.Dispose();throw}
}
try{
 if($hasAnyRoot){
  if(-not $StateRoot){throw 'StateRoot is required for separated watchdog'}
  Assert-WatchSafeAncestors $StateRoot 'StateRoot'
  if(-not ($TrustRoot -and $UserDataRoot)){
   $bindFile=Join-Path $StateRoot 'install-binding.json'
   if(-not (Test-Path -LiteralPath $bindFile -PathType Leaf)){throw ('Install binding missing in StateRoot: '+$bindFile)}
   [ClaudeWatchLinkProbe]::Check($bindFile,$false,65536)
   $bindObj=[IO.File]::ReadAllText($bindFile,[Text.Encoding]::UTF8).TrimStart([char]0xFEFF)|ConvertFrom-Json
   $currentSid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
   if(-not $bindObj.OwnerSid -or [string]$bindObj.OwnerSid -cne $currentSid){throw 'Install binding owner mismatch'}
   if(-not $trustPath){$trustPath=[string]$bindObj.TrustRoot}
   if(-not $userPath){$userPath=[string]$bindObj.UserDataRoot}
   if(-not $CodeRoot){$codePath=[string]$bindObj.CodeRoot}
  }
  if(-not ($codePath -and $trustPath -and $statePath -and $userPath)){throw 'Separated continuity context incomplete'}
  if((Get-WatchNormRoot $codePath) -ine (Get-WatchNormRoot $PSScriptRoot)){throw 'CodeRoot does not match script location'}
  Assert-WatchSafeAncestors $codePath 'CodeRoot'
  Assert-WatchSafeAncestors $trustPath 'TrustRoot'
  Assert-WatchSafeAncestors $userPath 'UserDataRoot'
  $isSeparated=$true
 }else{
  $trustPath=if($Base){$Base}else{$PSScriptRoot}
  $statePath=$trustPath
  Assert-WatchSafeAncestors $codePath 'CodeRoot'
  Assert-WatchSafeAncestors $trustPath 'TrustRoot'
 }
 $settingsPath=Join-Path $trustPath 'guard-settings.json'
 if(-not (Test-Path -LiteralPath $settingsPath -PathType Leaf)){throw ('Guard settings missing: '+$settingsPath)}
 [ClaudeWatchLinkProbe]::Check($settingsPath,$false,131072)
 $settings=[IO.File]::ReadAllText($settingsPath,[Text.Encoding]::UTF8).TrimStart([char]0xFEFF)|ConvertFrom-Json
 $GuardMaintenanceQueryModuleHash=[string]$settings.GuardMaintenanceQueryModuleHash
 foreach($mod in @(
  @{Name='GuardContext.ps1';Field='GuardContextModuleHash'},
  @{Name='GuardRuntime.ps1';Field='GuardRuntimeModuleHash'},
  @{Name='InstallBinding.ps1';Field='InstallBindingModuleHash'},
  @{Name='SwitcherHealth.ps1';Field='SwitcherHealthModuleHash'},
  @{Name='GuardContinuity.ps1';Field='ContinuityModuleHash'}
 )){
  $prop=$settings.PSObject.Properties[$mod.Field]
  $p=Join-Path $codePath $mod.Name
  $st=Open-WatchModuleStream $p $(if($prop){[string]$prop.Value}else{''})
  try{if($mod.Name -ceq 'SwitcherHealth.ps1'){. $p -MaintenanceTrustRoot $trustPath}else{. $p}}finally{$st.Dispose()}
 }
 if($isSeparated){
  $ctx=(New-ClaudeGuardBootstrapContext -CodeRoot $codePath -TrustRoot $trustPath -StateRoot $statePath -UserDataRoot $userPath).Context
  $result=Invoke-ClaudeContinuityOnce -Context $ctx
 }else{
  $result=Invoke-ClaudeContinuityOnce $trustPath
 }
}catch{$exitCode=1;$result=[pscustomobject]@{Code='inspection-failed';Reason=$_.Exception.Message}}
$self=Get-Process -Id $PID
$status=[pscustomobject]@{Utc=[datetime]::UtcNow.ToString('o');Pid=$PID;DurationMs=[math]::Round($timer.Elapsed.TotalMilliseconds,1);ProcessCpuMs=[math]::Round($self.TotalProcessorTime.TotalMilliseconds,1);PeakWorkingSetMB=[math]::Round($self.PeakWorkingSet64/1MB,1);Result=$result}
try{
 # 写盘前必须确认 StateRoot 已解析且是真实目录：
 # 缺 -StateRoot 且没有 -Base 时 $statePath 为空，直接 Join-Path 会抛，
 # 或在错误路径上建目录写盘。四根上下文被拒后 catch 仍会走到这里。
 if([string]::IsNullOrWhiteSpace($statePath)){throw 'StateRoot unresolved; refusing to write continuity status'}
 if(-not (Test-Path -LiteralPath $statePath -PathType Container)){throw ('StateRoot is not a directory: '+$statePath)}
 if(Get-Command Write-SwitcherJson -CommandType Function -ErrorAction SilentlyContinue){
  Write-SwitcherJson (Join-Path $statePath 'guard-continuity-status.json') $status
 }else{
  Assert-WatchSafeAncestors $statePath 'StateRoot'
  $outPath=Join-Path $statePath 'guard-continuity-status.json'
  [ClaudeWatchLinkProbe]::Check($outPath,$true,1048576)
  $tmp=$outPath+'.'+$PID+'.'+[guid]::NewGuid().ToString('N')+'.tmp'
  $bytes=(New-Object Text.UTF8Encoding($false)).GetBytes(($status|ConvertTo-Json -Depth 8))
  try{
   $fs=[IO.File]::Open($tmp,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
   try{$fs.Write($bytes,0,$bytes.Length);$fs.Flush()}finally{$fs.Dispose()}
   if(Test-Path -LiteralPath $outPath){[IO.File]::Replace($tmp,$outPath,[Management.Automation.Language.NullString]::Value)}else{[IO.File]::Move($tmp,$outPath)}
  }finally{if(Test-Path -LiteralPath $tmp){Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue}}
 }
}catch{$exitCode=1;Write-Error $_ -ErrorAction Continue}
$status|ConvertTo-Json -Depth 6
exit $exitCode
