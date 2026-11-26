# Loaded only after its installed hash is checked. No top-level device queries or mutations.
function Get-ClaudeBoundaryProp($Obj,[string]$Name){
 if($null -eq $Obj){return $null}
 if($Obj -is [System.Collections.IDictionary]){if($Obj.Contains($Name)){return $Obj[$Name]};return $null}
 $p=$Obj.PSObject.Properties[$Name];if($p){return $p.Value};return $null
}
function Test-ClaudeBoundaryTunSnapshot($Live,$Interfaces,[int]$BestIndex,[string]$ExpectedDevice,[bool]$Required){
 $r=[ordered]@{Healthy=$false;Verified=$false;Required=$Required;Code='tun-unverified';TunUp=$false;TunIndex=0;SelectedRouteIndex=$BestIndex;Scope='live strict-route settings, selected adapter and kernel best IPv4 route to 1.1.1.1 only; actual DNS/IPv6/UDP remain separate'}
 try{
  if(-not $Required){$r.Healthy=$true;$r.Code='not-required';return [pscustomobject]$r}
  $liveEnable=(Get-ClaudeBoundaryProp $Live 'enable');$liveDevice=(Get-ClaudeBoundaryProp $Live 'device');$liveAuto=(Get-ClaudeBoundaryProp $Live 'auto-route');$liveStrict=(Get-ClaudeBoundaryProp $Live 'strict-route')
   # 设备名必须来自设置（Setup 从 clash-verge.yaml 的 tun.device 读，可自定义）。
   # 这里硬编码 'Mihomo' 会让任何自定义 tun.device 的安装心跳必败：
   # Setup 标 [OK] 写入自定义名，运行时却只认 Mihomo。
   # 只要求 ExpectedDevice 非空，且与实际 live device 一致。
   if([string]::IsNullOrWhiteSpace($ExpectedDevice) -or -not $Live -or $liveEnable -ne $true -or $liveDevice -cne $ExpectedDevice -or $liveAuto -ne $true -or $liveStrict -ne $true){$r.Code='live-strict-tun-unverified';return [pscustomobject]$r}
  $selected=@($Interfaces|Where-Object Name -ceq $ExpectedDevice)
  if($selected.Count -ne 1 -or -not $selected[0].Up -or [int]$selected[0].Index -lt 1){$r.Code='tun-adapter-unverified';return [pscustomobject]$r}
  $r.TunUp=$true;$r.TunIndex=[int]$selected[0].Index
  if(@($Interfaces|Where-Object {$_.Name -ceq 'singbox_tun' -and $_.Up}).Count){$r.Code='second-tun-active';return [pscustomobject]$r}
  if($BestIndex -ne $r.TunIndex){$r.Code='tun-route-unverified';return [pscustomobject]$r}
  $r.Healthy=$true;$r.Verified=$true;$r.Code='ok'
 }catch{$r.Code='tun-read-failed'}
 [pscustomobject]$r
}
function Initialize-ClaudeBoundaryNative {
 if('ClaudeBoundaryRoute' -as [type]){return}
 Add-Type -ReferencedAssemblies @([System.Management.Automation.Job].Assembly.Location,'System.dll','System.Core.dll') -TypeDefinition @'
using System;using System.Runtime.InteropServices;using System.ComponentModel;using System.IO;using System.Collections.Generic;using System.Threading;
public static class ClaudeBoundaryRoute {
 [DllImport("iphlpapi.dll")]static extern uint GetBestInterface(uint address,out uint index);
 public static int BestIPv4(){uint index;uint error=GetBestInterface(0x01010101,out index);if(error!=0)throw new Win32Exception((int)error);return (int)index;}
 public static System.Threading.Tasks.Task StopScanAsync(System.Management.Automation.Job job){return System.Threading.Tasks.Task.Factory.StartNew(()=>job.StopJob());}
}
public sealed class ClaudeBoundaryMonitor:IDisposable {
 readonly List<FileSystemWatcher> watchers=new List<FileSystemWatcher>();int dirty=0;int reliable=1;
 public ClaudeBoundaryMonitor(string[] roots){try{foreach(string root in roots){var w=new FileSystemWatcher(root);watchers.Add(w);w.IncludeSubdirectories=true;w.NotifyFilter=NotifyFilters.FileName|NotifyFilters.DirectoryName|NotifyFilters.LastWrite|NotifyFilters.Size;w.Created+=Changed;w.Changed+=Changed;w.Deleted+=Changed;w.Renamed+=Renamed;w.Error+=(s,e)=>{Interlocked.Exchange(ref reliable,0);Interlocked.Exchange(ref dirty,1);};w.EnableRaisingEvents=true;}}catch{Dispose();throw;}}
 void Changed(object sender,FileSystemEventArgs e){Interlocked.Exchange(ref dirty,1);}
 void Renamed(object sender,RenamedEventArgs e){Interlocked.Exchange(ref dirty,1);}
 public bool Consume(){return Interlocked.Exchange(ref dirty,0)!=0;}
 public bool Reliable{get{return Interlocked.CompareExchange(ref reliable,1,1)==1;}}
 public void Dispose(){foreach(var w in watchers)w.Dispose();watchers.Clear();}
}
'@
}
function Get-ClaudeBoundaryTunStatus($Settings,$Live){
 if(-not (Get-ClaudeBoundaryProp $Settings 'RequireClashTun')){return (Test-ClaudeBoundaryTunSnapshot $Live @() 0 ([string](Get-ClaudeBoundaryProp $Settings 'TunName')) $false)}
 try{
  Initialize-ClaudeBoundaryNative
  $interfaces=@(foreach($nic in [Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()){
   if($nic.Name -ne [string]$Settings.TunName -and $nic.Name -ne 'singbox_tun'){continue}
   $index=0;try{$index=$nic.GetIPProperties().GetIPv4Properties().Index}catch{}
   [pscustomobject]@{Name=$nic.Name;Up=($nic.OperationalStatus -eq [Net.NetworkInformation.OperationalStatus]::Up);Index=$index}
  })
  Test-ClaudeBoundaryTunSnapshot $Live $interfaces ([ClaudeBoundaryRoute]::BestIPv4()) ([string]$Settings.TunName) $true
 }catch{[pscustomobject]@{Healthy=$false;Verified=$false;Required=$true;Code='tun-read-failed';TunUp=$false;TunIndex=0;SelectedRouteIndex=0}}
}
function Test-ClaudeBoundaryRuleActive($Rule){
 try{
  $enf=Get-ClaudeBoundaryProp $Rule 'EnforcementStatus';$prim=Get-ClaudeBoundaryProp $Rule 'PrimaryStatus'
  $flags=@($enf|ForEach-Object {[string]$_})
  return ($prim -ceq 'OK' -and @($flags|Where-Object {$_ -in @('Enforced','Full')}).Count -gt 0 -and @($flags|Where-Object {$_ -notin @('Enforced','Full','NotApplicable','ProfileInactive','InactiveProfile')}).Count -eq 0)
 }catch{return $false}
}
function Test-ClaudeBoundaryEffectiveRule($Rule,$Scope,[string]$Program,$Witnesses){
 try{
  $ruleOwner=[string](Get-ClaudeBoundaryProp $Rule 'Owner');$ruleDyn=Get-ClaudeBoundaryProp $Rule 'RemoteDynamicKeywordAddresses'
  if(-not $Rule -or $ruleOwner -or ($null -ne $ruleDyn -and @($ruleDyn).Count -gt 0) -or -not (Test-ClaudeEntryRule $Scope $Program)){return $false}
  if(Test-ClaudeBoundaryRuleActive $Rule){return $true}
  $flags=@((Get-ClaudeBoundaryProp $Rule 'EnforcementStatus')|ForEach-Object {[string]$_})
  if('Duplicate' -notin $flags -or @($flags|Where-Object {$_ -notin @('Duplicate','ProfileInactive','InactiveProfile')}).Count){return $false}
  foreach($w in @($Witnesses)){
   $wOwner=[string](Get-ClaudeBoundaryProp $w.Rule 'Owner');$wDyn=Get-ClaudeBoundaryProp $w.Rule 'RemoteDynamicKeywordAddresses'
   if($w.Rule.Name -ne $Rule.Name -and -not $wOwner -and ($null -eq $wDyn -or @($wDyn).Count -eq 0) -and (Test-ClaudeBoundaryRuleActive $w.Rule) -and (Test-ClaudeEntryRule $w.Scope $Program)){return $true}
  }
 }catch{return $false}
 return $false
}
function ConvertTo-ClaudeBoundaryRuleStates($Rules,$FilterSets){
 $ruleKeys=New-Object 'Collections.Generic.Dictionary[string,object]' ([StringComparer]::Ordinal)
 foreach($rule in @($Rules)){
  $id=[string]$rule.InstanceID
  if([string]::IsNullOrWhiteSpace($id) -or $ruleKeys.ContainsKey($id)){throw 'Missing or ambiguous rule InstanceID'}
  $ruleKeys.Add($id,$rule)
 }
 if($ruleKeys.Count -eq 0){throw 'Empty rule collection'}
 $maps=@{}
 foreach($kind in @('Application','Address','Port','InterfaceType','Interface','Service','Security')){
  $map=New-Object 'Collections.Generic.Dictionary[string,object]' ([StringComparer]::Ordinal)
  foreach($filter in @($FilterSets.$kind)){
   $id=[string]$filter.InstanceID
   if([string]::IsNullOrWhiteSpace($id) -or -not $ruleKeys.ContainsKey($id) -or $map.ContainsKey($id)){throw ('Missing, foreign or ambiguous '+$kind+' filter association')}
   $map.Add($id,$filter)
  }
  if($map.Count -ne $ruleKeys.Count){throw ('Incomplete '+$kind+' filter coverage')}
  $maps[$kind]=$map
 }
 foreach($rule in @($Rules)){
  $id=[string]$rule.InstanceID
  $a=$maps.Application[$id];$d=$maps.Address[$id];$p=$maps.Port[$id];$t=$maps.InterfaceType[$id];$i=$maps.Interface[$id];$s=$maps.Service[$id];$z=$maps.Security[$id]
  $scope=[pscustomobject]@{Name=$rule.Name;Enabled=[string]$rule.Enabled;Action=[string]$rule.Action;Direction=[string]$rule.Direction;Profile=[string]$rule.Profile;Program=$a.Program;Package=[string]$a.Package;Protocol=[string]$p.Protocol;LocalPort=[string]$p.LocalPort;RemotePort=[string]$p.RemotePort;LocalAddress=@($d.LocalAddress);RemoteAddress=@($d.RemoteAddress);InterfaceType=[string]$t.InterfaceType;InterfaceAlias=@($i.InterfaceAlias);Service=[string]$s.Service;Authentication=[string]$z.Authentication;LocalUser=[string]$z.LocalUser;RemoteUser=[string]$z.RemoteUser;RemoteMachine=[string]$z.RemoteMachine}
  [pscustomobject]@{Rule=$rule;Scope=$scope}
 }
}
function Get-ClaudeBoundaryRuleStates($Rules){
 # Associated pipeline reads preserve the ActiveStore rule objects and ordinary-user access.
 # Do not replace this with an unrestricted global filter scan or positional array joins.
 $filters=[pscustomobject]@{
  Application=@($Rules|Get-NetFirewallApplicationFilter -ErrorAction Stop)
  Address=@($Rules|Get-NetFirewallAddressFilter -ErrorAction Stop)
  Port=@($Rules|Get-NetFirewallPortFilter -ErrorAction Stop)
  InterfaceType=@($Rules|Get-NetFirewallInterfaceTypeFilter -ErrorAction Stop)
  Interface=@($Rules|Get-NetFirewallInterfaceFilter -ErrorAction Stop)
  Service=@($Rules|Get-NetFirewallServiceFilter -ErrorAction Stop)
  Security=@($Rules|Get-NetFirewallSecurityFilter -ErrorAction Stop)
 }
 ConvertTo-ClaudeBoundaryRuleStates $Rules $filters
}

function Get-ClaudeBoundaryRuleStatus($Manifest,$Firefox){
 $watch=[Diagnostics.Stopwatch]::StartNew()
 try{
  $profiles=@(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop)
  if($profiles.Count -ne 3 -or @($profiles|Where-Object {$_.Enabled -ne $true -or [string]$_.AllowLocalFirewallRules -eq 'False'}).Count -or @(Get-Service MpsSvc,BFE -ErrorAction Stop|Where-Object Status -ne Running).Count){throw 'Windows filtering not ready'}
  $expected=@(@($Manifest.Programs|ForEach-Object {@{Name=$_.RuleName;Program=$_.Path}})+@($Firefox.Rules|Where-Object Role -eq Browser|ForEach-Object {@{Name=$_.Name;Program=$_.Program}}))
  $approvedCount=@($Manifest.Programs).Count+@($Firefox.Rules|Where-Object Role -eq 'Browser').Count
  if($approvedCount -lt 3 -or $approvedCount -gt 128 -or $expected.Count -ne $approvedCount -or @($expected|ForEach-Object Name|Sort-Object -Unique).Count -ne $approvedCount -or @($expected|ForEach-Object Program|Sort-Object -Unique).Count -ne $approvedCount){throw 'Approved boundary inventory is outside bounded unique scope'}
  $rules=@(Get-NetFirewallRule -PolicyStore ActiveStore -Group @($Manifest.Group,$Firefox.Group) -ErrorAction Stop)
  $states=@(Get-ClaudeBoundaryRuleStates $rules)
  foreach($item in $expected){
    # 不用 $matches：它是 PowerShell 自动变量，任何 -match 都会改写它。
    $ruleHits=@($states|Where-Object {$_.Rule.Name -ceq $item.Name})
    if($ruleHits.Count -ne 1 -or -not (Test-ClaudeBoundaryEffectiveRule $ruleHits[0].Rule $ruleHits[0].Scope $item.Program $states)){throw ('Effective complete application boundary unverified: '+$item.Name)}
  }
  if($watch.Elapsed.TotalSeconds -gt 12){throw 'Rule verification exceeded heartbeat budget'}
  [pscustomobject]@{Healthy=$true;Code='ok';Count=$expected.Count;CheckedUtc=[datetime]::UtcNow.ToString('o');ElapsedMs=$watch.ElapsedMilliseconds;Scope='approved generation Firefox/Desktop/native CLI complete nonloopback rules in ActiveStore; old block rules retained; no VM claim'}
 }catch{[pscustomobject]@{Healthy=$false;Code='effective-rules-unverified';Reason=$_.Exception.Message;CheckedUtc=[datetime]::UtcNow.ToString('o');ElapsedMs=$watch.ElapsedMilliseconds}}
}
function Stop-ClaudeBoundaryProcess($Target){
 $code='identity-unverified';$process=$null
 try{
  $process=Get-Process -Id ([int]$Target.Id) -ErrorAction Stop
  if($process.Path -cne $Target.Path -or $process.StartTime.ToUniversalTime().Ticks -ne $Target.StartTime.ToUniversalTime().Ticks){$code='identity-changed';throw 'Target identity changed'}
  $code='stop-failed';Stop-Process -InputObject $process -Force -ErrorAction Stop
  if(-not $process.WaitForExit(2000)){$code='exit-unconfirmed';throw 'Exit deadline'}
  [pscustomobject]@{Confirmed=$true;Code='exited';Pid=$Target.Id}
 }catch{[pscustomobject]@{Confirmed=$false;Code=$code;Pid=$Target.Id}}
}
function Get-ClaudeBoundaryInventoryStatus($Manifest,$Firefox,[bool]$VerifyHashes=$false,[string]$TrustRoot='',[string]$CodeRoot='',$Context=$null){
 $op=if($VerifyHashes){'VerifyHashes'}else{'Inventory'}
 if($Context){return (Invoke-ClaudeAdmissionCheck -Context $Context -Operation $op)}
 if($TrustRoot){
  $cr=if($CodeRoot){$CodeRoot}else{$PSScriptRoot}
  try{
   if([IO.Path]::GetFullPath($cr).TrimEnd('\') -ieq [IO.Path]::GetFullPath($TrustRoot).TrimEnd('\')){
    return (Invoke-ClaudeAdmissionCheck $TrustRoot $op)
   }
   $settings=Read-SwitcherJson (Join-Path $TrustRoot 'guard-settings.json')
   $admissionModule=Join-Path $cr 'GuardAdmission.ps1'
   $expectedHash=[string](Get-ClaudeBoundaryProp $settings 'AdmissionModuleHash')
   if($expectedHash -cnotmatch '^[A-F0-9]{64}$'){throw 'Admission module seal missing or changed'}
   $admSt=[IO.File]::Open($admissionModule,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
   try{
    $sha=[Security.Cryptography.SHA256]::Create();try{$admAct=([BitConverter]::ToString($sha.ComputeHash($admSt))).Replace('-','')}finally{$sha.Dispose()}
    if($admAct -cne $expectedHash){throw 'Admission module seal missing or changed'}
    . $admissionModule
    return (Get-ClaudeAdmissionInventoryStatus $TrustRoot $settings $VerifyHashes)
   }finally{$admSt.Dispose()}
  }catch{
   return [pscustomobject]@{Healthy=$false;Code='admission-unverified';ExpectedCount=0;Reason=$_.Exception.Message;NeedsRepair=$true;HashesVerified=$false}
  }
 }
 return (Invoke-ClaudeAdmissionCheck $PSScriptRoot $op)
}
function Get-ClaudeBoundaryUserRoot{
 $known=[Environment]::GetFolderPath([Environment+SpecialFolder]::UserProfile)
 if($known -cnotmatch '^[A-Za-z]:\\' -or -not [string]::Equals($env:USERPROFILE,$known,[StringComparison]::OrdinalIgnoreCase)){throw 'current-user-folder-unverified'}
 Join-Path $known '.claude-switcher'
}
function Start-ClaudeBoundaryScan {
    <#
    边界扫描 worker。两种调用形式：
      -Base <path>     旧安装：模块、清单、设置全部来自同一 Base
      -Context <ctx>   新安装：模块来自 CodeRoot，清单/设置来自 TrustRoot

    子进程显式接收四根与绑定摘要；父进程用同一绑定校验返回结果，
    避免把别的安装的扫描结果当成本安装的。
    #>
    [CmdletBinding(DefaultParameterSetName='Base')]
    param(
        [Parameter(ParameterSetName='Base',Position=0)][string]$Base,
        [Parameter(ParameterSetName='Context',Mandatory=$true)]$Context,
        [Parameter(ParameterSetName='Base',Position=1,Mandatory=$true)]
        [Parameter(ParameterSetName='Context',Mandatory=$true)]
        [string]$ModuleHash,
        [Parameter(ParameterSetName='Base',Position=2,Mandatory=$true)]
        [Parameter(ParameterSetName='Context',Mandatory=$true)]
        [string]$Nonce,
        [Parameter(ParameterSetName='Base',Position=3)]
        [Parameter(ParameterSetName='Context')]
        [bool]$VerifyHashes,
        [Parameter(ParameterSetName='Base',Position=4)]
        [Parameter(ParameterSetName='Context')]
        [ValidateSet(35,90)][int]$DeadlineSeconds=35
    )

    if ($PSCmdlet.ParameterSetName -eq 'Context') {
        Assert-CGContext -Context $Context
        $codePath  = [string]$Context['CodeRoot']
        $trustPath = [string]$Context['TrustRoot']
        $binding   = [string]$Context['BindingDigest']
        $installId = [string]$Context['InstallId']
        $generation = [string]$Context['Generation']
    } else {
        if($Base -cne (Get-ClaudeBoundaryUserRoot)){throw 'Unsupported boundary worker scope'}
        $codePath = $Base; $trustPath = $Base
        $binding = '' ; $installId = '' ; $generation = ''
    }
    if($ModuleHash -notmatch '^[A-F0-9]{64}$' -or $Nonce -notmatch '^[a-f0-9]{32}$'){throw 'Unsupported boundary worker scope'}

    Start-Job -ArgumentList $codePath,$trustPath,$ModuleHash,$Nonce,$VerifyHashes,$DeadlineSeconds,$binding,$installId,$generation -ScriptBlock {
        param($CodeRoot,$TrustRoot,$ExpectedHash,$RunNonce,$CheckHashes,$ScanLimit,$BindingDigest,$InstallId,$Generation)
        $ErrorActionPreference='Stop'
        $bSet=[IO.File]::ReadAllText((Join-Path $TrustRoot 'guard-settings.json'),[Text.Encoding]::UTF8).TrimStart([char]0xFEFF)|ConvertFrom-Json
        $bStreams=New-Object Collections.Generic.List[object]
        try{
         foreach($pair in @(@('SwitcherHealth.ps1','SwitcherHealthModuleHash',$null),@('ClaudeEntry.ps1','ClaudeEntryModuleHash',$null),@('GuardBoundary.ps1','',$ExpectedHash))){
          $p=Join-Path $CodeRoot $pair[0]
          $exp=if($pair[2]){$pair[2]}else{$sp=$bSet.PSObject.Properties[$pair[1]];if($sp){[string]$sp.Value}else{''}}
          if($exp -cnotmatch '^[A-F0-9]{64}$'){throw 'Worker module changed'}
          $st=[IO.File]::Open($p,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read);$bStreams.Add($st)
          $sha=[Security.Cryptography.SHA256]::Create();try{$act=([BitConverter]::ToString($sha.ComputeHash($st))).Replace('-','')}finally{$sha.Dispose()}
          if($act -cne $exp){throw 'Worker module changed'}
          . $p
         }
        }finally{foreach($st in $bStreams){$st.Dispose()}}
        $m=Get-ClaudeProtectedManifest $TrustRoot;$fx=Read-SwitcherJson (Join-Path $TrustRoot 'protected-firefox.json')
        $rules=Get-ClaudeBoundaryRuleStatus $m $fx;$inventory=Get-ClaudeBoundaryInventoryStatus $m $fx $CheckHashes -TrustRoot $TrustRoot -CodeRoot $CodeRoot
        [pscustomobject]@{Nonce=$RunNonce;ModuleHash=$ExpectedHash;DeadlineSeconds=$ScanLimit;Healthy=($rules.Healthy -and $inventory.Healthy);ExpectedCount=@($m.Programs).Count+@($fx.Rules|Where-Object Role -eq 'Browser').Count;Rules=$rules;Inventory=$inventory;CheckedUtc=[datetime]::UtcNow.ToString('o');BindingDigest=$BindingDigest;InstallId=$InstallId;Generation=$Generation}
    }
}
function Test-ClaudeBoundaryScanResult {
    <#
    校验 worker 返回结果。新增可选 ExpectedBinding/ExpectedInstallId/ExpectedGeneration：
    传入时要求结果自报的绑定与父进程上下文一致，防止跨安装混用扫描结果。
    #>
    param(
        $Result,
        [string]$Nonce,
        [string]$ModuleHash,
        [datetime]$StartedUtc,
        [ValidateSet(35,90)][int]$DeadlineSeconds=35,
        [int]$ExpectedCount=24,
        [string]$ExpectedBinding='',
        [string]$ExpectedInstallId='',
        [string]$ExpectedGeneration=''
    )
 try{
  $at=([datetime]$Result.CheckedUtc).ToUniversalTime();$now=[datetime]::UtcNow
  if($Result.Healthy -isnot [bool] -or $Result.Rules.Healthy -isnot [bool] -or $Result.Inventory.Healthy -isnot [bool]){return $false}
  if($ExpectedCount -lt 3 -or $ExpectedCount -gt 128){return $false}
  # 绑定一致性：父进程给了期望值就必须匹配，否则视为别的安装的结果。
  if($ExpectedBinding -and $Result.BindingDigest -cne $ExpectedBinding){return $false}
  if($ExpectedInstallId -and $Result.InstallId -cne $ExpectedInstallId){return $false}
  if($ExpectedGeneration -and $Result.Generation -cne $ExpectedGeneration){return $false}
  if($Result.Healthy -and ($Result.Rules.Count -ne $ExpectedCount -or ($Result.ExpectedCount -and $Result.ExpectedCount -ne $ExpectedCount) -or ([datetime]$Result.Rules.CheckedUtc).ToUniversalTime() -lt $StartedUtc.ToUniversalTime() -or ([datetime]$Result.Inventory.CheckedUtc).ToUniversalTime() -lt $StartedUtc.ToUniversalTime())){return $false}
  return ($Result.Nonce -ceq $Nonce -and $Result.ModuleHash -ceq $ModuleHash -and $Result.DeadlineSeconds -eq $DeadlineSeconds -and $at -ge $StartedUtc.ToUniversalTime() -and ($at-$StartedUtc.ToUniversalTime()).TotalSeconds -le $DeadlineSeconds -and $at -le $now.AddSeconds(2) -and ($now-$at).TotalSeconds -le 90 -and $Result.Healthy -eq ($Result.Rules.Healthy -and $Result.Inventory.Healthy))
 }catch{return $false}
}
function Get-ClaudeBoundaryHashCheckRequired($Monitor,[bool]$Dirty){return ($Dirty -or -not $Monitor -or $Monitor.Reliable -ne $true)}
function Assert-ClaudeBoundaryFrozenFirewall($Groups){
 $expected=@{'ClaudeNoDirect-20261026'=17;'ClaudeNoDirect-v3-20261026'=14;'ClaudeNoDirect-Entries-20261026'=10}
 if(@($Groups).Count -ne 3){throw 'Frozen firewall evidence must contain exactly three groups'}
 $seen=@{}
 foreach($g in @($Groups)){if(-not $expected.ContainsKey([string]$g.Group) -or $seen.ContainsKey([string]$g.Group) -or [int]$g.Count -ne $expected[$g.Group] -or [string]::IsNullOrWhiteSpace([string]$g.Fingerprint)){throw 'Frozen firewall group, count or scope differs'};$seen[$g.Group]=$true}
}
