# Guard execution and bounded scan coordination. Read-only observations live in GuardBoundaryQuery.ps1.
# The caller verifies this module and its query dependency before dot-sourcing.
function Initialize-ClaudeBoundaryExecutionNative {
 if('ClaudeBoundaryExecution' -as [type]){return}
 Add-Type -ReferencedAssemblies @([System.Management.Automation.Job].Assembly.Location,'System.dll') -TypeDefinition @'
using System;using System.Management.Automation;using System.Threading.Tasks;
public static class ClaudeBoundaryExecution { public static Task StopScanAsync(Job job){return Task.Factory.StartNew(()=>job.StopJob());} }
'@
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
        $GuardMaintenanceQueryModuleHash=[string]$bSet.GuardMaintenanceQueryModuleHash
        $bStreams=New-Object Collections.Generic.List[object]
        try{
         foreach($pair in @(@('GuardMaintenanceQuery.ps1','GuardMaintenanceQueryModuleHash',$null),@('SwitcherHealth.ps1','SwitcherHealthModuleHash',$null),@('GuardEntryQuery.ps1','GuardEntryQueryModuleHash',$null),@('GuardBoundaryQuery.ps1','GuardBoundaryQueryModuleHash',$null),@('GuardBoundary.ps1','',$ExpectedHash))){
          $p=Join-Path $CodeRoot $pair[0]
          $exp=if($pair[2]){$pair[2]}else{$sp=$bSet.PSObject.Properties[$pair[1]];if($sp){[string]$sp.Value}else{''}}
          if($exp -cnotmatch '^[A-F0-9]{64}$'){throw 'Worker module changed'}
          $st=[IO.File]::Open($p,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read);$bStreams.Add($st)
          $sha=[Security.Cryptography.SHA256]::Create();try{$act=([BitConverter]::ToString($sha.ComputeHash($st))).Replace('-','')}finally{$sha.Dispose()}
          if($act -cne $exp){throw 'Worker module changed'}
          if($pair[0] -ceq 'SwitcherHealth.ps1'){. $p -MaintenanceTrustRoot $TrustRoot}else{. $p}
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
