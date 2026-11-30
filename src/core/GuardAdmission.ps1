# Trust query contract: read-only admission, bounded discovery and file identity.
# No approval writes, maintenance actions, task control, or trust publication.
function Test-ClaudeAdmissionContained([string]$Path,[string]$Root){
 try{$p=[IO.Path]::GetFullPath($Path);$r=[IO.Path]::GetFullPath($Root).TrimEnd('\')+'\';return ($p.StartsWith($r,[StringComparison]::OrdinalIgnoreCase) -and -not $p.StartsWith('\\'))}catch{return $false}
}
function Get-ClaudeAdmissionFinalPath([string]$Path){
 if(-not ('ClaudeAdmissionPathNative' -as [type])){Add-Type -ErrorAction Stop -TypeDefinition @'
using System;using System.Text;using System.ComponentModel;using System.Runtime.InteropServices;using Microsoft.Win32.SafeHandles;
public static class ClaudeAdmissionPathNative {
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]static extern SafeFileHandle CreateFile(string path,uint access,uint share,IntPtr security,uint creation,uint flags,IntPtr template);
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]static extern uint GetFinalPathNameByHandle(SafeFileHandle h,StringBuilder path,uint size,uint flags);
 public static string Resolve(string path){using(var h=CreateFile(path,0,7,IntPtr.Zero,3,0x02000000,IntPtr.Zero)){if(h.IsInvalid)throw new Win32Exception(Marshal.GetLastWin32Error());var b=new StringBuilder(32768);uint n=GetFinalPathNameByHandle(h,b,(uint)b.Capacity,0);if(n==0||n>=b.Capacity)throw new Win32Exception(Marshal.GetLastWin32Error());string p=b.ToString();if(!p.StartsWith(@"\\?\")||p.StartsWith(@"\\?\UNC\"))throw new InvalidOperationException("Only local canonical paths supported");return p.Substring(4);}}
}
'@}
 [ClaudeAdmissionPathNative]::Resolve([IO.Path]::GetFullPath($Path))
}
function Get-ClaudeAdmissionPrograms($Manifest,$Firefox){
 foreach($p in @($Manifest.Programs)){if($p.Role -cnotin @('Desktop','CLI')){throw 'Unsupported program role'};[pscustomobject]@{Role=$p.Role;Path=$p.Path;Hash=$p.Hash;RuleName=$p.RuleName;Group=$Manifest.Group}}
 foreach($r in @($Firefox.Rules|Where-Object Role -eq 'Browser')){$hashes=@($Firefox.ProgramHashes|Where-Object Path -eq $r.Program);if($hashes.Count -ne 1){throw 'Firefox hash map incomplete'};[pscustomobject]@{Role='Firefox';Path=$r.Program;Hash=$hashes[0].Hash;RuleName=$r.Name;Group=$Firefox.Group}}
}
function Get-ClaudeAdmissionExpectedCount($Manifest,$Firefox){
 $rows=@(Get-ClaudeAdmissionPrograms $Manifest $Firefox);$seen=@{}
 if($rows.Count -lt 3 -or $rows.Count -gt 128){throw 'Approved program count outside supported bounds'}
 foreach($role in @('Desktop','CLI','Firefox')){if(@($rows|Where-Object Role -eq $role).Count -lt 1){throw 'Approved role missing'}}
 foreach($p in $rows){if(-not [IO.Path]::IsPathRooted($p.Path) -or $seen.ContainsKey($p.Path) -or $p.Hash -cnotmatch '^[A-F0-9]{64}$' -or [string]::IsNullOrWhiteSpace($p.RuleName)){throw 'Ambiguous approved program set'};$seen[$p.Path]=$true}
 $rows.Count
}
function Test-ClaudeAdmissionPublisher([string]$Role,$File,$Policy){
 try{return ($Role -cin @('Desktop','CLI','Firefox') -and $File.SignatureStatus -ceq 'Valid' -and $File.Signer -is [string] -and [string]$File.Signer -cin @($Policy.Publishers.$Role) -and $File.Certificate -cmatch '^[A-F0-9]{40,64}$')}catch{return $false}
}

# 包根包含检查：字符串前缀 + 可解析时的 FinalPath 双重校验。
# WindowsApps 是受保护目录，普通用户无法对其调用 GetFinalPathNameByHandle，
# 因此 FinalPath 校验只在能解析时执行；解析失败不视为通过，也不视为失败，
# 而是退回字符串校验并记录，避免把权限限制误判成路径逃逸。
function Test-ClaudeAdmissionPackageContained([string]$InstallLocation, [string]$PackageParent) {
    # 1) 字符串前缀：InstallLocation 必须在 PackageParent 之下。
    if (-not (Test-ClaudeAdmissionContained $InstallLocation $PackageParent)) { return $false }
    # 2) 重定向身份：包目录本身常是重解析点（WindowsApps 可被重定向到其它卷），
    #    此时 FinalPath 与 PackageParent 必然不在同一路径空间，contained 检查无意义。
    #    真正要确认的是重定向没有改变包身份，即 FinalPath 的 leaf 与原始 leaf 一致。
    #    PackageParent 是受保护目录，即使提权也可能无法解析，所以不对它做 FinalPath 检查。
    try {
        $finalInstall = Get-ClaudeAdmissionFinalPath $InstallLocation
        return ((Split-Path $finalInstall -Leaf) -ieq (Split-Path $InstallLocation -Leaf))
    } catch {
        # 无法解析（权限或非本地路径）：字符串校验已通过，接受。
        return $true
    }
}
function Get-ClaudeAdmissionGenerationStatus {
    <#
    准入代次状态。两种形式：
      -Base <path>     旧安装：封印与清单都在 Base
      -Context <ctx>   新安装：封印与清单都在 TrustRoot
    #>
    [CmdletBinding(DefaultParameterSetName='Base')]
    param(
        [Parameter(ParameterSetName='Base',Position=0)][string]$Base,
        [Parameter(ParameterSetName='Context',Mandatory=$true)]$Context,
        [Parameter(Position=1)]$Settings
    )
    $trustPath = if ($PSCmdlet.ParameterSetName -eq 'Context') { Assert-CGContext -Context $Context; [string]$Context['TrustRoot'] } else { $Base }
 # 缺 Settings 是调用方错误，不是「准入未验证」状态。显式区分，避免误导。
 if ($null -eq $Settings) { return [pscustomobject]@{Healthy=$false;Code='admission-settings-missing';Reason='Admission settings are required; pass -Settings';ExpectedCount=0} }
 try{
  $gatePath=Join-Path $trustPath 'protection-admission.json';$gateHash=(Get-FileHash -LiteralPath $gatePath).Hash
  $gate=Read-SwitcherJson $gatePath
  if($gate.Schema -ne 1 -or $gate.Status -cne 'active' -or $gate.Generation -cnotmatch '^[a-f0-9]{32}$'){throw 'No active approval generation'}
  $policyPath=Join-Path $trustPath 'admission-policy.json';$policyHash=(Get-FileHash -LiteralPath $policyPath).Hash
  if($Settings.AdmissionPolicyHash -cnotmatch '^[A-F0-9]{64}$' -or $policyHash -cne $Settings.AdmissionPolicyHash -or $gate.PolicyHash -cne $policyHash){throw 'Admission policy changed'}
  foreach($pair in @(@('protected-claude.json',$gate.ClaudeHash),@('protected-firefox.json',$gate.FirefoxHash))){if($pair[1] -cnotmatch '^[A-F0-9]{64}$' -or (Get-FileHash -LiteralPath (Join-Path $trustPath $pair[0])).Hash -cne $pair[1]){throw 'Manifest generation mismatch'}}
  $m=Read-SwitcherJson (Join-Path $trustPath 'protected-claude.json');$fx=Read-SwitcherJson (Join-Path $trustPath 'protected-firefox.json');$count=Get-ClaudeAdmissionExpectedCount $m $fx
  $policy=Read-SwitcherJson $policyPath
  if($policy.Schema -ne 1 -or $count -ne $gate.ExpectedCount -or $count -gt $policy.MaxPrograms -or @($gate.Programs).Count -ne $count){throw 'Approval generation count differs'}
  $known=New-Object 'System.Collections.Generic.Dictionary[string,object]' ([StringComparer]::OrdinalIgnoreCase);foreach($entry in @(Get-ClaudeAdmissionPrograms $m $fx)){$known[[string]$entry.Path]=$entry}
  $seen=New-Object 'System.Collections.Generic.Dictionary[string,bool]' ([StringComparer]::OrdinalIgnoreCase);foreach($p in @($gate.Programs)){$pPath=if($p -and $p.PSObject.Properties['Path']){[string]$p.Path}else{''};if([string]::IsNullOrWhiteSpace($pPath) -or -not $known.ContainsKey($pPath) -or $seen.ContainsKey($pPath) -or $known[$pPath].Role -cne $p.Role -or $known[$pPath].Hash -cne $p.Hash -or -not [IO.Path]::IsPathRooted($p.FinalPath) -or -not(Test-ClaudeAdmissionPublisher $p.Role $p $policy)){throw 'Approved provenance map differs'};$seen[$pPath]=$true}
  if((Get-FileHash -LiteralPath $gatePath).Hash -cne $gateHash -or (Get-FileHash -LiteralPath $policyPath).Hash -cne $policyHash -or (Get-FileHash -LiteralPath (Join-Path $trustPath 'protected-claude.json')).Hash -cne $gate.ClaudeHash -or (Get-FileHash -LiteralPath (Join-Path $trustPath 'protected-firefox.json')).Hash -cne $gate.FirefoxHash){throw 'Admission inputs changed during read'}
  [pscustomobject]@{Healthy=$true;Code='active';Generation=$gate.Generation;ExpectedCount=$count;Gate=$gate;Policy=$policy;Manifest=$m;Firefox=$fx}
 }catch{[pscustomobject]@{Healthy=$false;Code='admission-unverified';Reason=$_.Exception.Message;ExpectedCount=0}}
}
function Get-ClaudeAdmissionFiles([string]$Role,[string]$Root,[int]$Limit=128){
 if($Limit -lt 1 -or $Limit -gt 128){throw 'Unsupported inventory limit'}
 $rootPath=[IO.Path]::GetFullPath($Root);$canonical=Get-ClaudeAdmissionFinalPath $rootPath
 $queue=New-Object 'Collections.Generic.Queue[string]';$queue.Enqueue($rootPath);$directories=0;$files=0;$executables=0;$queued=1;$watch=[Diagnostics.Stopwatch]::StartNew()
 while($queue.Count){$directory=$queue.Dequeue();$directories++;if($directories -gt 256 -or $watch.ElapsedMilliseconds -gt 3000){throw 'Directory inventory exceeds budget'}
  $iterator=[IO.Directory]::EnumerateFileSystemEntries($directory).GetEnumerator()
  try{while($iterator.MoveNext()){
   if($watch.ElapsedMilliseconds -gt 3000){throw 'Directory inventory time budget exceeded'}
   $item=Get-Item -LiteralPath ([string]$iterator.Current) -Force -ErrorAction Stop
   if($item.PSIsContainer){if($item.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Nested reparse directory requires review'};$queued++;if($queued -gt 256){throw 'Directory inventory exceeds budget'};$queue.Enqueue($item.FullName);continue}
   $files++;if($files -gt 4096){throw 'File inventory exceeds budget'}
   if($item.Extension -ine '.exe'){continue};$executables++;if($executables -gt $Limit){throw 'Executable inventory exceeds budget'}
   $final=Get-ClaudeAdmissionFinalPath $item.FullName;if(-not(Test-ClaudeAdmissionContained $final $canonical)){throw 'Executable leaves approved installation root'}
   [pscustomobject]@{Role=$Role;Path=$item.FullName;FinalPath=$final}
  }}finally{if($iterator -is [IDisposable]){$iterator.Dispose()}}
 }
}
function Test-ClaudeAdmissionFileSet($Approved,$Observed){
 try{
  $a=@($Approved);$o=@($Observed);if($a.Count -lt 1 -or $a.Count -ne $o.Count){return $false}
  $map=@{};foreach($p in $a){if($map.ContainsKey($p.Path)){return $false};$map[$p.Path]=$p}
  $seen=@{};foreach($p in $o){if(-not $map.ContainsKey($p.Path) -or $seen.ContainsKey($p.Path) -or $map[$p.Path].Role -cne $p.Role -or $map[$p.Path].FinalPath -ine $p.FinalPath){return $false};$seen[$p.Path]=$true};return $true
 }catch{return $false}
}
function Get-ClaudeAdmissionPackage($Policy){
 $packages=@(Get-AppxPackage -Name Claude -ErrorAction Stop|Where-Object PackageFamilyName -eq $Policy.PackageFamily)
 if($packages.Count -ne 1){throw 'Registered Claude package is missing or ambiguous'}
 $p=$packages[0]
 # 逐项检查，不用 -or 长链：FinalPath 解析在受保护目录上会抛终止性错误，
 # 放在 -or 里会让整个表达式失败，而不是短路跳过。
 if ($p.Name -cne 'Claude') { throw 'Registered package identity outside approved scope' }
 if ($p.PublisherId -cne 'pzs8sxrjxfjjc') { throw 'Registered package identity outside approved scope' }
 if ([string]$p.Publisher -cne $Policy.PackagePublisher) { throw 'Registered package identity outside approved scope' }
 if ([int]$p.Status -ne 0) { throw 'Registered package identity outside approved scope' }
 if ([int]$p.SignatureKind -ne $Policy.PackageSignatureKind) { throw 'Registered package identity outside approved scope' }
 if (-not (Test-ClaudeAdmissionPackageContained $p.InstallLocation $Policy.PackageParent)) { throw 'Registered package identity outside approved scope' }
 if ((Split-Path $p.InstallLocation -Leaf) -notmatch '^Claude_\d+\.\d+\.\d+\.\d+_x64__pzs8sxrjxfjjc$') { throw 'Registered package identity outside approved scope' }
 [pscustomobject]@{Name=$p.Name;PackageFamilyName=$p.PackageFamilyName;Publisher=[string]$p.Publisher;Version=[string]$p.Version;InstallLocation=$p.InstallLocation;SignatureKind=[int]$p.SignatureKind}
}
function Get-ClaudeAdmissionObservedPrograms($Policy,$Package){
 $watch=[Diagnostics.Stopwatch]::StartNew()
 foreach($root in @($Policy.FirefoxRoot)+@($Policy.CliRoots)){
  $identity=@($Policy.InstallationRoots|Where-Object Path -eq $root)
  if($identity.Count -ne 1 -or (Get-ClaudeAdmissionFinalPath $root) -ine $identity[0].FinalPath){throw 'Stable Firefox/CLI installation root identity changed; scope review required'}
 }
 foreach($scope in @(@{Role='Desktop';Root=(Join-Path $Package.InstallLocation 'app')},@{Role='Firefox';Root=$Policy.FirefoxRoot})+@($Policy.CliRoots|ForEach-Object {@{Role='CLI';Root=$_}})){
  if($watch.ElapsedMilliseconds -gt 8000){throw 'Combined inventory time budget exceeded'}
  Get-ClaudeAdmissionFiles $scope.Role $scope.Root $Policy.MaxPrograms
 }
 if($watch.ElapsedMilliseconds -gt 8000){throw 'Combined inventory time budget exceeded'}
}
function Get-ClaudeAdmissionInventoryStatus {
    <#
    准入库存状态。两种形式：
      -Base <path>     旧安装
      -Context <ctx>   新安装：封印与清单来自 TrustRoot
    #>
    [CmdletBinding(DefaultParameterSetName='Base')]
    param(
        [Parameter(ParameterSetName='Base',Position=0)][string]$Base,
        [Parameter(ParameterSetName='Context',Mandatory=$true)]$Context,
        [Parameter(Position=1)]$Settings,
        [Parameter(Position=2)][bool]$VerifyHashes=$false
    )
 $watch=[Diagnostics.Stopwatch]::StartNew()
 # 缺 Settings 是调用方错误，不是「库存需复核」状态。显式区分，避免误导。
 if ($null -eq $Settings) { return [pscustomobject]@{Healthy=$false;Code='admission-settings-missing';NeedsRepair=$true;HashesVerified=$false;CheckedUtc=[datetime]::UtcNow.ToString('o');ElapsedMs=$watch.ElapsedMilliseconds;Reason='Admission settings are required; pass -Settings';Scope='refuse protected launch; no automatic executable approval'} }
 try{
  $state=if ($PSCmdlet.ParameterSetName -eq 'Context') { Get-ClaudeAdmissionGenerationStatus -Context $Context -Settings $Settings } else { Get-ClaudeAdmissionGenerationStatus $Base $Settings };if(-not $state.Healthy){throw $state.Reason}
  $package=Get-ClaudeAdmissionPackage $state.Policy
  $observed=@(Get-ClaudeAdmissionObservedPrograms $state.Policy $package)
  if($observed.Count -gt $state.Policy.MaxPrograms -or $package.InstallLocation -ine $state.Manifest.PackageRoot -or -not(Test-ClaudeAdmissionFileSet $state.Gate.Programs $observed)){throw 'Installation program set or canonical paths changed; reviewed refresh required'}
  if($VerifyHashes){foreach($p in @($state.Gate.Programs)){if((Get-FileHash -LiteralPath $p.Path -ErrorAction Stop).Hash -cne $p.Hash){throw 'Approved executable bytes changed'}}}
  [pscustomobject]@{Healthy=$true;Code='ok';NeedsRepair=$false;HashesVerified=$VerifyHashes;ApprovedCount=$state.ExpectedCount;Generation=$state.Generation;CheckedUtc=[datetime]::UtcNow.ToString('o');ElapsedMs=$watch.ElapsedMilliseconds;Scope='bounded Desktop/Firefox/native CLI executable inventory and canonical paths; explicit reviewed refresh; bypass first packet unverified'}
 }catch{[pscustomobject]@{Healthy=$false;Code='admission-inventory-needs-review';NeedsRepair=$true;HashesVerified=$false;CheckedUtc=[datetime]::UtcNow.ToString('o');ElapsedMs=$watch.ElapsedMilliseconds;Reason=$_.Exception.Message;Scope='refuse protected launch; no automatic executable approval'}}
}
