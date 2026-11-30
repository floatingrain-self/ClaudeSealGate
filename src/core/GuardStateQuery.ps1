# Read-only continuity state and identity observation. Maintenance intent is independently sealed.
# No task stop/start, maintenance writes, or recovery mutations.
# Independent liveness recovery. No top-level mutations or network repairs.
# GuardMaintenanceQuery is loaded by SwitcherHealth through its verified module loader.
# Get-ClaudeContinuityHash, Get-ClaudeContinuityTaskShape, Format-ClaudeContinuityRoot,
# Assert-ClaudeContinuitySafeAncestors, ConvertTo-ClaudeContinuityUtc, and
# Read-ClaudeContinuityJson are provided by GuardMaintenanceQuery.ps1.
function Read-ClaudeContinuityPolicy {
    <#
    读看护策略。两种形式：
      -Base <path>     旧安装：模块、设置、策略全在 Base
      -CodeRoot/-TrustRoot  新安装：模块在 CodeRoot，设置与策略在 TrustRoot
    策略内 Base 字段比对的是 TrustRoot（策略与设置同源）。
    #>
    [CmdletBinding(DefaultParameterSetName='Base')]
    param(
        [Parameter(ParameterSetName='Base',Position=0)][string]$Base,
        [Parameter(ParameterSetName='Roots',Mandatory=$true)][string]$CodeRoot,
        [Parameter(ParameterSetName='Roots',Mandatory=$true)][string]$TrustRoot
    )
 if ($PSCmdlet.ParameterSetName -eq 'Roots') { $codePath=$CodeRoot; $trustPath=$TrustRoot } else { $codePath=$Base; $trustPath=$Base }
 $codeNorm=Format-ClaudeContinuityRoot $codePath
 $baseFull=Format-ClaudeContinuityRoot $trustPath;Assert-ClaudeContinuitySafeAncestors $baseFull 'Continuity TrustRoot';Assert-ClaudeContinuitySafeAncestors $codeNorm 'Continuity CodeRoot'
 $settings=Read-SwitcherJson (Join-Path $trustPath 'guard-settings.json');$path=Join-Path $trustPath 'guard-continuity-policy.json'
 if($settings.ContinuityModuleHash -cnotmatch '^[A-F0-9]{64}$' -or (Get-FileHash -LiteralPath (Join-Path $codeNorm 'GuardContinuity.ps1')).Hash -cne $settings.ContinuityModuleHash -or $settings.ContinuityPolicyHash -cnotmatch '^[A-F0-9]{64}$' -or (Get-FileHash -LiteralPath $path).Hash -cne $settings.ContinuityPolicyHash){throw 'Continuity module or policy seal differs'}
 $p=Read-ClaudeContinuityJson $path
 if($p.Schema -ne 1 -or $p.Base -ine $baseFull -or $p.TaskName -notmatch '^(ClaudeBodyguard|ClaudeGuardFixture-[a-f0-9]{32})$' -or $p.TaskShape -cnotmatch '^[A-F0-9]{64}$' -or $p.PowerShellPath -ine (Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe') -or @($p.GuardArguments).Count -lt 8 -or $p.GuardArguments[6] -ine '-File' -or $p.GuardArguments[7] -ine (Join-Path $codeNorm 'claude-bodyguard.ps1')){throw 'Continuity policy identity differs'}
 foreach($pair in @(@('StaleSeconds',2,300),@('StartupGraceSeconds',2,600),@('ConfirmSeconds',1,10),@('StopSeconds',1,15),@('WindowSeconds',120,3600),@('MinAttemptSeconds',2,600),@('MaxAttempts',1,3))){$v=$p.($pair[0]);if(($v -isnot [int] -and $v -isnot [long]) -or $v -lt $pair[1] -or $v -gt $pair[2]){throw 'Continuity timing outside bounds'}}
 if(([int]$p.ConfirmSeconds+[int]$p.StopSeconds) -gt 18){throw 'Continuity timing exceeds host budget'}
 $p
}
function Assert-ClaudeContinuitySources {
    <#
    校验看护依赖的模块封印。两种形式：
      -Base <path>     旧安装：清单与模块都在 Base
      -CodeRoot/-TrustRoot  新安装：清单在 TrustRoot，模块在 CodeRoot
    #>
    [CmdletBinding(DefaultParameterSetName='Base')]
    param(
        [Parameter(ParameterSetName='Base',Position=0)][string]$Base,
        [Parameter(ParameterSetName='Roots',Mandatory=$true)][string]$CodeRoot,
        [Parameter(ParameterSetName='Roots',Mandatory=$true)][string]$TrustRoot
    )
 if ($PSCmdlet.ParameterSetName -eq 'Roots') { $codePath=$CodeRoot; $trustPath=$TrustRoot } else { $codePath=$Base; $trustPath=$Base }
 $m=Read-SwitcherJson (Join-Path $trustPath 'protected-claude.json')
 foreach($name in @('GuardContext.ps1','GuardRuntime.ps1','InstallBinding.ps1','GuardContracts.ps1','GuardStateStore.ps1','GuardModuleLoader.ps1','GuardCoordination.ps1','GuardQuery.ps1','GuardStateQuery.ps1','GuardMaintenanceQuery.ps1','GuardContinuity.ps1','Watch-ClaudeGuard.ps1','Set-GuardMaintenance.ps1','claude-bodyguard.ps1')){
  $rows=@($m.Sources|Where-Object Name -ceq $name);if($rows.Count -ne 1 -or $rows[0].Hash -cnotmatch '^[A-F0-9]{64}$' -or (Get-FileHash -LiteralPath (Join-Path $codePath $name)).Hash -cne $rows[0].Hash){throw ('Continuity dependency seal differs: '+$name)}
 }
}
function Split-ClaudeContinuityCommand([string]$Command){
 if(-not('ClaudeContinuityArguments' -as [type])){Add-Type -ErrorAction Stop -TypeDefinition @'
using System;using System.ComponentModel;using System.Runtime.InteropServices;
public static class ClaudeContinuityArguments {
 [DllImport("shell32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern IntPtr CommandLineToArgvW(string command,out int count);
 [DllImport("kernel32.dll")] static extern IntPtr LocalFree(IntPtr memory);
 public static string[] Split(string command){int count;IntPtr p=CommandLineToArgvW(command,out count);if(p==IntPtr.Zero)throw new Win32Exception(Marshal.GetLastWin32Error());try{var a=new string[count];for(int i=0;i<count;i++)a[i]=Marshal.PtrToStringUni(Marshal.ReadIntPtr(p,i*IntPtr.Size));return a;}finally{LocalFree(p);}}
}
'@}
 [ClaudeContinuityArguments]::Split($Command)
}
function Get-ClaudeContinuityProcesses($Policy,[int]$ExpectedEnginePid=0){
 $matches=@();$verified=$true
 $expected=@($Policy.PowerShellPath)+@($Policy.GuardArguments)
  # 脚本路径取 GuardArguments[7]（-File 后的值），它指向 CodeRoot。
  # 不能用 Join-Path $Policy.Base：新安装 Base=TrustRoot，与 CodeRoot 不同，会永远匹配不到守卫进程。
  $scriptPath=[string]$Policy.GuardArguments[7]
 foreach($p in @(Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" -ErrorAction Stop)){
  if(-not $p.CommandLine -or -not $p.ExecutablePath){if($p.ProcessId -eq $ExpectedEnginePid){$verified=$false};continue}
  $args=@(Split-ClaudeContinuityCommand $p.CommandLine)
  if(@($args|Where-Object {$_ -ieq $scriptPath}).Count -eq 0){continue}
  # 前缀匹配：policy 记录的前 8 项必须逐项相符；新安装允许尾部附加四根参数。
  # 不能要求总数相等，否则 strict 安装（12 项）会被判为不匹配。
  $same=($args.Count -ge $expected.Count -and $p.ExecutablePath -ieq $Policy.PowerShellPath)
  if($same){for($i=0;$i -lt $expected.Count;$i++){if($args[$i] -ine $expected[$i]){$same=$false;break}}}
  if($same){$matches+=@($p)}
 }
 [pscustomobject]@{Processes=$matches;Verified=$verified}
}
function Get-ClaudeContinuityProp($Obj,[string]$Name){
 if($null -eq $Obj){return $null}
 if($Obj -is [System.Collections.IDictionary]){if($Obj.Contains($Name)){return $Obj[$Name]};return $null}
 $p=$Obj.PSObject.Properties[$Name];if($p){return $p.Value};return $null
}
function Get-ClaudeGuardMaintenanceStatus {
    [CmdletBinding(DefaultParameterSetName='Base')]
    param([Parameter(ParameterSetName='Base',Position=0)][string]$Base,[Parameter(ParameterSetName='Context',Mandatory=$true)]$Context,$Settings=$null)
    if($PSCmdlet.ParameterSetName -eq 'Context'){Assert-CGContext -Context $Context;$codePath=[string]$Context['CodeRoot'];$trustPath=[string]$Context['TrustRoot'];$statePath=[string]$Context['StateRoot']}else{$codePath=$Base;$trustPath=$Base;$statePath=$Base}
    if(-not $Settings){$Settings=Read-SwitcherJson (Join-Path $trustPath 'guard-settings.json')}
    if(-not ($Settings.PSObject.Properties['ContinuityModuleHash'] -and $Settings.ContinuityModuleHash)){return [pscustomobject]@{Mode='none';Legacy=$true}}
    $null=Read-ClaudeContinuityPolicy -CodeRoot $codePath -TrustRoot $trustPath
    $record=Read-ClaudeGuardMaintenance $statePath
    [pscustomobject]@{Mode=$(if($record.Status -in @('none','closed')){'none'}else{$record.Status});Legacy=$false}
}
