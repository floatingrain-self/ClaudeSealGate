# 手动精确解析外层开关，避免 PowerShell 参数前缀匹配劫持 -v / -b / -r 等 Claude CLI 参数。
$Role='Desktop'
$ValidateOnly=$false
$Base=''
$CodeRoot=''
$TrustRoot=''
$StateRoot=''
$UserDataRoot=''
$cliList=New-Object 'Collections.Generic.List[string]'
$passThrough=$false
for($i=0;$i -lt $args.Count;$i++){
    $tok=[string]$args[$i]
    if($passThrough){$cliList.Add($tok);continue}
    if($tok -ceq '--'){$passThrough=$true;continue}
    if($tok -ieq '-Role' -or $tok -ieq '-Role:'){if($i+1 -ge $args.Count){throw 'Missing value for -Role'};$i++;$Role=[string]$args[$i];continue}
    if($tok -match '^(?i)-Role:(.+)$'){$Role=$Matches[1];continue}
    if($tok -ieq '-ValidateOnly:'){
        if($i+1 -lt $args.Count){
            $i++;$nv=$args[$i]
            if($nv -is [bool] -or $nv -is [Management.Automation.SwitchParameter]){$ValidateOnly=[bool]$nv}
            else{
                $vs=([string]$nv).Trim().TrimStart('$')
                if($vs -iin @('true','1')){$ValidateOnly=$true}elseif($vs -iin @('false','0')){$ValidateOnly=$false}else{throw ('Invalid boolean for -ValidateOnly: '+$nv)}
            }
        }else{$ValidateOnly=$true}
        continue
    }
    if($tok -ieq '-ValidateOnly'){
        if($i+1 -lt $args.Count -and ($args[$i+1] -is [bool] -or $args[$i+1] -is [Management.Automation.SwitchParameter])){$i++;$ValidateOnly=[bool]$args[$i]}else{$ValidateOnly=$true}
        continue
    }
    if($tok -match '^(?i)-ValidateOnly:(.+)$'){
        $v=$Matches[1].Trim().TrimStart('$')
        if($v -iin @('true','1')){$ValidateOnly=$true}elseif($v -iin @('false','0')){$ValidateOnly=$false}else{throw ('Invalid boolean for -ValidateOnly: '+$Matches[1])}
        continue
    }
    if($tok -ieq '-Base' -or $tok -ieq '-Base:'){if($i+1 -ge $args.Count){throw 'Missing value for -Base'};$i++;$Base=[string]$args[$i];continue}
    if($tok -match '^(?i)-Base:(.+)$'){$Base=$Matches[1];continue}
    if($tok -ieq '-CodeRoot' -or $tok -ieq '-CodeRoot:'){if($i+1 -ge $args.Count){throw 'Missing value for -CodeRoot'};$i++;$CodeRoot=[string]$args[$i];continue}
    if($tok -match '^(?i)-CodeRoot:(.+)$'){$CodeRoot=$Matches[1];continue}
    if($tok -ieq '-TrustRoot' -or $tok -ieq '-TrustRoot:'){if($i+1 -ge $args.Count){throw 'Missing value for -TrustRoot'};$i++;$TrustRoot=[string]$args[$i];continue}
    if($tok -match '^(?i)-TrustRoot:(.+)$'){$TrustRoot=$Matches[1];continue}
    if($tok -ieq '-StateRoot' -or $tok -ieq '-StateRoot:'){if($i+1 -ge $args.Count){throw 'Missing value for -StateRoot'};$i++;$StateRoot=[string]$args[$i];continue}
    if($tok -match '^(?i)-StateRoot:(.+)$'){$StateRoot=$Matches[1];continue}
    if($tok -ieq '-UserDataRoot' -or $tok -ieq '-UserDataRoot:'){if($i+1 -ge $args.Count){throw 'Missing value for -UserDataRoot'};$i++;$UserDataRoot=[string]$args[$i];continue}
    if($tok -match '^(?i)-UserDataRoot:(.+)$'){$UserDataRoot=$Matches[1];continue}
    if($tok -ieq '-ClaudeArguments' -or $tok -ieq '-ClaudeArguments:'){
        if($i+1 -ge $args.Count){throw 'Missing value for -ClaudeArguments'}
        $i++;$argVal=$args[$i]
        if($argVal -is [array]){foreach($x in $argVal){$cliList.Add([string]$x)}}else{$cliList.Add([string]$argVal)}
        continue
    }
    $cliList.Add($tok)
}
if($Role -ieq 'Desktop'){$Role='Desktop'}elseif($Role -ieq 'CLI'){$Role='CLI'}else{throw ('Unsupported -Role: '+$Role)}
[string[]]$ClaudeArguments=$cliList.ToArray()
$ErrorActionPreference='Stop'
# 显式传入四根（分离安装）或 -Base（旧安装）；均省略时先校验 Known Folder 再回退每用户目录。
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
$base=$Base
$preSettingsPath=Join-Path $trustPath 'guard-settings.json'
if(-not (Test-Path -LiteralPath $preSettingsPath -PathType Leaf)){throw ('deployment-missing: 请先运行项目 scripts\SetupUI.ps1 完成环境检查与部署；不会自动下载依赖。Guard settings missing: '+$preSettingsPath)}
$preSettings=[IO.File]::ReadAllText($preSettingsPath,[Text.Encoding]::UTF8).TrimStart([char]0xFEFF)|ConvertFrom-Json
$shProp=$preSettings.PSObject.Properties['SwitcherHealthModuleHash']
$shExp=if($shProp){[string]$shProp.Value}else{''}
if([string]::IsNullOrWhiteSpace($shExp) -or $shExp -cnotmatch '^[A-F0-9]{64}$'){throw ('Missing module seal: '+(Join-Path $codePath 'SwitcherHealth.ps1'))}
$shPath=Join-Path $codePath 'SwitcherHealth.ps1'
$shSt=[IO.File]::Open($shPath,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
try{
    $sha=[Security.Cryptography.SHA256]::Create();try{$shAct=([BitConverter]::ToString($sha.ComputeHash($shSt))).Replace('-','')}finally{$sha.Dispose()}
    if($shAct -cne $shExp){throw ('Module seal differs: '+$shPath)}
    $GuardMaintenanceQueryModuleHash=[string]$preSettings.GuardMaintenanceQueryModuleHash
    . $shPath -MaintenanceTrustRoot $trustPath
}finally{$shSt.Dispose()}
foreach($mod in @(
    @{Name='GuardContext.ps1';Field='GuardContextModuleHash'},
    @{Name='GuardRuntime.ps1';Field='GuardRuntimeModuleHash'},
    @{Name='InstallBinding.ps1';Field='InstallBindingModuleHash'},
    @{Name='FirefoxProxy.ps1';Field='FirefoxProxyModuleHash'},
    @{Name='ClaudeEntry.ps1';Field='ClaudeEntryModuleHash'}
)){
    $prop=$preSettings.PSObject.Properties[$mod.Field]
    $p=Join-Path $codePath $mod.Name
    $st=Open-ClaudeSealedModuleStream $p $(if($prop){[string]$prop.Value}else{''}) -CaseSensitiveHash
    try{. $p}finally{$st.Dispose()}
}
$guardCtx=$null
if($hasExplicitRoots){
    $guardCtx=(New-ClaudeGuardBootstrapContext -CodeRoot $codePath -TrustRoot $trustPath -StateRoot $statePath -UserDataRoot $userPath).Context
}
 $launchLock=$null
 # 被拒弹窗会阻塞到用户点确定。锁必须在弹窗之前释放：
 # 否则用户按提示去恢复守护时，所有入口都会报 coordination-busy，
 # 形成"越按提示越恢复不了"的死锁。
 # 释放后必须同时清掉局部 $launchLock：exit 会执行 finally，
 # 若 finally 再对已释放的 mutex 调 ReleaseMutex 会抛 ApplicationException。
 function Release-LaunchLock {
     if($script:__launchLock){try{$script:__launchLock.ReleaseMutex()}catch{};try{$script:__launchLock.Dispose()}catch{}}
     $script:__launchLock=$null
     Set-Variable -Name launchLock -Value $null -Scope 1 -ErrorAction SilentlyContinue
 }
 $script:__launchLock=$null
 try{
 $launchLock=Enter-ClaudeAdmissionLock -StateRoot $statePath
 $script:__launchLock=$launchLock
 $gate=if($hasExplicitRoots){Test-ClaudeEntryLaunch -Context $guardCtx -Role $Role}else{Test-ClaudeEntryLaunch $base $Role}
 if($ValidateOnly){$gate|Select-Object Allowed,Reason,Role,Seconds,Scope; if(-not $gate.Allowed){exit 1};exit 0}
 if(-not $gate.Allowed){
     Write-Host ('启动被阻止：'+$gate.Reason) -ForegroundColor Yellow
     Release-LaunchLock
     if($Role -eq 'Desktop'){Add-Type -AssemblyName PresentationFramework;[void][Windows.MessageBox]::Show($gate.Reason,'Claude 守卫',0,48)}
     exit 1
 }
 if($Role -eq 'Desktop'){
     $r=if($hasExplicitRoots){Start-ClaudeProtectedDesktop -Context $guardCtx -Gate $gate}else{Start-ClaudeProtectedDesktop $base -Gate $gate}
     if(-not $r.Started){
         Write-Host ('启动被阻止：'+$r.Reason) -ForegroundColor Yellow
         Release-LaunchLock
         Add-Type -AssemblyName PresentationFramework
         [void][Windows.MessageBox]::Show($r.Reason,'Claude 守卫',0,48)
         exit 1
     }
     exit 0
 }
$cliTarget=if($gate.Manifest.PSObject.Properties['CliEntryPath']){[string]$gate.Manifest.CliEntryPath}else{''}
if($cliTarget){
    $entry=@($gate.Manifest.Programs|Where-Object {$_.Role -eq 'CLI' -and $_.Path -ieq $cliTarget})
}else{
    $entry=@($gate.Manifest.Programs|Where-Object {$_.Role -eq 'CLI' -and (Split-Path $_.Path -Leaf) -ieq 'claude.exe'})
}
if($entry.Count -ne 1 -or (Split-Path $entry[0].Path -Leaf) -ine 'claude.exe'){throw 'Approved CLI main entry is not explicit'}
$entry=$entry[0]
$envs=Get-ClaudeEntryEnvironment $gate.Manifest.ProxyUrl
    Write-Host 'Claude CLI 主程序已保护；外部命令、MCP、SSH 不在本次验收范围。' -ForegroundColor Yellow
    $start=New-ClaudeCliProcessInfo $entry.Path $ClaudeArguments $envs
    $client=[Diagnostics.Process]::Start($start)
}finally{if($launchLock){$launchLock.ReleaseMutex();$launchLock.Dispose()}}
try{$client.WaitForExit();$code=$client.ExitCode}finally{$client.Dispose()}
exit $code
