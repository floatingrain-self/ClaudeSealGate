param([switch]$ValidateOnly,[string]$Base='',[string]$CodeRoot='',[string]$TrustRoot='',[string]$StateRoot='',[string]$UserDataRoot='')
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
$base=$Base
$watch=[Diagnostics.Stopwatch]::StartNew()
$launchLock=$null
try{
    $settingsPath=Join-Path $trustPath 'guard-settings.json'
    if(-not (Test-Path -LiteralPath $settingsPath -PathType Leaf)){throw ('deployment-missing: 请先运行项目 scripts\SetupUI.ps1 完成环境检查与部署；不会自动下载依赖。Guard settings missing: '+$settingsPath)}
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
    foreach($mod in @(
        @{Name='GuardContext.ps1';Field='GuardContextModuleHash'},
        @{Name='GuardRuntime.ps1';Field='GuardRuntimeModuleHash'},
        @{Name='InstallBinding.ps1';Field='InstallBindingModuleHash'},
        @{Name='ClaudeEntry.ps1';Field='ClaudeEntryModuleHash'},
        @{Name='GuardBoundaryQuery.ps1';Field='GuardBoundaryQueryModuleHash'},
        @{Name='GuardBoundary.ps1';Field='BoundaryModuleHash'}
    )){
        $prop=$settings.PSObject.Properties[$mod.Field]
        $p=Join-Path $codePath $mod.Name
        $st=Open-ClaudeSealedModuleStream $p $(if($prop){[string]$prop.Value}else{''}) -CaseSensitiveHash
        try{. $p}finally{$st.Dispose()}
    }
    $guardCtx=$null
    if($hasExplicitRoots){
        $guardCtx=(New-ClaudeGuardBootstrapContext -CodeRoot $codePath -TrustRoot $trustPath -StateRoot $statePath -UserDataRoot $userPath).Context
    }
    $launchLock=Enter-ClaudeAdmissionLock -StateRoot $statePath
    $admission=if($hasExplicitRoots){Invoke-ClaudeAdmissionCheck -Context $guardCtx -Operation 'VerifyHashes'}else{Invoke-ClaudeAdmissionCheck $base 'VerifyHashes'}
    if(-not $admission.Healthy){throw ('升级准入尚未通过: '+$admission.Reason)}
    $adProp=$settings.PSObject.Properties['AdmissionPolicyHash']
    $expectedPolicyHash=if($adProp){[string]$adProp.Value}else{''}
    $policyPath=Join-Path $trustPath 'admission-policy.json'
    if($expectedPolicyHash -cnotmatch '^[A-F0-9]{64}$' -or -not (Test-Path -LiteralPath $policyPath -PathType Leaf) -or (Get-FileHash -LiteralPath $policyPath).Hash -cne $expectedPolicyHash){throw '准入策略封印缺失或已改变，请先刷新保护。'}
    $policy=Read-SwitcherJson $policyPath
    $fxRoot=if($policy.PSObject.Properties['FirefoxRoot']){[string]$policy.FirefoxRoot}else{''}
    if($fxRoot -cnotmatch '^[A-Za-z]:\\'){throw 'Firefox 安装根目录未在准入策略中明确。'}
    $m=Read-SwitcherJson (Join-Path $trustPath 'protected-firefox.json')
    $firefox=Join-Path $fxRoot 'firefox.exe'
if($m.Schema -ne 1 -or $m.Status -notin @('pass','configured') -or ($m.Group -ne 'ClaudeNoDirect-Entries-20261026' -and $m.Group -ne 'ClaudeNoDirect-v3-20261026' -and $m.Group -notmatch '^(ClaudeNoDirect|Firefox)-[a-f0-9]{8}$') -or $m.FirefoxSource -ine $firefox){throw 'Firefox 专用入口尚未完成保护配置。'}
    if(-not ($m.PSObject.Properties['PolicyPath'] -and $m.PSObject.Properties['PolicyHash'] -and $m.PSObject.Properties['ProxyPort'] -and $m.PSObject.Properties['ProxyModuleHash'])){throw 'Firefox 保护清单缺少策略或代理校验字段，请先刷新保护。'}
    $expectedPolicy=Join-Path (Split-Path $firefox) 'distribution\policies.json'
    if($m.PolicyPath -ine $expectedPolicy -or (Get-FileHash -LiteralPath $expectedPolicy).Hash -cne $m.PolicyHash){throw 'Firefox 专用策略缺失或改变，请先修复。'}
    $signature=Get-AuthenticodeSignature -LiteralPath $firefox
    if($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch '(?:^|,\s*)CN=Mozilla Corporation(?:,|$)'){throw 'Firefox 签名未通过。'}
    $browser=@($m.Rules|Where-Object Role -eq Browser)
    if($browser.Count -lt 1 -or $browser.Count -gt 128){throw 'Firefox 程序清单超出准入范围。'}
    $rules=@(Get-NetFirewallRule -PolicyStore ActiveStore -Group $m.Group -ErrorAction Stop)
    $states=@(Get-ClaudeBoundaryRuleStates $rules)
    foreach($entry in $browser){
        $ruleHits=@($states|Where-Object {$_.Rule.Name -ceq $entry.Name})
        if($ruleHits.Count -ne 1 -or -not (Test-ClaudeBoundaryEffectiveRule $ruleHits[0].Rule $ruleHits[0].Scope $entry.Program $states)){throw 'Firefox 阻断规则缺失、被禁用或作用域不完整。'}
        if(-not ($entry.PSObject.Properties['RemoteAddress'] -and @($entry.RemoteAddress).Count -gt 0)){throw 'Firefox 规则清单缺少远程地址范围，请先刷新保护。'}
        if(Compare-Object @($ruleHits[0].Scope.RemoteAddress) @($entry.RemoteAddress)){throw 'Firefox 规则的保护范围已改变。'}
    }
    $fwProfiles=@(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop)
    if($fwProfiles.Count -ne 3 -or @($fwProfiles|Where-Object {$_.Enabled -ne $true -or [string]$_.AllowLocalFirewallRules -eq 'False'}).Count){throw 'Windows 防火墙未启用或本机规则未被允许。'}
    $fwServices=@(Get-Service -Name MpsSvc,BFE -ErrorAction Stop)
    if($fwServices.Count -ne 2 -or @($fwServices|Where-Object Status -ne Running).Count){throw 'Windows 网络过滤服务尚未就绪。'}
    if([int]$settings.ProxyPort -ne $m.ProxyPort){throw '代理端口已改变，请先更新Firefox策略。'}
    $guard=if($hasExplicitRoots){Get-GuardStatus -Context $guardCtx}else{Get-GuardStatus $base}
    if($guard.code -ne 'ok'){throw '守护尚未确认在线，请先在检测中心恢复守护。'}
    $fxModProp=$settings.PSObject.Properties['FirefoxProxyModuleHash']
    $expectedFxMod=if($fxModProp){[string]$fxModProp.Value}else{''}
    if($expectedFxMod -cnotmatch '^[A-F0-9]{64}$' -or $expectedFxMod -cne [string]$m.ProxyModuleHash){throw 'Firefox 代理模块封印缺失或与全局封印不一致，请先重新封印。'}
    $module=Join-Path $codePath 'FirefoxProxy.ps1'
    $st=Open-ClaudeSealedModuleStream $module ([string]$m.ProxyModuleHash) -CaseSensitiveHash
    try{. $module}finally{$st.Dispose()}
    $health=Get-ClaudeFirefoxProxyStatus $settings -TrustRoot $trustPath -StateRoot $statePath
    if(-not $health.Healthy){throw ($health.Reasons -join '; ')}
    $watch.Stop()
    if($ValidateOnly){[pscustomobject]@{Status='pass';Seconds=[math]::Round($watch.Elapsed.TotalSeconds,3);FirefoxVersion=(Get-Item -LiteralPath $firefox).VersionInfo.ProductVersion;Rules=$browser.Count;Guard=$guard.code;Proxy=$health.Healthy};exit 0}
    $p=Start-Process -FilePath $firefox -ArgumentList '-new-window https://claude.ai/' -PassThru
    $launchLock.ReleaseMutex();$launchLock.Dispose();$launchLock=$null
    [void]$p.WaitForExit(86400000)
}catch{
    if($ValidateOnly){throw}
    # 弹窗会阻塞到用户点确定；锁必须先释放，否则用户按提示去恢复守护时
    # 所有入口都会报 coordination-busy，形成恢复死锁。
    if($launchLock){try{$launchLock.ReleaseMutex();$launchLock.Dispose()}catch{};$launchLock=$null}
    Add-Type -AssemblyName PresentationFramework
    [void][Windows.MessageBox]::Show($_.Exception.Message,'Claude · Firefox',0,48)
    exit 1
}finally{if($launchLock){try{$launchLock.ReleaseMutex();$launchLock.Dispose()}catch{}}}
