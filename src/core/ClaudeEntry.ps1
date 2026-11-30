# Protected launch composition only. Read-only queries live in GuardEntryQuery.ps1.
. (Join-Path $PSScriptRoot 'GuardEntryQuery.ps1')
function Test-ClaudeEntryLaunch {
    <#
    受保护启动的准入判定。两种形式：
      -Base <path>     旧安装：清单/模块/设置/心跳全部来自同一 Base
      -Context <ctx>   新安装：清单/设置来自 TrustRoot，模块来自 CodeRoot，心跳来自 StateRoot
    #>
    [CmdletBinding(DefaultParameterSetName='Base')]
    param(
        [Parameter(ParameterSetName='Base',Position=0)][string]$Base,
        [Parameter(ParameterSetName='Context',Mandatory=$true)]$Context,
        [Parameter(Mandatory=$true,Position=1)][ValidateSet('Desktop','CLI')][string]$Role
    )

    if ($PSCmdlet.ParameterSetName -eq 'Context') {
        Assert-CGContext -Context $Context
        $trustPath = [string]$Context['TrustRoot']
        $codePath  = [string]$Context['CodeRoot']
    } else {
        $trustPath = $Base; $codePath = $Base
    }

    $watch=[Diagnostics.Stopwatch]::StartNew()
    try{
        $m=if ($PSCmdlet.ParameterSetName -eq 'Context') { Get-ClaudeProtectedManifest -Context $Context } else { Get-ClaudeProtectedManifest $Base }
        $admission=if ($PSCmdlet.ParameterSetName -eq 'Context') { Invoke-ClaudeAdmissionCheck -Context $Context -Operation 'VerifyHashes' } else { Invoke-ClaudeAdmissionCheck $Base 'VerifyHashes' }
        if(-not $admission.Healthy){throw ('Upgrade admission refused: '+$admission.Reason)}
        $mhObj=if($m.PSObject.Properties['ModuleHashes']){$m.ModuleHashes}else{$null}; foreach($n in @('ClaudeEntry.ps1','FirefoxProxy.ps1')){ $p=if($mhObj){$mhObj.PSObject.Properties[$n]}else{$null}; $exp=if($p){[string]$p.Value}else{''}; if($exp -cnotmatch '^[A-F0-9]{64}$' -or (Get-FileHash -LiteralPath (Join-Path $codePath $n) -Algorithm SHA256 -ErrorAction Stop).Hash -cne $exp){throw ('Protection module changed: '+$n)} }; if($mhObj -and $mhObj.PSObject.Properties['SwitcherHealth.ps1']){ $expSh=[string]$mhObj.PSObject.Properties['SwitcherHealth.ps1'].Value; if($expSh -cnotmatch '^[A-F0-9]{64}$' -or (Get-FileHash -LiteralPath (Join-Path $codePath 'SwitcherHealth.ps1') -Algorithm SHA256 -ErrorAction Stop).Hash -cne $expSh){throw 'Protection module changed: SwitcherHealth.ps1'} }
        $approved=@($m.Programs|Where-Object Role -eq $Role)
        if($approved.Count -lt 1){throw 'No approved executable for this entry'}
        if($Role -eq 'Desktop'){
            $pkg=@(Get-AppxPackage -Name Claude -ErrorAction Stop|Where-Object {$_.PackageFamilyName -eq $m.PackageFamily})
            if($pkg.Count -ne 1 -or $pkg[0].InstallLocation -ne $m.PackageRoot){throw 'Claude was updated or its package changed; refresh protection before launch'}
            $policy=Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Policies\Claude' -ErrorAction Stop
            $policyUrl = if($policy.PSObject.Properties['egressProxyUrl']){$policy.egressProxyUrl}else{$null}; $policyPac = if($policy.PSObject.Properties['egressProxyPacUrl']){$policy.egressProxyPacUrl}else{$null}; if($policyUrl -ne $m.ProxyUrl -or $policyPac){throw 'The fixed Desktop proxy policy changed'}
        }
        foreach($entry in $approved){
            if(-not (Test-Path -LiteralPath $entry.Path) -or (Get-FileHash -LiteralPath $entry.Path).Hash -ne $entry.Hash){throw 'Claude executable changed; refresh protection before launch'}
        }
        # 调用方 claude-switch.ps1 在 $ErrorActionPreference='Continue' 下调用本函数。
        # 没有 -ErrorAction Stop 时，防火墙/过滤服务查询失败会静默返回空集合，
        # 下面的 Count 判断就变成 0 而 fail-open。这里显式 Stop 并校验返回数量。
        $rules=@(Get-NetFirewallRule -PolicyStore ActiveStore -Group $m.Group -ErrorAction Stop)
        if($rules.Count -lt 1){throw 'Persistent program protection is missing or its scope changed'}
        foreach($entry in $approved){$r=@($rules|Where-Object Name -eq $entry.RuleName);if($r.Count -ne 1 -or -not (Test-ClaudeEntryRule (Get-ClaudeEntryRuleState $r[0]) $entry.Path)){throw 'Persistent program protection is missing or its scope changed'}}
        $profiles=@(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop)
        if($profiles.Count -lt 1){throw 'Windows filtering is not ready'}
        if(@($profiles|Where-Object {$_.Enabled -ne $true -or [string]$_.AllowLocalFirewallRules -eq 'False'}).Count){throw 'Windows filtering is not ready'}
        # 过滤服务也必须显式核验：MpsSvc/BFE 停掉时防火墙规则形同虚设，
        # 只查 profile 会 fail-open。Get-Service 失败用 Stop 抛出，不静默返回空集合。
        $services=@(Get-Service MpsSvc,BFE -ErrorAction Stop)
        if($services.Count -ne 2){throw 'Windows filtering is not ready'}
        if(@($services|Where-Object Status -ne 'Running').Count){throw 'Windows filtering is not ready'}
        $guard=if ($PSCmdlet.ParameterSetName -eq 'Context') { Get-GuardStatus -Context $Context } else { Get-GuardStatus $Base }
        if($guard.code -ne 'ok'){throw 'The guard heartbeat is not confirmed'}
        $settings=Read-SwitcherJson (Join-Path $trustPath 'guard-settings.json'); $shProp=$settings.PSObject.Properties['SwitcherHealthModuleHash']; $shExp=if($shProp){[string]$shProp.Value}else{''}; if($shExp -cnotmatch '^[A-F0-9]{64}$' -or (Get-FileHash -LiteralPath (Join-Path $codePath 'SwitcherHealth.ps1') -Algorithm SHA256 -ErrorAction Stop).Hash -cne $shExp){throw 'Protection module changed: SwitcherHealth.ps1'}
        if($m.ProxyUrl -ne ('http://127.0.0.1:'+([int]$settings.ProxyPort))){throw 'Proxy port changed'}
        $statePath=if ($PSCmdlet.ParameterSetName -eq 'Context') { [string]$Context['StateRoot'] } else { $Base }
        $proxy=Get-ClaudeFirefoxProxyStatus $settings -TrustRoot $trustPath -StateRoot $statePath
        if(-not $proxy.Healthy){throw ($proxy.Reasons -join '; ')}
        [pscustomobject]@{Allowed=$true;Reason='';Manifest=$m;Role=$Role;Seconds=[math]::Round($watch.Elapsed.TotalSeconds,3);Scope='Main executable paths only; external tools and VM runtime are not accepted'}
    }catch{[pscustomobject]@{Allowed=$false;Reason=$_.Exception.Message;Role=$Role;Seconds=[math]::Round($watch.Elapsed.TotalSeconds,3)}}
}
function ConvertTo-ClaudeEntryArguments([string[]]$Arguments){
    (@(foreach($argument in $Arguments){'"'+[regex]::Replace([regex]::Replace($argument,'(\\*)"','$1$1\"'),'(\\+)$','$1$1')+'"'}) -join ' ')
}
function New-ClaudeCliProcessInfo([string]$Executable,[string[]]$Arguments,$Environment){
    $location=$ExecutionContext.SessionState.Path.CurrentFileSystemLocation
    if(-not $location -or $location.Provider.Name -cne 'FileSystem'){throw 'CLI needs a filesystem project directory'}
    $start=New-Object Diagnostics.ProcessStartInfo;$start.FileName=$Executable;$start.UseShellExecute=$false
    $start.WorkingDirectory=$location.ProviderPath;$start.Arguments=ConvertTo-ClaudeEntryArguments $Arguments
    foreach($value in $Environment.GetEnumerator()){$start.EnvironmentVariables[$value.Key]=[string]$value.Value}
    $start
}
function Start-ClaudeProtectedDesktop {
    <#
    受保护启动 Desktop。两种形式：
      -Base <path>     旧安装
      -Context <ctx>   新安装
    #>
    [CmdletBinding(DefaultParameterSetName='Base')]
    param(
        [Parameter(ParameterSetName='Base',Position=0)][string]$Base,
        [Parameter(ParameterSetName='Context',Mandatory=$true)]$Context,
        [object]$Gate = $null
    )
    $launchLock=$null
    try{
        if ($PSCmdlet.ParameterSetName -eq 'Context') { Assert-CGContext -Context $Context }
        $lockStateRoot=if($PSCmdlet.ParameterSetName -eq 'Context'){[string]$Context['StateRoot']}else{$Base}
        $launchLock=Enter-ClaudeAdmissionLock -StateRoot $lockStateRoot
        if ($null -ne $Gate -and $Gate.PSObject.Properties['Allowed'] -and $Gate.Allowed -eq $true -and $Gate.PSObject.Properties['Role'] -and ([string]$Gate.Role -ceq 'Desktop') -and $Gate.PSObject.Properties['Manifest'] -and $Gate.Manifest) {
            $gate = $Gate
        } else {
            $gate=if ($PSCmdlet.ParameterSetName -eq 'Context') { Test-ClaudeEntryLaunch -Context $Context -Role 'Desktop' } else { Test-ClaudeEntryLaunch $Base 'Desktop' }
        }
        if(-not $gate.Allowed){return @{Started=$false;Reason=$gate.Reason}}
        # 从清单的 Desktop 角色里取主程序，不硬编码路径：
        # 清单已经记录了每个 Desktop 程序的完整路径，硬编码会在改名或布局变化时启动错误的 exe。
        $desktopEntries=@($gate.Manifest.Programs|Where-Object Role -eq 'Desktop')
        $mainEntry=@($desktopEntries|Where-Object {(Split-Path $_.Path -Leaf) -ieq 'claude.exe'})
        if($mainEntry.Count -ne 1){throw 'Approved Desktop main executable is missing or ambiguous'}
        $exe=$mainEntry[0].Path
        $s=New-Object Diagnostics.ProcessStartInfo;$s.FileName=$exe;$s.UseShellExecute=$false
        $s.Arguments='--proxy-server='+$gate.Manifest.ProxyUrl
        foreach($e in (Get-ClaudeEntryEnvironment $gate.Manifest.ProxyUrl).GetEnumerator()){$s.EnvironmentVariables[$e.Key]=[string]$e.Value}
        $p=[Diagnostics.Process]::Start($s)
        @{Started=$true;Reason='';Pid=$p.Id}
    }catch{@{Started=$false;Reason=$_.Exception.Message}}
    finally{if($launchLock){$launchLock.ReleaseMutex();$launchLock.Dispose()}}
}
