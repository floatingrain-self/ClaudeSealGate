function Get-ClaudeFirefoxProxyStatus($Settings,[string]$TrustRoot='',[string]$StateRoot=''){
    $reasons=New-Object Collections.Generic.List[string]
    $routes=@()
    try{
        if($Settings.Mode -eq 'Clash'){return (Invoke-ClaudeClashCheck $Settings 'Full' $null -TrustRoot $TrustRoot -StateRoot $StateRoot)}
        if($Settings.Mode -ne 'v2rayN'){throw '未配置受支持的代理模式'}
        $processes=@(Get-Process -Name v2rayN,xray -ErrorAction SilentlyContinue)
        $xrayIds=@($processes|Where-Object ProcessName -eq xray|ForEach-Object Id)
        $listeners=@(Get-NetTCPConnection -State Listen -LocalAddress 127.0.0.1 -LocalPort ([int]$Settings.ProxyPort) -ErrorAction SilentlyContinue)
        if(@($processes|Where-Object ProcessName -eq v2rayN).Count -eq 0 -or $xrayIds.Count -eq 0 -or @($listeners|Where-Object {$_.OwningProcess -in $xrayIds}).Count -eq 0){$reasons.Add('v2rayN / Xray 或指定的本地代理监听尚未就绪')}
        $x=Read-SwitcherJson (Join-Path $Settings.V2rayRoot 'binConfigs\config.json')
        foreach($domain in @('anthropic.com','claude.ai','claude.com')){
            $state=Resolve-DomainRoute $x.routing.rules $x.outbounds $domain 'xray' 'rule'
            $routes+=@{Domain=$domain;State=$state}
            if($state -ne 'ok'){$reasons.Add('Xray 主域代理路由未确认: '+$domain)}
        }
    }catch{$reasons.Add('Firefox代理路径检查失败: '+$_.Exception.Message)}
    [pscustomobject]@{Healthy=($reasons.Count -eq 0);Reasons=$reasons.ToArray();Routes=$routes;TunRequired=$false;Scope='固定本地 Xray 代理与三主域配置；其他域名、上游线路和全部流量不由本项保证'}
}
function Invoke-ClaudeClashCheck($Settings,[ValidateSet('Full','Runtime')][string]$Operation,$VerifiedState,[string]$TrustRoot='',[string]$StateRoot=''){
    $module=Join-Path $PSScriptRoot 'ClashProxy.ps1'
    if($Operation -ceq 'Runtime' -and (Get-Command Get-ClaudeVerifiedModuleBlock -CommandType Function -ErrorAction SilentlyContinue)){
        . (Get-ClaudeVerifiedModuleBlock $module ([string]$Settings.ClashModuleHash) -CaseSensitiveHash)
    }elseif(Get-Command Open-ClaudeSealedModuleStream -CommandType Function -ErrorAction SilentlyContinue){
        $st=Open-ClaudeSealedModuleStream $module ([string]$Settings.ClashModuleHash) -CaseSensitiveHash
        try{. $module}finally{$st.Dispose()}
    }else{
        $exp=[string]$Settings.ClashModuleHash
        if($exp -cnotmatch '^[A-F0-9]{64}$'){throw 'Clash 代理检查模块未确认或已改变'}
        $st=[IO.File]::Open($module,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
        try{
            $sha=[Security.Cryptography.SHA256]::Create();try{$act=([BitConverter]::ToString($sha.ComputeHash($st))).Replace('-','')}finally{$sha.Dispose()}
            if($act -cne $exp){throw 'Clash 代理检查模块未确认或已改变'}
            . $module
        }finally{$st.Dispose()}
    }
    if($Operation -eq 'Runtime'){return (Get-ClaudeClashRuntimeStatus $Settings $VerifiedState -StateRoot $StateRoot)}
    return (Get-ClaudeClashProxyStatus $Settings -TrustRoot $TrustRoot -StateRoot $StateRoot)
}
function Get-ClaudeFirefoxRuntimeStatus($Settings,$VerifiedState,[string]$StateRoot=''){
    try{
        if($Settings.Mode -eq 'Clash'){return (Invoke-ClaudeClashCheck $Settings 'Runtime' $VerifiedState -StateRoot $StateRoot)}
        if($Settings.Mode -ne 'v2rayN'){throw '未配置受支持的代理模式'}
        $xrayIds=@(Get-Process -Name xray -ErrorAction SilentlyContinue|Where-Object ProcessName -eq xray|ForEach-Object Id)
        $listeners=@(Get-NetTCPConnection -State Listen -LocalAddress 127.0.0.1 -LocalPort ([int]$Settings.ProxyPort) -ErrorAction SilentlyContinue|Where-Object {$_.OwningProcess -in $xrayIds})
        $ready=($xrayIds.Count -gt 0 -and $listeners.Count -gt 0 -and @(Get-Process -Name v2rayN -ErrorAction SilentlyContinue|Where-Object ProcessName -eq v2rayN).Count -gt 0)
        $reasons=if($ready){@()}else{@('v2rayN / Xray 或指定的本地代理监听尚未就绪')}
        return [pscustomobject]@{Healthy=$ready;Reasons=$reasons;TunRequired=$false;CheckedUtc=[datetime]::UtcNow.ToString('o')}
    }catch{return [pscustomobject]@{Healthy=$false;Reasons=@('代理运行状态读取失败: '+$_.Exception.Message);TunRequired=$false;CheckedUtc=[datetime]::UtcNow.ToString('o')}}
}
