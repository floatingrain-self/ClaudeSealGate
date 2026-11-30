# Proxy-only health and route queries. No guard, entry, maintenance, or UI calls.
function Resolve-ProxyHealth($Observed) {
    $reasons = @()
    foreach ($required in @('v2rayN','sing-box','xray')) {
        if (@($Observed.Processes) -notcontains $required) { $reasons += "内核缺失: $required" }
    }
    if (-not $Observed.TunUp) { $reasons += '指定 TUN 不在线' }
    if (-not $Observed.TunIndex -or $Observed.SelectedRouteIndex -ne $Observed.TunIndex) { $reasons += '受控目标的系统选路未使用指定 TUN' }
    if (-not $Observed.ListenerOwnerIsXray) { $reasons += '本地代理监听缺失或所属进程不符' }
    return [pscustomobject]@{Healthy=($reasons.Count -eq 0);Reasons=$reasons;Observed=$Observed}
}
function Get-SingBoxMode($Config) {
    $endpoint = [string]$Config.experimental.clash_api.external_controller
    if ($endpoint -notmatch '^127\.0\.0\.1:\d+$') { return 'unknown' }
    try {
        $request = [Net.HttpWebRequest]::Create("http://$endpoint/configs")
        $request.Proxy=$null; $request.Timeout=1500; $request.ReadWriteTimeout=1500
        if ($Config.experimental.clash_api.secret) { $request.Headers['Authorization']='Bearer '+$Config.experimental.clash_api.secret }
        $response=$request.GetResponse()
        try { $reader=New-Object IO.StreamReader($response.GetResponseStream());try { $body=$reader.ReadToEnd()|ConvertFrom-Json } finally { $reader.Dispose() } } finally { $response.Close() }
        $mode=([string]$body.mode).ToLowerInvariant()
        if ($mode -in @('rule','global','direct')) { return $mode }
    } catch {}
    return 'unknown'
}
function Test-ProxyOutbound($Outbounds,[string]$Tag,[string]$Engine) {
    $selected=@($Outbounds | Where-Object { $_.tag -eq $Tag })
    if ($selected.Count -ne 1) { return $false }
    $protocol=if($Engine -eq 'xray'){$selected[0].protocol}else{$selected[0].type}
    return $protocol -in @('vless','vmess','trojan','shadowsocks','socks','http','hysteria2','tuic','wireguard')
}
function Get-SwitcherPropertyValue {
    param($Object,[string]$Name)
    if($null -eq $Object){return $null}
    if($Object -is [System.Collections.IDictionary]){
        if($Object.Contains($Name)){return $Object[$Name]}
        return $null
    }
    $prop=$Object.PSObject.Properties[$Name]
    if($prop){return $prop.Value}
    return $null
}
# Conservative first-match evaluator: unsupported earlier matchers remain unknown.
function Resolve-DomainRoute($Rules,$Outbounds,[string]$Domain,[string]$Engine,[string]$Mode) {
    foreach($rule in @($Rules)) {
        $keys=@($rule.PSObject.Properties.Name)
        if($rule -is [System.Collections.IDictionary]){$keys=@($rule.Keys)}
        $target=if($Engine -eq 'xray'){[string](Get-SwitcherPropertyValue $rule 'outboundTag')}else{[string](Get-SwitcherPropertyValue $rule 'outbound')}
        if(Get-SwitcherPropertyValue $rule 'invert'){return 'warn'}
        $rNetwork = Get-SwitcherPropertyValue $rule 'network'
        $rPort    = Get-SwitcherPropertyValue $rule 'port'
        $rClash   = Get-SwitcherPropertyValue $rule 'clash_mode'
        $rAction  = Get-SwitcherPropertyValue $rule 'action'
        $rProc    = Get-SwitcherPropertyValue $rule 'process_path'
        $rDomSuf  = Get-SwitcherPropertyValue $rule 'domain_suffix'
        $rDomain  = Get-SwitcherPropertyValue $rule 'domain'
        $rIpCidr  = Get-SwitcherPropertyValue $rule 'ip_cidr'
        # This verdict is deliberately scoped to TCP/443, not QUIC, STUN or all traffic.
        if($rNetwork -and (@($rNetwork) -join ',') -eq 'udp'){continue}
        if($rPort){
            $ports=@($rPort)
            if(@($ports|Where-Object {[string]$_ -notmatch '^\d+$'}).Count -eq 0 -and $ports -notcontains 443 -and $ports -notcontains '443'){continue}
        }
        if($Engine -eq 'sing') {
            if($rClash) {
                if($Mode -eq 'unknown'){return 'warn'}
                if(([string]$rClash).ToLowerInvariant() -ne $Mode){continue}
            }
            if($rAction -in @('sniff','hijack-dns') -or ($rPort -and @($rPort).Count -eq 1 -and [int]@($rPort)[0] -eq 53)){continue}
            if($rProc -and -not $rDomSuf -and -not $rDomain){
                if(@($rProc|Where-Object {$_ -notmatch '(?i)\\(?:xray|sing-box)\.exe$'}).Count -eq 0){continue}
            }
            if($rIpCidr -and -not $target -and -not $rDomSuf -and -not $rDomain){
                if(@($rIpCidr|Where-Object {$_ -notin @('224.0.0.0/3','ff00::/8','172.18.0.1/32')}).Count -eq 0){continue}
                return 'warn'
            }
        }
        $matches=$false; $hasDomain=$false; $opaque=$false
        if($Engine -eq 'xray') {
            if($rDomain){foreach($entry in @($rDomain)) {
                if(-not $entry){continue}
                $hasDomain=$true
                if($entry -like 'domain:*'){$d=$entry.Substring(7);if($Domain -eq $d -or $Domain.EndsWith('.'+$d)){$matches=$true}}
                elseif($entry -like 'full:*'){if($Domain -eq $entry.Substring(5)){$matches=$true}}
                else{$opaque=$true}
            }}
        } else {
            if($rDomSuf){foreach($entry in @($rDomSuf)) { if(-not $entry){continue};$hasDomain=$true;if($Domain -eq $entry -or $Domain.EndsWith('.'+$entry)){$matches=$true} }}
            if($rDomain){foreach($entry in @($rDomain)) { if(-not $entry){continue};$hasDomain=$true;if($Domain -eq $entry){$matches=$true} }}
        }
        if($opaque){return 'warn'}
        if($hasDomain -and -not $matches){continue}
        $unsupported=@($keys|Where-Object {$_ -notin @('type','domain','domain_suffix','outbound','outboundTag','clash_mode','action','network','port')})
        if($rPort -and @($rPort|Where-Object {[string]$_ -notmatch '^\d+$'}).Count){return 'warn'}
        if($rNetwork -and (@($rNetwork) -join ',') -notin @('tcp','tcp,udp','udp,tcp')){return 'warn'}
        if($unsupported.Count){return 'warn'}
        if(-not $target -and $rAction -notin @('reject','route')){return 'warn'}
        if($rAction -eq 'reject'){return 'fail'}
        if(Test-ProxyOutbound $Outbounds $target $Engine){return 'ok'}
        return 'fail'
    }
    return 'warn'
}
function Get-V2rayConfigStatus([string]$Root,[string]$ClashMode='unknown') {
    $result=@{Routes=@{code='warn';detail='配置未读取，未验证'};Dns=@{code='warn';detail='DNS 流量未验证';Mode='unknown';ProxyConfigured=$false};Mode=$ClashMode}
    try {
        $x=Read-SwitcherJson (Join-Path $Root 'binConfigs\config.json')
        $s=Read-SwitcherJson (Join-Path $Root 'binConfigs\configPre.json')
        $g=Read-SwitcherJson (Join-Path $Root 'guiConfigs\guiNConfig.json')
        if($ClashMode -eq 'unknown'){$ClashMode=Get-SingBoxMode $s}
        $result.Mode=$ClashMode
        $states=@()
        foreach($domain in @('anthropic.com','claude.ai','claude.com')) {
            $states+=Resolve-DomainRoute $x.routing.rules $x.outbounds $domain 'xray' $ClashMode
            $states+=Resolve-DomainRoute $s.route.rules $s.outbounds $domain 'sing' $ClashMode
        }
        $code=if($states -contains 'fail'){'fail'}elseif($states -contains 'warn'){'warn'}else{'ok'}
        $detail=switch($code){ok {'三项主域 TCP/443 在两内核配置中指向代理；未覆盖全部域名与 UDP'};fail {'发现主域被直连或拒绝规则覆盖'};default {'路由含无法静态判定的条件或运行模式未知'}}
        $result.Routes=@{code=$code;detail=$detail}
        $dnsMode=if($g.simpleDNSItem.FakeIP){'fake-ip'}else{'real-ip'}
        $server=@($s.dns.servers|Where-Object tag -eq $s.dns.final)|Select-Object -First 1
        $proxyConfigured=[bool]($server -and $server.detour -and (Test-ProxyOutbound $s.outbounds $server.detour 'sing'))
        $result.Dns=@{code='warn';detail="$dnsMode；默认解析器代理配置=$proxyConfigured；实际 DNS 流量未验收";Mode=$dnsMode;ProxyConfigured=$proxyConfigured}
        $result.SingConfig=$s
        return $result
    } catch { $result.Routes.detail='配置缺失或无法解析，未验证';return $result }
}
function Get-ProxyHealth($Settings,[string]$TrustRoot='',[string]$StateRoot='') {
    try {
        if([string](Get-SwitcherPropertyValue $Settings 'Mode') -eq 'Clash'){
            $fxPath=Join-Path $PSScriptRoot 'FirefoxProxy.ps1'
            $fxHash=[string](Get-SwitcherPropertyValue $Settings 'FirefoxProxyModuleHash')
            if($fxHash -cnotmatch '^[A-F0-9]{64}$'){throw 'FirefoxProxy observer seal missing or invalid'}
            $fxStream=Open-ClaudeSealedModuleStream $fxPath $fxHash -CaseSensitiveHash
            try{ . $fxPath }finally{ $fxStream.Dispose() }
            $status=Get-ClaudeFirefoxProxyStatus $Settings -TrustRoot $TrustRoot -StateRoot $StateRoot
            $healthy=[bool]$status.Healthy
            $recPre=Get-SwitcherPropertyValue $status 'RecoveryPrerequisites'
            $tun=$null
            $boundaryHash=[string](Get-SwitcherPropertyValue $Settings 'GuardBoundaryQueryModuleHash')
            $requireTun=[bool](Get-SwitcherPropertyValue $Settings 'RequireClashTun')
            if($boundaryHash){
                $module=Join-Path $PSScriptRoot 'GuardBoundaryQuery.ps1'
                if($boundaryHash -cnotmatch '^[A-F0-9]{64}$'){throw 'Boundary observer seal differs'}
                $bStream=$null
                try{$bStream=Open-ClaudeSealedModuleStream $module $boundaryHash -CaseSensitiveHash}catch{throw 'Boundary observer seal differs'}
                try{ . $module }finally{ $bStream.Dispose() }
                $liveTun=Get-SwitcherPropertyValue $status 'LiveTun'
                if($null -eq $liveTun -and $null -ne $recPre){$liveTun=Get-SwitcherPropertyValue $recPre 'LiveTun'}
                $tun=Get-ClaudeBoundaryTunStatus $Settings $liveTun
                if(-not $tun.Healthy){$healthy=$false}
            }elseif($requireTun){throw 'Required TUN observer unavailable'}
            $corePid=Get-SwitcherPropertyValue $status 'CorePid'
            if(($null -eq $corePid -or [int]$corePid -le 0) -and $null -ne $recPre){$corePid=Get-SwitcherPropertyValue $recPre 'CorePid'}
            $observed=[pscustomobject]@{Provider='Clash';Processes=$(if($corePid){@('verge-mihomo')}else{@()});ClashCorePid=$corePid;ListenerOwnerIsClash=[bool]$status.Healthy;ListenerOwnerIsXray=$false;TunUp=$null;TunIndex=$null;SelectedRouteIndex=$null;TunRequired=$false}
            if($tun){$observed.TunUp=$tun.TunUp;$observed.TunIndex=$tun.TunIndex;$observed.SelectedRouteIndex=$tun.SelectedRouteIndex;$observed.TunRequired=$tun.Required}
            $routeCode=if($healthy){'ok'}else{'warn'}
            $routeDetail=if($healthy){'Clash 专用 HTTP 入口指向所选单一节点；上游可达、外部工具与 VM 另行验收'}else{'Clash 专用入口或固定节点尚未确认: '+($status.Reasons -join '; ')}
            $config=[pscustomobject]@{Mode='dedicated-listener';Routes=@{code=$routeCode;detail=$routeDetail};Dns=@{code='warn';detail='显式 HTTP 代理；实际 DNS 流量未验收';Mode='unknown';ProxyConfigured=$null}}
            $reasons=@($status.Reasons);if($tun -and -not $tun.Healthy){$reasons+=@('TUN boundary: '+$tun.Code)}
            return [pscustomobject]@{Healthy=$healthy;Reasons=$reasons;Observed=$observed;Config=$config;TunRequired=$requireTun;Scope=(Get-SwitcherPropertyValue $status 'Scope');Tun=$tun}
        }
        $processes=@(Get-Process -Name 'v2rayN','sing-box','xray' -ErrorAction SilentlyContinue)
        $nic=@(Get-NetAdapter -Name $Settings.TunName -ErrorAction Stop)
        $selected=@(Find-NetRoute -RemoteIPAddress '1.1.1.1' -ErrorAction Stop)|Select-Object -Last 1
        $listeners=@(Get-NetTCPConnection -State Listen -LocalPort ([int]$Settings.ProxyPort) -ErrorAction SilentlyContinue|Where-Object LocalAddress -eq '127.0.0.1')
        $xrayIds=@($processes|Where-Object ProcessName -eq 'xray'|ForEach-Object Id)
        $owns=@($listeners|Where-Object {$xrayIds -contains $_.OwningProcess}).Count -gt 0
        $health=Resolve-ProxyHealth @{Processes=@($processes|ForEach-Object ProcessName);TunUp=($nic.Count -eq 1 -and $nic[0].Status -eq 'Up');TunIndex=if($nic.Count -eq 1){$nic[0].ifIndex}else{0};SelectedRouteIndex=$selected.InterfaceIndex;ListenerOwnerIsXray=$owns}
        $config=Get-V2rayConfigStatus $Settings.V2rayRoot
        if($config.Routes.code -ne 'ok'){$health.Healthy=$false;$health.Reasons+=('路由检查: '+$config.Routes.detail)}
        $health|Add-Member NoteProperty Config $config
        return $health
    } catch {return [pscustomobject]@{Healthy=$false;Reasons=@('健康采集失败: '+$_.Exception.Message);Observed=$null;Config=$null}}
}
