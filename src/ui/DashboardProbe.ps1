param([Parameter(Mandatory=$true)][string]$RunId,[Parameter(Mandatory=$true)][string]$RunDirectory,[ValidateSet('Full','Local','Guard')][string]$Mode='Local',[string]$InstallBase='',[string]$CodeRoot='',[string]$TrustRoot='',[string]$StateRoot='',[string]$UserDataRoot='')
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'DashboardModel.ps1')
. (Join-Path $PSScriptRoot 'DashboardPaths.ps1')
Set-StrictMode -Off  # UI models rely on loose script-variable semantics
$ctx=New-DashboardPaths -InstallBase $InstallBase -CodeRoot $CodeRoot -TrustRoot $TrustRoot -StateRoot $StateRoot -UserDataRoot $UserDataRoot
$InstallBase=[string]$ctx['StateRoot']
$script:SeparatedContextError=''
if($ctx['Mode'] -ceq 'separated'){
    try{
        $prePath=Resolve-DashboardPath $ctx 'guard-settings.json'
        if(-not (Test-Path -LiteralPath $prePath -PathType Leaf)){throw ('Guard settings missing: '+$prePath)}
        $preSettings=[IO.File]::ReadAllText($prePath,[Text.Encoding]::UTF8).TrimStart([char]0xFEFF)|ConvertFrom-Json
        foreach($mod in @(
            @{Name='SwitcherHealth.ps1';Field='SwitcherHealthModuleHash'},
            @{Name='GuardContext.ps1';Field='GuardContextModuleHash'},
            @{Name='GuardRuntime.ps1';Field='GuardRuntimeModuleHash'},
            @{Name='InstallBinding.ps1';Field='InstallBindingModuleHash'}
        )){
            $prop=$preSettings.PSObject.Properties[$mod.Field]
            $expected=if($prop){[string]$prop.Value}else{''}
            if([string]::IsNullOrWhiteSpace($expected) -or $expected -cnotmatch '^[A-F0-9]{64}$'){throw ('Missing module seal: '+$mod.Name)}
            $modPath=Resolve-DashboardPath $ctx $mod.Name
            $st=[IO.File]::Open($modPath,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
            try{
                $sha=[Security.Cryptography.SHA256]::Create();try{$actual=([BitConverter]::ToString($sha.ComputeHash($st))).Replace('-','')}finally{$sha.Dispose()}
                if($actual -cne $expected){throw ('Module seal differs: '+$mod.Name)}
                . $modPath
            }finally{$st.Dispose()}
        }
    }catch{$script:SeparatedContextError=$_.Exception.Message}
}else{
    . (Resolve-DashboardPath $ctx 'SwitcherHealth.ps1')
}
New-Item -ItemType Directory -Path $RunDirectory -Force|Out-Null
$snapshot=New-DashboardSnapshot $RunId $Mode
$snapshotFile=Join-Path $RunDirectory 'snapshot.json'
function Publish([string]$Stage){$snapshot.Stage=$Stage;$snapshot.UpdatedUtc=[datetime]::UtcNow.ToString('o');Write-DashboardJson $snapshotFile $snapshot}
function Cancel-Check {if(Test-Path -LiteralPath (Join-Path $RunDirectory 'cancel')){throw [OperationCanceledException]::new('检测已取消')}}
function Put([string]$Id,[string]$State,[string]$Value,[string]$Summary,[object[]]$Evidence=@(),[string]$Kind='local') {
    $record=New-DashboardRecord $Id $State $Value $Summary $Evidence $Kind
    for($j=0;$j -lt $snapshot.Records.Count;$j++){if($snapshot.Records[$j].Id -eq $Id){$snapshot.Records[$j]=$record;break}}
    Publish $record.Title
    Cancel-Check
}
function Put-Guard {
    $g=if($ctx['Mode'] -ceq 'separated'){if($script:SeparatedContextError){@{code='fail';detail=('守护上下文未确认: '+$script:SeparatedContextError)}}else{try{$gc=New-DashboardGuardContext $ctx -RequireSeals;Get-GuardStatus -Context $gc}catch{@{code='fail';detail=('守护上下文未确认: '+$_.Exception.Message)}}}}else{Get-GuardStatus $InstallBase}
    $evidence=@($g.detail)
    if($g.Heartbeat){$evidence+=@("进程 PID: $($g.Heartbeat.Pid)","心跳序号: $($g.Heartbeat.Sequence)","代理健康: $($g.Heartbeat.Healthy)")}
    Put 'guard' $(if($g.code -eq 'ok'){'pass'}else{'fail'}) $g.detail '核对任务、进程和心跳；普通权限轮询守护。' $evidence
    $g
}
function Http-Probe([string]$Url,[switch]$StatusOnly,[string]$Accept='application/json') {
    Cancel-Check
    $file=Join-Path $RunDirectory ('http-'+[guid]::NewGuid().ToString('N')+'.txt')
    $output=if($StatusOnly){'NUL'}else{$file}
    $errorFile=$file+'.error'
    $curlArguments=@('--disable','--silent','--show-error','--noproxy=','--proxy',"http://127.0.0.1:$($settings.ProxyPort)",'--proto','=https','--ssl-revoke-best-effort','--connect-timeout','8','--max-time','12','--output',$output,'--write-out','%{http_code}|%{http_connect}|%{time_connect}|%{time_appconnect}|%{time_total}','--user-agent','Claude-Local-Diagnostics/1.0')
    if(-not $StatusOnly){$curlArguments+=@('--max-filesize','131072','--header',('Accept: '+$Accept))}
    $watch=[Diagnostics.Stopwatch]::StartNew()
    $savedPreference=$ErrorActionPreference
    try{$ErrorActionPreference='Continue';$code=(& curl.exe @curlArguments $Url 2>$errorFile|Out-String).Trim();$exit=$LASTEXITCODE}finally{$ErrorActionPreference=$savedPreference}
    $watch.Stop()
    $body='';if(Test-Path -LiteralPath $file){$body=[IO.File]::ReadAllText($file);Remove-Item -LiteralPath $file -Force}
    $errorText='';if(Test-Path -LiteralPath $errorFile){$errorText=[IO.File]::ReadAllText($errorFile);Remove-Item -LiteralPath $errorFile -Force}
    $parts=$code -split '\|';$status=0;[void][int]::TryParse($parts[0],[ref]$status)
    $proxyConnect=if($parts.Count -gt 1){$parts[1]}else{''}
    $tlsSeconds=if($parts.Count -gt 3){$parts[3]}else{''}
    @{Status=$status;Exit=$exit;Body=$body;Seconds=[math]::Round($watch.Elapsed.TotalSeconds,2);ProxyConnect=$proxyConnect;TlsSeconds=$tlsSeconds;Error=($errorText.Trim()|Select-Object -First 1)}
}
function Parse-Trace([string]$Body) {
    $values=@{}
    foreach($line in $Body -split "`n"){$kv=$line.Trim() -split '=',2;if($kv.Count -eq 2){$values[$kv[0]]=$kv[1]}}
    $ip=$null
    if(-not $values.ip -or -not [Net.IPAddress]::TryParse([string]$values.ip,[ref]$ip)){return $null}
    @{Ip=[string]$values.ip;Country=$(if($values.loc -match '^[A-Z]{2}$'){$values.loc}else{'unknown'});Family=$ip.AddressFamily.ToString()}
}
function Read-ClientLanguage {
    $files=@();if(-not [string]::IsNullOrWhiteSpace($env:APPDATA)){$files+=@((Join-Path $env:APPDATA 'Claude\config.json'),(Join-Path $env:APPDATA 'Claude\Preferences'),(Join-Path $env:APPDATA 'Claude\Local State'))}
    foreach($package in $(if(-not [string]::IsNullOrWhiteSpace($env:LOCALAPPDATA) -and (Test-Path -LiteralPath (Join-Path $env:LOCALAPPDATA 'Packages') -PathType Container)){Get-ChildItem -LiteralPath (Join-Path $env:LOCALAPPDATA 'Packages') -Directory -Filter 'Claude*' -ErrorAction SilentlyContinue}else{@()})){
        foreach($name in @('config.json','Preferences','Local State','preferences.json','settings.json')){$files+=Join-Path $package.FullName ('LocalCache\Roaming\Claude\'+$name)}
    }
    $observations=@()
    foreach($path in $files){
        if(-not (Test-Path -LiteralPath $path)){continue}
        try {
            if((Get-Item -LiteralPath $path).Length -gt 4MB){continue}
            $data=Get-Content -LiteralPath $path -Raw -Encoding UTF8|ConvertFrom-Json
            foreach($name in @('locale','language','preferredLocale')){if($data.$name -and ([string]$data.$name).Length -lt 80){$observations+=([IO.Path]::GetFileName($path)+' / '+$name+': '+[string]$data.$name)}}
            if($data.intl.app_locale){$observations+=([IO.Path]::GetFileName($path)+' / intl.app_locale: '+[string]$data.intl.app_locale)}
            if($data.intl.accept_languages){$observations+=([IO.Path]::GetFileName($path)+' / intl.accept_languages: '+[string]$data.intl.accept_languages)}
        }catch{}
    }
    $observations
}
try {
    Publish '读取本机状态'
    $guard=Put-Guard
    if($Mode -eq 'Guard'){$snapshot.Status='completed';Publish '守护状态已更新';exit 0}
    if($script:SeparatedContextError){throw ('守护上下文未确认: '+$script:SeparatedContextError)}
    $settings=Read-SwitcherJson (Resolve-DashboardPath $ctx 'guard-settings.json')
    if([int]$settings.ProxyPort -lt 1 -or [int]$settings.ProxyPort -gt 65535){throw '本地代理端口配置无效'}
    $h=Get-ProxyHealth $settings ([string]$ctx['TrustRoot']) -StateRoot ([string]$ctx['StateRoot'])
    $observed=$h.Observed
    $names=@($observed.Processes)
    $core=Resolve-DashboardCore $observed
    $coreEvidence=if($observed.Provider -eq 'Clash'){@("Mihomo PID: $($observed.ClashCorePid)","专用监听与固定节点检查: $($observed.ListenerOwnerIsClash)","代理整体健康: $($h.Healthy)")}else{@("观察到: $($names -join ' / ')","本地 Xray 监听所属进程正确: $($observed.ListenerOwnerIsXray)","代理整体健康: $($h.Healthy)")}
    Put 'core' $core.State $core.Value '核对进程和本地监听；远端线路连通性另行实测。' $coreEvidence
    $tun=Resolve-DashboardTun $observed ([string]$settings.TunName)
    Put 'tun' $tun.State $tun.Value $tun.Summary $tun.Evidence
    $route=$h.Config.Routes
    $routeValue=if($route.code -ne 'ok'){'路由尚未确认'}elseif($observed.Provider -eq 'Clash'){'专用入口已固定节点'}else{'主域 HTTPS 配置通过'}
    $routeEvidence=if($observed.Provider -eq 'Clash'){@("策略组: $($settings.ClashGroupName)","所选节点: $($settings.ClashNodeName)",'仅证明专用入口配置；未保证全部依赖、DNS 或外部程序流量')}else{@("当前模式: $($h.Config.Mode)",'核对 anthropic.com / claude.ai / claude.com 的 TCP/443')}
    Put 'routes' $(if($route.code -eq 'ok'){'pass'}elseif($route.code -eq 'fail'){'fail'}else{'unknown'}) $routeValue ([string]$route.detail) $routeEvidence 'config'
    Put 'timezone' 'info' ((Get-TimeZone).DisplayName) '读取当前系统时区；该项目不会改变网络出口。' @('Windows 时区 ID: '+(Get-TimeZone).Id)
    Put 'region' 'info' ((Get-Culture).Name) '系统区域格式已经读取，出口国家等待联网检查。' @('系统 UI 区域: '+(Get-UICulture).Name)
    $languages=@(Read-ClientLanguage)
    Put 'locale' $(if($languages.Count){'info'}else{'unknown'}) $(if($languages.Count){'已读取语言字段'}else{'未找到明确语言字段'}) '只读取客户端允许字段，不读取或导出账号凭据。' $(if($languages.Count){$languages}else{@('系统区域仅供参考，不能代替客户端实际语言')})
    $v6Bindings=@(Get-NetAdapterBinding -ComponentID ms_tcpip6 -ErrorAction SilentlyContinue|Where-Object Enabled|ForEach-Object Name)
    $v6Routes=@(Get-NetRoute -AddressFamily IPv6 -DestinationPrefix '::/0' -ErrorAction SilentlyContinue|Select-Object InterfaceIndex,NextHop)
    $v6Public=@(Get-NetIPAddress -AddressFamily IPv6 -ErrorAction SilentlyContinue|Where-Object {Test-DashboardPublicAddress $_.IPAddress}|ForEach-Object IPAddress)
    $v6Evidence=@("启用绑定: $($v6Bindings -join ', ')","IPv6 默认路由: $($v6Routes.Count) 条","非链路本地公网地址: $($v6Public.Count) 个")
    Put 'ipv6' $(if($v6Routes.Count -or $v6Public.Count){'warn'}else{'info'}) $(if($v6Routes.Count){'存在 IPv6 默认路径'}else{'本机未发现 IPv6 默认路由'}) '本机状态已核对；代理的 IPv6 目标可达性等待主动检查。' $v6Evidence
    if($Mode -eq 'Local'){
        foreach($id in @('egress','ip','dns','webrtc','asn','claude')){
            Put $id 'unknown' '等待联网实测' '点击“全部检测”后执行此项。' @() 'active'
        }
    }
    $currentPath=Resolve-DashboardPath $ctx 'current.txt'
    $current=if(Test-Path -LiteralPath $currentPath){$rawCurrent=Get-Content -LiteralPath $currentPath -Raw;if($null -eq $rawCurrent){'none'}else{$rawCurrent.Trim()}}else{'none'}
    $snapshot.Account=@{Current=$(if($current -in @('A','B')){$current}else{'none'});HasA=(Test-Path -LiteralPath (Join-Path (Resolve-DashboardPath $ctx 'accounts') 'A'));HasB=(Test-Path -LiteralPath (Join-Path (Resolve-DashboardPath $ctx 'accounts') 'B'))}
    try{
        $rules=@(Get-NetFirewallRule -PolicyStore ActiveStore -Group 'ClaudeNoDirect-20261026' -ErrorAction SilentlyContinue)
        $enabled=@($rules|Where-Object {[string]$_.Enabled -eq 'True' -and [string]$_.Direction -eq 'Outbound' -and [string]$_.Action -eq 'Block'})
        $interfaces=@($enabled|Get-NetFirewallInterfaceFilter|ForEach-Object InterfaceAlias|Select-Object -Unique)
        $startup=(Get-ItemProperty -LiteralPath 'HKCU:\Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\SystemAppData\Claude_pzs8sxrjxfjjc\ClaudeStartup' -Name State -ErrorAction SilentlyContinue).State
        $snapshot.Policy=Resolve-DashboardPolicy @{Total=$rules.Count;EnabledBlocks=$enabled.Count;Interfaces=$interfaces;StartupState=$startup}
    }catch{$snapshot.Policy=Resolve-DashboardPolicy @{Total=0;EnabledBlocks=0;Interfaces=@();StartupState=-1}}
    $fxObserved=@{Present=$false}
    try{
        $fxPath=Resolve-DashboardPath $ctx 'protected-firefox.json'
        if(Test-Path -LiteralPath $fxPath){
            $fxObserved.Present=$true
            $fx=Get-Content -LiteralPath $fxPath -Raw -Encoding UTF8|ConvertFrom-Json
if($fx.Schema -ne 1 -or $fx.Status -cnotin @('pass','configured') -or ($fx.Group -ne 'ClaudeNoDirect-v3-20261026' -and $fx.Group -notmatch '^Firefox-[a-f0-9]{8}$')){throw 'Firefox marker is not a completed deployment'}
            $expected=@($fx.Rules|Where-Object Role -eq Browser)
            $active=@(Get-NetFirewallRule -PolicyStore ActiveStore -Group $fx.Group -ErrorAction Stop|Where-Object {$_.Name -in $expected.Name})
            $module=Resolve-DashboardPath $ctx 'FirefoxProxy.ps1'
            $ready=$false
            if([string]$fx.ProxyModuleHash -cmatch '^[A-F0-9]{64}$'){$fxSt=[IO.File]::Open($module,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read);try{$sha=[Security.Cryptography.SHA256]::Create();try{$fxAct=([BitConverter]::ToString($sha.ComputeHash($fxSt))).Replace('-','')}finally{$sha.Dispose()};if($fxAct -ceq [string]$fx.ProxyModuleHash){. $module;$ready=(Get-ClaudeFirefoxProxyStatus $settings -TrustRoot ([string]$ctx['TrustRoot']) -StateRoot ([string]$ctx['StateRoot'])).Healthy}}finally{$fxSt.Dispose()}}
            $fxObserved=@{Present=$true;Expected=$expected.Count;Total=$active.Count;Enabled=@($active|Where-Object {$_.Enabled -eq 'True' -and $_.Action -eq 'Block' -and $_.Direction -eq 'Outbound'}).Count;PolicyMatches=((Get-FileHash -LiteralPath $fx.PolicyPath).Hash -eq $fx.PolicyHash);ProxyHealthy=$ready;VerifiedUtc=$fx.TimeUtc}
        }
    }catch{$fxObserved=@{Present=$true;CollectionError=$true;VerifiedUtc='未确认'}}
    $snapshot.Policy|Add-Member NoteProperty Firefox (Resolve-DashboardFirefoxPolicy $fxObserved)
    $entryObserved=@{Present=$false}
    try{
        $entryPath=Resolve-DashboardPath $ctx 'protected-claude.json'
        if(Test-Path -LiteralPath $entryPath){
            $em=Read-SwitcherJson $entryPath
if($em.Schema -ne 1 -or $em.Status -ne 'configured' -or ($em.Group -ne 'ClaudeNoDirect-Entries-20261026' -and $em.Group -ne 'ClaudeNoDirect-v3-20261026' -and $em.Group -notmatch '^ClaudeNoDirect-[a-f0-9]{8}$')){throw 'Entry marker not configured'}
            $active=@(Get-NetFirewallRule -PolicyStore ActiveStore -Group $em.Group -ErrorAction Stop|Where-Object {$_.Name -in $em.Programs.RuleName})
            $proxyPolicy=Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Policies\Claude' -ErrorAction Stop
            $entryObserved=@{Present=$true;Expected=@($em.Programs).Count;Total=$active.Count;Enabled=@($active|Where-Object {$_.Enabled -eq 'True' -and $_.Action -eq 'Block' -and $_.Direction -eq 'Outbound'}).Count;ProxyMatches=($proxyPolicy.egressProxyUrl -eq $em.ProxyUrl -and -not $proxyPolicy.egressProxyPacUrl);GuardVersion=$guard.Heartbeat.Version;TestResult=$em.TestResult}
        }
    }catch{$entryObserved=@{Present=$true;Expected=10;Total=0;Enabled=0;ProxyMatches=$false}}
    $snapshot.Policy|Add-Member NoteProperty Entries (Resolve-DashboardEntryPolicy $entryObserved)
    if($Mode -eq 'Full') {
        if($guard.code -ne 'ok' -or -not $h.Healthy){throw '本机保护或代理路径未就绪，联网探测未执行'}
        $previous='';$lastPath=Resolve-DashboardPath $ctx 'dashboard-last-full.json'
        try{$old=Get-Content -LiteralPath $lastPath -Raw -Encoding UTF8|ConvertFrom-Json;$previous=(@($old.Records|Where-Object Id -eq 'egress')|Select-Object -First 1).Value}catch{}
        $parsedPrevious=$null
        if(-not [Net.IPAddress]::TryParse([string]$previous,[ref]$parsedPrevious)){
            $legacy=Resolve-DashboardPath $ctx 'lastip.txt';$previous=if(Test-Path -LiteralPath $legacy){$rawPrev=Get-Content -LiteralPath $legacy -Raw;if($null -eq $rawPrev){''}else{$rawPrev.Trim()}}else{''}
        }
        Publish '通过本地代理检测出口'
        $egressAttempts=@()
        foreach($endpoint in @(@{Source='cloudflare';Url='https://www.cloudflare.com/cdn-cgi/trace'},@{Source='ipify';Url='https://api.ipify.org?format=json'},@{Source='ipwho';Url='https://ipwho.is/'})){
            $response=Http-Probe $endpoint.Url;$response.Source=$endpoint.Source;$egressAttempts+=$response
            $trace=Resolve-DashboardEgress $egressAttempts;if($trace.Success){break}
        }
        $proxyIp=if($trace.Success){$trace.Ip}else{''}
        $egressEvidence=@($trace.Attempts|ForEach-Object {"$($_.Source): HTTP $($_.Status), curl $($_.Exit), CONNECT $($_.ProxyConnect), TLS $($_.TlsSeconds)s, 总计 $($_.Seconds)s";if($_.Error){[string]$_.Error}})+@("本轮有效来源: $($trace.Source)","出口国家: $($trace.Country)")
        Put 'egress' $(if($trace.Success){'pass'}else{'fail'}) $(if($trace.Success){$trace.Ip}else{'本轮出口查询均失败'}) '全部来源显式经过本地代理；首选站超时可使用本轮备用结果，原失败仍保留在证据中。' $egressEvidence 'active'
        Put 'ip' $(if(-not $proxyIp -or -not $previous){'unknown'}elseif($proxyIp -eq $previous){'pass'}else{'warn'}) $(if(-not $proxyIp){'当前出口未取得'}elseif(-not $previous){'尚无上次基线'}elseif($proxyIp -eq $previous){'与上次检测一致'}else{'出口发生变化'}) '对比的是上一次检测，不是永久固定 IP 约束。' @("上次: $previous","当前: $proxyIp") 'active'
        Put 'region' 'info' $(if($trace.Country -ne 'unknown'){"$($trace.Country) / $((Get-Culture).Name)"}else{'出口国家未取得 / '+(Get-Culture).Name}) '出口国家与系统区域格式是两种信息；备用 IP 来源可能不提供国家。' @("有效出口来源: $($trace.Source)",'系统区域来自 Windows') 'active'
        Publish '检查 IPv6 目标'
        $response6=Http-Probe 'https://[2606:4700:4700::1111]/cdn-cgi/trace'
        $response6.Source='cloudflare-v6';$trace6=Resolve-DashboardEgress @($response6)
        if(-not $trace6.Success){$fallback6=Http-Probe 'https://api6.ipify.org?format=json';$fallback6.Source='ipify-v6';$trace6=Resolve-DashboardEgress @($response6,$fallback6)}
        $v6Evidence+=@("代理访问 IPv6 目标: HTTP $($response6.Status), curl $($response6.Exit)")
        if($trace6.Success){$v6Evidence+=@("该请求出口: $($trace6.Ip)","出口地址族: $($trace6.Family)","有效来源: $($trace6.Source)")}
        Put 'ipv6' $(if($v6Routes.Count -or $v6Public.Count){'warn'}elseif($trace6.Success -and $trace6.Family -eq 'InterNetworkV6'){'pass'}else{'info'}) $(if($trace6.Success -and $trace6.Family -eq 'InterNetworkV6'){'代理 IPv6 目标 / 出口已响应'}elseif($trace6.Success){'IPv6 目标有响应，出口为 IPv4'}else{'IPv6 目标未连通'}) '本机 IPv6 路径和代理远端 IPv6 是两层证据，不能互相替代。' $v6Evidence 'active'
        Publish '执行系统 DNS 与代理 DoH'
        $system=@();$systemError=''
        try{$system=@(Resolve-DnsName example.com -Type A_AAAA -DnsOnly -NoHostsFile -QuickTimeout -ErrorAction Stop|Where-Object IPAddress|ForEach-Object IPAddress)}catch{$systemError='系统解析未取得结果'}
        $dohResponse=Http-Probe 'https://cloudflare-dns.com/dns-query?name=example.com&type=A' -Accept 'application/dns-json'
        $doh=@()
        try{if($dohResponse.Exit -eq 0 -and $dohResponse.Status -eq 200){$json=$dohResponse.Body|ConvertFrom-Json;if($json.Status -eq 0){$doh=@($json.Answer|Where-Object type -eq 1|ForEach-Object data)}}}catch{}
        $dns=Resolve-DashboardDns ($system.Count -gt 0) ($doh.Count -gt 0)
        Put 'dns' $dns.State $dns.Value $dns.Summary @("系统 example.com A/AAAA: $($system -join ', ')","代理 DoH A: $($doh -join ', ')","代理 DoH: HTTP $($dohResponse.Status) / curl $($dohResponse.Exit)","配置模式: $($h.Config.Dns.Mode)",'系统查询走 Windows 解析路径，可能命中缓存；DoH 显式走本地 HTTP 代理','没有抓包或权威 DNS 日志，不能定性为无泄漏') 'active'
        Publish '查询 ASN 网络归属'
        $asnResponse=Http-Probe 'https://ipinfo.io/json';$org='';$asnIp=''
        $asnSource='ipinfo.io';$asnEvidence=@("ipinfo.io HTTP: $($asnResponse.Status)")
        try{if($asnResponse.Exit -eq 0 -and $asnResponse.Status -eq 200){$data=$asnResponse.Body|ConvertFrom-Json;if($data.org -match '^AS\d+\s' -and ([string]$data.org).Length -le 180){$org=[string]$data.org;$asnIp=[string]$data.ip}}}catch{}
        if(-not $org){
            $fallback=Http-Probe 'https://ipwho.is/'
            $asnEvidence+=@("备用 ipwho.is HTTP: $($fallback.Status)")
            try{if($fallback.Exit -eq 0 -and $fallback.Status -eq 200){$data=$fallback.Body|ConvertFrom-Json;if($data.success -eq $true -and [string]$data.connection.asn -match '^\d+$' -and ([string]$data.connection.org).Length -le 160){$org='AS'+$data.connection.asn+' '+$data.connection.org;$asnIp=[string]$data.ip;$asnSource='ipwho.is'}}}catch{}
        }
        $asnEvidence+=@("来源: $asnSource","该查询观察到的 IP: $asnIp")
        if($org -and $proxyIp -and $asnIp -ne $proxyIp){$asnEvidence+=@('该查询出口与出口卡片不同，不能把归属信息套用到另一个 IP')}
        Put 'asn' $(if(-not $org){'unknown'}elseif($proxyIp -and $asnIp -ne $proxyIp){'warn'}else{'info'}) $(if($org){$org}else{'归属查询未取得有效结果'}) '网络归属仅供参考，不推断住宅 IP 或账号安全。' $asnEvidence 'active'
        Publish '检测 Claude 匿名服务响应'
        $web=Http-Probe 'https://claude.ai/' -StatusOnly
        $api=Http-Probe 'https://api.anthropic.com/v1/models' -StatusOnly
        $webClass=Resolve-DashboardHttp $web.Status $web.Exit;$apiClass=Resolve-DashboardHttp $api.Status $api.Exit
        $serviceState=if($webClass.State -eq 'fail' -or $apiClass.State -eq 'fail'){'fail'}elseif($webClass.State -eq 'pass' -and $apiClass.State -eq 'pass'){'pass'}else{'warn'}
        Put 'claude' $serviceState "网页 $($web.Status) · API $($api.Status)" '两个请求均显式通过本地代理，未发送登录 Cookie 或 API 密钥。收到响应不等于已登录或可正常使用。' @("claude.ai: $($webClass.Label)","api.anthropic.com: $($apiClass.Label)",'403 / 挑战页表示服务拒绝；401 表示需鉴权；429 表示限流') 'active'
        if(Test-DashboardWebRtcProbeAllowed $observed){
        Publish '启动隔离浏览器 WebRTC 实测'
        $stunDns=Http-Probe 'https://cloudflare-dns.com/dns-query?name=stun.cloudflare.com&type=A' -Accept 'application/dns-json'
        $stun=Resolve-DashboardStunAddress $stunDns
        $rtcFile=Join-Path $RunDirectory 'webrtc-result.json'
        $native=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $helper=Join-Path $PSScriptRoot 'WebRTCProbe.ps1'
        $helperArguments='-NoProfile -NonInteractive -ExecutionPolicy Bypass -File '+(ConvertTo-DashboardCommandLineArg $helper)+' -OutputFile '+(ConvertTo-DashboardCommandLineArg $rtcFile)+' -RunDirectory '+(ConvertTo-DashboardCommandLineArg $RunDirectory)
        if($stun.Address){$helperArguments+=' -StunAddress '+$stun.Address}
        $child=Start-Process -FilePath $native -WindowStyle Hidden -ArgumentList $helperArguments -PassThru
        $deadline=(Get-Date).AddSeconds(50)
        while(-not $child.HasExited -and (Get-Date) -lt $deadline){Start-Sleep -Milliseconds 150;$child.Refresh()}
        if(-not $child.HasExited){$child.Kill()}
        $rtc=$null
        try{$rtc=Get-Content -LiteralPath $rtcFile -Raw -Encoding UTF8|ConvertFrom-Json}catch{}
        if($rtc -and $rtc.Schema -eq 1 -and $rtc.Completed -and (Test-DashboardCandidates @($rtc.Candidates))){
            $comparison=Resolve-DashboardWebRTC @($rtc.Candidates) @($proxyIp,$trace6.Ip)
            if($comparison.State -eq 'pass' -and $rtc.GatheringState -ne 'complete'){$comparison.State='warn';$comparison.Value='已观察到一致出口，但候选采集尚未完整结束'}
            $rtcEvidence=@(Get-DashboardRtcEvidence @($rtc.Candidates))+@("ICE 状态: $($rtc.GatheringState)，结束原因: $($rtc.EndedBy)，耗时 $($rtc.ElapsedMs)ms","STUN 来源: $($stun.Source)，HTTP $($stunDns.Status) / curl $($stunDns.Exit)")+@($rtc.IceErrors|Select-Object -First 2|ForEach-Object {"STUN $($_.Code): $($_.Url)"})
            Put 'webrtc' $comparison.State $comparison.Value '执行了 RTCPeerConnection 与公开 STUN 采集；结果不代表其他浏览器或 Claude 的全部 UDP 行为。' $rtcEvidence 'active'
        }else{Put 'webrtc' 'unknown' '浏览器未取得完整公网证据' $(if($rtc.Error){[string]$rtc.Error}else{'浏览器未返回有效结果；不能解释为 UDP 零暴露'}) @('探测使用隔离 Edge 和公开 STUN；没有摄像头或麦克风请求') 'active'}
        }else{
            Put 'webrtc' 'unknown' '当前模式未运行独立浏览器探针' '专用 HTTP 代理不能为独立 Edge 的 UDP 提供保护；本轮跳过 STUN，不能据此声称零泄漏。' @('Firefox 的 WebRTC 禁用策略与真实 UDP 出站验收分别记录') 'active'
        }
        $guard=Put-Guard
    }
    $snapshot.Status='completed';Publish '检测完成'
    if($Mode -eq 'Full'){Write-DashboardJson (Resolve-DashboardPath $ctx 'dashboard-last-full.json') $snapshot}
}catch {
    $cancelled=$_.Exception -is [OperationCanceledException]
    $snapshot.Status=if($cancelled){'cancelled'}else{'error'}
    $snapshot.Error=$_.Exception.Message
    foreach($r in $snapshot.Records|Where-Object State -eq 'pending'){$r.State=if($cancelled){'cancelled'}else{'unknown'};$r.Summary=$snapshot.Error}
    Publish $(if($cancelled){'已取消'}else{'检测未完成'})
}
