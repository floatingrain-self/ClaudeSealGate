function Get-DashboardDefinitions {
    if($script:DashboardDefinitionCache){return $script:DashboardDefinitionCache}
    $items=@(
        @('core','代理内核','代理与保护','核对所选代理内核与本地监听归属','运行不代表远端线路可用','先打开所选代理客户端'),
        @('tun','TUN 与系统选路','代理与保护','核对指定网卡及系统为受控地址选择的接口','不代表所有目标和 IPv6 都经过该入口','核对 TUN 开关和系统选路'),
        @('guard','守护在线','代理与保护','任务、进程身份和新鲜心跳必须一致','普通权限轮询守护，不能保证终止管理员进程','守护异常时先查看运行日志'),
        @('routes','Claude 路由','代理与保护','核对专用代理入口或主域代理配置','配置检查不等于完整流量验收','核对固定策略组与代理路由'),
        @('egress','出口 IP','出口与系统','通过指定的本地代理请求出口信息','这次 HTTP 请求的出口，不能证明全部应用的出口','出口异常时检查所选节点'),
        @('ip','与上次出口对比','出口与系统','比较当前和上一次检测的 IP','IP 改变本身不代表泄漏或账号异常','检查是否主动切换了节点'),
        @('timezone','系统时区','出口与系统','读取当前时区与已配置目标','环境信息，不作为网络保护证明','按实际使用需要决定时区'),
        @('region','出口地区 / 系统区域','出口与系统','展示出口国家和系统区域格式','系统 zh-CN 与网络是否泄漏无直接等价关系','无需为使检测变绿而修改系统语言'),
        @('locale','客户端语言','出口与系统','只读取允许的客户端语言字段','系统语言不能替代客户端实际设置','无明确字段时在客户端设置中确认'),
        @('ipv6','IPv6 路径','联网实测','核对绑定、地址、默认路由和代理 IPv6 目标','代理可到达 IPv6 目标不代表本机 IPv6 出口已实测','按实际启用的接口和路径分别验收'),
        @('dns','DNS 解析','联网实测','实际执行系统 A/AAAA 和通过代理的 DoH 查询','解析成功及 real-ip 均不能单独证明无 DNS 泄漏','流量级结论还需抓包或权威查询日志'),
        @('webrtc','WebRTC / STUN','联网实测','隔离 Edge 页面实际收集 ICE 候选','仅代表这次浏览器探测，不代表所有浏览器和 Claude','无公网候选时仍保留未验证'),
        @('asn','ASN / 网络归属','联网实测','通过代理读取网络运营方信息','ASN 不构成账号安全、住宅属性或可用性保证','只把网络归属作为辅助信息'),
        @('claude','Claude 服务响应','联网实测','通过本地代理匿名访问页面和 API','401/403/429 都不等于账号或服务可正常使用','按返回码区分鉴权、拒绝和限流')
    )
    $script:DashboardDefinitionCache=@(foreach($i in $items){[pscustomobject]@{Id=$i[0];Title=$i[1];Group=$i[2];Method=$i[3];Scope=$i[4];NextAction=$i[5]}})
    $script:DashboardDefinitionIndex=@{}
    foreach($definition in $script:DashboardDefinitionCache){$script:DashboardDefinitionIndex[$definition.Id]=$definition}
    $script:DashboardDefinitionCache
}
function New-DashboardRecord([string]$Id,[string]$State,[string]$Value,[string]$Summary,[object[]]$Evidence=@(),[string]$Kind='local') {
    if(-not $script:DashboardDefinitionIndex){$null=Get-DashboardDefinitions}
    $definition=$script:DashboardDefinitionIndex[$Id]
    if(-not $definition){throw 'Unknown check identity'}
    if($State -notin @('pass','warn','fail','unknown','info','pending','cancelled','stale')){throw 'Unknown result state'}
    [pscustomobject]@{Id=$Id;Title=$definition.Title;Group=$definition.Group;State=$State;Value=$Value;Summary=$Summary;Evidence=@($Evidence|ForEach-Object {[string]$_});Kind=$Kind;Method=$definition.Method;Scope=$definition.Scope;NextAction=$definition.NextAction;CheckedUtc=[datetime]::UtcNow.ToString('o');PreviousActive=$null}
}
function Get-DashboardDisplayRecord($Record,[datetime]$Now=[datetime]::UtcNow) {
    $copy=New-DashboardRecord $Record.Id $Record.State $Record.Value $Record.Summary $Record.Evidence $Record.Kind
    foreach($key in @('CheckedUtc','Method','Scope','NextAction')){if($Record.$key){$copy.$key=$Record.$key}}
    if($copy.State -notin @('pending','cancelled','unknown')) {
        try {
            $age=($Now.ToUniversalTime()-([datetime]$copy.CheckedUtc).ToUniversalTime()).TotalSeconds
            $limit=if($copy.Id -eq 'guard'){15}elseif($copy.Kind -eq 'active'){600}else{180}
            if($age -lt -5 -or $age -gt $limit){$copy.State='stale'}
        }catch{$copy.State='unknown'}
    }
    $labels=@{pass='通过';warn='需关注';fail='失败';unknown='未验证';info='信息';pending='检测中';cancelled='已取消';stale='已过期'}
    $colors=@{pass='#4ED2AF';warn='#F4BD62';fail='#FF7D8A';unknown='#9AA7C1';info='#8ABEFF';pending='#BAA6FF';cancelled='#9AA7C1';stale='#F4BD62'}
    $icons=@{pass='✓';warn='!';fail='×';unknown='?';info='i';pending='·';cancelled='−';stale='↻'}
    $stateLabel=$labels[$copy.State];$color=$colors[$copy.State]
    if($copy.State -eq 'stale'){
        $stateLabel=switch($Record.State){fail{'失败·待复测'}warn{'关注·待复测'}info{'待更新'}default{'待复测'}}
        if($Record.State -eq 'fail'){$color=$colors.fail}
    }
    $copy|Add-Member -NotePropertyMembers @{ObservedState=$Record.State;StateLabel=$stateLabel;Color=$color;Icon=$icons[$copy.State];KindLabel=$(if($copy.Kind -eq 'active'){'实际探测'}elseif($copy.Kind -eq 'config'){'配置核对'}else{'本机观察'})}
    $copy
}
function Get-DashboardSummary([object[]]$Records) {
    $counts=@{Pass=0;Warn=0;Fail=0;Unknown=0;Info=0;Pending=0;Completed=0;Total=14;AllPassed=$false;CanLaunch=$false}
    $valid=$true;$critical=@{}
    foreach($definition in Get-DashboardDefinitions) {
        $matches=@($Records|Where-Object Id -eq $definition.Id)
        if($matches.Count -ne 1){$counts.Unknown++;$valid=$false;continue}
        $r=Get-DashboardDisplayRecord $matches[0]
        if($r.State -eq 'pending'){$counts.Pending++;continue}
        $counts.Completed++
        switch($r.State){pass{$counts.Pass++}warn{$counts.Warn++}fail{$counts.Fail++}info{$counts.Info++}default{$counts.Unknown++}}
        if($definition.Id -in @('core','tun','guard','routes')){$critical[$definition.Id]=$r.State}
    }
    $counts.AllPassed=($valid -and $counts.Pass -eq 14)
    # CanLaunch 只拦真正的阻断态。tun 在显式代理模式下是 info（"显式代理，无需 TUN"），
    # 那不是失败：要求它严格等于 pass 会让 BtnA/BtnB 永久置灰，账号无法启动或切换。
    # 其余三项（core/guard/routes）仍必须 pass。
    $blocking=@($critical.Keys|Where-Object { $_ -ne 'tun' -and $critical[$_] -ne 'pass' })
    $tunOk=($critical.ContainsKey('tun') -and $critical['tun'] -in @('pass','info'))
    $counts.CanLaunch=($critical.Count -eq 4 -and $blocking.Count -eq 0 -and $tunOk)
    [pscustomobject]$counts
}
function New-DashboardSnapshot([string]$RunId,[string]$Mode) {
    $records=if($Mode -eq 'Guard'){@(New-DashboardRecord 'guard' 'pending' '读取中' '' @() 'local')}else{@(Get-DashboardDefinitions|ForEach-Object {New-DashboardRecord $_.Id 'pending' '等待检测' '' @() 'local'})}
    [pscustomobject]@{Schema=1;RunId=$RunId;Mode=$Mode;Status='running';StartedUtc=[datetime]::UtcNow.ToString('o');UpdatedUtc=[datetime]::UtcNow.ToString('o');Records=@($records);Account=@{Current='none';HasA=$false;HasB=$false};Policy=$null;Error='';Stage='准备检测'}
}
function Test-DashboardSnapshot($Snapshot,[string]$ExpectedRunId) {
    try {
        if($Snapshot.Schema -ne 1 -or $Snapshot.RunId -cne $ExpectedRunId -or $Snapshot.Mode -notin @('Full','Local','Guard')){return $false}
        if($Snapshot.Status -notin @('running','completed','cancelled','error')){return $false}
        $expected=if($Snapshot.Mode -eq 'Guard'){@('guard')}else{@(Get-DashboardDefinitions|ForEach-Object Id)}
        $rows=@($Snapshot.Records)
        if($rows.Count -ne $expected.Count -or @($rows.Id|Select-Object -Unique).Count -ne $expected.Count){return $false}
        foreach($r in $rows){
            if($r.Id -notin $expected -or $r.State -notin @('pass','warn','fail','unknown','info','pending','cancelled','stale')){return $false}
            if(([string]$r.Summary).Length -gt 3000 -or @($r.Evidence).Count -gt 30){return $false}
            $date=([datetime]$r.CheckedUtc).ToUniversalTime()
            if(($date-[datetime]::UtcNow).TotalSeconds -gt 5){return $false}
        }
        return $true
    }catch{return $false}
}
function Write-DashboardJson([string]$Path,$Value) {
    $temporary=$Path+'.'+$PID+'.'+[guid]::NewGuid().ToString('N')+'.tmp'
    $bytes=(New-Object Text.UTF8Encoding($false)).GetBytes(($Value|ConvertTo-Json -Depth 15))
    # 写方与轮询方并发：Replace/Move 可能被读取方短暂占用而抛共享冲突。
    # 固定 32/33 次短退避重试（约 1 秒上限），失败后清理 .tmp 再抛出，
    # 否则残留的 .tmp 会在 StateRoot 里累积并被完整性检查当成未知文件。
    $last=$null
    for($attempt=0;$attempt -lt 33;$attempt++){
        try{
            $fs=[IO.File]::Open($temporary,[IO.FileMode]::Create,[IO.FileAccess]::Write,[IO.FileShare]::None)
            try{$fs.Write($bytes,0,$bytes.Length);$fs.Flush($true)}finally{$fs.Dispose()}
            if([IO.File]::Exists($Path)){[IO.File]::Replace($temporary,$Path,[System.Management.Automation.Language.NullString]::Value)}else{[IO.File]::Move($temporary,$Path)}
            return
        }catch{
            $last=$_
            Start-Sleep -Milliseconds ([math]::Min(200,10*($attempt+1)))
        }
    }
    if(Test-Path -LiteralPath $temporary){Remove-Item -LiteralPath $temporary -Force -ErrorAction SilentlyContinue}
    throw $last
}
function Resolve-DashboardHttp([int]$StatusCode,[int]$ExitCode) {
    if($ExitCode -ne 0 -or $StatusCode -lt 100){return @{State='fail';Received=$false;Usability='not-tested';Label='连接或代理请求失败'}}
    $label=switch($StatusCode){401{'收到鉴权响应'}403{'服务拒绝 / 挑战'}429{'服务限流'}default{if($StatusCode -ge 200 -and $StatusCode -lt 400){'收到正常 HTTP 响应'}else{'收到异常 HTTP 响应'}}}
    @{State=$(if($StatusCode -ge 200 -and $StatusCode -lt 400){'pass'}else{'warn'});Received=$true;Usability='not-tested';Label=$label}
}
function Resolve-DashboardDns([bool]$SystemSuccess,[bool]$DoHSuccess) {
    @{State=$(if(-not $SystemSuccess -and -not $DoHSuccess){'fail'}else{'warn'});LeakageVerified=$false;Value=$(if($SystemSuccess -and $DoHSuccess){'系统解析与代理 DoH 均有响应'}else{'部分解析探测失败'});Summary='本次解析结果已采集；未取得流量路径证明，不能据此判定零泄漏。'}
}
function Test-DashboardCandidates([object[]]$Candidates) {
    if(@($Candidates).Count -gt 64){return $false}
    foreach($c in @($Candidates)){
        if($c.Type -notin @('host','srflx','prflx','relay')){return $false}
        if(-not $c.Address -or ([string]$c.Address).Length -gt 128 -or ([string]$c.Address) -notmatch '^[a-zA-Z0-9.:%_-]+$'){return $false}
        if($c.Protocol -and $c.Protocol -notin @('udp','tcp')){return $false}
    }
    return $true
}
function Test-DashboardPublicAddress([string]$Address) {
    $parsed=$null
    if(-not [Net.IPAddress]::TryParse($Address,[ref]$parsed)){return $false}
    if([Net.IPAddress]::IsLoopback($parsed)){return $false}
    if($parsed.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetworkV6){return (-not $parsed.IsIPv6LinkLocal -and -not $parsed.IsIPv6SiteLocal -and -not $parsed.IsIPv6Multicast -and $Address -notmatch '^(fc|fd|2001:db8|::)')}
    $b=$parsed.GetAddressBytes()
    return -not ($b[0] -in @(0,10,127) -or $b[0] -ge 224 -or ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) -or ($b[0] -eq 192 -and $b[1] -eq 168) -or ($b[0] -eq 169 -and $b[1] -eq 254) -or ($b[0] -eq 100 -and $b[1] -ge 64 -and $b[1] -le 127) -or ($b[0] -eq 198 -and $b[1] -in @(18,19)))
}
function Resolve-DashboardWebRTC([object[]]$Candidates,[string[]]$ProxyIp) {
    if(-not (Test-DashboardCandidates $Candidates)){return @{State='unknown';Value='浏览器结果无效';PublicAddresses=@();ZeroLeakageClaim=$false}}
    $addresses=@($Candidates|Where-Object {Test-DashboardPublicAddress $_.Address}|ForEach-Object Address|Select-Object -Unique)
    if($addresses.Count -eq 0){return @{State='unknown';Value='未取得公网候选';PublicAddresses=@();ZeroLeakageClaim=$false}}
    if($ProxyIp -and @($addresses|Where-Object {$ProxyIp -notcontains $_}).Count -eq 0){return @{State='pass';Value='本次公网候选与 HTTP 出口一致';PublicAddresses=$addresses;ZeroLeakageClaim=$false}}
    return @{State='warn';Value='公网候选与 HTTP 出口不同 / 无法比较';PublicAddresses=$addresses;ZeroLeakageClaim=$false}
}
function ConvertTo-DashboardExport([object[]]$Records,[bool]$Redact=$true) {
    $safe=@()
    $exportTime=[datetime]::UtcNow
    foreach($r in $Records){
        $row=[ordered]@{}
        foreach($key in @('Id','Title','Group','State','Value','Summary','Evidence','Kind','Method','Scope','NextAction','CheckedUtc')){$row[$key]=$r.$key}
        $row['ObservedState']=$r.State;$row['State']=(Get-DashboardDisplayRecord $r $exportTime).State
        if($Redact){foreach($key in @('Value','Summary','Evidence')){
            if($key -eq 'Evidence'){$row[$key]=@($row[$key]|ForEach-Object {([string]$_ -replace '\b(?:\d{1,3}\.){3}\d{1,3}\b','[IP 隐去]') -replace '(?i)\b[0-9a-f]{0,4}:[0-9a-f:]{2,}\b','[IPv6 隐去]'})}
            else{$row[$key]=([string]$row[$key] -replace '\b(?:\d{1,3}\.){3}\d{1,3}\b','[IP 隐去]') -replace '(?i)\b[0-9a-f]{0,4}:[0-9a-f:]{2,}\b','[IPv6 隐去]'}
        }}
        $safe+=[pscustomobject]$row
    }
    [pscustomobject]@{Schema=1;ExportedUtc=[datetime]::UtcNow.ToString('o');Redacted=$Redact;Records=$safe;Limit='当前检测与历史验收不可互相替代；没有零泄漏保证'}
}
function Resolve-DashboardCore($Observed) {
    if($Observed.Provider -eq 'Clash'){
        $ok=($Observed.ListenerOwnerIsClash -eq $true -and [int]$Observed.ClashCorePid -gt 0)
        return @{State=$(if($ok){'pass'}else{'fail'});Value=$(if($ok){'Mihomo 专用代理入口正常'}else{'Mihomo 专用入口尚未确认'})}
    }
    $missing=@(@('v2rayN','sing-box','xray')|Where-Object {@($Observed.Processes) -notcontains $_})
    $ok=($missing.Count -eq 0 -and $Observed.ListenerOwnerIsXray -eq $true)
    @{State=$(if($ok){'pass'}else{'fail'});Value=$(if($ok){'三个进程与代理监听正常'}elseif($missing.Count){'部分代理内核未发现'}else{'代理监听缺失或进程不符'})}
}
function Resolve-DashboardTun($Observed,[string]$TunName){
    if($Observed.Provider -eq 'Clash' -and $Observed.TunRequired -eq $false){return @{State='info';Value='显式代理，无需 TUN';Summary='Claude 专用 HTTP 入口不依赖系统 TUN；系统其他流量不由本项保证。';Evidence=@('不改变系统路由与其他浏览器分流')}}
    $ok=($Observed.TunUp -eq $true -and [int]$Observed.TunIndex -gt 0 -and $Observed.TunIndex -eq $Observed.SelectedRouteIndex)
    return @{State=$(if($ok){'pass'}else{'fail'});Value=$TunName;Summary='核对指定 TUN 与系统对 1.1.1.1 的选路，不发送该路由查询的数据包。';Evidence=@("TUN 接口: $($Observed.TunIndex)","选路接口: $($Observed.SelectedRouteIndex)")}
}
function Test-DashboardWebRtcProbeAllowed($Observed){
    # A browser helper does not inherit the explicit proxy contract of the protected apps.
    return ($Observed.Provider -ne 'Clash' -and $Observed.TunUp -eq $true -and [int]$Observed.TunIndex -gt 0 -and $Observed.TunIndex -eq $Observed.SelectedRouteIndex)
}
function Merge-DashboardRows([object[]]$Current,[object[]]$Incoming,[string]$Mode) {
    if($Mode -eq 'Full'){return $Incoming}
    $network=@('egress','ip','dns','webrtc','asn','claude')
    foreach($definition in Get-DashboardDefinitions){
        $old=@($Current|Where-Object Id -eq $definition.Id)|Select-Object -First 1
        $new=@($Incoming|Where-Object Id -eq $definition.Id)|Select-Object -First 1
        if(-not $new){if($old){$old};continue}
        if($Mode -eq 'Guard' -and $definition.Id -ne 'guard'){if($old){$old};continue}
        if($old -and $new.State -eq 'pending' -and $old.State -ne 'pending'){$old;continue}
        if($Mode -eq 'Local' -and $old){
            if($definition.Id -in $network -and $new.State -in @('pending','unknown','cancelled') -and $old.Kind -eq 'active' -and $old.State -ne 'pending'){$old;continue}
            if($definition.Id -in @('ipv6','region')){
                if($new.State -eq 'pending' -and $old.State -ne 'pending'){$old;continue}
                $active=if($old.Kind -eq 'active' -and $old.State -ne 'pending'){$old}else{$old.PreviousActive}
                if($active -and $new.Kind -ne 'active'){
                    $new.PreviousActive=[pscustomobject]@{Value=$active.Value;CheckedUtc=$active.CheckedUtc;Evidence=@($active.Evidence|Select-Object -First 12);Kind='active';State=$active.State}
                    $new.Evidence=@($new.Evidence)+@("上次联网观测（$($active.CheckedUtc)）：$($active.Value)")+@($active.Evidence|Select-Object -First 12)
                }
            }
        }
        $new
    }
}
function Get-DashboardRtcEvidence([object[]]$Candidates) {
    $sample=@($Candidates|Select-Object -First 23)
    @($sample|ForEach-Object {"$($_.Type) / $($_.Protocol) / $($_.Address)"})+@("候选共 $(@($Candidates).Count) 条，展示前 $($sample.Count) 条；出口比较使用全部候选",'探测浏览器: 独立临时 Edge 配置','本次公网候选只与 HTTP 出口比较；不同出口不自动等同直连泄漏')
}
function Resolve-DashboardPolicy($Observed) {
    $state=if($Observed.Total -eq 0){'unknown'}elseif($Observed.EnabledBlocks -eq $Observed.Total){'info'}else{'warn'}
    $startup=if($null -eq $Observed.StartupState){'未确认'}else{switch([int]$Observed.StartupState){0{'禁用'}1{'用户禁用'}2{'启用'}default{'未确认'}}}
    [pscustomobject]@{State=$state;Total=[int]$Observed.Total;EnabledBlocks=[int]$Observed.EnabledBlocks;Interfaces=@($Observed.Interfaces);Startup=$startup;RuntimeVerified=$false;L3Accepted=$false;CheckedUtc=[datetime]::UtcNow.ToString('o');Summary="已读取 $($Observed.Total) 条规则，其中 $($Observed.EnabledBlocks) 条为启用的出站阻断；接口 $(@($Observed.Interfaces) -join ', ')。这是配置观察，受控程序命中与代理兼容性仍需验收。"}
}
function Resolve-DashboardFirefoxPolicy($Observed){
    if(-not $Observed.Present){return [pscustomobject]@{State='unknown';Summary='Firefox 专用入口尚未部署。';L3Accepted=$false;CurrentRuntimeVerified=$false}}
    if($Observed.CollectionError){return [pscustomobject]@{State='unknown';Summary='Firefox 配置读取或核对失败，当前规则数量未确认。';L3Accepted=$false;CurrentRuntimeVerified=$false;VerifiedUtc='未确认'}}
    $configured=($Observed.Expected -gt 0 -and $Observed.Total -eq $Observed.Expected -and $Observed.Enabled -eq $Observed.Expected -and $Observed.PolicyMatches -eq $true)
    $state=if($configured -and $Observed.ProxyHealthy){'info'}else{'warn'}
    $policy=if($Observed.PolicyMatches){'策略文件校验通过'}else{'策略文件未确认'}
    $proxy=if($Observed.ProxyHealthy){'本地代理与主域配置就绪'}else{'代理路径尚未确认'}
    [pscustomobject]@{State=$state;Summary="Firefox 专用：$($Observed.Enabled)/$($Observed.Expected) 条阻断启用，$policy；$proxy。部署记录：$($Observed.VerifiedUtc)。此处为配置观察，不重做流量实验。";L3Accepted=$false;CurrentRuntimeVerified=$false;VerifiedUtc=$Observed.VerifiedUtc}
}
function Resolve-DashboardEntryPolicy($Observed){
    if(-not $Observed.Present){return [pscustomobject]@{State='unknown';Summary='桌面／CLI 专用保护未部署；Cowork VM 未验收。';L3Accepted=$false;CoworkVMVerified=$false;ExternalToolsVerified=$false}}
    $configured=($Observed.Expected -gt 0 -and $Observed.Total -eq $Observed.Expected -and $Observed.Enabled -eq $Observed.Expected -and $Observed.ProxyMatches -eq $true -and $Observed.GuardVersion -cin @('entries-20261026','clash-20261027','clash-boundary-20261027','clash-boundary-optimized-20261028'))
    $scope=if($configured){'主程序配置已确认'}else{'主程序配置待核对'}
    $test=if($Observed.TestResult -eq 'limited-pass'){'CLI 历史有限对照通过'}else{'CLI 行为验收待完成'}
    [pscustomobject]@{State=$(if($configured){'info'}else{'warn'});Summary="桌面／CLI：$($Observed.Enabled)/$($Observed.Expected) 条阻断启用，$scope；$test。外部命令、MCP、SSH 与 Cowork VM 未验收。";L3Accepted=$false;CoworkVMVerified=$false;ExternalToolsVerified=$false;TestResult=$Observed.TestResult}
}
function Resolve-DashboardStunAddress($Response){
    $answer=@{Address='';Source='STUN 域名回退';Reason='本轮代理 DoH 未取得有效公网 IPv4'}
    if($Response.Exit -ne 0 -or $Response.Status -ne 200){return $answer}
    try{
        $data=$Response.Body|ConvertFrom-Json
        if($data.Status -ne 0 -or @($data.Question|Where-Object {$_.name.TrimEnd('.') -ceq 'stun.cloudflare.com' -and $_.type -eq 1}).Count -ne 1){return $answer}
        foreach($record in @($data.Answer|Where-Object type -eq 1)){
            $ip=$null
            if([Net.IPAddress]::TryParse([string]$record.data,[ref]$ip) -and $ip.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetwork -and (Test-DashboardPublicAddress $ip.ToString())){$answer.Address=$ip.ToString();$answer.Source='本轮代理 DoH → Cloudflare STUN IPv4';$answer.Reason='';break}
        }
    }catch{}
    $answer
}
function Resolve-DashboardEgress([object[]]$Observations) {
    $attempts=@();$selected=$null
    foreach($observation in $Observations){
        $attempts+=[pscustomobject]@{Source=[string]$observation.Source;Status=[int]$observation.Status;Exit=[int]$observation.Exit;Seconds=$observation.Seconds;ProxyConnect=$observation.ProxyConnect;TlsSeconds=$observation.TlsSeconds;Error=[string]$observation.Error}
        if($selected -or $observation.Exit -ne 0 -or $observation.Status -ne 200){continue}
        $address='';$country='unknown'
        try{
            switch($observation.Source){
                {$_ -in @('cloudflare','cloudflare-v6')}{foreach($line in ([string]$observation.Body -split "`n")){if($line -match '^ip=(.+)$'){$address=$Matches[1].Trim()};if($line -match '^loc=([A-Z]{2})'){$country=$Matches[1]}}}
                {$_ -in @('ipify','ipify-v6')}{ $data=[string]$observation.Body|ConvertFrom-Json;$address=[string]$data.ip }
                'ipwho'{$data=[string]$observation.Body|ConvertFrom-Json;if($data.success -eq $true){$address=[string]$data.ip;if($data.country_code -match '^[A-Z]{2}$'){$country=[string]$data.country_code}}}
            }
        }catch{}
        if(Test-DashboardPublicAddress $address){$parsed=[Net.IPAddress]::Parse($address);$selected=@{Success=$true;Ip=$parsed.ToString();Country=$country;Family=$parsed.AddressFamily.ToString();Source=[string]$observation.Source;FallbackUsed=($attempts.Count -gt 1)}}
    }
    if(-not $selected){$selected=@{Success=$false;Ip='';Country='unknown';Family='';Source='';FallbackUsed=$false}}
    $selected.Attempts=$attempts
    $selected
}
