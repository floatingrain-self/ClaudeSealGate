# Claude 账号切换器 - Windows 核心脚本
# 用法: powershell -NoProfile -File claude-switch.ps1 checkdetail|status|switch A|B|fix|localcheck
param([Parameter(Position=0)][string]$Command='',[Parameter(Position=1)][string]$Target='',[string]$Base='',[string]$CodeRoot='',[string]$TrustRoot='',[string]$StateRoot='',[string]$UserDataRoot='')
$ErrorActionPreference = 'Stop'
try { [Console]::OutputEncoding = [Text.Encoding]::UTF8 } catch {}

# ============ 默认观测目标（可在 guard-settings.json 覆盖）============
$PROXY_MODE = "clash-verge"            # 代理客户端显示名（实际健康检查从 guard-settings.json 读取）
$COUNTRY_TARGET = ""                   # 可选期望出口国家代码（如 US；留空则仅作观测不强判）
$TZ_TARGET = ""                        # 可选期望 Windows 时区 ID（留空则仅作提示）
$PROXY_GROUP = "GLOBAL"                # Clash 代理组名
# =====================================================================

$hasExplicitRoots = [bool]($CodeRoot -or $TrustRoot -or $StateRoot -or $UserDataRoot)
if ($hasExplicitRoots -and -not ($CodeRoot -and $TrustRoot -and $StateRoot -and $UserDataRoot)) {
    throw 'Explicit context requires all four roots'
}
$knownProfile = [Environment]::GetFolderPath([Environment+SpecialFolder]::UserProfile)
$knownAppData = [Environment]::GetFolderPath([Environment+SpecialFolder]::ApplicationData)
$knownLocalAppData = [Environment]::GetFolderPath([Environment+SpecialFolder]::LocalApplicationData)
if ($knownProfile -cnotmatch '^[A-Za-z]:\\' -or -not [string]::Equals($env:USERPROFILE, $knownProfile, [StringComparison]::OrdinalIgnoreCase)) { throw 'UserProfile Known Folder mismatch' }
if ($knownAppData -cnotmatch '^[A-Za-z]:\\' -or -not [string]::Equals($env:APPDATA, $knownAppData, [StringComparison]::OrdinalIgnoreCase)) { throw 'AppData Known Folder mismatch' }
if ($knownLocalAppData -cnotmatch '^[A-Za-z]:\\' -or -not [string]::Equals($env:LOCALAPPDATA, $knownLocalAppData, [StringComparison]::OrdinalIgnoreCase)) { throw 'LocalAppData Known Folder mismatch' }

if ($hasExplicitRoots) {
    $codePath = $CodeRoot; $trustPath = $TrustRoot; $statePath = $StateRoot; $userPath = $UserDataRoot
    $BASE = $statePath
} else {
    $BASE = if ($Base) { $Base } else { Join-Path $knownProfile ".claude-switcher" }
    $codePath = $BASE; $trustPath = $BASE; $statePath = $BASE; $userPath = $BASE
}
$DATA = Join-Path $knownAppData "Claude"
$LOG  = Join-Path $statePath "claude-switch.log"
$CURRENT_FILE = Join-Path $statePath "current.txt"
$ACCOUNTS_DIR = Join-Path $userPath "accounts"
$CLASH_DIR = @(
    (Join-Path $knownAppData "io.github.clash-verge-rev.clash-verge-rev"),
    (Join-Path $knownLocalAppData "io.github.clash-verge-rev.clash-verge-rev")
) | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $CLASH_DIR) { $CLASH_DIR = Join-Path $knownAppData "io.github.clash-verge-rev.clash-verge-rev" }

$preSettingsPath = Join-Path $trustPath 'guard-settings.json'
if (-not (Test-Path -LiteralPath $preSettingsPath -PathType Leaf)) { throw ('deployment-missing: 请先运行项目 scripts\SetupUI.ps1 完成环境检查与部署；不会自动下载依赖。Guard settings missing: ' + $preSettingsPath) }
$preSettings = [IO.File]::ReadAllText($preSettingsPath, [Text.Encoding]::UTF8).TrimStart([char]0xFEFF) | ConvertFrom-Json
$shProp = $preSettings.PSObject.Properties['SwitcherHealthModuleHash']
$shExp = if ($shProp) { [string]$shProp.Value } else { '' }
if ([string]::IsNullOrWhiteSpace($shExp) -or $shExp -cnotmatch '^[A-F0-9]{64}$') { throw ('Missing module seal: ' + (Join-Path $codePath 'SwitcherHealth.ps1')) }
$shPath = Join-Path $codePath 'SwitcherHealth.ps1'
$shSt = [IO.File]::Open($shPath, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
try {
    $sha = [Security.Cryptography.SHA256]::Create(); try { $shAct = ([BitConverter]::ToString($sha.ComputeHash($shSt))).Replace('-','') } finally { $sha.Dispose() }
    if ($shAct -cne $shExp) { throw ('Module seal differs: ' + $shPath) }
    $GuardMaintenanceQueryModuleHash=[string]$preSettings.GuardMaintenanceQueryModuleHash
    . $shPath -MaintenanceTrustRoot $trustPath
} finally { $shSt.Dispose() }
foreach ($mod in @(
    @{Name='GuardContext.ps1';Field='GuardContextModuleHash'},
    @{Name='GuardRuntime.ps1';Field='GuardRuntimeModuleHash'},
    @{Name='InstallBinding.ps1';Field='InstallBindingModuleHash'}
)) {
    $prop = $preSettings.PSObject.Properties[$mod.Field]
    $p = Join-Path $codePath $mod.Name
    $st = Open-ClaudeSealedModuleStream $p $(if ($prop) { [string]$prop.Value } else { '' }) -CaseSensitiveHash
    try { . $p } finally { $st.Dispose() }
}
$guardCtx = $null
if ($hasExplicitRoots) {
    $guardCtx = (New-ClaudeGuardBootstrapContext -CodeRoot $codePath -TrustRoot $trustPath -StateRoot $statePath -UserDataRoot $userPath).Context
}
$ErrorActionPreference = 'Continue'

function Log($m) { "$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') $m" | Out-File -Append -Encoding utf8 $LOG }

# 代理客户端显示名(供检查细节输出)
function Get-ProxyName {
    switch ($PROXY_MODE) {
        'clash-verge' { return 'Clash Verge' }
        'sing-box'    { return 'sing-box' }
        'clashx'      { return 'ClashX' }
        'surge'       { return 'Surge' }
        'wireguard'   { return 'WireGuard' }
        'other'       { return '其他代理客户端' }
        'auto'        { return '代理客户端(auto)' }
        default       { return $PROXY_MODE }
    }
}

# 代理客户端在线判定:按安装时识别的客户端分派;auto 任一命中即活,other 只依赖 TUN
function Test-ProxyAlive {
    try {$h=Get-ProxyHealth (Read-SwitcherJson (Join-Path $trustPath 'guard-settings.json')) $trustPath -StateRoot $statePath;return $h.Healthy} catch {return $false}
}

# TUN 在线判定:198.18 假IP段优先,否则回退到任意 Up 状态的虚拟网卡(兼容 Astrill/WireGuard/OpenVPN 等)
function Get-TunStatus {
    try {
        $settings=Read-SwitcherJson (Join-Path $trustPath 'guard-settings.json')
        $nic=@(Get-NetAdapter -Name $settings.TunName -ErrorAction Stop)
        return @{up=($nic.Count -eq 1 -and $nic[0].Status -eq 'Up');detail=$settings.TunName}
    } catch {return @{up=$false;detail='指定 TUN 不可用'}}
}
function Test-TunUp {
    $t = Get-TunStatus
    return [bool]$t.up
}

function Get-Egress {
    $settings=Read-SwitcherJson (Join-Path $trustPath 'guard-settings.json')
    # Explicit local proxy, with NO_PROXY disabled. No direct fallback.
    $trace=& curl.exe -sS --fail --max-time 8 --noproxy= --ssl-revoke-best-effort --proxy "http://127.0.0.1:$($settings.ProxyPort)" 'https://www.cloudflare.com/cdn-cgi/trace' 2>$null
    if($LASTEXITCODE -ne 0){return @{ip='';loc=''}}
    $ip=@($trace -split "`n"|Where-Object {$_ -like 'ip=*'}) -replace '^ip=',''
    $loc=@($trace -split "`n"|Where-Object {$_ -like 'loc=*'}) -replace '^loc=',''
    return @{ip=($ip -join '').Trim();loc=($loc -join '').Trim()}
}

# STUN 探针(纯 .NET UDP,手工构造 RFC5389 报文)
function Get-StunPublicIP([string]$server, [int]$port, [int]$timeoutMs = 2000) {
    try { $addr = ([System.Net.Dns]::GetHostAddresses($server) | Where-Object { $_.AddressFamily -eq 'InterNetwork' } | Select-Object -First 1) } catch { return $null }
    if (-not $addr) { return $null }
    $udp = New-Object System.Net.Sockets.UdpClient
    $udp.Client.ReceiveTimeout = $timeoutMs
    try {
        $txn = New-Object byte[] 12; (New-Object Random).NextBytes($txn)
        $req = [byte[]](0x00, 0x01, 0x00, 0x00) + [byte[]](0x21, 0x12, 0xA4, 0x42) + $txn
        $udp.Connect($addr, $port)
        [void]$udp.Send($req, $req.Length)
        $remote = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)
        $resp = $udp.Receive([ref]$remote)
        if ($null -eq $resp -or $resp.Length -lt 20) { return $null }
        if ($resp[0] -ne 0x01 -or $resp[1] -ne 0x01) { return $null }
        $msgLen = ([int]$resp[2] -shl 8) -bor [int]$resp[3]
        if (($msgLen % 4) -ne 0 -or (20 + $msgLen) -ne $resp.Length) { return $null }
        if ($resp[4] -ne 0x21 -or $resp[5] -ne 0x12 -or $resp[6] -ne 0xA4 -or $resp[7] -ne 0x42) { return $null }
        for ($ti = 0; $ti -lt 12; $ti++) { if ($resp[8 + $ti] -ne $txn[$ti]) { return $null } }
        $end = 20 + $msgLen
        $pos = 20
        while ($pos + 4 -le $end) {
            $atype = ([int]$resp[$pos] -shl 8) -bor [int]$resp[$pos + 1]
            $alen  = ([int]$resp[$pos + 2] -shl 8) -bor [int]$resp[$pos + 3]
            if ($pos + 4 + $alen -gt $end) { return $null }
            if (($atype -eq 0x20 -or $atype -eq 0x01) -and $alen -eq 8 -and ($pos + 12) -le $end -and $resp[$pos + 4] -eq 0x00 -and $resp[$pos + 5] -eq 0x01) {
                $ipBytes = @($resp[$pos + 8], $resp[$pos + 9], $resp[$pos + 10], $resp[$pos + 11])
                if ($atype -eq 0x20) {
                    $cookie = [byte[]](0x21, 0x12, 0xA4, 0x42)
                    for ($i = 0; $i -lt 4; $i++) { $ipBytes[$i] = $ipBytes[$i] -bxor $cookie[$i] }
                }
                return ($ipBytes -join '.')
            }
            $pos += 4 + $alen + ((4 - ($alen % 4)) % 4)
        }
    } catch { return $null } finally { $udp.Close() }
    return $null
}

function Test-WebRTC($exitIp) {
    $servers = @(@("stun.miwifi.com", 3478), @("stun.chat.bilibili.com", 3478), @("stun.l.google.com", 19302), @("stun.cloudflare.com", 3478))
    $found = @()
    foreach ($s in $servers) {
        $r = Get-StunPublicIP $s[0] $s[1]
        if ($r -and ($found -notcontains $r)) { $found += $r }
    }
    if ($found.Count -eq 0) { return @{ code = 'warn'; detail = 'STUN 无响应，未验证 UDP 暴露（不能声明零暴露）' } }
    $leak = $found | Where-Object { $_ -ne $exitIp }
    if ($leak) { return @{ code = 'fail'; detail = "暴露非代理IP: $($leak -join ',')" } }
    return @{ code = 'ok'; detail = '仅暴露代理IP' }
}

function Test-RulesPinned {
    if($PROXY_MODE -eq 'sing-box') {
        try{$cfg=Get-V2rayConfigStatus (Read-SwitcherJson (Join-Path $trustPath 'guard-settings.json')).V2rayRoot;return $cfg.Routes.code -eq 'ok'}catch{return $false}
    }
    $path=Join-Path $CLASH_DIR 'clash-verge.yaml'
    return ((Test-Path -LiteralPath $path) -and (Select-String -LiteralPath $path -SimpleMatch "DOMAIN-SUFFIX,claude.ai,$PROXY_GROUP" -Quiet) -and (Select-String -LiteralPath $path -SimpleMatch 'DST-PORT,3478,' -Quiet))
}

function Invoke-CheckDetail {
    $detSettings=$null
    $health=$null
    try{$detSettings=Read-SwitcherJson (Join-Path $trustPath 'guard-settings.json');$health=Get-ProxyHealth $detSettings $trustPath -StateRoot $statePath}catch{}
    $okLabel=if($detSettings -and $detSettings.PSObject.Properties['Mode'] -and $detSettings.Mode -ceq 'Clash'){'代理内核=ok:Clash 专用代理路径正常'}else{'代理内核=ok:v2rayN / sing-box / Xray 路径正常'}
    if($health -and $health.Healthy){$okLabel}else{'代理内核=fail:'+($health.Reasons -join '; ')}
    $tun=Get-TunStatus
    if($tun.up){"TUN网卡=ok:$($tun.detail)"}else{"TUN网卡=fail:$($tun.detail)"}
    $guard=if($hasExplicitRoots){Get-GuardStatus -Context $guardCtx}else{Get-GuardStatus $trustPath}
    "保镖=$($guard.code):$($guard.detail)"
    if($health -and $health.Config){"规则置顶=$($health.Config.Routes.code):$($health.Config.Routes.detail)";"DNS=$($health.Config.Dns.code):$($health.Config.Dns.detail)"}
    else{'规则置顶=fail:配置不可用';'DNS=warn:配置不可用，未验证'}
    $e=@{ip='';loc=''}
    if($health -and $health.Healthy -and $guard.code -eq 'ok'){$e=Get-Egress}
    $expectedCountry=if($detSettings -and $detSettings.PSObject.Properties['ExpectedCountry'] -and -not [string]::IsNullOrWhiteSpace([string]$detSettings.ExpectedCountry)){[string]$detSettings.ExpectedCountry}else{$COUNTRY_TARGET}
    if(-not $e.ip){'出口IP=fail:未取得代理出口证据'}
    elseif(-not [string]::IsNullOrWhiteSpace($expectedCountry)){if($e.loc -ieq $expectedCountry){"出口IP=ok:$($e.ip)"}else{"出口IP=fail:出口地区与目标地区不一致（当前=$($e.loc), 期望=$expectedCountry）"}}
    else{"出口IP=ok:$($e.ip) (loc=$($e.loc))"}
    $lastipFile=Join-Path $statePath 'lastip.txt'
    $lastip=''
    if(Test-Path -LiteralPath $lastipFile -PathType Leaf){
        $rawIp=[IO.File]::ReadAllText($lastipFile,[Text.Encoding]::UTF8)
        if(-not [string]::IsNullOrWhiteSpace($rawIp)){$lastip=$rawIp.Trim()}
    }
    if(-not $e.ip){'IP一致=warn:未获取出口'}elseif(-not $lastip){'IP一致=warn:尚无上次基线'}elseif($e.ip -eq $lastip){'IP一致=ok'}else{'IP一致=warn:出口发生变化'}
    if($e.ip){$e.ip|Out-File -LiteralPath $lastipFile -Encoding ascii -NoNewline}
    $expectedTz=if($detSettings -and $detSettings.PSObject.Properties['ExpectedTimeZone'] -and -not [string]::IsNullOrWhiteSpace([string]$detSettings.ExpectedTimeZone)){[string]$detSettings.ExpectedTimeZone}else{$TZ_TARGET}
    $currentTz=(Get-TimeZone).Id
    if(-not [string]::IsNullOrWhiteSpace($expectedTz)){if($currentTz -eq $expectedTz){'时区=ok'}else{'时区=warn:与目标时区不一致'}}
    else{"时区=warn:未配置目标时区（当前 $currentTz）"}
    '地区=warn:系统区域 '+(Get-Culture).Name+'；不据此判断网络防护'
    $v6=@(Get-NetAdapterBinding -ComponentID ms_tcpip6 -ErrorAction SilentlyContinue|Where-Object Enabled)
    if($v6.Count -eq 0){'IPv6=ok:当前网卡绑定已关闭'}else{'IPv6=warn:存在已启用绑定，需单独验收 IPv6 路径'}
    'WebRTC=warn:未进行 UDP 探测，不能声明零暴露'
    '客户端语言=warn:未读取客户端设置'
    'ASN属性=warn:未主动查询；不能作为安全保证'
    '生态可达性=warn:未主动请求 Claude 主服务'
}

function Invoke-Fix {
    $fixLock = $null
    try {
        $fixLock = Enter-ClaudeAdmissionLock -StateRoot $statePath
        $settings=Read-SwitcherJson (Join-Path $trustPath 'guard-settings.json')
        $contProp=$settings.PSObject.Properties['ContinuityModuleHash']
        $contHash=if($contProp){[string]$contProp.Value}else{''}
        $contPath=Join-Path $codePath 'GuardContinuity.ps1'
        $contSt=Open-ClaudeSealedModuleStream $contPath $contHash -CaseSensitiveHash
        try{. $contPath}finally{$contSt.Dispose()}
        $maint=if($hasExplicitRoots){Read-ClaudeGuardMaintenance -StateRoot $statePath}else{Read-ClaudeGuardMaintenance $statePath}
        if($maint.Status -notin @('none','closed')){ 'FIX:当前处于维护状态（'+$maint.Status+'），请先结束维护后再恢复。'; return }
        # Clash 有两种部署：服务模式（ClashServiceMode=$true，走 verge-mihomo 管道）
        # 与 sidecar 模式（$false，内核由 Clash Verge 自己拉起，没有服务管道）。
        # Verify-ClaudeClashRoute 是服务专用验证器，在 sidecar 下必然失败；
        # 不区分就会让 fix 在 sidecar 模式里提前退出，守护永远恢复不了。
        $isClashService=($settings.Mode -eq 'Clash' -and $settings.ClashServiceMode -eq $true)
        if($isClashService){
            $path=Join-Path $codePath 'Verify-ClaudeClashRoute.ps1'
            $routeHashProp=$settings.PSObject.Properties['RouteRepairHash']
            $expectedRoute=if($routeHashProp){[string]$routeHashProp.Value}else{''}
            $routeSt=Open-ClaudeSealedModuleStream $path $expectedRoute -CaseSensitiveHash
            try{
                $rvTokens=$null;$rvErrors=$null
                $rvAst=[Management.Automation.Language.Parser]::ParseFile($path,[ref]$rvTokens,[ref]$rvErrors)
                if(@($rvErrors).Count){throw '线路验证模块语法无效'}
                $rvSb=$rvAst.GetScriptBlock()
                $verified=if($hasExplicitRoots){& $rvSb -CodeRoot $codePath -TrustRoot $trustPath -StateRoot $statePath -UserDataRoot $userPath}else{& $rvSb -Base $trustPath}
            }finally{$routeSt.Dispose()}
            if(-not $verified.Healthy){'FIX:专用线路验证未通过，仍禁止启动 Claude。'+$verified.Code;return}
            'FIX:专用入口已重新取得指定节点证据。'
        }elseif($settings.Mode -eq 'Clash'){
            # sidecar：只核对受管配置与固定组，不调用服务专用验证器。
            $health=Get-ProxyHealth $settings $trustPath -StateRoot $statePath
            if(-not $health.Healthy){'FIX:sidecar 代理准入未通过，仍禁止启动 Claude。'+($health.Reasons -join '; ');return}
            'FIX:sidecar 模式下已核对受管配置与固定组；服务管道不参与判定。'
        }
        $policy=if($hasExplicitRoots){Read-ClaudeContinuityPolicy -CodeRoot $codePath -TrustRoot $trustPath}else{Read-ClaudeContinuityPolicy $trustPath}
        $taskName=[string]$policy.TaskName
        $task=Get-ScheduledTask -TaskPath '\' -TaskName $taskName -ErrorAction Stop
        if([string]$task.State -ne 'Running'){Start-ScheduledTask -TaskPath '\' -TaskName $taskName -ErrorAction Stop}
        $deadline=[datetime]::UtcNow.AddSeconds(18)
        do{$status=if($hasExplicitRoots){Get-GuardStatus -Context $guardCtx}else{Get-GuardStatus $trustPath};if($status.code -eq 'ok'){break};Start-Sleep -Milliseconds 500}while([datetime]::UtcNow -lt $deadline)
        if($status.code -eq 'ok'){"FIX:守护 $($status.detail)"}else{'FIX:守护尚未确认健康，请查看规则与 TUN 状态。'}
        $health=Get-ProxyHealth $settings $trustPath -StateRoot $statePath
        if($health.Healthy){'FIX:当前代理与 TUN 准入通过；VM 等未验收范围仍保留。'}else{'FIX:'+($health.Reasons -join '; ')}
    }catch{'FIX:修复未完成：'+$_.Exception.Message}
    finally{if($fixLock){$fixLock.ReleaseMutex();$fixLock.Dispose()}}
}

function Read-CurrentAccount {
    if (-not (Test-Path -LiteralPath $CURRENT_FILE -PathType Leaf)) { return 'none' }
    $raw = [IO.File]::ReadAllText($CURRENT_FILE, [Text.Encoding]::UTF8)
    if ([string]::IsNullOrWhiteSpace($raw)) { return 'none' }
    $trimmed = $raw.Trim()
    if ($trimmed -cnotin @('A','B')) { throw ('Invalid current account marker in current.txt: ' + $trimmed) }
    return $trimmed
}

function Write-CurrentAccount([string]$Account) {
    if ($Account -cnotin @('A','B')) { throw 'Target account must be A or B' }
    $dir = Split-Path -Parent $CURRENT_FILE
    if (-not (Test-Path -LiteralPath $dir -PathType Container)) { [void][IO.Directory]::CreateDirectory($dir) }
    $tmp = $CURRENT_FILE + '.' + $PID + '.' + [guid]::NewGuid().ToString('N') + '.tmp'
    try {
        [IO.File]::WriteAllText($tmp, $Account, (New-Object Text.UTF8Encoding($false)))
        if (Test-Path -LiteralPath $CURRENT_FILE -PathType Leaf) {
            # PS 5.1 把裸 $null 转成空串传给 File.Replace 的备份参数，必抛
            # ArgumentException("The path is not of a legal form.")。已有 current.txt 时
            # 每次切换都会走到这里，所以必须显式传 NullString.Value 表示"不要备份"。
            [IO.File]::Replace($tmp, $CURRENT_FILE, [System.Management.Automation.Language.NullString]::Value)
        } else {
            [IO.File]::Move($tmp, $CURRENT_FILE)
        }
    } finally {
        if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
    }
}

function Invoke-Status {
    $cur = Read-CurrentAccount
    $hasA = if (Test-Path (Join-Path $ACCOUNTS_DIR 'A')) { 1 } else { 0 }
    $hasB = if (Test-Path (Join-Path $ACCOUNTS_DIR 'B')) { 1 } else { 0 }
    "current=$cur hasA=$hasA hasB=$hasB"
}

function Get-SwitchEntryModuleSpecs {
    $s = Read-SwitcherJson (Join-Path $trustPath 'guard-settings.json')
    $fxProp = $s.PSObject.Properties['FirefoxProxyModuleHash']
    $ceProp = $s.PSObject.Properties['ClaudeEntryModuleHash']
    @(
        @{Path=(Join-Path $codePath 'FirefoxProxy.ps1'); Hash=$(if ($fxProp) { [string]$fxProp.Value } else { '' })},
        @{Path=(Join-Path $codePath 'ClaudeEntry.ps1'); Hash=$(if ($ceProp) { [string]$ceProp.Value } else { '' })}
    )
}

function Stop-ClaudeApp {
    foreach ($em in (Get-SwitchEntryModuleSpecs)) {
        $st = Open-ClaudeSealedModuleStream $em.Path $em.Hash -CaseSensitiveHash
        try { . $em.Path } finally { $st.Dispose() }
    }
    $manifest = if ($hasExplicitRoots) { Get-ClaudeProtectedManifest -Context $guardCtx } else { Get-ClaudeProtectedManifest $trustPath }
    $desktopPaths=@($manifest.Programs|Where-Object Role -eq Desktop|ForEach-Object Path)
    $p = @(Get-ClaudeGuardTargets $false $desktopPaths @(Get-Process -Name 'Claude' -ErrorAction SilentlyContinue))
    if (-not $p) { return $true }
    $p | Stop-Process -Force
    for ($i = 0; $i -lt 15; $i++) { if (-not @(Get-ClaudeGuardTargets $false $desktopPaths @(Get-Process -Name 'Claude' -ErrorAction SilentlyContinue)).Count) { return $true }; Start-Sleep 1 }
    return $false
}

function Save-Account($name) {
    if ($name -cnotin @('A','B')) { throw 'Account name must be A or B' }
    if (-not (Test-Path -LiteralPath $DATA -PathType Container)) { throw 'Source Claude data directory missing' }
    $dataItem = Get-Item -LiteralPath $DATA -Force -ErrorAction Stop
    if (($dataItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'Refusing reparse point in Claude profile directory' }
    if (-not (Test-Path -LiteralPath $ACCOUNTS_DIR -PathType Container)) { [void][IO.Directory]::CreateDirectory($ACCOUNTS_DIR) }
    $dest   = Join-Path $ACCOUNTS_DIR $name
    $stage  = Join-Path $ACCOUNTS_DIR ($name + '.staging.' + $PID + '.' + [guid]::NewGuid().ToString('N'))
    $backup = Join-Path $ACCOUNTS_DIR ($name + '.bak.' + $PID + '.' + [guid]::NewGuid().ToString('N'))
    [void][IO.Directory]::CreateDirectory($stage)
    try {
        & robocopy $DATA $stage /MIR /NFL /NDL /NJH /NJS /R:1 /W:1 | Out-Null
        if ($LASTEXITCODE -ge 8) { throw ('robocopy Save-Account failed with exit code ' + $LASTEXITCODE) }
        $hadDest = Test-Path -LiteralPath $dest -PathType Container
        if ($hadDest) { [IO.Directory]::Move($dest, $backup) }
        try {
            [IO.Directory]::Move($stage, $dest)
        } catch {
            if ($hadDest -and (Test-Path -LiteralPath $backup -PathType Container) -and -not (Test-Path -LiteralPath $dest)) {
                try { [IO.Directory]::Move($backup, $dest) } catch {}
            }
            throw
        }
        if ($hadDest -and (Test-Path -LiteralPath $backup)) {
            Remove-Item -LiteralPath $backup -Recurse -Force -ErrorAction SilentlyContinue
        }
    } finally {
        if (Test-Path -LiteralPath $stage) { Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue }
    }
    Log "已存档账号$name"
}

function Start-ClaudeApp([object]$Gate = $null) {
    foreach ($em in (Get-SwitchEntryModuleSpecs)) {
        $st = Open-ClaudeSealedModuleStream $em.Path $em.Hash -CaseSensitiveHash
        try { . $em.Path } finally { $st.Dispose() }
    }
    if ($hasExplicitRoots) { Start-ClaudeProtectedDesktop -Context $guardCtx -Gate $Gate } else { Start-ClaudeProtectedDesktop $trustPath -Gate $Gate }
}

function Invoke-Switch($target) {
    if ($target -cnotin @('A','B')) { 'FAIL:目标账号必须为 A 或 B'; return }
    $switchLock = $null
    try {
        $switchLock = Enter-ClaudeAdmissionLock -StateRoot $statePath
        foreach ($em in (Get-SwitchEntryModuleSpecs)) {
            $st = Open-ClaudeSealedModuleStream $em.Path $em.Hash -CaseSensitiveHash
            try { . $em.Path } finally { $st.Dispose() }
        }
        $gate = if ($hasExplicitRoots) { Test-ClaudeEntryLaunch -Context $guardCtx -Role 'Desktop' } else { Test-ClaudeEntryLaunch $trustPath 'Desktop' }
        if(-not $gate.Allowed){"FAIL:启动被阻止: $($gate.Reason)";return}
        if (-not (Test-Path -LiteralPath $ACCOUNTS_DIR -PathType Container)) { [void][IO.Directory]::CreateDirectory($ACCOUNTS_DIR) }
        $cur = Read-CurrentAccount

        if (Test-Path -LiteralPath $DATA) {
            $dataPre = Get-Item -LiteralPath $DATA -Force -ErrorAction Stop
            if ((($dataPre.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) -or (-not $dataPre.PSIsContainer)) {
                throw 'Refusing reparse point or non-directory in Claude profile directory'
            }
        }
        # 首次运行:收编当前登录为账号A
        if ($cur -eq 'none' -and (Test-Path -LiteralPath $DATA -PathType Container) -and (Get-ChildItem -LiteralPath $DATA -ErrorAction SilentlyContinue)) {
            if (-not (Stop-ClaudeApp)) { "FAIL:Claude 未能退出，请手动退出后重试"; return }
            Save-Account 'A'
            $cur = 'A'; Write-CurrentAccount 'A'
            Log "首次运行:当前登录状态已收编为账号A"
            "NOTE:已将当前登录收编为账号A"
        }

        if ($cur -ceq $target) {
            $launch=Start-ClaudeApp $gate
            if(-not $launch.Started){"FAIL:启动被阻止: $($launch.Reason)";return}
            "INFO:当前已是账号$target";return
        }

        if (-not (Stop-ClaudeApp)) { "FAIL:Claude 未能退出，请手动退出后重试"; return }

        if ($cur -cin @('A','B') -and (Test-Path -LiteralPath $DATA -PathType Container)) { Save-Account $cur }

        $targetDir = Join-Path $ACCOUNTS_DIR $target
        $dataParent = Split-Path -Parent $DATA
        $dataLeaf = Split-Path -Leaf $DATA
        $nonce = [string]$PID + '.' + [guid]::NewGuid().ToString('N')
        $stageDir = Join-Path $dataParent ($dataLeaf + '.staging.' + $nonce)
        $bakDir = Join-Path $dataParent ($dataLeaf + '.bak.' + $nonce)
        if (-not (Test-Path -LiteralPath $dataParent -PathType Container)) { [void][IO.Directory]::CreateDirectory($dataParent) }
        [void][IO.Directory]::CreateDirectory($stageDir)
        $movedToBak = $false
        $movedStageToData = $false
        try {
            if (Test-Path -LiteralPath $targetDir -PathType Container) {
                & robocopy $targetDir $stageDir /E /NFL /NDL /NJH /NJS /R:1 /W:1 | Out-Null
                if ($LASTEXITCODE -ge 8) { throw ('robocopy restore failed with exit code ' + $LASTEXITCODE) }
            }
            if (Test-Path -LiteralPath $DATA) {
                $curDataItem = Get-Item -LiteralPath $DATA -Force -ErrorAction Stop
                if ((($curDataItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) -or (-not $curDataItem.PSIsContainer)) {
                    throw 'Refusing reparse point or non-directory in Claude profile directory'
                }
                [IO.Directory]::Move($DATA, $bakDir)
                $movedToBak = $true
            }
            [IO.Directory]::Move($stageDir, $DATA)
            $movedStageToData = $true
            Write-CurrentAccount $target
            if (Test-Path -LiteralPath $targetDir -PathType Container) {
                Log "已载入账号$target 存档"
            } else {
                Log "账号$target 无存档，将以全新状态初始化"
            }
            if ($movedToBak -and (Test-Path -LiteralPath $bakDir -PathType Container)) {
                Remove-Item -LiteralPath $bakDir -Recurse -Force -ErrorAction SilentlyContinue
            }
        } catch {
            if ($movedStageToData -and (Test-Path -LiteralPath $DATA -PathType Container)) {
                try {
                    if (-not (Test-Path -LiteralPath $stageDir)) {
                        [IO.Directory]::Move($DATA, $stageDir)
                    } else {
                        Remove-Item -LiteralPath $DATA -Recurse -Force -ErrorAction SilentlyContinue
                    }
                } catch {}
            }
            if ($movedToBak -and (Test-Path -LiteralPath $bakDir -PathType Container) -and -not (Test-Path -LiteralPath $DATA)) {
                try { [IO.Directory]::Move($bakDir, $DATA) } catch {}
            }
            throw
        } finally {
            if (Test-Path -LiteralPath $stageDir) { Remove-Item -LiteralPath $stageDir -Recurse -Force -ErrorAction SilentlyContinue }
        }
        $launch=Start-ClaudeApp $gate
        if(-not $launch.Started){"FAIL:启动被阻止: $($launch.Reason)";return}
        Log "已切换到账号$target 并启动"
        "OK:已切换到账号$target"
    } catch {
        try { Log ('切换失败: ' + $_.Exception.Message) } catch {}
        ('FAIL:' + $_.Exception.Message)
        return
    } finally {
        if ($switchLock) { $switchLock.ReleaseMutex(); $switchLock.Dispose() }
    }
}

switch ($Command) {
    'localcheck' {
        $settings=Read-SwitcherJson (Join-Path $trustPath 'guard-settings.json')
        $health=Get-ProxyHealth $settings $trustPath -StateRoot $statePath
        $g = if ($hasExplicitRoots) { Get-GuardStatus -Context $guardCtx } else { Get-GuardStatus $trustPath }
        [pscustomobject]@{TimeUtc=[datetime]::UtcNow.ToString('o');Guard=$g;Healthy=$health.Healthy;Reasons=$health.Reasons;Observed=$health.Observed;Mode=$health.Config.Mode;Routes=$health.Config.Routes;Dns=$health.Config.Dns}|ConvertTo-Json -Depth 8
    }
    'checkdetail' {
        $r = Invoke-CheckDetail
        $r | Out-File -Encoding utf8 (Join-Path $statePath 'last-check.txt')
        $r
    }
    'status' { Invoke-Status }
    'fix'    { Invoke-Fix }
    'switch' { Invoke-Switch $Target }
    default  { "用法: claude-switch.ps1 checkdetail|status|fix|switch A|B" }
}
