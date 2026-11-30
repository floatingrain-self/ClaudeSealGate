param(
    [string]$BasePath=(Join-Path $env:USERPROFILE '.claude-switcher'),
    [int]$PollSeconds=2,
    # 新安装显式传入四根与绑定；缺省时按旧安装构造 legacy Context。
    [string]$CodeRoot='',
    [string]$TrustRoot='',
    [string]$StateRoot='',
    [string]$UserDataRoot='',
    $InstallBinding=$null
)
$ErrorActionPreference='Stop'
# 显式四根不可只传部分；必须在加载任何运行模块之前先从可信根验证并锁定模块封印。
$hasExplicitRoots = [bool]($CodeRoot -or $TrustRoot -or $StateRoot -or $UserDataRoot)
if($hasExplicitRoots -and -not ($CodeRoot -and $TrustRoot -and $StateRoot -and $UserDataRoot)){
    throw 'Explicit context requires all four roots'
}
if($hasExplicitRoots){
    $normCodeRoot = [IO.Path]::GetFullPath($CodeRoot); if($normCodeRoot -cnotmatch '^[A-Za-z]:\\$'){$normCodeRoot = $normCodeRoot.TrimEnd('\')}
    $normSelfRoot = [IO.Path]::GetFullPath($PSScriptRoot); if($normSelfRoot -cnotmatch '^[A-Za-z]:\\$'){$normSelfRoot = $normSelfRoot.TrimEnd('\')}
    if($normCodeRoot -ine $normSelfRoot){
        throw 'Explicit CodeRoot must match script directory'
    }
}
$preTrustRoot = if($hasExplicitRoots){$TrustRoot}else{$BasePath}
$preSettingsPath = Join-Path $preTrustRoot 'guard-settings.json'
if(-not (Test-Path -LiteralPath $preSettingsPath -PathType Leaf)){
    throw ('Bootstrap guard-settings.json missing: ' + $preSettingsPath)
}
$preSettings = [IO.File]::ReadAllText($preSettingsPath, [Text.Encoding]::UTF8).TrimStart([char]0xFEFF) | ConvertFrom-Json
$GuardMaintenanceQueryModuleHash=[string]$preSettings.GuardMaintenanceQueryModuleHash
function Open-ClaudeSealedModule([string]$ModulePath,[string]$ExpectedHash){
    if([string]::IsNullOrWhiteSpace($ExpectedHash) -or $ExpectedHash -cnotmatch '^[A-F0-9]{64}$'){
        throw ('Missing or invalid module seal for ' + $ModulePath)
    }
    $stream = [IO.File]::Open($ModulePath, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
    try{
        $sha = [Security.Cryptography.SHA256]::Create()
        try{
            $actual = ([BitConverter]::ToString($sha.ComputeHash($stream))).Replace('-','')
        }finally{
            $sha.Dispose()
        }
        if($actual -cne $ExpectedHash){
            throw ('Module seal differs: ' + $ModulePath)
        }
        return $stream
    }catch{
        $stream.Dispose()
        throw
    }
}
foreach($bm in @(
    @{Name='SwitcherHealth.ps1';Field='SwitcherHealthModuleHash'},
    @{Name='FirefoxProxy.ps1';Field='FirefoxProxyModuleHash'},
    @{Name='GuardEntryQuery.ps1';Field='GuardEntryQueryModuleHash'},
    @{Name='GuardContext.ps1';Field='GuardContextModuleHash'},
    @{Name='GuardRuntime.ps1';Field='GuardRuntimeModuleHash'},
    @{Name='InstallBinding.ps1';Field='InstallBindingModuleHash'}
)){
    $prop = $preSettings.PSObject.Properties[$bm.Field]
    $expected = if($prop){[string]$prop.Value}else{''}
    $modPath = Join-Path $PSScriptRoot $bm.Name
    $modStream = Open-ClaudeSealedModule $modPath $expected
    try{ if($bm.Name -ceq 'SwitcherHealth.ps1'){. $modPath -MaintenanceTrustRoot $preTrustRoot}else{. $modPath} }finally{ $modStream.Dispose() }
}

# 构造运行上下文。生产与测试共用 New-ClaudeGuardBootstrapContext。
# 显式四根优先（strict）；否则按旧安装构造 legacy Context；不完整时立即拒绝。
$bootstrap = New-ClaudeGuardBootstrapContext -BasePath $BasePath `
    -CodeRoot $CodeRoot -TrustRoot $TrustRoot -StateRoot $StateRoot `
    -UserDataRoot $UserDataRoot -InstallBinding $InstallBinding
$guardContext = $bootstrap.Context
$stateRoot = $bootstrap.StateRoot
# strict 模式下代码与信任来自不同根；legacy 模式下两者都等于 BasePath。
# 后续所有模块加载与清单读取必须走这两个变量，不能再直接用 $BasePath。
$codeRoot  = [string]$guardContext['CodeRoot']
$trustRoot = [string]$guardContext['TrustRoot']
$log = $bootstrap.LogPath
$beatPath = $bootstrap.BeatPath
function Guard-Log([string]$Event,$Data) {
    # 与心跳共用同一受保护写入边界。
    try {
        Write-ClaudeGuardRuntimeLog -Context $guardContext -Event $Event -Data $Data
    } catch {
        # 日志失败不改变保护判定，但必须可见。
        Write-Warning ('Guard-Log failed: ' + $_.Exception.Message)
    }
}
function Write-ClaudeGuardFullDiagnostic($FullDiagnosticResult,[string]$FullDiagnosticGuardStartUtc,[int]$FullDiagnosticWorkerPid=0){
 # Called only by the existing fresh-Full branch; cached runtime ticks never emit.
 try{
  $fullDiagnostic=$FullDiagnosticResult.Diagnostic
  if($fullDiagnostic -and (-not $FullDiagnosticResult.Healthy -or $fullDiagnostic.TotalMs -ge 5000)){
   Guard-Log 'full-check-diagnostic' @{Schema=1;CheckId=$fullDiagnostic.CheckId;StartedUtc=$fullDiagnostic.StartedUtc;CompletedUtc=$fullDiagnostic.CompletedUtc;TotalMs=$fullDiagnostic.TotalMs;MainProcessCpuMs=$fullDiagnostic.MainProcessCpuMs;CpuMeasurementScope=$(if($FullDiagnosticWorkerPid -gt 0){'full-check-worker'}else{'guard-process'});DiagnosticProcessId=$(if($FullDiagnosticWorkerPid -gt 0){$FullDiagnosticWorkerPid}else{$PID});Healthy=[bool]$FullDiagnosticResult.Healthy;Code=[string]$FullDiagnosticResult.Code;Phases=@($fullDiagnostic.Phases);GuardProcessStartUtc=$FullDiagnosticGuardStartUtc}
  }
 }catch{}
}
function Get-ClaudeGuardProxyStamp($Settings,[string]$StateRoot=''){
    $svcMode=($Settings.Mode -ceq 'Clash' -and $Settings.PSObject.Properties['ClashServiceMode'] -and $Settings.ClashServiceMode)
    $proofFile=if($svcMode){Get-ClaudeServiceProofPath $StateRoot}else{''}
    $paths=@()
    if($Settings.Mode -ceq 'Clash'){
        $paths=@($Settings.ClashConfigPath,$Settings.ClashManagedScriptPath)
        if($Settings.PSObject.Properties['ClashCorePath'] -and -not [string]::IsNullOrWhiteSpace([string]$Settings.ClashCorePath)){$paths+=@([string]$Settings.ClashCorePath)}
        if($svcMode){$paths+=@($proofFile)}
    }elseif($Settings.Mode -ceq 'v2rayN'){
        $paths=@((Join-Path $Settings.V2rayRoot 'binConfigs\config.json'))
    }else{throw 'Unsupported proxy mode'}
    $parts=@(foreach($path in $paths){if([string]::IsNullOrWhiteSpace($path)){throw 'Proxy configuration path missing'};if($svcMode -and $path -ceq $proofFile -and -not(Test-Path -LiteralPath $path)){ 'proof:missing';continue };$item=Get-Item -LiteralPath $path -ErrorAction Stop;[string]$item.LastWriteTimeUtc.Ticks+':'+[string]$item.Length})
    $parts -join '|'
}
$hash=[Security.Cryptography.SHA256]::Create()
try{$key=([BitConverter]::ToString($hash.ComputeHash([Text.Encoding]::UTF8.GetBytes((([string]$guardContext['StateRoot']).ToLowerInvariant()+'|'+([string]$guardContext['InstallId']).ToLowerInvariant()))))).Replace('-','').Substring(0,20)}finally{$hash.Dispose()}
$mutex=New-Object Threading.Mutex($false,('Local\ClaudeSwitcherGuard-'+$key))
# finally 会引用这些变量；必须在 try 之前初始化，否则早期异常会让 finally 二次抛错。
$hasLock=$false;$exitCode=0;$boundaryJob=$null;$monitor=$null;$routeRecovery=$null;$fullWorker=$null
$sequence=0;$started=''
try {
    try{$hasLock=$mutex.WaitOne(0)}catch [Threading.AbandonedMutexException] {$hasLock=$true}
    if($hasLock){
        $started=(Get-Process -Id $PID).StartTime.ToUniversalTime().ToString('o')
        $settings=Read-SwitcherJson (Join-Path $trustRoot 'guard-settings.json')
        $maintenance=Get-ClaudeGuardMaintenanceStatus -Context $guardContext -Settings $settings
        if($maintenance.Mode -cnotin @('none','resuming')){
            Guard-Log 'maintenance-blocked' @{Mode=$maintenance.Mode}
        }else{
            if($settings.Mode -cnotin @('v2rayN','Clash')){throw 'Unsupported proxy mode.'}
            foreach($boundaryModule in @(@{Name='GuardBoundaryQuery.ps1';Hash=([string](Get-SwitcherPropertyValue $settings 'GuardBoundaryQueryModuleHash'))},@{Name='GuardBoundary.ps1';Hash=([string](Get-SwitcherPropertyValue $settings 'BoundaryModuleHash'))})){
                $modPath = Join-Path $codeRoot $boundaryModule.Name
                $modStream = Open-ClaudeSealedModule $modPath $boundaryModule.Hash
                try{ . $modPath }finally{ $modStream.Dispose() }
            }
            if($settings.Mode -ceq 'Clash' -and (Get-SwitcherPropertyValue $settings 'ClashServiceMode')){
                foreach($seal in @(@{Name='ClashProxy.ps1';Hash=([string](Get-SwitcherPropertyValue $settings 'ClashModuleHash'))},@{Name='ClashService.ps1';Hash=([string](Get-SwitcherPropertyValue $settings 'ClashServiceModuleHash'))},@{Name='GuardBoundaryEvidence.ps1';Hash=([string](Get-SwitcherPropertyValue $settings 'GuardBoundaryEvidenceModuleHash'))},@{Name='GuardRouteRecovery.ps1';Hash=([string](Get-SwitcherPropertyValue $settings 'RouteRecoveryModuleHash'))})){
                    $modPath = Join-Path $codeRoot $seal.Name
                    $modStream = Open-ClaudeSealedModule $modPath $seal.Hash
                    try{ . $modPath }finally{ $modStream.Dispose() }
                }
                Initialize-ClaudeRouteRecoveryExecutionNative
                $routeRecovery=New-ClaudeRouteRecoveryState
                $routeBoundaryEvidence=New-ClaudeBoundaryEvidenceState
                $fullWorker=New-ClaudeServiceFullWorkerState $BasePath $settings $codeRoot $trustRoot $stateRoot
                Initialize-ClaudeServiceFullWorker $fullWorker $settings
            }
            $manifest=Get-ClaudeProtectedManifest -Context $guardContext
            $fx=Read-SwitcherJson (Join-Path $trustRoot 'protected-firefox.json')
            $admission=Invoke-ClaudeAdmissionCheck -Context $guardContext -Operation 'Generation'
            if(-not $admission.Healthy){throw ('Upgrade admission unavailable: '+$admission.Reason)}
            $activeGeneration=$admission.Generation;$expectedProgramCount=$admission.ExpectedCount
            $approved=@(@($manifest.Programs|ForEach-Object Path)+@($fx.Rules|Where-Object Role -eq Browser|ForEach-Object Program))
            Initialize-ClaudeBoundaryNative
            Initialize-ClaudeBoundaryExecutionNative
            # Firefox 根从清单的 FirefoxSource 推导，不写死安装位置。
            $firefoxRoot = if ($fx.FirefoxSource) { Split-Path ([string]$fx.FirefoxSource) -Parent } else { '' }
            $roots=@(@((Join-Path $manifest.PackageRoot 'app'))+@($firefoxRoot)+@($manifest.Programs|Where-Object Role -eq CLI|ForEach-Object {Split-Path $_.Path -Parent})|Where-Object {$_}|Sort-Object -Unique)
            try{$monitor=New-Object ClaudeBoundaryMonitor(,[string[]]$roots)}catch{Guard-Log 'monitor-unavailable' @{Fallback='bounded periodic inventory; no rule repair'}}
            Guard-Log 'start' @{Version='clash-boundary-optimized-20261028';PollSeconds=$PollSeconds;ProxyMode=$settings.Mode;Scope='Firefox/Desktop/native CLI complete program rules; selected TUN and IPv4 route; VM and external tools unverified'}
            $previous='';$sequence=0;$cachedHealth=$null;$checkedUtc=[datetime]::MinValue;$configStamp=''
            $boundary=$null;$nextBoundary=[datetime]::MinValue;$boundaryRescanImmediate=$false;$checkHashes=$true;$integrityVerified=$false;$workerRequestedHashes=$true;$boundaryLimit=90;$boundaryNonce='';$boundaryStarted=[datetime]::MinValue;$boundaryAborted=$false;$cancelTask=$null
            while($true) {
                try{
                if($monitor -and $monitor.Consume()){$boundary=$null;$nextBoundary=[datetime]::MinValue;$boundaryRescanImmediate=$true;$checkHashes=$true;$integrityVerified=$false;$boundaryNonce=[guid]::NewGuid().ToString('N');Guard-Log 'installation-change' @{Action='invalidate including in-flight result; rediscover and verify approved hashes; no automatic enrollment'}}
                if($boundaryJob -and $boundaryJob.State -in @('Completed','Failed','Stopped')){
                    try{
                        $values=@(Receive-Job -Job $boundaryJob -ErrorAction Stop)
                        if($values.Count -ne 1 -or -not (Test-ClaudeBoundaryScanResult $values[0] $boundaryNonce $settings.BoundaryModuleHash $boundaryStarted $boundaryLimit $expectedProgramCount -ExpectedBinding ([string]$guardContext['BindingDigest']) -ExpectedInstallId ([string]$guardContext['InstallId']) -ExpectedGeneration ([string]$guardContext['Generation']))){throw 'Boundary worker result identity differs'}
                        if($values[0].Healthy -and $workerRequestedHashes -and $values[0].Inventory.HashesVerified -ne $true){throw 'Requested integrity verification did not complete'}
                        $boundary=$values[0]
                        if($boundary.Healthy -and $boundary.Inventory.HashesVerified -eq $true){$checkHashes=$false;$integrityVerified=$true}
                    }catch{$boundary=[pscustomobject]@{Healthy=$false;CheckedUtc=[datetime]::UtcNow.ToString('o');Code='boundary-worker-failed'}}
                    Remove-Job -Job $boundaryJob -Force -ErrorAction SilentlyContinue;$boundaryJob=$null
                    if($boundaryRescanImmediate){$nextBoundary=[datetime]::MinValue;$boundaryRescanImmediate=$false}else{$nextBoundary=[datetime]::UtcNow.AddSeconds(60)}
                }
                if($boundaryJob -and -not $boundaryAborted -and ([datetime]::UtcNow-$boundaryStarted).TotalSeconds -gt $boundaryLimit){
                    $boundaryAborted=$true;$boundaryNonce=[guid]::NewGuid().ToString('N');$boundary=[pscustomobject]@{Healthy=$false;CheckedUtc=[datetime]::UtcNow.ToString('o');Code='boundary-worker-deadline'}
                    try{$cancelTask=[ClaudeBoundaryExecution]::StopScanAsync($boundaryJob)}catch{}
                    if($boundaryRescanImmediate){$nextBoundary=[datetime]::MinValue}else{$nextBoundary=[datetime]::UtcNow.AddSeconds(60)}
                }
                if(-not $boundaryJob -and [datetime]::UtcNow -ge $nextBoundary){
                    $boundaryRescanImmediate=$false
                    $boundaryNonce=[guid]::NewGuid().ToString('N');$boundaryStarted=[datetime]::UtcNow
                    $verifyHashes=Get-ClaudeBoundaryHashCheckRequired $monitor $checkHashes
                    $workerRequestedHashes=$verifyHashes;$boundaryLimit=if($verifyHashes){90}else{35}
                    $boundaryJob=Start-ClaudeBoundaryScan -Context $guardContext -ModuleHash $settings.BoundaryModuleHash -Nonce $boundaryNonce -VerifyHashes $verifyHashes -DeadlineSeconds $boundaryLimit;$boundaryAborted=$false;$cancelTask=$null
                }
                $stamp=Get-ClaudeGuardProxyStamp $settings $stateRoot
                if($fullWorker){
                    $fullInputStamp=Get-ClaudeServiceFullWorkerInputStamp $fullWorker $stamp
                    $fullWorker=Update-ClaudeServiceFullWorker $fullWorker $settings $fullInputStamp
                    $cachedHealth=$fullWorker.Last
                    if($fullWorker.NewResult){Write-ClaudeGuardFullDiagnostic $cachedHealth $started $fullWorker.WorkerPid}
                    if($fullWorker.Event){try{Guard-Log 'full-check-worker-diagnostic' $fullWorker.Event}catch{}}
                }elseif(-not $cachedHealth -or ([datetime]::UtcNow-$checkedUtc).TotalSeconds -ge 30 -or $stamp -ne $configStamp){$cachedHealth=Get-ClaudeFirefoxProxyStatus $settings -TrustRoot $trustRoot -StateRoot $stateRoot;$checkedUtc=[datetime]::UtcNow;$configStamp=$stamp;Write-ClaudeGuardFullDiagnostic $cachedHealth $started}
                $runtime=Get-ClaudeFirefoxRuntimeStatus $settings $cachedHealth -StateRoot $stateRoot
                $runtimeReady=[bool]$runtime.Healthy
                # LiveTun 只在 Clash 服务模式完整成功时才存在（ClashService.ps1:234）。
                # StrictMode 下直接读不存在的属性会抛错，必须用 PSObject.Properties 判断。
                $liveTun=$null
                if($cachedHealth.PSObject.Properties['LiveTun']){$liveTun=$cachedHealth.LiveTun}
                if(-not $liveTun -and $cachedHealth.PSObject.Properties['RecoveryPrerequisites'] -and $cachedHealth.RecoveryPrerequisites.PSObject.Properties['LiveTun']){$liveTun=$cachedHealth.RecoveryPrerequisites.LiveTun}
                $tun=Get-ClaudeBoundaryTunStatus $settings $liveTun
                $boundaryReady=($integrityVerified -and $boundary -and $boundary.Healthy -and ([datetime]::UtcNow-([datetime]$boundary.CheckedUtc).ToUniversalTime()).TotalSeconds -le 90)
                if($routeRecovery){$routeRecovery=Update-ClaudeRouteRecovery $routeRecovery $BasePath $settings $cachedHealth $boundary $integrityVerified ([datetime]::UtcNow) -CodeRoot $codeRoot -TrustRoot $trustRoot -StateRoot $stateRoot -EvidenceState $routeBoundaryEvidence -Context $guardContext}
                $reasons=@($cachedHealth.Reasons)
                $generation=Invoke-ClaudeAdmissionCheck -Context $guardContext -Operation 'RuntimeGeneration'
                $generationReady=($generation.Healthy -and $generation.Generation -ceq $activeGeneration -and $generation.ExpectedCount -eq $expectedProgramCount)
                if(-not $generationReady){$reasons+=@('Upgrade approval generation changed, pending or unverified')}
                if(-not $runtimeReady){$reasons+=@($runtime.Reasons)}
                if(-not $tun.Healthy){$reasons+=@('TUN boundary: '+$tun.Code)}
                if(-not $boundaryReady){$reasons+=@('Application boundary not confirmed; background verification pending, failed or expired')}
                $health=[pscustomobject]@{Healthy=($generationReady -and $runtimeReady -and $cachedHealth.Healthy -and $tun.Healthy -and $boundaryReady);Reasons=$reasons}
                }catch{
                    # catch 分支无条件清空上一轮健康的 $tun/$runtime，防止异常时延续旧状态。
                    $boundaryReady=$false
                    $runtimeReady=$false
                    $generationReady=$false
                    $tun=[pscustomobject]@{Healthy=$false;Code='tun-status-unavailable'}
                    $runtime=[pscustomobject]@{Healthy=$false;Reasons=@()}
                    $health=[pscustomobject]@{Healthy=$false;Reasons=@('代理状态暂时读取失败: '+$_.Exception.Message)}
                }
                $reason=if($health.Healthy){'online'}else{$health.Reasons -join '; '}
                $sequence++
                if($reason -ne $previous){
                    Guard-Log 'health' @{Healthy=$health.Healthy;Reasons=$health.Reasons};$previous=$reason
                    if(-not $health.Healthy -and -not $boundaryReady){
                        try{Guard-Log 'boundary-diagnostic' @{Code=$(if($boundary){[string]$boundary.Code}else{'pending'});WorkerState=$(if($boundaryJob){[string]$boundaryJob.State}else{'none'});WorkerAgeSeconds=$(if($boundaryJob){[math]::Max(0,([datetime]::UtcNow-$boundaryStarted).TotalSeconds)}else{$null});ResultAgeSeconds=$(if($boundary -and $boundary.CheckedUtc){[math]::Max(0,([datetime]::UtcNow-([datetime]$boundary.CheckedUtc).ToUniversalTime()).TotalSeconds)}else{$null});GuardProcessStartUtc=$started}}catch{}
                    }
                }
                if(-not $health.Healthy) {
                    foreach($name in @($settings.TargetProcesses)) {
                        foreach($target in @(Get-ClaudeGuardTargets $false $approved @(Get-Process -Name $name -ErrorAction SilentlyContinue))) {
                            $action=Stop-ClaudeBoundaryProcess $target
                            Guard-Log $(if($action.Confirmed){'terminated-confirmed'}else{'terminate-unconfirmed'}) @{Name=$name;ProcessId=$target.Id;Reason=$reason;Result=$action.Code}
                        }
                    }
                }
                $scope=if($settings.Mode -eq 'Clash'){'Clash 专用入口、监听归属与所选单节点；未代表上游可达、CLI外部工具或Cowork VM'}else{'本地代理进程、监听归属与三主域配置；未代表上游可达、CLI外部工具或Cowork VM'}
                $recoveryStatus=if($routeRecovery){@{Enabled=$true;Pending=[bool]$routeRecovery.Job;AttemptCount=$routeRecovery.Attempts;LastCode=$routeRecovery.LastCode;StartedUtc=$routeRecovery.StartedUtc.ToUniversalTime().ToString('o');NextAttemptUtc=$routeRecovery.NextUtc.ToUniversalTime().ToString('o')}}else{@{Enabled=$false}}
                # 共用 writer：经已验证 Context 的 StateRoot 写入，并保留原有全部字段。
                [void](Write-ClaudeGuardHeartbeat -Context $guardContext -EvidenceMode 'runtime' -Observation ([pscustomobject]@{
                    ProcessStartUtc = $started; Sequence = $sequence; State = 'running'
                    Healthy = $health.Healthy; Reasons = $health.Reasons
                    HealthScope = $scope
                    Extra = [ordered]@{
                        AdmissionGeneration=$activeGeneration;ApprovedCount=$expectedProgramCount;Version='clash-boundary-optimized-20261028';ProxyMode=$settings.Mode;TunRequired=[bool]$settings.RequireClashTun;Tun=$tun;Boundary=$boundary;BoundaryPending=[bool]$boundaryJob;IntegrityVerified=$integrityVerified;RouteRecovery=$recoveryStatus;FullCheck=$(if($fullWorker){Get-ClaudeServiceFullWorkerSummary $fullWorker}else{$null});WatcherReliable=[bool]($monitor -and $monitor.Reliable);Entries=@{Firefox='main-program-configured';Desktop='main-program-configured';CLI='main-program-configured';CoworkVM='unverified'}
                    }
                }))
                Start-Sleep -Seconds ([math]::Max(1,$PollSeconds))
            }
        }
    }
} catch {
    $exitCode=1
    try{Guard-Log 'fatal' @{Error=$_.Exception.Message;Line=$_.InvocationInfo.ScriptLineNumber}}catch{}
} finally {
    if($fullWorker){Stop-ClaudeServiceFullWorker $fullWorker}
    if($monitor){$monitor.Dispose()}
    if($boundaryJob){try{Stop-Job -Job $boundaryJob -ErrorAction SilentlyContinue;Remove-Job -Job $boundaryJob -Force -ErrorAction SilentlyContinue}catch{}}
    if($routeRecovery -and $routeRecovery.Job){$routeRecovery.Nonce=[guid]::NewGuid().ToString('N');try{Stop-Job -Job $routeRecovery.Job -ErrorAction SilentlyContinue;Remove-Job -Job $routeRecovery.Job -Force -ErrorAction SilentlyContinue}catch{}}
    if($hasLock){
        # 收尾走生产与测试共用的 Invoke-ClaudeGuardFinalize；失败必须反映到退出码。
        $fin = Invoke-ClaudeGuardFinalize -Context $guardContext -ProcessStartUtc $started `
            -Sequence $sequence -ExitCode $exitCode -EvidenceMode 'runtime'
        $exitCode = $fin.ExitCode
        $mutex.ReleaseMutex()
    }
    $mutex.Dispose()
}
exit $exitCode
