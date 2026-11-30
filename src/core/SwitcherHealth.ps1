# Shared by the scheduled guard and the launcher. No top-level side effects.
# Compatibility facade: shared contracts, state IO, sealed loading, coordination, and query functions.
# Keep this loader until all direct SwitcherHealth callers have migrated.
param([string]$MaintenanceTrustRoot='')
foreach($shared in @('GuardContracts.ps1','GuardStateStore.ps1','GuardModuleLoader.ps1','GuardCoordination.ps1','GuardQuery.ps1')){ . (Join-Path $PSScriptRoot $shared) }

# Production callers name the trust root explicitly. Only a direct legacy/offline
# load without that argument may use the adjacent settings file or no-settings mode.
$maintenanceHash=''
$maintenanceSettingsPath=Join-Path $(if($MaintenanceTrustRoot){$MaintenanceTrustRoot}else{$PSScriptRoot}) 'guard-settings.json'
$maintenanceSettingsExists=Test-Path -LiteralPath $maintenanceSettingsPath -PathType Leaf
$maintenanceSealRequired=[bool]$MaintenanceTrustRoot
if($MaintenanceTrustRoot -and -not $maintenanceSettingsExists){throw 'Maintenance query settings missing from explicit trust root'}
if($maintenanceSettingsExists){
 $maintenanceSettings=Read-SwitcherJson $maintenanceSettingsPath
 $maintenanceSealProperty=$maintenanceSettings.PSObject.Properties['GuardMaintenanceQueryModuleHash']
 if($MaintenanceTrustRoot -and $null -eq $maintenanceSealProperty){throw 'Maintenance query seal missing from explicit trust root'}
 $maintenanceSealRequired=$maintenanceSealRequired -or $null -ne $maintenanceSealProperty
 if($maintenanceSealRequired){$maintenanceHash=[string]$maintenanceSealProperty.Value}
}
$script:ClaudeMaintenanceQueryComposition=$null
if($maintenanceSealRequired){
 if($maintenanceHash -cnotmatch '^[A-F0-9]{64}$'){throw 'Maintenance query seal missing or invalid'}
 $maintenancePinned=Get-ClaudePinnedModuleBlock (Join-Path $PSScriptRoot 'GuardMaintenanceQuery.ps1') ($maintenanceHash) -CaseSensitiveHash
 try{
  . $maintenancePinned.Block
  $maintenanceFunction=Get-Item -LiteralPath Function:\Read-ClaudeGuardMaintenance -ErrorAction Stop
  if($maintenanceFunction.ScriptBlock.Ast.Extent.File -cne $maintenancePinned.Path){throw 'Maintenance query function source differs'}
 }finally{$maintenancePinned.Stream.Dispose()}
 $script:ClaudeMaintenanceQueryComposition=[pscustomobject]@{Kind='SwitcherHealth';CodeRoot=[IO.Path]::GetFullPath($PSScriptRoot);TrustRoot=[IO.Path]::GetFullPath((Split-Path -Parent $maintenanceSettingsPath));ModuleHash=$maintenanceHash;Function=$maintenanceFunction.ScriptBlock}
}else{
 . (Join-Path $PSScriptRoot 'GuardMaintenanceQuery.ps1')
 $script:ClaudeMaintenanceQueryComposition=[pscustomobject]@{Kind='LegacyUnsealed';CodeRoot=[IO.Path]::GetFullPath($PSScriptRoot);TrustRoot='';ModuleHash='';Function=(Get-Item -LiteralPath Function:\Read-ClaudeGuardMaintenance -ErrorAction Stop).ScriptBlock}
}
. (Join-Path $PSScriptRoot 'GuardStateQuery.ps1')
function Resolve-GuardStatus($Task, [object[]]$Processes, $Heartbeat, [datetime]$NowUtc = [datetime]::UtcNow,[int]$ExpectedCount=24) {
    $bad = @{code='fail';detail='守护未运行或证据不完整'}
    if($Task -and $Task.Settings.Enabled -eq $false){return @{code='fail';detail='守护任务已禁用，维护状态禁止受控启动'}}
    if (-not $Task -or [string]$Task.State -ne 'Running') { return $bad }
    if (@($Processes).Count -ne 1 -or -not $Heartbeat) { return $bad }
    try {
        $age = ($NowUtc.ToUniversalTime() - ([datetime]$Heartbeat.HeartbeatUtc).ToUniversalTime()).TotalSeconds
        $startDelta = [math]::Abs((([datetime]$Heartbeat.ProcessStartUtc).ToUniversalTime() - ([datetime]$Processes[0].CreationDate).ToUniversalTime()).TotalSeconds)
        if ($age -lt -2 -or $age -gt 15 -or $startDelta -gt 1 -or [int]$Heartbeat.Pid -ne [int]$Processes[0].ProcessId) { return $bad }
        if ($Heartbeat.State -ne 'running' -or $Heartbeat.Healthy -isnot [bool] -or -not $Heartbeat.Healthy) { return @{code='fail';detail='守护在线，但保护尚未确认健康';Heartbeat=$Heartbeat} }
        if($Heartbeat.Version -cin @('clash-boundary-20261027','clash-boundary-optimized-20261028')){
            $b=$Heartbeat.Boundary
            $boundaryAge=($NowUtc.ToUniversalTime()-([datetime]$b.CheckedUtc).ToUniversalTime()).TotalSeconds
            if($ExpectedCount -lt 3 -or $ExpectedCount -gt 128 -or $Heartbeat.IntegrityVerified -ne $true -or $b.Healthy -ne $true -or $b.Rules.Healthy -ne $true -or $b.Rules.Count -ne $ExpectedCount -or $b.Inventory.Healthy -ne $true -or $boundaryAge -lt -2 -or $boundaryAge -gt 90){return @{code='fail';detail='应用阻断或程序完整性证据尚未确认';Heartbeat=$Heartbeat}}
            if($Heartbeat.TunRequired -eq $true -and ($Heartbeat.Tun.Healthy -ne $true -or $Heartbeat.Tun.Verified -ne $true -or [int]$Heartbeat.Tun.TunIndex -lt 1 -or $Heartbeat.Tun.TunIndex -ne $Heartbeat.Tun.SelectedRouteIndex)){return @{code='fail';detail='严格 TUN 或实际选路尚未确认';Heartbeat=$Heartbeat}}
        }elseif($Heartbeat.Version -notin @('entries-20261026','clash-20261027')){return $bad}
        return @{code='ok';detail=('运行中，心跳 {0:N0} 秒' -f [math]::Max(0,$age));Heartbeat=$Heartbeat}
    } catch { return $bad }
}
function Get-GuardStatus {
    <#
    状态读取器。两种调用形式：
      Get-GuardStatus -Base <path>     旧安装：脚本、心跳、准入、设置全部来自同一 Base
      Get-GuardStatus -Context <ctx>   新安装：按用途分别取 CodeRoot / StateRoot / TrustRoot

    关键：不能用同一个 Base 混读。新安装下脚本来自 CodeRoot、心跳来自 StateRoot、
    准入与设置来自 TrustRoot；混读会把别的安装的心跳当成自己的。
    #>
    [CmdletBinding(DefaultParameterSetName='Base')]
    param(
        [Parameter(ParameterSetName='Base',Position=0)][string]$Base,
        [Parameter(ParameterSetName='Context',Mandatory=$true)]$Context
    )

    if ($PSCmdlet.ParameterSetName -eq 'Context') {
        Assert-CGContext -Context $Context
        $scriptPath   = Join-Path ([string]$Context['CodeRoot'])  'claude-bodyguard.ps1'
        $beatPath     = Join-Path ([string]$Context['StateRoot']) 'guard-heartbeat.json'
        $settingsPath = Join-Path ([string]$Context['TrustRoot']) 'guard-settings.json'
    } else {
        $scriptPath   = Join-Path $Base 'claude-bodyguard.ps1'
        $beatPath     = Join-Path $Base 'guard-heartbeat.json'
        $settingsPath = Join-Path $Base 'guard-settings.json'
    }

    try {
    $maintenance=if ($PSCmdlet.ParameterSetName -eq 'Context') { Get-ClaudeGuardMaintenanceStatus -Context $Context } else { Get-ClaudeGuardMaintenanceStatus $Base }
    if($maintenance.Mode -cne 'none'){return @{code='fail';detail='守护处于维护或恢复维护中，暂不允许启动'}}
    $taskName='ClaudeBodyguard'
    $trustDir=Split-Path -Parent $settingsPath
    $polPath=Join-Path $trustDir 'guard-continuity-policy.json'
    if(Test-Path -LiteralPath $polPath -PathType Leaf){
        try{
            $pol=Read-SwitcherJson $polPath
            if($pol -and $pol.PSObject.Properties['TaskName'] -and [string]$pol.TaskName -cmatch '^(ClaudeBodyguard|ClaudeGuardFixture-[a-f0-9]{32})$'){$taskName=[string]$pol.TaskName}
        }catch{}
    }
    $pattern = '(?i)(?:^|\s)-File\s+"?' + [regex]::Escape($scriptPath) + '"?(?:\s|$)'
    $task = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
    $processes = @(Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" -ErrorAction SilentlyContinue | Where-Object { $_.CommandLine -match $pattern })
    $beat = $null
    try { $beat = Read-SwitcherJson $beatPath } catch {}
    $admission=if ($PSCmdlet.ParameterSetName -eq 'Context') { Invoke-ClaudeAdmissionCheck -Context $Context -Operation 'Generation' } else { Invoke-ClaudeAdmissionCheck $Base 'Generation' }
    $beatGen = if ($beat -and $beat.PSObject.Properties['AdmissionGeneration']) { [string]$beat.AdmissionGeneration } else { $null }
    if(-not $admission.Healthy -or -not $beat -or $beatGen -cne [string]$admission.Generation){return @{code='fail';detail='升级准入代次未确认或正在变更'}}
    if ($PSCmdlet.ParameterSetName -eq 'Context') {
        $beatBind = if ($beat.PSObject.Properties['BindingDigest']) { [string]$beat.BindingDigest } else { '' }
        $beatInst = if ($beat.PSObject.Properties['InstallId']) { [string]$beat.InstallId } else { '' }
        if ($beatBind -cne [string]$Context['BindingDigest'] -or $beatInst -cne [string]$Context['InstallId']) {
            return @{code='fail';detail='守护心跳安装绑定与当前上下文不一致';Heartbeat=$beat}
        }
    }
    $status=Resolve-GuardStatus $task $processes $beat ([datetime]::UtcNow) $admission.ExpectedCount
    if($status.code -eq 'ok'){
        $settings=Read-SwitcherJson $settingsPath
        $boundaryHash = if ($settings -and $settings.PSObject.Properties['BoundaryModuleHash']) { [string]$settings.BoundaryModuleHash } else { '' }
        if($boundaryHash){
            $beatVersion = if ($beat.PSObject.Properties['Version']) { [string]$beat.Version } else { '' }
            $beatBoundary = if ($beat.PSObject.Properties['Boundary']) { $beat.Boundary } else { $null }
            $beatBoundaryHash = if ($beatBoundary -and $beatBoundary.PSObject.Properties['ModuleHash']) { [string]$beatBoundary.ModuleHash } else { '' }
            $beatTunReq = [bool]($beat.PSObject.Properties['TunRequired'] -and $beat.TunRequired)
            $settingsTunReq = [bool]($settings.PSObject.Properties['RequireClashTun'] -and $settings.RequireClashTun)
            if($beatVersion -cnotin @('clash-boundary-20261027','clash-boundary-optimized-20261028') -or $beatBoundaryHash -cne $boundaryHash -or $beatTunReq -ne $settingsTunReq){return @{code='fail';detail='当前守护版本或保护范围与设置不一致';Heartbeat=$beat}}
        }
    }
    return $status
    } catch {return @{code='fail';detail='守护状态采集失败，未确认在线'}}
}
. (Join-Path $PSScriptRoot 'GuardProxyQuery.ps1')
function Test-SwitcherLaunch {
    [CmdletBinding(DefaultParameterSetName='Base')]
    param(
        [Parameter(ParameterSetName='Base',Position=0)][string]$Base,
        [Parameter(ParameterSetName='Base',Position=1)][string]$TrustRoot='',
        [Parameter(ParameterSetName='Base',Position=2)][string]$StateRoot='',
        [Parameter(ParameterSetName='Context',Mandatory=$true)]$Context
    )
    if ($PSCmdlet.ParameterSetName -eq 'Context') {
        try { Assert-CGContext -Context $Context } catch { return @{Allowed=$false;Reason='运行上下文无效'} }
        $TrustRoot = [string]$Context['TrustRoot']
        $StateRoot = [string]$Context['StateRoot']
        $guard = Get-GuardStatus -Context $Context
    } else {
        # 非默认 -Base 且四根分离时必须传入 -Context；否则 Get-GuardStatus -Base 会把单根混用，必然失败。
        if (-not $TrustRoot) { $TrustRoot = $Base }
        if (-not $StateRoot) { $StateRoot = $Base }
        $normBase  = if ([string]::IsNullOrWhiteSpace($Base)) { '' } else { $f = [IO.Path]::GetFullPath($Base); if ($f -cmatch '^[A-Za-z]:\\$') { $f } else { $f.TrimEnd('\') } }
        $normTrust = if ([string]::IsNullOrWhiteSpace($TrustRoot)) { '' } else { $f = [IO.Path]::GetFullPath($TrustRoot); if ($f -cmatch '^[A-Za-z]:\\$') { $f } else { $f.TrimEnd('\') } }
        $normState = if ([string]::IsNullOrWhiteSpace($StateRoot)) { '' } else { $f = [IO.Path]::GetFullPath($StateRoot); if ($f -cmatch '^[A-Za-z]:\\$') { $f } else { $f.TrimEnd('\') } }
        if ($normBase -ine $normTrust -or $normBase -ine $normState) {
            return @{Allowed=$false;Reason='分离四根部署必须传入已验证 -Context 供守护状态核验'}
        }
        $guard = Get-GuardStatus $Base
    }
    if($guard.code -ne 'ok'){return @{Allowed=$false;Reason=$guard.detail}}
    try {$settings=Read-SwitcherJson (Join-Path $TrustRoot 'guard-settings.json');$health=Get-ProxyHealth $settings $TrustRoot -StateRoot $StateRoot}
    catch {return @{Allowed=$false;Reason='健康检查配置不可用'}}
    if(-not $health.Healthy){return @{Allowed=$false;Reason=($health.Reasons -join '; ')}}
    return @{Allowed=$true;Reason='守护与本机代理路径检查通过；轮询保护'}
}
