# ClaudeGuard 共用生命周期与状态写入。
# 无顶层副作用。所有写入都通过已验证 Context 的 StateRoot。
# M1 范围：最小生命周期（启动/循环/取消/停止）+ 真实心跳 writer。
# 保护健康在本模块内固定为 unknown/false：本模块不做保护判定，
# 判定仍由既有 claude-bodyguard.ps1 的保护逻辑负责。
# 不在顶层启用 StrictMode，避免通过 dot-source 动态继承到调用方模块。

function Open-CGVerifiedStateDirectory {
    <#
    打开并持有 StateRoot 目录句柄，返回物理路径与句柄。
    句柄在整个写入期间保持打开，使目录身份约束覆盖实际写入，
    而不是只做一次快照检查。调用方负责 Dispose。
    #>
    param([Parameter(Mandatory=$true)]$Context,[Parameter(Mandatory=$true)][string]$Directory)

    Test-CGNoReparsePoint -Path $Directory -Label 'StateRoot'
    Initialize-CGPathProbe
    # 先打开并持有句柄，再从同一句柄取物理路径核验。
    # 不能先 Resolve 再 Open：两次打开之间目录可被替换，导致核验对象与实际 pin 不一致。
    $handle = [ClaudeGuardPathProbe]::OpenDirectory($Directory)
    if ($null -eq $handle) { throw 'Unable to pin StateRoot directory' }
    try {
        $physical = [ClaudeGuardPathProbe]::PhysicalFromHandle($handle)
        $expected = [string]$Context['StateRoot']
        if ($physical -ine $expected) {
            throw ('StateRoot physical path drifted: ' + $physical)
        }
        # 句柄已持有（LIST_DIRECTORY + share=3），此后目录不能被改名/替换。
        return [pscustomobject]@{ Handle = $handle; Physical = $physical }
    } catch {
        $handle.Dispose()
        throw
    }
}

function Write-ClaudeGuardHeartbeat {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]$Context,
        [Parameter(Mandatory=$true)]$Observation,
        [string]$EvidenceMode = 'runtime'
    )
    # 先验证 Context；无效时不创建任何目录、不写任何文件。
    Assert-CGContext -Context $Context

    $path = Resolve-ClaudeGuardPath -Context $Context -Kind State -Name 'guard-heartbeat.json'
    $dir  = [IO.Path]::GetDirectoryName($path)
    Test-CGNoReparsePoint -Path $dir -Label 'StateRoot'
    if (-not (Test-Path -LiteralPath $dir -PathType Container)) {
        if (Test-Path -LiteralPath $dir) { throw ('StateRoot is not a directory: ' + $dir) }
        [void][IO.Directory]::CreateDirectory($dir)
    }
    # 目录可能在工厂验证之后被替换成 junction/符号链接。
    # 打开并持有目录句柄，使身份约束覆盖整个写入过程，而不是只做一次快照检查。
    $pin = Open-CGVerifiedStateDirectory -Context $Context -Directory $dir
    try {

    $obsScope = $null
    $obsExtra = $null
    if ($Observation -is [System.Collections.IDictionary]) {
        if ($Observation.Contains('HealthScope')) { $obsScope = $Observation['HealthScope'] }
        if ($Observation.Contains('Extra')) { $obsExtra = $Observation['Extra'] }
    } else {
        if ($Observation.PSObject.Properties['HealthScope']) { $obsScope = $Observation.HealthScope }
        if ($Observation.PSObject.Properties['Extra']) { $obsExtra = $Observation.Extra }
    }

    $record = [ordered]@{
        Schema             = 1
        Pid                = $PID
        ProcessStartUtc    = [string]$Observation.ProcessStartUtc
        HeartbeatUtc       = [datetime]::UtcNow.ToString('o')
        Sequence           = [int]$Observation.Sequence
        State              = [string]$Observation.State
        Healthy            = [bool]$Observation.Healthy
        Reasons            = @($Observation.Reasons | Where-Object { $null -ne $_ } | ForEach-Object { [string]$_ })
        EvidenceMode       = $EvidenceMode
        InstallId          = [string]$Context['InstallId']
        ReleaseId          = [string]$Context['ReleaseId']
        Generation         = [string]$Context['Generation']
        BindingDigest      = [string]$Context['BindingDigest']
        StateRoot          = [string]$Context['StateRoot']
        Mode               = if ($Context.ContainsKey('Mode')) { [string]$Context['Mode'] } else { 'strict' }
        # HealthScope 由调用方唯一位置传入；缺省为 M1 生命周期口径。
        HealthScope        = if ($obsScope) {
                                 [string]$obsScope
                             } else {
                                 'M1 runtime lifecycle only; protection health not evaluated here'
                             }
    }
    # 调用方附加字段（生产入口用它保留原有全部心跳字段）。
    # 保留字段（含 HealthScope）不允许经 Extra 覆盖，避免协议歧义。
    if ($obsExtra) {
        if ($obsExtra -is [System.Collections.IDictionary]) {
            foreach ($k in $obsExtra.Keys) {
                if ($record.Contains($k)) { throw ('Extra field collides with reserved field: ' + $k) }
                $record[$k] = $obsExtra[$k]
            }
        } else {
            foreach ($p in $obsExtra.PSObject.Properties) {
                if ($record.Contains($p.Name)) { throw ('Extra field collides with reserved field: ' + $p.Name) }
                $record[$p.Name] = $p.Value
            }
        }
    }
        # 目标成员若已存在且被硬链接到别处，写入会改写其他根。写前拒绝。
        Assert-CGMemberNotLinked -Path $path -Label 'guard-heartbeat.json'
        # 临时文件排他新建：不打开预置同名成员（预置的 .tmp 可被硬链接到哨兵）。
        $tmp = $path + '.' + $PID + '.' + [guid]::NewGuid().ToString('N') + '.tmp'
        $utf8 = New-Object Text.UTF8Encoding($false)
        try {
            $stream = [IO.File]::Open($tmp, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
            try {
                $bytes = $utf8.GetBytes(($record | ConvertTo-Json -Depth 12))
                $stream.Write($bytes, 0, $bytes.Length)
                $stream.Flush()
            } finally { $stream.Dispose() }
            # 原子替换到目标；目标已存在时用 Replace。
            for ($attempt = 0; $attempt -lt 5; $attempt++) {
                try {
                    if ([IO.File]::Exists($path)) {
                        [IO.File]::Replace($tmp, $path, [System.Management.Automation.Language.NullString]::Value)
                    } else {
                        [IO.File]::Move($tmp, $path)
                    }
                    break
                } catch {
                    $failure = $_.Exception.GetBaseException(); $code = $failure.HResult -band 65535
                    if ($failure -is [IO.IOException] -and $code -in @(32,33,183) -and $attempt -lt 4) { Start-Sleep -Milliseconds 35; continue }
                    throw
                }
            }
        } finally {
            try { if ($tmp -and (Test-Path -LiteralPath $tmp)) { Remove-Item -LiteralPath $tmp -Force } } catch {}
        }
        return $path
    } finally {
        # 写入完成后才释放目录句柄；句柄存在期间目录无法被替换。
        if ($pin -and $pin.Handle) { $pin.Handle.Dispose() }
    }
}

function Write-ClaudeGuardRuntimeLog {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]$Context,
        [Parameter(Mandatory=$true)][string]$Event,
        $Data
    )
    Assert-CGContext -Context $Context
    $path = Resolve-ClaudeGuardPath -Context $Context -Kind State -Name 'bodyguard.log'
    $dir  = [IO.Path]::GetDirectoryName($path)
    Test-CGNoReparsePoint -Path $dir -Label 'StateRoot'
    if (-not (Test-Path -LiteralPath $dir -PathType Container)) {
        if (Test-Path -LiteralPath $dir) { throw ('StateRoot is not a directory: ' + $dir) }
        [void][IO.Directory]::CreateDirectory($dir)
    }
    # 日志与心跳共用同一受保护写入边界：持有目录句柄覆盖实际写入。
    $pin = Open-CGVerifiedStateDirectory -Context $Context -Directory $dir
    try {
        # 轮转：先核验（-Force 兼容隐藏文件并拒绝目录/重解析点/多硬链接）并带共享重试移动。
        if (Test-Path -LiteralPath $path) {
            $logItem = Get-Item -LiteralPath $path -Force -ErrorAction Stop
            if ($logItem.PSIsContainer -or ($logItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw 'bodyguard.log is a directory or reparse point'
            }
            if ($logItem.Length -gt 1MB) {
                $prev = Resolve-ClaudeGuardPath -Context $Context -Kind State -Name 'bodyguard.log.previous'
                Assert-CGMemberNotLinked -Path $path -Label 'bodyguard.log'
                Assert-CGMemberNotLinked -Path $prev -Label 'bodyguard.log.previous'
                for ($rotAttempt = 0; $rotAttempt -lt 5; $rotAttempt++) {
                    try {
                        if ([IO.File]::Exists($prev)) {
                            [IO.File]::Replace($path, $prev, [System.Management.Automation.Language.NullString]::Value)
                        } else {
                            [IO.File]::Move($path, $prev)
                        }
                        break
                    } catch {
                        $failure = $_.Exception.GetBaseException(); $code = $failure.HResult -band 65535
                        if ($failure -is [IO.IOException] -and $code -in @(32, 33, 183) -and $rotAttempt -lt 4) { Start-Sleep -Milliseconds 35; continue }
                        throw
                    }
                }
            }
        }

        Initialize-CGFileProbe
        # 关键：打开成员并在同一句柄上核验链接数，然后用该句柄追加。
        # 不能先 LinkCount 再按路径 Add-Content：两次打开之间成员可被替换成指向别处的硬链接。
        # share=FILE_SHARE_READ 不含 WRITE/DELETE，句柄持有期间其他执行者无法替换或删除该成员。
        $line = (@{
            TimeUtc = [datetime]::UtcNow.ToString('o')
            Pid     = $PID
            Event   = $Event
            Data    = $Data
        } | ConvertTo-Json -Compress -Depth 6) + "`r`n"
        $bytes = [Text.Encoding]::UTF8.GetBytes($line)
        $expectedPath = [IO.Path]::Combine($pin.Physical, 'bodyguard.log')
        $fh = $null
        $links = 0
        try {
            for ($attempt = 0; $attempt -lt 5; $attempt++) {
                try {
                    $fh = [ClaudeGuardFileProbe]::OpenOrCreateForAppendVerified($path, $expectedPath, [ref]$links)
                    break
                } catch {
                    $failure = $_.Exception.GetBaseException()
                    $code = $failure.HResult -band 65535
                    if ($failure -is [System.ComponentModel.Win32Exception] -and $failure.NativeErrorCode -in @(32,33,183) -and $attempt -lt 4) {
                        Start-Sleep -Milliseconds 35
                        continue
                    }
                    if ($failure -is [IO.IOException] -and $code -in @(32,33,183) -and $attempt -lt 4) {
                        Start-Sleep -Milliseconds 35
                        continue
                    }
                    throw
                }
            }
            if ($links -gt 1) {
                throw ('bodyguard.log has ' + $links + ' hard links; refusing to write through a linked member')
            }
            $stream = New-Object IO.FileStream($fh, [IO.FileAccess]::Write)
            $fh = $null
            try { $stream.Write($bytes, 0, $bytes.Length); $stream.Flush() }
            finally { $stream.Dispose() }
        } finally {
            if ($fh) { $fh.Dispose() }
        }
    } finally {
        if ($pin -and $pin.Handle) { $pin.Handle.Dispose() }
    }
}

function New-ClaudeGuardBootstrapContext {
    <#
    生产入口与测试共用的 bootstrap：从参数构造已验证 Context。
    显式四根优先（strict）；否则按旧安装构造 legacy Context。
    显式上下文不完整时立即拒绝，不回退任何默认根。
    返回 @{ Context; StateRoot; LogPath; BeatPath }。
    #>
    [CmdletBinding()]
    param(
        [string]$BasePath = (Join-Path $env:USERPROFILE '.claude-switcher'),
        [string]$CodeRoot = '',
        [string]$TrustRoot = '',
        [string]$StateRoot = '',
        [string]$UserDataRoot = '',
        $InstallBinding = $null
    )

    $explicitRoots = ($CodeRoot -or $TrustRoot -or $StateRoot -or $UserDataRoot)
    if ($explicitRoots) {
        if (-not ($CodeRoot -and $TrustRoot -and $StateRoot -and $UserDataRoot)) {
            throw 'Explicit context requires all four roots'
        }
        # 未显式传绑定对象时，从 StateRoot 的 install-binding.json 读。
        # 命令行无法传对象，任务注册只传四根，必须支持这条路径。
        # 必须传 -ExpectedOwnerSid：绑定文件在 StateRoot，而 StateRoot 可能是
        # 另一个 Windows 用户可写的目录。不校验 OwnerSid 就会接受别人的绑定文件，
        # 从而把 CodeRoot/TrustRoot 指到别人控制的路径。
        if (-not $InstallBinding) {
            $currentSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
            $read = Read-CGInstallBinding -StateRoot $StateRoot -ExpectedOwnerSid $currentSid
            if (-not $read.Valid) {
                throw ('Install binding unreadable: ' + $read.Code + ' ' + $read.Reason)
            }
            $InstallBinding = $read.Binding
        }
        $ctx = New-ClaudeGuardContext -CodeRoot $CodeRoot -TrustRoot $TrustRoot -StateRoot $StateRoot `
            -UserDataRoot $UserDataRoot -InstallBinding $InstallBinding -Mode 'strict'
    } else {
        # GetFullPath 保留尾随分隔符，而 New-ClaudeGuardContext 会把四根规范化
        # （裁掉非盘符根的尾随 \）。不先裁剪就会让绑定里的 CodeRoot 与规范化后的
        # CodeRoot 不等，legacy 模式带尾随 \ 的 -BasePath 必报
        # 'Install binding CodeRoot differs'。盘符根（C:\）必须保留。
        $legacyFull = [IO.Path]::GetFullPath($BasePath)
        $legacyRoot = if ($legacyFull -cmatch '^[A-Za-z]:\\$') { $legacyFull } else { $legacyFull.TrimEnd('\') }
        $legacySid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        $legacySeed = 'legacy-install|' + $legacyRoot.ToLowerInvariant() + '|' + $legacySid
        $legacySha = [Security.Cryptography.SHA256]::Create()
        try {
            # BitConverter.ToString 输出大写；Test-CGInstallBinding 只接受小写 hex，
            # 与 New-CGInstallBinding 保持一致，否则同一绑定对象在严格校验处会被判 malformed。
            $legacyInstallId = ([BitConverter]::ToString(
                $legacySha.ComputeHash([Text.Encoding]::UTF8.GetBytes($legacySeed)))).Replace('-','').Substring(0,32).ToLowerInvariant()
            $legacyGeneration = ([BitConverter]::ToString(
                $legacySha.ComputeHash([Text.Encoding]::UTF8.GetBytes($legacySeed + '|generation')))).Replace('-','').ToLowerInvariant()
        } finally { $legacySha.Dispose() }
        $legacyBinding = [pscustomobject]@{
            InstallId=$legacyInstallId; OwnerSid=$legacySid; ReleaseId='legacy-install'; Generation=$legacyGeneration
            CodeRoot=$legacyRoot; TrustRoot=$legacyRoot; StateRoot=$legacyRoot; UserDataRoot=$legacyRoot
        }
        $ctx = New-ClaudeGuardContext -CodeRoot $legacyRoot -TrustRoot $legacyRoot -StateRoot $legacyRoot `
            -UserDataRoot $legacyRoot -InstallBinding $legacyBinding -Mode 'legacy'
    }

    # 入口自身的可写状态统一来自 Context.StateRoot，不另建 BasePath。
    $sr = [string]$ctx['StateRoot']
    Test-CGNoReparsePoint -Path $sr -Label 'StateRoot'
    if (-not (Test-Path -LiteralPath $sr -PathType Container)) {
        if (Test-Path -LiteralPath $sr) { throw ('StateRoot is not a directory: ' + $sr) }
        [void][IO.Directory]::CreateDirectory($sr)
    }
    $bootPin = Open-CGVerifiedStateDirectory -Context $ctx -Directory $sr
    $bootPin.Handle.Dispose()
    return [pscustomobject]@{
        Context   = $ctx
        StateRoot = $sr
        LogPath   = (Join-Path $sr 'bodyguard.log')
        BeatPath  = (Join-Path $sr 'guard-heartbeat.json')
    }
}

function Invoke-ClaudeGuardFinalize {
    <#
    生产入口与测试共用的收尾：写最终 stopped 心跳并记录 stop 日志。
    收尾失败必须反映到返回值，不能吞掉。
    返回 @{ ExitCode; FinalPersisted; FinalError }。
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]$Context,
        [Parameter(Mandatory=$true)][string]$ProcessStartUtc,
        [int]$Sequence = 0,
        [int]$ExitCode = 0,
        [string]$EvidenceMode = 'runtime'
    )
    $persisted = $false
    $errorText = ''
    try {
        [void](Write-ClaudeGuardHeartbeat -Context $Context -EvidenceMode $EvidenceMode -Observation ([pscustomobject]@{
            ProcessStartUtc = $ProcessStartUtc; Sequence = $Sequence; State = 'stopped'
            Healthy = $false; Reasons = @('guard-stopped')
        }))
        Write-ClaudeGuardRuntimeLog -Context $Context -Event 'stop' -Data @{ ExitCode = $ExitCode }
        $persisted = $true
    } catch {
        $errorText = $_.Exception.Message
        $ExitCode = 1
        try { Write-ClaudeGuardRuntimeLog -Context $Context -Event 'final-write-failed' -Data @{ Message = $errorText } } catch {}
    }
    return [pscustomobject]@{ ExitCode = $ExitCode; FinalPersisted = $persisted; FinalError = $errorText }
}

function Invoke-ClaudeGuardRuntime {
    <#
    最小共用生命周期。生产入口与隔离 harness 都调用这一个函数。

    -Context      已验证的只读上下文
    -Dependencies 适配器：必须提供
                    GetObservation  -> 返回 @{Healthy;Reasons;State}（保护判定由调用方提供）
                    ShouldStop      -> 返回 $true 表示应退出循环
                    OnTick          -> 可选，每次循环后调用
    -Cancellation [Threading.CancellationToken]
    -MaxIterations 有界次数；0 表示不限（生产用 0）
    -PollMilliseconds 循环间隔

    保证：
      * Context 无效 -> 在任何 mkdir/日志/写入之前抛出
      * 启动、每次循环、取消、异常、最终停止状态都写 Context.StateRoot
      * 不回退任何默认根
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]$Context,
        [Parameter(Mandatory=$true)]$Dependencies,
        [Threading.CancellationToken]$Cancellation = [Threading.CancellationToken]::None,
        [int]$MaxIterations = 0,
        [int]$PollMilliseconds = 2000,
        [string]$EvidenceMode = 'runtime'
    )

    # 第一步就是验证；失败时下面任何写入都不会发生。
    Assert-CGContext -Context $Context
    if ($MaxIterations -lt 0) { throw 'MaxIterations must be non-negative' }
    if ($PollMilliseconds -lt 0) { throw 'PollMilliseconds must be non-negative' }
    function Get-CGDependencyMember($Obj, [string]$Name) {
        if ($null -eq $Obj) { return $null }
        if ($Obj -is [System.Collections.IDictionary]) { if ($Obj.Contains($Name)) { return $Obj[$Name] }; return $null }
        $p = $Obj.PSObject.Properties[$Name]; if ($p) { return $p.Value }; return $null
    }
    $getObservation = Get-CGDependencyMember $Dependencies 'GetObservation'
    $shouldStop = Get-CGDependencyMember $Dependencies 'ShouldStop'
    $onTick = Get-CGDependencyMember $Dependencies 'OnTick'
    if ($null -eq $getObservation) { throw 'Dependencies missing GetObservation' }
    if ($null -eq $shouldStop) { throw 'Dependencies missing ShouldStop' }

    $started = (Get-Process -Id $PID).StartTime.ToUniversalTime().ToString('o')
    $sequence = 0
    $exitCode = 0
    $phase = 'starting'

    try {
        # 启动状态
        $sequence++
        [void](Write-ClaudeGuardHeartbeat -Context $Context -EvidenceMode $EvidenceMode -Observation @{
            ProcessStartUtc = $started; Sequence = $sequence; State = 'starting'
            Healthy = $false; Reasons = @('m1-lifecycle-not-yet-observed')
        })
        Write-ClaudeGuardRuntimeLog -Context $Context -Event 'start' -Data @{ Sequence = $sequence; EvidenceMode = $EvidenceMode }

        $phase = 'running'
        $iterations = 0
        while ($true) {
            if ($Cancellation.IsCancellationRequested) { $phase = 'cancelled'; break }
            if (& $shouldStop) { $phase = 'stopped-by-dependency'; break }
            if ($MaxIterations -gt 0 -and $iterations -ge $MaxIterations) { $phase = 'bounded-complete'; break }

            $iterations++
            $obs = & $getObservation
            $sequence++
            [void](Write-ClaudeGuardHeartbeat -Context $Context -EvidenceMode $EvidenceMode -Observation @{
                ProcessStartUtc = $started; Sequence = $sequence
                State = 'running'
                Healthy = [bool]$obs.Healthy
                Reasons = @($obs.Reasons | Where-Object { $null -ne $_ } | ForEach-Object { [string]$_ })
            })
            if ($null -ne $onTick) { & $onTick $iterations $obs }

            if ($MaxIterations -gt 0 -and $iterations -ge $MaxIterations) { $phase = 'bounded-complete'; break }
            if ($PollMilliseconds -gt 0) {
                # 可取消等待
                if ($Cancellation.CanBeCanceled) {
                    [void]$Cancellation.WaitHandle.WaitOne($PollMilliseconds)
                } else {
                    Start-Sleep -Milliseconds $PollMilliseconds
                }
            }
        }
    } catch {
        $phase = 'failed'
        $exitCode = 1
        try {
            $sequence++
            [void](Write-ClaudeGuardHeartbeat -Context $Context -EvidenceMode $EvidenceMode -Observation @{
                ProcessStartUtc = $started; Sequence = $sequence; State = 'failed'
                Healthy = $false; Reasons = @('runtime-exception')
            })
            Write-ClaudeGuardRuntimeLog -Context $Context -Event 'runtime-failed' -Data @{ Message = $_.Exception.Message }
        } catch {}
        throw
    } finally {
        # 最终状态也写同一个 StateRoot。Context 已验证，所以这里不会跑偏。
        # 收尾失败必须显式记录并反映到返回值，不能吞掉。
        try {
            $sequence++
            [void](Write-ClaudeGuardHeartbeat -Context $Context -EvidenceMode $EvidenceMode -Observation @{
                ProcessStartUtc = $started; Sequence = $sequence; State = 'stopped'
                Healthy = $false; Reasons = @($phase)
            })
            Write-ClaudeGuardRuntimeLog -Context $Context -Event 'stop' -Data @{ Phase = $phase; Sequence = $sequence; ExitCode = $exitCode }
            $finalPersisted = $true
            $finalError = ''
        } catch {
            $finalPersisted = $false
            $finalError = $_.Exception.Message
            $exitCode = 1
            try { Write-ClaudeGuardRuntimeLog -Context $Context -Event 'final-write-failed' -Data @{ Message = $finalError } } catch {}
        }
    }

    return [pscustomobject]@{
        Phase          = $phase
        Sequence       = $sequence
        Iterations     = $iterations
        ExitCode       = $exitCode
        StateRoot      = [string]$Context['StateRoot']
        FinalPersisted = $finalPersisted
        FinalError     = $finalError
    }
}
