# Deployment orchestration. No dependency acquisition or third-party installation occurs here.
. (Join-Path $PSScriptRoot 'Setup.Transaction.ps1')

function Invoke-CGSetupDeployment {
    param([Parameter(Mandatory=$true)]$Plan, [Parameter(Mandatory=$true)][string]$ProjectRoot, $ExistingUpdatePlan = $null)
    $result = New-CGSetupResult -Phase Deploy -Code 'deployment-failed' -ExitCode 29
    $result.Roots = $Plan.Roots
    $result.PlanPath = $PlanPath
    $transaction = $null
    $admissionLock = $null
    try {
        $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
        if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Deploy requires an explicitly elevated administrator PowerShell' }
        . (Join-Path $ProjectRoot 'src\core\GuardContracts.ps1')
        . (Join-Path $ProjectRoot 'src\core\GuardStateStore.ps1')
        . (Join-Path $ProjectRoot 'src\core\GuardCoordination.ps1')
        . (Join-Path $ProjectRoot 'src\core\GuardAdmission.ps1')
        . (Join-Path $ProjectRoot 'src\core\GuardEntryQuery.ps1')
        . (Join-Path $ProjectRoot 'src\core\GuardBoundaryQuery.ps1')
        . (Join-Path $ProjectRoot 'src\updates\GuardEnrollment.ps1')
        . (Join-Path $ProjectRoot 'src\core\InstallBinding.ps1')
        $admissionLock = Enter-ClaudeAdmissionLock -StateRoot $Plan.Roots.StateRoot
        $bindingPath = Join-Path $Plan.Roots.StateRoot 'install-binding.json'
        if (Test-Path -LiteralPath $bindingPath -PathType Leaf) {
            $currentBinding = Read-CGInstallBinding -StateRoot $Plan.Roots.StateRoot
            $releasePath = Join-Path $Plan.Roots.StateRoot 'setup-release.json'
            $release = if (Test-Path -LiteralPath $releasePath -PathType Leaf) { Get-Content -LiteralPath $releasePath -Raw -Encoding UTF8 | ConvertFrom-Json } else { $null }
            if ($currentBinding.Valid -and $release -and $release.PlanId -ceq $Plan.PlanId -and $release.InstallId -ceq $currentBinding.Binding.InstallId) {
                $result.Succeeded = $true; $result.Code = 'already-current'; $result.ExitCode = 0
                $result.DependenciesReady = $true; $result.PlanReady = $true; $result.ConfigurationReady = $true
                $result.Deployed = $true; $result.Installed = $true; $result.Ready = $true; $result.InstallId = $currentBinding.Binding.InstallId
                $result.ProtectedReady = $null; $result.Pending = @([pscustomobject]@{ Code = 'validation-pending'; Reason = '已提交计划未重复执行；仍需独立验收' })
                return $result
            }
        }
        if (Test-Path -LiteralPath $bindingPath -PathType Leaf) { throw 'Existing installation requires a separately reviewed Update-GuardProtection plan; Setup will not auto-preview or apply it' }
        if ($ExistingUpdatePlan) {
            $result.RecoveryPath = $ExistingUpdatePlan.Plan
            $update = Join-Path $Plan.Roots.CodeRoot 'Update-GuardProtection.ps1'
            $applied = & $update -Action Apply -PlanPath $ExistingUpdatePlan.Plan -ReviewedSha256 $ExistingUpdatePlan.Sha256 -CodeRoot $Plan.Roots.CodeRoot -TrustRoot $Plan.Roots.TrustRoot -StateRoot $Plan.Roots.StateRoot -UserDataRoot $Plan.Roots.UserDataRoot | ConvertFrom-Json
            if ($applied.Status -cne 'committed') { throw 'Existing installation update did not commit' }
            $result.InstallId = $applied.InstallId
            $result.Succeeded = $true; $result.Code = 'deployed'; $result.ExitCode = 0
            $result.DependenciesReady = $true; $result.PlanReady = $true; $result.ConfigurationReady = $true
            $result.Deployed = $true; $result.Installed = $true; $result.Ready = $true
            $result.ProtectedReady = $null; $result.Pending = @([pscustomobject]@{ Code = 'validation-pending'; Reason = '已有安装更新已提交；仍需独立验收' })
            $result.ProductionActions = 1
            return $result
        }
        $transaction = New-CGSetupTransaction -StateRoot $Plan.Roots.StateRoot -PlanId $Plan.PlanId -TaskName $Plan.Options.TaskName
        $transaction.Journal | Add-Member -NotePropertyName Roots -NotePropertyValue $Plan.Roots
        $transaction.Journal | Add-Member -NotePropertyName OwnerSid -NotePropertyValue ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value)
        Write-CGSetupJournal $transaction.Path $transaction.Journal
        $result.RecoveryPath = $transaction.Path
        foreach ($name in @('CodeRoot','TrustRoot','UserDataRoot')) {
            $path = [string]$Plan.Roots.$name
            if (-not (Test-Path -LiteralPath $path)) { Add-CGSetupTransactionDirectory $transaction $path }
        }
        Save-CGSetupTransactionTask $transaction ([string]$Plan.Options.TaskName) ([bool]$Plan.Options.SkipTask)
        foreach ($name in @('guard-settings.json','protected-claude.json','protected-firefox.json','protection-admission.json','admission-policy.json','guard-continuity-policy.json')) {
            Save-CGSetupTransactionFile $transaction (Join-Path $Plan.Roots.TrustRoot $name)
        }
        Save-CGSetupTransactionFile $transaction (Join-Path $Plan.Roots.StateRoot 'install-binding.json')
        Save-CGSetupTransactionFile $transaction (Join-Path $Plan.Roots.StateRoot 'setup-release.json')
        $package = Join-Path $ProjectRoot 'scripts\Build.ps1'
        $built = & $package
        $packageRuntime = Join-Path $built.PackagePath 'runtime'
        foreach ($file in @(Get-ChildItem -LiteralPath $packageRuntime -File -Force -ErrorAction Stop)) {
            Save-CGSetupTransactionFile $transaction (Join-Path $Plan.Roots.CodeRoot $file.Name)
        }
        $transaction.Journal.Status = 'prepared'
        Write-CGSetupJournal $transaction.Path $transaction.Journal

        if (-not $ExistingUpdatePlan) {
            $legacy = Join-Path $ProjectRoot 'scripts\Setup.Legacy.ps1'
            if (-not (Test-Path -LiteralPath $legacy -PathType Leaf)) { throw 'Legacy deployment engine is missing' }
            $driver = Join-Path $transaction.Directory 'invoke-legacy.ps1'
            $driverText = @'
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '..\..\scripts\Setup.Transaction.ps1')
$transaction = [pscustomobject]@{ Directory = $PSScriptRoot; Path = (Join-Path $PSScriptRoot 'journal.json'); Journal = (Get-Content -LiteralPath (Join-Path $PSScriptRoot 'journal.json') -Raw -Encoding UTF8 | ConvertFrom-Json) }
function Save-CGSetupTransactionTask($Transaction, [string]$TaskName, [bool]$SkipTask) { return }
& (Join-Path $PSScriptRoot '..\..\scripts\Setup.Legacy.ps1') -SetupTransaction $transaction @args
'@
            $legacyLiteral = "'" + $legacy.Replace("'", "''") + "'"
            $transactionLiteral = "'" + (Join-Path $ProjectRoot 'scripts\Setup.Transaction.ps1').Replace("'", "''") + "'"
            $driverText = $driverText.Replace("(Join-Path `$PSScriptRoot '..\..\scripts\Setup.Legacy.ps1')", $legacyLiteral)
            $driverText = $driverText.Replace("(Join-Path `$PSScriptRoot '..\..\scripts\Setup.Transaction.ps1')", $transactionLiteral)
            [IO.File]::WriteAllText($driver, $driverText, (New-Object Text.UTF8Encoding($true)))
            $installed = & $driver -InstallRoot $Plan.Roots.InstallRoot -Execute -SkipTask:$Plan.Options.SkipTask -TaskName $Plan.Options.TaskName
            if (-not $installed.Installed) { throw ('Legacy deployment failed: ' + $installed.Reason) }
            $result.InstallId = $installed.InstallId
            $manifest = Get-Content -LiteralPath (Join-Path $Plan.Roots.TrustRoot 'protected-claude.json') -Raw -Encoding UTF8 | ConvertFrom-Json
            $firefox = Get-Content -LiteralPath (Join-Path $Plan.Roots.TrustRoot 'protected-firefox.json') -Raw -Encoding UTF8 | ConvertFrom-Json
            if (@($transaction.Journal.Firewall).Count -eq 0) { throw 'Firewall before-state was not recorded before rule creation' }
            $boundary = Get-ClaudeBoundaryRuleStatus $manifest $firefox
            if (-not $boundary.Healthy) { throw ('Firewall boundary is not effective: ' + $boundary.Reason) }
            if (-not $Plan.Options.SkipTask) {
                $task = Get-ScheduledTask -TaskName $Plan.Options.TaskName -TaskPath '\' -ErrorAction Stop
                $xml = Export-ScheduledTask -TaskName $Plan.Options.TaskName -TaskPath '\' -ErrorAction Stop
                $policy = Get-Content -LiteralPath (Join-Path $Plan.Roots.TrustRoot 'guard-continuity-policy.json') -Raw -Encoding UTF8 | ConvertFrom-Json
                if ((Get-ClaudeUpgradeTaskShape $xml) -cne $policy.TaskShape -or $policy.TaskShape -ceq ('0' * 64)) { throw 'Scheduled task shape was not committed' }
            }
        }
        Complete-CGSetupTransactionObservedState $transaction
        $releasePath = Join-Path $Plan.Roots.StateRoot 'setup-release.json'
        $releaseBytes = (New-Object Text.UTF8Encoding($false)).GetBytes((Get-CGSetupCanonicalJson ([ordered]@{ Schema = 1; PlanId = $Plan.PlanId; InstallId = $result.InstallId })))
        [IO.File]::WriteAllBytes($releasePath, $releaseBytes)
        $transaction.Journal.Status = 'committed'
        $transaction.Journal.CompletedUtc = [datetime]::UtcNow.ToString('o')
        Write-CGSetupJournal $transaction.Path $transaction.Journal
        $result.Succeeded = $true; $result.Code = 'deployed'; $result.ExitCode = 0
        $result.DependenciesReady = $true; $result.PlanReady = $true; $result.ConfigurationReady = $true
        $result.Deployed = $true; $result.Installed = $true; $result.Ready = $true
        $result.ProtectedReady = $null
        $result.Pending = @($installed.Pending) + @([pscustomobject]@{ Code = 'validation-pending'; Reason = '部署已提交；真实守卫、网络和三入口仍需独立验收' })
        if (@($installed.Pending).Count) { $result.Code = 'configuration-required'; $result.ConfigurationReady = $false; $result.Ready = $false }
        $result.ProductionActions = 1
    } catch {
        $result.Succeeded = $false; $result.Code = 'deployment-failed'; $result.Reason = $_.Exception.Message
        $result.Installed = $false; $result.Ready = $false; $result.Deployed = $false
        if ($transaction) {
            $result.RecoveryPath = $transaction.Path
            $recoveryErrors = New-Object Collections.Generic.List[string]
            try { Complete-CGSetupTransactionObservedState $transaction } catch { $recoveryErrors.Add('无法记录事务完成状态: ' + $_.Exception.Message) }
            try {
                $recovery = Restore-CGSetupTransaction $transaction.Path -ExpectedRoots $Plan.Roots
                $result.RollbackStatus = $recovery.Status
                foreach ($error in @($recovery.Errors)) { $recoveryErrors.Add([string]$error) }
                if (-not $recovery.Succeeded) { $recoveryErrors.Add('自动恢复未完全成功') }
            } catch {
                $result.RollbackStatus = 'rollback-failed'
                $recoveryErrors.Add('自动恢复异常: ' + $_.Exception.Message)
            }
            $result.Actions = $recoveryErrors.ToArray()
            $result.NeedsRecovery = ($recoveryErrors.Count -gt 0)
            if ($result.NeedsRecovery) { $result.Code = 'needs-recovery'; $result.ExitCode = 30 }
        }
    } finally {
        if ($admissionLock) { $admissionLock.ReleaseMutex(); $admissionLock.Dispose() }
    }
    $result
}

function Wait-CGSetupValidationProcess {
    param([Parameter(Mandatory=$true)]$Process, [Parameter(Mandatory=$true)][string]$Entry, [string]$Stdout = '', [string]$Stderr = '', [int]$TimeoutSeconds = 60, [int]$StopWaitMilliseconds = 5000)
    if ($Entry -cnotin @('Desktop','CLI','Firefox')) { throw 'Unsupported validation entry' }
    if ($TimeoutSeconds -lt 1 -or $TimeoutSeconds -gt 300 -or $StopWaitMilliseconds -lt 1 -or $StopWaitMilliseconds -gt 30000) { throw 'Validation wait budget is invalid' }
    $watch = [Diagnostics.Stopwatch]::StartNew()
    try {
        while (-not $Process.WaitForExit(200)) {
            if ($watch.Elapsed.TotalSeconds -ge $TimeoutSeconds) {
                $stopError = ''
                try { $Process.Kill() } catch { $stopError = $_.Exception.Message }
                $exited = $false
                try { $exited = $Process.WaitForExit($StopWaitMilliseconds) } catch { $stopError = $(if ($stopError) { $stopError + '; ' } else { '' }) + $_.Exception.Message }
                $reason = $Entry + ' ValidateOnly exceeded its deadline; result is unconfirmed'
                if (-not $exited) { $reason += '; child exit is unconfirmed' }
                if ($stopError) { $reason += '; ' + $stopError }
                return [pscustomobject]@{ Entry = $Entry; ExitCode = 33; Stdout = ''; Stderr = $reason; TimedOut = $true; ExitConfirmed = $exited }
            }
        }
        [pscustomobject]@{ Entry = $Entry; ExitCode = $Process.ExitCode; Stdout = $(if ($Stdout -and (Test-Path -LiteralPath $Stdout)) { [IO.File]::ReadAllText($Stdout) } else { '' }); Stderr = $(if ($Stderr -and (Test-Path -LiteralPath $Stderr)) { [IO.File]::ReadAllText($Stderr) } else { '' }); TimedOut = $false; ExitConfirmed = $true }
    } finally { $watch.Stop() }
}

function Test-CGSetupDeployment {
    param([Parameter(Mandatory=$true)]$Roots, [int]$ValidationTimeoutSeconds = 60)
    $result = New-CGSetupResult -Phase Validate -Code 'validation-pending' -ExitCode 32
    $result.Roots = $Roots
    $pending = New-Object Collections.Generic.List[object]
    try {
        $ps5 = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $entries = @(
            @{ Name = 'Desktop'; File = 'Start-ClaudeProtected.ps1'; Args = @('-Role','Desktop') },
            @{ Name = 'CLI'; File = 'Start-ClaudeProtected.ps1'; Args = @('-Role','CLI') },
            @{ Name = 'Firefox'; File = 'Start-ClaudeFirefox.ps1'; Args = @() }
        )
        $observations = New-Object Collections.Generic.List[object]
        foreach ($entry in $entries) {
            $file = Join-Path $Roots.CodeRoot $entry.File
            $args = @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',$file) + $entry.Args + @('-ValidateOnly','-CodeRoot',$Roots.CodeRoot,'-TrustRoot',$Roots.TrustRoot,'-StateRoot',$Roots.StateRoot,'-UserDataRoot',$Roots.UserDataRoot)
            $quoted = @($args | ForEach-Object { if ($_ -match '[\s"]') { '"' + ($_ -replace '"','\"') + '"' } else { $_ } }) -join ' '
            $stdout = Join-Path $Roots.StateRoot ('setup-validate-' + $entry.Name + '.out')
            $stderr = Join-Path $Roots.StateRoot ('setup-validate-' + $entry.Name + '.err')
            $process = Start-Process -FilePath $ps5 -ArgumentList $quoted -NoNewWindow -PassThru -RedirectStandardOutput $stdout -RedirectStandardError $stderr
            try { $observation = Wait-CGSetupValidationProcess $process $entry.Name $stdout $stderr $ValidationTimeoutSeconds }
            finally { $process.Dispose() }
            $observations.Add($observation)
            if ($observation.ExitCode -ne 0) { $pending.Add([pscustomobject]@{ Code = $(if ($observation.TimedOut) { 'entry-validation-timeout' } else { 'entry-validation-failed' }); Reason = $(if ($observation.TimedOut) { $observation.Stderr } else { $entry.Name + ' ValidateOnly failed' }) }) }
        }
        $result.Actions = $observations.ToArray()
        if ($pending.Count -eq 0) { $result.Succeeded = $true; $result.Code = 'validated'; $result.ExitCode = 0; $result.ProtectedReady = $true; $result.Ready = $true }
        else { $result.Pending = $pending.ToArray(); $result.ProtectedReady = $false }
    } catch { $result.Reason = $_.Exception.Message; $result.ProtectedReady = $false }
    $result
}

function Restore-CGSetupDeployment {
    param([Parameter(Mandatory=$true)]$Roots, [Parameter(Mandatory=$true)][string]$JournalPath)
    $result = New-CGSetupResult -Phase Rollback -Code 'needs-recovery' -ExitCode 30
    $result.Roots = $Roots; $result.RecoveryPath = $JournalPath
    try {
        $recovery = Restore-CGSetupTransaction $JournalPath -ExpectedRoots $Roots
        $result.Succeeded = $recovery.Succeeded; $result.RollbackStatus = $recovery.Status; $result.Actions = $recovery.Errors
        $result.NeedsRecovery = (-not $recovery.Succeeded)
        if ($recovery.Succeeded) { $result.Code = 'rolled-back'; $result.ExitCode = 0 }
    } catch { $result.Reason = $_.Exception.Message }
    $result
}
