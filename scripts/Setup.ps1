<#
.SYNOPSIS
  ClaudeSealGate 首次运行与部署编排。
.DESCRIPTION
  默认 Detect 只读，不下载、不写部署目录。Plan 只写指定计划文件。
  Acquire 与 Deploy 必须分别提供已审阅计划哈希和 -Execute。
  旧用法 -InstallRoot ... [-Execute] 保留为不下载的兼容路径。
#>
[CmdletBinding(DefaultParameterSetName='Legacy')]
param(
    [Parameter(ParameterSetName='Operation',Mandatory=$true)]
    [ValidateSet('Detect','Plan','Acquire','Deploy','Validate','Rollback')]
    [string]$Operation,
    [Parameter(ParameterSetName='Legacy',Mandatory=$true)]
    [Parameter(ParameterSetName='Operation')]
    [string]$InstallRoot,
    [Parameter(ParameterSetName='Operation')]
    [string]$PlanPath,
    [Parameter(ParameterSetName='Operation')]
    [string]$ApprovedPlanSha256,
    [Parameter(ParameterSetName='Operation')]
    [string]$ApprovalPath,
    [Parameter(ParameterSetName='Operation')]
    [switch]$Approve,
    [Parameter(ParameterSetName='Operation')]
    [string]$DownloadRoot,
    [Parameter(ParameterSetName='Operation')]
    [switch]$Offline,
    [Parameter(ParameterSetName='Operation')]
    [switch]$NonInteractive,
    [switch]$Execute,
    [switch]$SkipTask,
    [switch]$Force,
    [ValidatePattern('^(ClaudeBodyguard|ClaudeGuardFixture-[a-f0-9]{32})$')]
    [string]$TaskName = 'ClaudeBodyguard',
    [Parameter(ParameterSetName='Operation')]
    [string]$JournalPath
)

$ErrorActionPreference = 'Stop'
$script:ProjectRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..')).TrimEnd('\')
. (Join-Path $PSScriptRoot 'Setup.Plan.ps1')
. (Join-Path $PSScriptRoot 'Setup.Acquire.ps1')
. (Join-Path $PSScriptRoot 'Setup.Deploy.ps1')

function Complete-CGSetupCli($Result) {
    $Result | ConvertTo-Json -Depth 16 -Compress
    $code = if ($Result.PSObject.Properties['ExitCode']) { [int]$Result.ExitCode } elseif ($Result.Succeeded) { 0 } else { 1 }
    exit $code
}

if ($PSCmdlet.ParameterSetName -ceq 'Operation') {
    try {
        switch ($Operation) {
            'Detect' {
                $report = Get-CGSetupReport -InstallRoot $InstallRoot -TaskName $TaskName -SkipTask ([bool]$SkipTask)
                Complete-CGSetupCli $report
            }
            'Plan' {
                if (-not $InstallRoot -or -not $PlanPath) { throw 'Plan requires InstallRoot and PlanPath' }
                $plan = New-CGSetupPlan -ProjectRoot $script:ProjectRoot -InstallRoot $InstallRoot -TaskName $TaskName -SkipTask ([bool]$SkipTask) -Force ([bool]$Force)
                $written = Write-CGSetupPlanFile -Path $PlanPath -Plan $plan
                $result = New-CGSetupResult -Phase Plan -Succeeded $true -Code 'plan-created' -ExitCode 0
                $result.PlanPath = $written.Path; $result.PlanSha256 = $written.Sha256
                $result.Dependencies = $plan.Dependencies; $result.DependenciesReady = (@($plan.Dependencies | Where-Object { $_.Required -and $_.Status -cne 'present' }).Count -eq 0)
                $result.PlanReady = $true
                $result.Found = @($plan.Dependencies | Where-Object Status -ceq 'present' | ForEach-Object Name)
                $result.Missing = @($plan.Dependencies | Where-Object { $_.Required -and $_.Status -cne 'present' } | ForEach-Object Name)
                $result.ConfigurationReady = (@($plan.Configuration).Count -eq 0)
                $result.Pending = $plan.Configuration; $result.Actions = $plan.Actions; $result.Roots = $plan.Roots
                $result.ProductionActions = 1
                Complete-CGSetupCli $result
            }
            'Acquire' {
                if (-not $InstallRoot -or -not $PlanPath -or -not $DownloadRoot) { throw 'Acquire requires InstallRoot, PlanPath and DownloadRoot' }
                if ($Approve) {
                    if (-not $ApprovalPath) { throw 'Approve requires ApprovalPath' }
                    $null = Read-CGSetupApprovedPlan -Path $PlanPath -ApprovedSha256 (Get-FileHash -LiteralPath $PlanPath -Algorithm SHA256).Hash -ProjectRoot $script:ProjectRoot -InstallRoot $InstallRoot
                    $path = Write-CGSetupApproval -PlanPath $PlanPath -ApprovalPath $ApprovalPath -Operation Acquire
                    $result = New-CGSetupResult -Phase Acquire -Succeeded $true -Code 'acquire-approved' -ExitCode 0; $result.PlanPath = $path; $result.ProductionActions = 1
                    Complete-CGSetupCli $result
                }
                if ($ApprovalPath) { $ApprovedPlanSha256 = Read-CGSetupApproval -ApprovalPath $ApprovalPath -PlanPath $PlanPath -Operation Acquire }
                if ($NonInteractive -and -not $ApprovedPlanSha256) { throw 'NonInteractive acquisition requires ApprovedPlanSha256' }
                $plan = Read-CGSetupApprovedPlan -Path $PlanPath -ApprovedSha256 $ApprovedPlanSha256 -ProjectRoot $script:ProjectRoot -InstallRoot $InstallRoot
                $acquired = Invoke-CGSetupAcquisition -Plan $plan -DownloadRoot $DownloadRoot -Offline:$Offline -Execute:$Execute
                $result = New-CGSetupResult -Phase Acquire -Succeeded $acquired.Succeeded -Code $(if ($acquired.Succeeded) { 'acquired' } elseif ($Offline) { 'offline-package-missing' } elseif (-not $Execute) { 'approval-required' } else { 'download-failed' }) -ExitCode $(if ($acquired.Succeeded) { 0 } else { 23 })
                $result.Downloads = $acquired.Downloads; $result.AcquisitionReady = $acquired.Succeeded; $result.PublicRequests = $acquired.PublicRequests
                $result.PlanReady = $true; $result.DependenciesReady = $false
                $result.CanRetry = (-not $acquired.Succeeded)
                Complete-CGSetupCli $result
            }
            'Deploy' {
                if (-not $InstallRoot -or -not $PlanPath) { throw 'Deploy requires InstallRoot and PlanPath' }
                if ($Approve) {
                    if (-not $ApprovalPath) { throw 'Approve requires ApprovalPath' }
                    $null = Read-CGSetupApprovedPlan -Path $PlanPath -ApprovedSha256 (Get-FileHash -LiteralPath $PlanPath -Algorithm SHA256).Hash -ProjectRoot $script:ProjectRoot -InstallRoot $InstallRoot
                    $path = Write-CGSetupApproval -PlanPath $PlanPath -ApprovalPath $ApprovalPath -Operation Deploy
                    $result = New-CGSetupResult -Phase Deploy -Succeeded $true -Code 'deploy-approved' -ExitCode 0; $result.PlanPath = $path; $result.ProductionActions = 1
                    Complete-CGSetupCli $result
                }
                if ($ApprovalPath) { $ApprovedPlanSha256 = Read-CGSetupApproval -ApprovalPath $ApprovalPath -PlanPath $PlanPath -Operation Deploy }
                if (-not $ApprovedPlanSha256) { throw 'Deploy requires ApprovedPlanSha256 or ApprovalPath' }
                if (-not $Execute) { throw 'Deploy requires explicit -Execute after plan review' }
                $plan = Read-CGSetupApprovedPlan -Path $PlanPath -ApprovedSha256 $ApprovedPlanSha256 -ProjectRoot $script:ProjectRoot -InstallRoot $InstallRoot
                $fresh = Get-CGSetupReport -InstallRoot $InstallRoot -TaskName $plan.Options.TaskName -SkipTask ([bool]$plan.Options.SkipTask)
                if (-not $fresh.DependenciesReady) { throw 'Dependencies are still missing; acquisition or manual setup is incomplete' }
                if (-not $fresh.ConfigurationReady) { throw 'Private configuration or security choices are incomplete' }
                if ($plan.Options.Force) { throw 'Force is not an upgrade transaction; use a reviewed existing-install plan' }
                $result = Invoke-CGSetupDeployment -Plan $plan -ProjectRoot $script:ProjectRoot
                Complete-CGSetupCli $result
            }
            'Validate' {
                if (-not $InstallRoot) { throw 'Validate requires InstallRoot' }
                . (Join-Path $PSScriptRoot 'Setup.Deploy.ps1')
                $result = Test-CGSetupDeployment -Roots (Get-CGSetupRoots $InstallRoot)
                Complete-CGSetupCli $result
            }
            'Rollback' {
                if (-not $InstallRoot -or -not $JournalPath -or -not $Execute) { throw 'Rollback requires InstallRoot, JournalPath and Execute' }
                . (Join-Path $PSScriptRoot 'Setup.Deploy.ps1')
                $result = Restore-CGSetupDeployment -Roots (Get-CGSetupRoots $InstallRoot) -JournalPath $JournalPath
                Complete-CGSetupCli $result
            }
        }
    } catch {
        $code = if ($_.Exception.Message -match '(?i)plan|expired|source changed') { 'plan-stale' } elseif ($_.Exception.Message -match '(?i)permission|access|拒绝') { 'permission-denied' } else { 'deployment-failed' }
        $result = New-CGSetupResult -Phase $Operation -Succeeded $false -Code $code -Reason $_.Exception.Message -ExitCode (Get-CGSetupExitCode $code)
        $result.CanRetry = ($code -in @('plan-stale','permission-denied'))
        Complete-CGSetupCli $result
    }
}

# 旧用法保持本地、不下载；引擎只负责对象结果，CLI 薄层负责退出码。
$legacyResult = & (Join-Path $PSScriptRoot 'Setup.Legacy.ps1') -InstallRoot $InstallRoot -Execute:$Execute -SkipTask:$SkipTask -Force:$Force -TaskName $TaskName
$legacyResult
$legacySuccess = if ($Execute) { [bool]$legacyResult.Installed -and $legacyResult.Succeeded -ne $false } else { [bool]$legacyResult.Ready }
if (-not $legacySuccess) { exit $(if ($legacyResult.Reason -ceq 'required-missing') { 21 } elseif ($legacyResult.Code -ceq 'configuration-required') { 31 } else { 1 }) }
exit 0