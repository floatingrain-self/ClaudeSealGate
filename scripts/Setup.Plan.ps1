# Explicit deployment plan creation. Detection remains read-only; Plan writes only the requested plan file.
. (Join-Path $PSScriptRoot 'Setup.Query.ps1')

function New-CGSetupPlan {
    param(
        [Parameter(Mandatory=$true)][string]$ProjectRoot,
        [Parameter(Mandatory=$true)][string]$InstallRoot,
        [string]$TaskName = 'ClaudeBodyguard',
        [bool]$SkipTask = $false,
        [bool]$Force = $false
    )
    $project = [IO.Path]::GetFullPath($ProjectRoot).TrimEnd('\')
    $report = Get-CGSetupReport -InstallRoot $InstallRoot -TaskName $TaskName -SkipTask $SkipTask
    $catalog = Get-Content -LiteralPath (Join-Path $project 'config\dependency-sources.json') -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
    if ($catalog.Schema -ne 1) { throw 'Unsupported dependency source catalog' }
    $actions = New-Object Collections.Generic.List[object]
    foreach ($dependency in @($report.Dependencies)) {
        if ($dependency.Status -ceq 'present') { continue }
        $source = @($catalog.Sources | Where-Object Id -ceq $dependency.SourceId)
        if ($source.Count -gt 1) { throw 'Dependency source identity is ambiguous' }
        $automatic = ($source.Count -eq 1 -and $source[0].AutoInstallSupported -eq $true -and $dependency.Resolution -in @('official-installer','official-package') -and $dependency.Status -ceq 'missing')
        $actions.Add([pscustomobject]@{
            DependencyId = $dependency.Id
            Required = $dependency.Required
            Operation = $(if ($automatic) { 'download-install' } else { 'manual' })
            SourceId = $dependency.SourceId
            Version = $(if ($source.Count -eq 1) { $source[0].Version } else { '' })
            OfficialUri = $(if ($source.Count -eq 1) { $source[0].OfficialUri } else { '' })
            ExpectedSha256 = $(if ($source.Count -eq 1) { $source[0].ExpectedSha256 } else { '' })
            DownloadUri = $(if ($source.Count -eq 1) { [string]$source[0].DownloadUri } else { '' })
            AllowedHosts = $(if ($source.Count -eq 1) { @($source[0].AllowedHosts) } else { @() })
            MaxBytes = $(if ($source.Count -eq 1) { [int64]$source[0].MaxBytes } else { 0 })
            Integrity = $(if ($source.Count -eq 1) { [string]$source[0].Integrity } else { '' })
            RequiredSigner = $(if ($source.Count -eq 1) { [string]$source[0].RequiredSigner } else { '' })
            AutoInstallSupported = ($source.Count -eq 1 -and $source[0].AutoInstallSupported -eq $true)
            RequiresAdmin = $dependency.RequiresAdmin
            SecurityImpact = $dependency.SecurityImpact
            Reason = $dependency.Reason
        })
    }
    foreach ($item in @($report.Pending)) {
        $actions.Add([pscustomobject]@{ DependencyId = $item.Id; Required = $true; Operation = 'manual'; SourceId = ''; Version = ''; OfficialUri = ''; ExpectedSha256 = ''; RequiresAdmin = $true; SecurityImpact = 'private-configuration'; Reason = $item.Reason })
    }
    if ($Force -and @($report.Pending | Where-Object Code -in @('trust-without-binding','code-without-binding')).Count) { throw 'Force cannot repair an unverified partial installation' }
    [pscustomobject][ordered]@{
        Schema = 1
        Kind = 'claude-seal-gate-setup'
        PlanId = [guid]::NewGuid().ToString('N')
        CreatedUtc = [datetime]::UtcNow.ToString('o')
        OwnerSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        ProjectRoot = $project
        SourceDigest = Get-CGSetupSourceDigest $project
        InstallRoot = $report.Roots.InstallRoot
        Roots = $report.Roots
        Options = [ordered]@{ TaskName = $TaskName; SkipTask = $SkipTask; Force = $Force }
        Dependencies = $report.Dependencies
        Configuration = $report.Pending
        Actions = $actions.ToArray()
        Consent = [ordered]@{ Acquire = 'separate-explicit-plan-approval'; Deploy = 'separate-explicit-plan-approval-and-execute'; NonInteractive = 'approved-plan-sha256-required' }
    }
}
