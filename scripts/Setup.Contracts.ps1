# Deployment-only contracts. No network, process, registry, firewall, or task side effects.
function New-CGSetupResult {
    param(
        [ValidateSet('Detect','Plan','Acquire','Deploy','Validate','Rollback')][string]$Phase,
        [bool]$Succeeded = $false,
        [ValidatePattern('^[a-z][a-z0-9-]{0,63}$')][string]$Code = 'not-ready',
        [string]$Reason = '',
        [int]$ExitCode = 1,
        [string]$RunId = ([guid]::NewGuid().ToString('N'))
    )
    [ordered]@{
        Schema = 1
        RunId = $RunId
        Phase = $Phase
        Succeeded = $Succeeded
        Code = $Code
        Reason = $Reason
        ExitCode = $ExitCode
        DependenciesReady = $false
        PlanReady = $false
        ConfigurationReady = $false
        AcquisitionReady = $false
        Deployed = $false
        ProtectedReady = $null
        NeedsRecovery = $false
        CanRetry = $false
        Pending = @()
        Actions = @()
        Dependencies = @()
        Downloads = @()
        PlanPath = ''
        PlanSha256 = ''
        RecoveryPath = ''
        RollbackStatus = 'not-required'
        Ready = $false
        Installed = $false
        InstallId = ''
        Roots = $null
        Found = @()
        Missing = @()
        PublicRequests = 0
        ProductionActions = 0
    }
}

function New-CGSetupDependency {
    param(
        [ValidatePattern('^[a-z][a-z0-9-]{0,63}$')][string]$Id,
        [string]$Name,
        [bool]$Required,
        [ValidateSet('present','missing','ambiguous','permission-denied','unverified','unsupported','manual-required')][string]$Status,
        [ValidatePattern('^[a-z][a-z0-9-]{0,63}$')][string]$Code,
        [string]$Reason,
        $Observed = $null,
        [ValidateSet('none','manual','official-installer','official-package')][string]$Resolution = 'manual',
        [string]$SourceId = '',
        [bool]$RequiresAdmin = $false,
        [string]$SecurityImpact = 'none'
    )
    [pscustomobject]@{
        Id = $Id
        Name = $Name
        Required = $Required
        Present = ($Status -ceq 'present')
        Status = $Status
        Code = $Code
        Reason = $Reason
        Observed = $Observed
        Resolution = $Resolution
        SourceId = $SourceId
        RequiresAdmin = $RequiresAdmin
        SecurityImpact = $SecurityImpact
    }
}

function Get-CGSetupFailureCode([string]$Message) {
    if ($Message -match '(?i)access is denied|拒绝访问|permission|unauthorized|0x80070005') { return 'permission-denied' }
    if ($Message -match '(?i)ambiguous|more than one|无法确定唯一|多个|Count.*2') { return 'ambiguous' }
    if ($Message -match '(?i)not installed|not found|未安装|未找到|does not exist|missing') { return 'missing' }
    'unverified'
}

function Get-CGSetupDependencySummary($Dependencies) {
    $rows = @($Dependencies)
    $required = @($rows | Where-Object { $_.Required -and $_.Status -cne 'present' })
    $optional = @($rows | Where-Object { -not $_.Required -and $_.Status -cne 'present' })
    [pscustomobject]@{
        Ready = ($required.Count -eq 0)
        Required = $required
        Optional = $optional
        Found = @($rows | Where-Object Status -ceq 'present' | ForEach-Object Name)
        Missing = @($required | ForEach-Object Name)
    }
}

function Get-CGSetupSourceDigest([string]$ProjectRoot) {
    . (Join-Path $ProjectRoot 'scripts\Project.ps1')
    $map = Get-CGSourceMap -Root $ProjectRoot
    $rows = @($map.RuntimeFiles | ForEach-Object { [pscustomobject]@{ Source = $_.Source; Sha256 = $_.Sha256 } })
    $rows += [pscustomobject]@{ Source = $map.Host.Source; Sha256 = $map.Host.Sha256 }
    $bytes = (New-Object Text.UTF8Encoding($false)).GetBytes(($rows | ConvertTo-Json -Depth 4 -Compress))
    $sha = [Security.Cryptography.SHA256]::Create()
    try { ([BitConverter]::ToString($sha.ComputeHash($bytes))).Replace('-', '') } finally { $sha.Dispose() }
}

function Resolve-CGSetupAbsolutePath([string]$Path, [string]$Label) {
    if ([string]::IsNullOrWhiteSpace($Path)) { throw ($Label + ' is required') }
    if ($Path -match '[\r\n\x00]' -or $Path -match '(^|[\\/])\.\.?([\\/]|$)' -or $Path -match ':.*:') { throw ($Label + ' contains unsafe path syntax') }
    if (-not [IO.Path]::IsPathRooted($Path) -or $Path -match '^[\\/]{2}') { throw ($Label + ' must be a local absolute path') }
    $full = [IO.Path]::GetFullPath($Path)
    if ($full -cnotmatch '^[A-Za-z]:\\') { throw ($Label + ' must be a local drive path') }
    if ($full -cnotmatch '^[A-Za-z]:\\$') { $full = $full.TrimEnd('\') }
    $cursor = $full
    for ($i = 0; $cursor -and $i -lt 64; $i++) {
        if (Test-Path -LiteralPath $cursor) {
            $item = Get-Item -LiteralPath $cursor -Force -ErrorAction Stop
            if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw ($Label + ' traverses a reparse point') }
        }
        $parent = [IO.Path]::GetDirectoryName($cursor)
        if (-not $parent -or $parent -ceq $cursor) { break }
        $cursor = $parent
    }
    $full
}

function Get-CGSetupRoots([string]$InstallRoot) {
    $root = Resolve-CGSetupAbsolutePath $InstallRoot 'InstallRoot'
    if ($root -cmatch '^[A-Za-z]:\\$') { throw 'InstallRoot must not be a drive root' }
    [ordered]@{
        InstallRoot = $root
        CodeRoot = Join-Path $root 'code'
        TrustRoot = Join-Path $root 'trust'
        StateRoot = Join-Path $root 'state'
        UserDataRoot = Join-Path $root 'user'
    }
}

function Get-CGSetupCanonicalJson($Value) {
    if ($null -eq $Value) { return 'null' }
    if ($Value -is [bool]) { return $(if ($Value) { 'true' } else { 'false' }) }
    if ($Value -is [string]) { return ($Value | ConvertTo-Json -Compress) }
    if ($Value -is [ValueType]) { return ([string]$Value) }
    if ($Value -is [Collections.IDictionary]) {
        $parts = @($Value.Keys | ForEach-Object { [string]$_ } | Sort-Object -CaseSensitive | ForEach-Object { (($_ | ConvertTo-Json -Compress) + ':' + (Get-CGSetupCanonicalJson $Value[$_])) })
        return ('{' + ($parts -join ',') + '}')
    }
    if ($Value -is [pscustomobject]) {
        $parts = @($Value.PSObject.Properties | Sort-Object Name -CaseSensitive | ForEach-Object { (($_.Name | ConvertTo-Json -Compress) + ':' + (Get-CGSetupCanonicalJson $_.Value)) })
        return ('{' + ($parts -join ',') + '}')
    }
    if ($Value -is [Collections.IEnumerable]) {
        return ('[' + (@($Value | ForEach-Object { Get-CGSetupCanonicalJson $_ }) -join ',') + ']')
    }
    throw 'Unsupported plan value type'
}

function Get-CGSetupBytesHash([byte[]]$Bytes) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try { ([BitConverter]::ToString($sha.ComputeHash($Bytes))).Replace('-', '') } finally { $sha.Dispose() }
}

function Get-CGSetupPlanDigest($Plan) {
    $copy = $Plan | ConvertTo-Json -Depth 16 | ConvertFrom-Json
    if ($copy.PSObject.Properties['Approval']) { $copy.PSObject.Properties.Remove('Approval') }
    $bytes = (New-Object Text.UTF8Encoding($false)).GetBytes((Get-CGSetupCanonicalJson $copy))
    $sha = [Security.Cryptography.SHA256]::Create()
    try { ([BitConverter]::ToString($sha.ComputeHash($bytes))).Replace('-', '') } finally { $sha.Dispose() }
}

function Write-CGSetupPlanFile([string]$Path, $Plan) {
    $full = Resolve-CGSetupAbsolutePath $Path 'PlanPath'
    if ($full -cnotmatch '\.json$') { throw 'PlanPath must use .json' }
    $parent = [IO.Path]::GetDirectoryName($full)
    if (-not (Test-Path -LiteralPath $parent -PathType Container)) { throw 'Plan parent must already exist' }
    if (Test-Path -LiteralPath $full) { throw 'Preserve existing plan; choose a new path' }
    $bytes = (New-Object Text.UTF8Encoding($false)).GetBytes((Get-CGSetupCanonicalJson $Plan))
    $stream = [IO.File]::Open($full, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try { $stream.Write($bytes, 0, $bytes.Length); $stream.Flush($true) } finally { $stream.Dispose() }
    [pscustomobject]@{ Path = $full; Sha256 = (Get-FileHash -LiteralPath $full -Algorithm SHA256).Hash }
}

function Read-CGSetupApprovedPlan([string]$Path, [string]$ApprovedSha256, [string]$ProjectRoot, [string]$InstallRoot) {
    if ($ApprovedSha256 -cnotmatch '^[A-Fa-f0-9]{64}$') { throw 'Exact approved plan SHA256 is required' }
    $full = Resolve-CGSetupAbsolutePath $Path 'PlanPath'
    $item = Get-Item -LiteralPath $full -Force -ErrorAction Stop
    if ($item.PSIsContainer -or $item.Length -lt 2 -or $item.Length -gt 2097152 -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Plan file identity or size is invalid' }
    $stream = [IO.File]::Open($full, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
    try {
        $sha = [Security.Cryptography.SHA256]::Create()
        try { $actual = ([BitConverter]::ToString($sha.ComputeHash($stream))).Replace('-', '') } finally { $sha.Dispose() }
        if ($actual -cne $ApprovedSha256.ToUpperInvariant()) { throw 'Approved plan bytes changed' }
        $stream.Position = 0
        $reader = New-Object IO.StreamReader($stream, (New-Object Text.UTF8Encoding($false, $true)))
        try { $plan = $reader.ReadToEnd() | ConvertFrom-Json -ErrorAction Stop } finally { $reader.Dispose() }
    } finally { $stream.Dispose() }
    $roots = Get-CGSetupRoots $InstallRoot
    $age = ([datetime]::UtcNow - ([datetime]$plan.CreatedUtc).ToUniversalTime()).TotalMinutes
    if ($plan.Schema -ne 1 -or $plan.Kind -cne 'claude-seal-gate-setup' -or $plan.PlanId -cnotmatch '^[a-f0-9]{32}$') { throw 'Plan identity is invalid' }
    if ($age -lt -1 -or $age -gt 30) { throw 'Plan expired; generate and review a fresh plan' }
    if ([string]$plan.OwnerSid -cne [Security.Principal.WindowsIdentity]::GetCurrent().User.Value) { throw 'Plan belongs to another user' }
    if ([string]$plan.InstallRoot -ine $roots.InstallRoot -or [string]$plan.ProjectRoot -ine [IO.Path]::GetFullPath($ProjectRoot).TrimEnd('\')) { throw 'Plan scope differs' }
    if ([string]$plan.SourceDigest -cne (Get-CGSetupSourceDigest $ProjectRoot)) { throw 'Source changed; plan review is stale' }
    $current = Get-CGSetupReport -InstallRoot $InstallRoot -TaskName ([string]$plan.Options.TaskName) -SkipTask ([bool]$plan.Options.SkipTask)
    if ((Get-CGSetupCanonicalJson $current.Dependencies) -cne (Get-CGSetupCanonicalJson $plan.Dependencies)) { throw 'Dependency state changed; plan review is stale' }
    if ((Get-CGSetupCanonicalJson $current.Pending) -cne (Get-CGSetupCanonicalJson $plan.Configuration)) { throw 'Configuration state changed; plan review is stale' }
    $plan
}

function Write-CGSetupApproval([string]$PlanPath, [string]$ApprovalPath, [ValidateSet('Acquire','Deploy')][string]$Operation) {
    $planFull = Resolve-CGSetupAbsolutePath $PlanPath 'PlanPath'
    $approvalFull = Resolve-CGSetupAbsolutePath $ApprovalPath 'ApprovalPath'
    if ($approvalFull -cnotmatch '\.json$' -or (Test-Path -LiteralPath $approvalFull)) { throw 'Approval path must be a new .json file' }
    $approval = [ordered]@{ Schema = 1; Operation = $Operation; PlanPath = $planFull; PlanSha256 = (Get-FileHash -LiteralPath $planFull -Algorithm SHA256).Hash; OwnerSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value; CreatedUtc = [datetime]::UtcNow.ToString('o') }
    $bytes = (New-Object Text.UTF8Encoding($false)).GetBytes((Get-CGSetupCanonicalJson $approval))
    $stream = [IO.File]::Open($approvalFull, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try { $stream.Write($bytes, 0, $bytes.Length); $stream.Flush($true) } finally { $stream.Dispose() }
    $approvalFull
}

function Read-CGSetupApproval([string]$ApprovalPath, [string]$PlanPath, [ValidateSet('Acquire','Deploy')][string]$Operation) {
    $full = Resolve-CGSetupAbsolutePath $ApprovalPath 'ApprovalPath'
    $approval = Get-Content -LiteralPath $full -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
    if ($approval.Schema -ne 1 -or $approval.Operation -cne $Operation -or $approval.PlanSha256 -cnotmatch '^[A-F0-9]{64}$') { throw 'Approval identity is invalid' }
    if ([string]$approval.OwnerSid -cne [Security.Principal.WindowsIdentity]::GetCurrent().User.Value) { throw 'Approval belongs to another user' }
    if ([string]$approval.PlanPath -ine (Resolve-CGSetupAbsolutePath $PlanPath 'PlanPath')) { throw 'Approval is for another plan' }
    [string]$approval.PlanSha256
}

function Get-CGSetupExitCode([string]$Code) {
    switch ($Code) {
        'dependency-declined' { 20 }
        'required-missing' { 21 }
        'offline-package-missing' { 22 }
        'download-failed' { 23 }
        'hash-mismatch' { 24 }
        'signature-invalid' { 25 }
        'permission-denied' { 26 }
        'plan-stale' { 27 }
        'partial-dependency-installation' { 28 }
        'deployment-failed' { 29 }
        'needs-recovery' { 30 }
        'configuration-required' { 31 }
        'validation-pending' { 32 }
        default { 1 }
    }
}
