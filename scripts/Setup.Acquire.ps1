# Bounded acquisition engine. Callers must supply an exact reviewed plan and an explicit execution switch.
. (Join-Path $PSScriptRoot 'Setup.Contracts.ps1')
Add-Type -AssemblyName System.Net.Http -ErrorAction Stop

function Resolve-CGSetupDownloadTarget([string]$DownloadRoot, [string]$PlanId, [string]$DependencyId) {
    if ($PlanId -cnotmatch '^[a-f0-9]{32}$' -or $DependencyId -cnotmatch '^[a-z][a-z0-9-]{0,63}$') { throw 'Invalid acquisition identity' }
    $root = Resolve-CGSetupAbsolutePath $DownloadRoot 'DownloadRoot'
    $project = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..')).TrimEnd('\')
    foreach ($prefix in @((Join-Path $project 'src'),(Join-Path $project 'config'),(Join-Path $project 'scripts'))) {
        if ($root.StartsWith($prefix + '\', [StringComparison]::OrdinalIgnoreCase) -or $root -ieq $prefix) { throw 'DownloadRoot must not be a public source directory' }
    }
    $directory = Join-Path $root $PlanId
    if (Test-Path -LiteralPath $directory) {
        $item = Get-Item -LiteralPath $directory -Force -ErrorAction Stop
        if (-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Acquisition directory is unsafe' }
    } else { [void][IO.Directory]::CreateDirectory($directory) }
    [pscustomobject]@{ Directory = $directory; Partial = (Join-Path $directory ($DependencyId + '.partial')); Complete = (Join-Path $directory ($DependencyId + '.payload')); Receipt = (Join-Path $directory ($DependencyId + '.receipt.json')) }
}

function Assert-CGSetupSource($Source) {
    if ($null -eq $Source -or $Source.AutoInstallSupported -ne $true) { throw 'Dependency is not approved for automatic acquisition' }
    if ($Source.Kind -cnotin @('official-installer','official-package') -or $Source.ExpectedSha256 -cnotmatch '^[A-Fa-f0-9]{64}$') { throw 'A fixed reviewed SHA256 is required' }
    if ([int64]$Source.MaxBytes -lt 1 -or [int64]$Source.MaxBytes -gt 1073741824) { throw 'Download size budget is invalid' }
    $uri = $null
    if (-not [uri]::TryCreate([string]$Source.DownloadUri, [UriKind]::Absolute, [ref]$uri) -or $uri.Scheme -cnotin @('https','http') -or $uri.UserInfo -or $uri.Fragment) { throw 'Only an absolute HTTPS source without credentials is allowed' }
    if ($uri.Scheme -ceq 'http' -and -not ($env:CLAUDEGUARD_TEST_LOOPBACK -ceq '1' -and $uri.Host -ceq '127.0.0.1')) { throw 'Only an absolute HTTPS source without credentials is allowed' }
    if ([string]$uri.Host -cnotin @($Source.AllowedHosts)) { throw 'Download host is not approved' }
    $uri
}

function Receive-CGSetupBoundedFile {
    param(
        [Parameter(Mandatory=$true)]$Source,
        [Parameter(Mandatory=$true)][string]$PartialPath,
        [int]$TimeoutSeconds = 60,
        [int]$MaxAttempts = 2,
        [switch]$AllowLoopbackHttpFixture
    )
    $uri = Assert-CGSetupSource $Source
    if ($AllowLoopbackHttpFixture) {
        if (-not $env:CLAUDEGUARD_TEST_LOOPBACK -or $env:CLAUDEGUARD_TEST_LOOPBACK -cne '1' -or $uri.Host -cne '127.0.0.1') { throw 'Loopback fixture override is not authorized' }
        $uri = New-Object uri(($uri.AbsoluteUri -replace '^https://','http://'))
    }
    if ($TimeoutSeconds -lt 1 -or $TimeoutSeconds -gt 300 -or $MaxAttempts -lt 1 -or $MaxAttempts -gt 3) { throw 'Acquisition time or retry budget is invalid' }
    if (Test-Path -LiteralPath $PartialPath) { throw 'Partial path already exists; inspect or use a fresh plan directory' }
    $lastError = $null
    for ($attempt = 1; $attempt -le $MaxAttempts; $attempt++) {
        if ($attempt -gt 1 -and (Test-Path -LiteralPath $PartialPath)) { Remove-Item -LiteralPath $PartialPath -Force -ErrorAction Stop }
        $handler = New-Object Net.Http.HttpClientHandler
        $handler.UseProxy = $false
        $handler.AllowAutoRedirect = $false
        $handler.AutomaticDecompression = [Net.DecompressionMethods]::None
        $client = New-Object Net.Http.HttpClient($handler)
        $client.Timeout = [TimeSpan]::FromSeconds($TimeoutSeconds)
        $client.MaxResponseContentBufferSize = [int64]$Source.MaxBytes + 1
        $response = $null
        $input = $null
        $output = $null
        $cancellation = New-Object Threading.CancellationTokenSource
        $cancellation.CancelAfter([TimeSpan]::FromSeconds($TimeoutSeconds))
        $readWatch = [Diagnostics.Stopwatch]::StartNew()
        try {
            $current = $uri
            for ($redirect = 0; $redirect -le 3; $redirect++) {
                $response = $client.GetAsync($current, [Net.Http.HttpCompletionOption]::ResponseHeadersRead, $cancellation.Token).GetAwaiter().GetResult()
                if ([int]$response.StatusCode -in @(301,302,303,307,308)) {
                    if ($redirect -eq 3 -or -not $response.Headers.Location) { throw 'Redirect budget exceeded' }
                    $next = if ($response.Headers.Location.IsAbsoluteUri) { $response.Headers.Location } else { New-Object uri($current, $response.Headers.Location) }
                    if (($next.Scheme -cne 'https' -and -not ($AllowLoopbackHttpFixture -and $next.Host -ceq '127.0.0.1')) -or $next.UserInfo -or [string]$next.Host -cnotin @($Source.AllowedHosts)) { throw 'Redirect target is not approved' }
                    $response.Dispose(); $response = $null; $current = $next; continue
                }
                break
            }
            if (-not $response.IsSuccessStatusCode) {
                $status = [int]$response.StatusCode
                $retryable = ($status -in @(408,429,500,502,503,504))
                $failure = New-Object Net.Http.HttpRequestException("HTTP $status")
                $failure.Data['Retryable'] = $retryable
                throw $failure
            }
            if ($response.Content.Headers.ContentLength -and $response.Content.Headers.ContentLength -gt [int64]$Source.MaxBytes) { throw 'Content-Length exceeds budget' }
            $input = $response.Content.ReadAsStreamAsync().GetAwaiter().GetResult()
            $output = [IO.File]::Open($PartialPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
            $buffer = New-Object byte[] 65536
            $total = [int64]0
            $sha = [Security.Cryptography.SHA256]::Create()
            try {
                while ($true) {
                    $remaining = $TimeoutSeconds - $readWatch.Elapsed.TotalSeconds
                    if ($remaining -le 0) { throw (New-Object TimeoutException('Download body exceeded its cumulative deadline')) }
                    $readTask = $input.ReadAsync($buffer, 0, $buffer.Length, $cancellation.Token)
                    if (-not $readTask.Wait([TimeSpan]::FromSeconds($remaining))) { throw (New-Object TimeoutException('Download body read exceeded its cumulative deadline')) }
                    $read = $readTask.GetAwaiter().GetResult()
                    if ($read -le 0) { break }
                    $total += $read
                    if ($total -gt [int64]$Source.MaxBytes) { throw 'Download exceeded size budget' }
                    $output.Write($buffer, 0, $read)
                    $sha.TransformBlock($buffer, 0, $read, $null, 0) | Out-Null
                }
                $sha.TransformFinalBlock((New-Object byte[] 0), 0, 0) | Out-Null
                $output.Flush($true)
                $hash = ([BitConverter]::ToString($sha.Hash)).Replace('-', '')
            } finally { $sha.Dispose() }
            if ($total -lt 1) { throw 'Empty download' }
            if ($hash -cne ([string]$Source.ExpectedSha256).ToUpperInvariant()) {
                $failure = New-Object Security.Cryptography.CryptographicException('Downloaded bytes differ from approved SHA256')
                $failure.Data['Code'] = 'hash-mismatch'
                throw $failure
            }
            $lastError = $null
            return [pscustomobject]@{ Bytes = $total; Sha256 = $hash; FinalUri = $current.AbsoluteUri; Attempts = $attempt }
        } catch {
            $lastError = $_.Exception.GetBaseException()
            if ($cancellation.IsCancellationRequested -and ($lastError -is [OperationCanceledException] -or $_.Exception -is [OperationCanceledException] -or $_.Exception.Message -match '(?i)task was canceled|operation was canceled')) { $lastError = New-Object TimeoutException('Download exceeded its cumulative deadline', $lastError) }
            $retryable = ($lastError -is [Net.Http.HttpRequestException] -or $lastError -is [Net.WebException] -or $lastError -is [IO.IOException] -or $lastError -is [TimeoutException] -or $lastError -is [OperationCanceledException]) -and $lastError.Data['Retryable'] -ne $false -and -not $lastError.Data['Code']
            if (-not $retryable -or $attempt -eq $MaxAttempts) { throw $lastError }
            Start-Sleep -Milliseconds (250 * $attempt)
        } finally {
            $readWatch.Stop()
            if ($output) { $output.Dispose() }
            if ($input) { $input.Dispose() }
            if ($response) { $response.Dispose() }
            $cancellation.Dispose()
            $client.Dispose(); $handler.Dispose()
            if ($lastError -and (Test-Path -LiteralPath $PartialPath)) { Remove-Item -LiteralPath $PartialPath -Force -ErrorAction SilentlyContinue }
        }
    }
    throw $lastError
}

function Test-CGSetupDownloadedFile {
    param([Parameter(Mandatory=$true)]$Source, [Parameter(Mandatory=$true)][string]$Path)
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $item.Length -lt 1 -or $item.Length -gt [int64]$Source.MaxBytes) { throw 'Cached payload identity or size is invalid' }
    $stream = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
    try {
        $sha = [Security.Cryptography.SHA256]::Create()
        try { $hash = ([BitConverter]::ToString($sha.ComputeHash($stream))).Replace('-', '') } finally { $sha.Dispose() }
        if ($hash -cne ([string]$Source.ExpectedSha256).ToUpperInvariant()) { throw 'Cached payload SHA256 differs' }
        $signatureRequired = ($Source.Integrity -match 'authenticode')
        if ($signatureRequired) {
            $signature = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
            if ([string]$signature.Status -cne 'Valid' -or -not $signature.SignerCertificate) { throw 'Installer Authenticode signature is invalid' }
            if ($Source.RequiredSigner) {
                $cn = @([string]$signature.SignerCertificate.Subject -split ',\s*' | Where-Object { $_ -like 'CN=*' })
                if ($cn.Count -ne 1 -or $cn[0] -cne ('CN=' + [string]$Source.RequiredSigner)) { throw 'Installer publisher differs' }
            }
        }
        [pscustomobject]@{ Verified = $true; Bytes = $item.Length; Sha256 = $hash; SignatureVerified = $signatureRequired }
    } finally { $stream.Dispose() }
}

function Invoke-CGSetupAcquisition {
    param(
        [Parameter(Mandatory=$true)]$Plan,
        [Parameter(Mandatory=$true)][string]$DownloadRoot,
        [switch]$Offline,
        [switch]$Execute,
        [string]$CatalogPath = ''
    )
    $catalogFile = if ($CatalogPath) { Resolve-CGSetupAbsolutePath $CatalogPath 'CatalogPath' } else { Join-Path $Plan.ProjectRoot 'config\dependency-sources.json' }
    $catalog = Get-Content -LiteralPath $catalogFile -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
    if ($catalog.Schema -ne 1) { throw 'Unsupported dependency source catalog' }
    $results = New-Object Collections.Generic.List[object]
    $failed = $false
    $requests = 0
    foreach ($action in @($Plan.Actions | Where-Object Operation -ceq 'download-install')) {
        $source = @($catalog.Sources | Where-Object Id -ceq $action.SourceId)
        if ($source.Count -ne 1) { throw 'Approved source is missing or ambiguous' }
        $source = $source[0]
        foreach ($field in @('DownloadUri','ExpectedSha256','Integrity','RequiredSigner','MaxBytes')) {
            if ([string]$source.$field -cne [string]$action.$field) { throw ('Reviewed dependency source changed: ' + $action.SourceId) }
        }
        if ((Get-CGSetupCanonicalJson @($source.AllowedHosts)) -cne (Get-CGSetupCanonicalJson @($action.AllowedHosts))) { throw ('Reviewed dependency hosts changed: ' + $action.SourceId) }
        if (($source.AutoInstallSupported -eq $true) -ne ($action.AutoInstallSupported -eq $true)) { throw ('Reviewed install permission changed: ' + $action.SourceId) }
        $target = Resolve-CGSetupDownloadTarget $DownloadRoot $Plan.PlanId $action.DependencyId
        $record = [ordered]@{ DependencyId = $action.DependencyId; SourceId = $source.Id; Version = $source.Version; Status = 'pending'; Code = 'not-acquired'; Path = ''; Sha256 = ''; Bytes = 0; SignatureVerified = $false; Attempts = 0; Reason = '' }
        $null = Assert-CGSetupSource $source
        try {
            $null = Assert-CGSetupSource $source
            if (Test-Path -LiteralPath $target.Complete) {
                $verified = Test-CGSetupDownloadedFile -Source $source -Path $target.Complete
                $record.Status = 'verified'; $record.Code = 'already-current'; $record.Path = $target.Complete; $record.Sha256 = $verified.Sha256; $record.Bytes = $verified.Bytes; $record.SignatureVerified = $verified.SignatureVerified
            } elseif ($Offline) {
                $record.Status = 'missing'; $record.Code = 'offline-package-missing'; $record.Reason = '离线模式没有已批准的本地包'; $failed = $true
            } elseif (-not $Execute) {
                $record.Code = 'approval-required'; $record.Reason = '需要显式 -Execute 才允许联网下载'; $failed = $true
            } else {
                $requests++
                $download = Receive-CGSetupBoundedFile -Source $source -PartialPath $target.Partial
                $verified = Test-CGSetupDownloadedFile -Source $source -Path $target.Partial
                [IO.File]::Move($target.Partial, $target.Complete)
                $record.Status = 'verified'; $record.Code = 'downloaded'; $record.Path = $target.Complete; $record.Sha256 = $verified.Sha256; $record.Bytes = $verified.Bytes; $record.SignatureVerified = $verified.SignatureVerified; $record.Attempts = $download.Attempts
            }
        } catch {
            $record.Status = 'failed'; $record.Code = $(if ($_.Exception.Data['Code']) { $_.Exception.Data['Code'] } elseif ($_.Exception -is [Security.Cryptography.CryptographicException]) { 'hash-mismatch' } else { 'download-failed' }); $record.Reason = $_.Exception.Message; $failed = $true
        }
        $results.Add([pscustomobject]$record)
    }
    [pscustomobject]@{ Succeeded = (-not $failed); Downloads = $results.ToArray(); PublicRequests = $requests; ProductionActions = 0; ThirdPartyInstalls = 0 }
}
