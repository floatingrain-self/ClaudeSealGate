param(
    [string]$RuntimeRoot = (Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::UserProfile)) '.claude-switcher'),
    [string]$CodeRoot = '',
    [string]$StateRoot = '',
    [string]$ReceiptPath = ''
)
if ($CodeRoot -and -not $PSBoundParameters.ContainsKey('RuntimeRoot')) {
    $RuntimeRoot = $CodeRoot
}
# Atomic packaging for editor environments that periodically recreate editor scratch
# directories (.perch/), where a plain "delete then build" races with recreation and
# causes Test-Source.ps1 to reject the public tree. This script moves every .perch/
# directory aside, builds + validates in one shot, then restores them in finally.
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Project.ps1')

$projectRoot = $script:CGProjectRoot
$stamp = [datetime]::UtcNow.ToString('yyyyMMddTHHmmssfffZ')
if(-not $ReceiptPath){$ReceiptPath = Join-Path $projectRoot ('.artifacts/atomic-package-' + $stamp + '.json')}

# Collect every .perch directory before touching anything.
$moved = New-Object Collections.Generic.List[object]
$scratchRoot = Join-Path $projectRoot ('.artifacts/perch-hold-' + $stamp)
New-CGExclusiveDirectory $scratchRoot | Out-Null

function Test-AtomicUnderPrefix([string]$Path, [string]$Prefix) {
    $p = $Path.TrimEnd('\')
    $pre = $Prefix.TrimEnd('\')
    return ($p.Equals($pre, [StringComparison]::OrdinalIgnoreCase) -or $p.StartsWith($pre + '\', [StringComparison]::OrdinalIgnoreCase))
}

function Move-PerchTree([string]$SourceDir, [string]$TargetDir) {
    if (-not (Test-Path -LiteralPath $TargetDir -PathType Container)) {
        [void][IO.Directory]::CreateDirectory($TargetDir)
    }
    if (-not (Test-Path -LiteralPath $SourceDir -PathType Container)) { return }
    foreach ($child in @(Get-ChildItem -LiteralPath $SourceDir -Force)) {
        $destChild = Join-Path $TargetDir $child.Name
        if ($child.PSIsContainer) {
            if (Test-Path -LiteralPath $destChild -PathType Container) {
                Move-PerchTree $child.FullName $destChild
                Remove-Item -LiteralPath $child.FullName -Force -ErrorAction SilentlyContinue
            } else {
                Move-Item -LiteralPath $child.FullName -Destination $destChild -Force
            }
        } else {
            Move-Item -LiteralPath $child.FullName -Destination $destChild -Force
        }
    }
}

function Move-PerchOut {
    $dirs = @(Get-ChildItem -LiteralPath $projectRoot -Force -Recurse -Directory -Filter '.perch' -ErrorAction SilentlyContinue | Sort-Object { $_.FullName.Length })
    $handled = New-Object Collections.Generic.List[string]
    $artifactsPrefix = Join-Path $projectRoot '.artifacts'
    $gitPrefix = Join-Path $projectRoot '.git'
    $i = 0
    foreach($d in $dirs){
        # Skip anything under .artifacts or .git (exact prefix match).
        if((Test-AtomicUnderPrefix $d.FullName $artifactsPrefix) -or (Test-AtomicUnderPrefix $d.FullName $gitPrefix)){continue}
        $nested = $false
        foreach($prev in $handled){
            if($d.FullName.StartsWith($prev + '\', [StringComparison]::OrdinalIgnoreCase)){ $nested = $true; break }
        }
        if($nested){continue}
        $rel = $d.FullName.Substring($projectRoot.Length).TrimStart('\').Replace('\','__')
        $dest = Join-Path $scratchRoot ($rel + '-' + $i)
        New-CGExclusiveDirectory $dest | Out-Null
        $entry = [pscustomobject]@{Original=$d.FullName;Hold=$dest}
        $moved.Add($entry)
        $handled.Add($d.FullName)
        # Move children recursively so restore can merge without nesting if .perch\sub was recreated.
        foreach($child in @(Get-ChildItem -LiteralPath $d.FullName -Force)){
            Move-Item -LiteralPath $child.FullName -Destination $dest -Force
        }
        Remove-Item -LiteralPath $d.FullName -Recurse -Force
        $i++
    }
}

function Restore-PerchIn {
    $restoreErrors = New-Object Collections.Generic.List[string]
    for($idx = $moved.Count - 1; $idx -ge 0; $idx--){
        $entry = $moved[$idx]
        try{
            if(Test-Path -LiteralPath $entry.Hold -PathType Container){
                Move-PerchTree $entry.Hold $entry.Original
            }elseif(-not (Test-Path -LiteralPath $entry.Original)){
                [void][IO.Directory]::CreateDirectory($entry.Original)
            }
        }catch{
            $restoreErrors.Add(($entry.Original + ': ' + $_.Exception.Message))
        }
    }
    if($restoreErrors.Count -gt 0){
        throw ($restoreErrors -join '; ')
    }
}

$build = $null; $verify = $null; $errorText = ''; $ok = $false; $restoreOk = $true
try {
    Move-PerchOut
    # Guard: fail loudly if any .perch survived inside the public tree.
    $artifactsPrefix = Join-Path $projectRoot '.artifacts'
    $gitPrefix = Join-Path $projectRoot '.git'
    $leftover = @(Get-ChildItem -LiteralPath $projectRoot -Force -Recurse -Directory -Filter '.perch' -ErrorAction SilentlyContinue |
                  Where-Object {-not (Test-AtomicUnderPrefix $_.FullName $artifactsPrefix) -and -not (Test-AtomicUnderPrefix $_.FullName $gitPrefix)})
    if($leftover.Count){throw ('.perch still present before build: ' + ($leftover.FullName -join ', '))}

    $sourceCheck = & (Join-Path $PSScriptRoot 'Test-Source.ps1')
    if(-not $sourceCheck -or -not $sourceCheck.Passed){throw 'Test-Source reported failure'}
    $buildArgs = @{ RuntimeRoot = $RuntimeRoot }
    if ($CodeRoot)  { $buildArgs['CodeRoot']  = $CodeRoot }
    if ($StateRoot) { $buildArgs['StateRoot'] = $StateRoot }
    $build = & (Join-Path $PSScriptRoot 'Build.ps1') @buildArgs
    $verify = & (Join-Path $PSScriptRoot 'Test-Package.ps1') -PackagePath $build.PackagePath
    if(-not $verify.Passed){throw 'Test-Package reported failure'}
    $ok = $true
} catch {
    $errorText = $_.Exception.Message
} finally {
    # Always restore scratch dirs, even when build/verify throws. Keep scratchRoot if any restore fails.
    try {
        Restore-PerchIn
    } catch {
        $restoreOk = $false
        $ok = $false
        $errorText = ($errorText + ' | restore failed (scratch kept at ' + $scratchRoot + '): ' + $_.Exception.Message).Trim(' |')
    }
    if($restoreOk){
        try { Remove-Item -LiteralPath $scratchRoot -Recurse -Force -ErrorAction SilentlyContinue } catch {}
    }
}

$headSha = ''
try {
    if (Test-Path -LiteralPath (Join-Path $projectRoot '.git')) {
        $savedEap = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        try {
            $gOut = & git -C $projectRoot rev-parse --short HEAD 2>$null
            if ($LASTEXITCODE -eq 0 -and $gOut) { $headSha = [string]($gOut | Select-Object -First 1).Trim() }
        } finally {
            $ErrorActionPreference = $savedEap
        }
    }
} catch {}

$receipt = [pscustomobject]@{
    Schema = 1
    Utc = [datetime]::UtcNow.ToString('o')
    Passed = $ok
    Head = $headSha
    PackageId = if($build){$build.PackageId}else{''}
    PackagePath = if($build){$build.PackagePath}else{''}
    Files = if($verify){$verify.Files}else{0}
    HostGui = if($verify){$verify.HostGui}else{$false}
    PerchDirsHeld = @($moved | ForEach-Object {$_.Original})
    PerchRestored = ($moved.Count -gt 0 -and $restoreOk)
    Error = $errorText
    ProductionActions = 0
}
Write-CGJson $ReceiptPath $receipt
$receipt | Select-Object Passed,Head,PackageId,Files,HostGui,PerchRestored,Error | ConvertTo-Json -Compress
if(-not $ok){exit 1}
