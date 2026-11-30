# Decoupling phase 1: function bodies moved byte-for-byte from SwitcherHealth.ps1.
# No startup, recovery, update, or UI actions belong to this module.
function Enter-ClaudeAdmissionLock([string]$StateRoot = '') {
    if (-not [string]::IsNullOrWhiteSpace($StateRoot)) {
        $fullRaw = [IO.Path]::GetFullPath($StateRoot)
        $fullRoot = if ($fullRaw -cmatch '^[A-Za-z]:\\$') { $fullRaw } else { $fullRaw.TrimEnd('\') }
        Assert-SwitcherSafeAncestors $fullRoot 'StateRoot'
        if (Test-Path -LiteralPath $fullRoot) {
            $ri = Get-Item -LiteralPath $fullRoot -Force -ErrorAction Stop
            if (-not $ri.PSIsContainer -or ($ri.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw ('Refusing linked or non-directory lock root: ' + $fullRoot)
            }
        } else {
            [void][IO.Directory]::CreateDirectory($fullRoot)
        }
        Initialize-SwitcherFileGuard
        $lockPath = Join-Path $fullRoot '.claude-admission.lock'
        [ClaudeSwitcherFileGuard]::AssertRegularFileOrMissing($lockPath)
        try {
            return [ClaudeAdmissionFileLock]::Acquire($lockPath)
        } catch {
            $failure = $_.Exception.GetBaseException(); $code = $failure.HResult -band 65535
            if ($failure -is [IO.IOException] -and $code -in @(32, 33)) {
                throw 'Upgrade maintenance or another protected entry is active'
            }
            throw
        }
    }
    $mutex=New-Object Threading.Mutex($false,'Local\ClaudeUpgradeAdmissionCommit')
    try{
        try{$held=$mutex.WaitOne(0)}catch [Threading.AbandonedMutexException]{$held=$true}
        if(-not $held){throw 'Upgrade maintenance or another protected entry is active'}
        return $mutex
    }catch{$mutex.Dispose();throw}
}
