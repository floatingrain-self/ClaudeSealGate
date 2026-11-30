# Deployment transaction journal and exact owned firewall/task recovery.
. (Join-Path $PSScriptRoot 'Setup.Contracts.ps1')

function Write-CGSetupJournal([string]$Path, $Journal) {
    $full = Resolve-CGSetupAbsolutePath $Path 'JournalPath'
    $parent = [IO.Path]::GetDirectoryName($full)
    if (-not (Test-Path -LiteralPath $parent -PathType Container)) { throw 'Journal parent is missing' }
    $bytes = (New-Object Text.UTF8Encoding($false)).GetBytes((Get-CGSetupCanonicalJson $Journal))
    $temp = $full + '.' + [guid]::NewGuid().ToString('N') + '.tmp'
    try {
        $stream = [IO.File]::Open($temp, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
        try { $stream.Write($bytes, 0, $bytes.Length); $stream.Flush($true) } finally { $stream.Dispose() }
        if (Test-Path -LiteralPath $full) { [IO.File]::Replace($temp, $full, [Management.Automation.Language.NullString]::Value) } else { [IO.File]::Move($temp, $full) }
    } finally { if (Test-Path -LiteralPath $temp) { Remove-Item -LiteralPath $temp -Force -ErrorAction SilentlyContinue } }
}

function New-CGSetupTransaction([string]$StateRoot, [string]$PlanId, [string]$TaskName) {
    if ($PlanId -cnotmatch '^[a-f0-9]{32}$') { throw 'Invalid setup transaction identity' }
    $root = Resolve-CGSetupAbsolutePath $StateRoot 'StateRoot'
    $directory = Join-Path (Join-Path $root 'setup-transactions') $PlanId
    if (Test-Path -LiteralPath $directory) { throw 'Setup transaction already exists; inspect or recover it' }
    [void][IO.Directory]::CreateDirectory($directory)
    $journal = [ordered]@{
        Schema = 1; Kind = 'claude-seal-gate-setup-transaction'; PlanId = $PlanId; TaskName = $TaskName
        Status = 'prepared'; StartedUtc = [datetime]::UtcNow.ToString('o'); CompletedUtc = ''
        Directories = @(); Files = @(); Firewall = @(); Task = $null; Errors = @(); RollbackErrors = @()
    }
    $path = Join-Path $directory 'journal.json'
    Write-CGSetupJournal $path $journal
    [pscustomobject]@{ Directory = $directory; Path = $path; Journal = [pscustomobject]$journal }
}

function Add-CGSetupTransactionDirectory($Transaction, [string]$Path) {
    $full = Resolve-CGSetupAbsolutePath $Path 'TransactionDirectory'
    if (-not ($Transaction.Journal.Directories -contains $full)) {
        $Transaction.Journal | Add-Member -NotePropertyName Directories -NotePropertyValue (@($Transaction.Journal.Directories) + $full) -Force
        Write-CGSetupJournal $Transaction.Path $Transaction.Journal
    }
}

function Save-CGSetupTransactionFile($Transaction, [string]$Path) {
    $full = Resolve-CGSetupAbsolutePath $Path 'TransactionFile'
    if (@($Transaction.Journal.Files | Where-Object Path -ceq $full).Count) { return }
    $exists = Test-Path -LiteralPath $full -PathType Leaf
    $backup = Join-Path $Transaction.Directory ('file-' + [guid]::NewGuid().ToString('N') + '.bak')
    $hash = ''
    if ($exists) {
        $bytes = [IO.File]::ReadAllBytes($full)
        [IO.File]::WriteAllBytes($backup, $bytes)
        $hash = (Get-FileHash -LiteralPath $backup -Algorithm SHA256).Hash
    }
    $Transaction.Journal | Add-Member -NotePropertyName Files -NotePropertyValue (@($Transaction.Journal.Files) + [pscustomobject]@{ Path = $full; Existed = $exists; Backup = $(if ($exists) { $backup } else { '' }); Sha256 = $hash; AfterSha256 = '' }) -Force
    Write-CGSetupJournal $Transaction.Path $Transaction.Journal
}

function Save-CGSetupTransactionFirewall($Transaction, $Manifest, $Firefox) {
    . (Join-Path $PSScriptRoot '..\src\core\GuardAdmission.ps1')
    $expected = @(Get-ClaudeAdmissionPrograms $Manifest $Firefox)
    $names = @($expected | ForEach-Object RuleName)
    $groups = @($Manifest.Group,$Firefox.Group)
    $existing = @(Get-NetFirewallRule -PolicyStore PersistentStore -Group $groups -ErrorAction Stop)
    $foreign = @($existing | Where-Object Name -cnotin $names)
    if ($foreign.Count) { throw ('Firewall group contains foreign rules: ' + (($foreign | Select-Object -First 3 -ExpandProperty Name) -join ', ')) }
    $records = New-Object Collections.Generic.List[object]
    foreach ($rule in $existing) {
        $id = [guid]::NewGuid().ToString('N')
        $backup = Join-Path $Transaction.Directory ('firewall-' + $id + '.json')
        $snapshot = Get-CGSetupFirewallSnapshot $rule
        $bytes = (New-Object Text.UTF8Encoding($false)).GetBytes((Get-CGSetupCanonicalJson $snapshot))
        [IO.File]::WriteAllBytes($backup, $bytes)
        $records.Add([pscustomobject]@{ Name = [string]$rule.Name; Group = [string]$rule.Group; Existed = $true; Backup = $backup; Sha256 = (Get-FileHash -LiteralPath $backup).Hash })
    }
    foreach ($name in $names) {
        if (@($existing | Where-Object Name -ceq $name).Count -eq 0) { $records.Add([pscustomobject]@{ Name = $name; Group = [string]($expected | Where-Object RuleName -ceq $name | Select-Object -First 1).Group; Existed = $false; Backup = ''; Sha256 = '' }) }
    }
    $Transaction.Journal | Add-Member -NotePropertyName Firewall -NotePropertyValue $records.ToArray() -Force
    Write-CGSetupJournal $Transaction.Path $Transaction.Journal
}

function Save-CGSetupTransactionTask($Transaction, [string]$TaskName, [bool]$SkipTask) {
    if ($SkipTask) { $Transaction.Journal | Add-Member -NotePropertyName Task -NotePropertyValue ([pscustomobject]@{ Name = $TaskName; Skipped = $true; Existed = $false; Backup = ''; Sha256 = '' }) -Force; Write-CGSetupJournal $Transaction.Path $Transaction.Journal; return }
    $existing = Get-ScheduledTask -TaskName $TaskName -TaskPath '\' -ErrorAction SilentlyContinue
    $record = [ordered]@{ Name = $TaskName; Skipped = $false; Existed = [bool]$existing; Backup = ''; Sha256 = '' }
    if ($existing) {
        $xml = Export-ScheduledTask -TaskName $TaskName -TaskPath '\' -ErrorAction Stop
        if ([string]::IsNullOrWhiteSpace($xml)) { throw 'Existing task backup is empty; refusing to replace it' }
        $backup = Join-Path $Transaction.Directory 'task.xml'
        [IO.File]::WriteAllText($backup, $xml, [Text.Encoding]::Unicode)
        $record.Backup = Join-Path $Transaction.Directory 'task.xml'
        $record.Sha256 = (Get-FileHash -LiteralPath $record.Backup).Hash
    }
    $Transaction.Journal | Add-Member -NotePropertyName Task -NotePropertyValue ([pscustomobject]$record) -Force
    Write-CGSetupJournal $Transaction.Path $Transaction.Journal
}

function Get-CGSetupFirewallSnapshot($Rule) {
    [ordered]@{
        Name = [string]$Rule.Name; DisplayName = [string]$Rule.DisplayName; Group = [string]$Rule.Group
        Direction = [string]$Rule.Direction; Action = [string]$Rule.Action; Enabled = [string]$Rule.Enabled
        Profile = [string]$Rule.Profile; Program = [string]$Rule.Program; Protocol = [string]$Rule.Protocol
        LocalAddress = @($Rule.LocalAddress); RemoteAddress = @($Rule.RemoteAddress)
    }
}

function Get-CGSetupFirewallHash($Rule) {
    if ($null -eq $Rule) { return '' }
    Get-CGSetupBytesHash ((New-Object Text.UTF8Encoding($false)).GetBytes((Get-CGSetupCanonicalJson (Get-CGSetupFirewallSnapshot $Rule))))
}

function Complete-CGSetupTransactionObservedState($Transaction) {
    foreach ($file in @($Transaction.Journal.Files)) {
        $file | Add-Member -NotePropertyName AfterSha256 -NotePropertyValue ($(if (Test-Path -LiteralPath $file.Path -PathType Leaf) { (Get-FileHash -LiteralPath $file.Path -Algorithm SHA256).Hash } else { '' })) -Force
    }
    if ($Transaction.Journal.Task -and -not $Transaction.Journal.Task.Skipped) {
        $after = if ($Transaction.Journal.Task.Existed) { Export-ScheduledTask -TaskName $Transaction.Journal.Task.Name -TaskPath '\' -ErrorAction Stop } else { @(Get-ScheduledTask -TaskName $Transaction.Journal.Task.Name -TaskPath '\' -ErrorAction SilentlyContinue | ForEach-Object { Export-ScheduledTask -TaskName $_.TaskName -TaskPath '\' -ErrorAction Stop }) -join '' }
        $Transaction.Journal.Task | Add-Member -NotePropertyName AfterSha256 -NotePropertyValue ($(if ($after) { Get-CGSetupBytesHash ([Text.Encoding]::Unicode.GetBytes($after)) } else { '' })) -Force
    }
    foreach ($rule in @($Transaction.Journal.Firewall)) {
        $current = @(Get-NetFirewallRule -PolicyStore PersistentStore -Name $rule.Name -ErrorAction SilentlyContinue)
        if ($current.Count -gt 1) { throw ('Firewall rule identity is ambiguous: ' + $rule.Name) }
        $after = if ($current.Count -eq 1) { $current[0] } else { $null }
        $rule | Add-Member -NotePropertyName AfterSha256 -NotePropertyValue (Get-CGSetupFirewallHash $after) -Force
    }
    Write-CGSetupJournal $Transaction.Path $Transaction.Journal
}

function Restore-CGSetupTransaction([string]$JournalPath, $ExpectedRoots = $null) {
    $full = Resolve-CGSetupAbsolutePath $JournalPath 'JournalPath'
    $journal = Get-Content -LiteralPath $full -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
    if ($journal.Schema -ne 1 -or $journal.Kind -cne 'claude-seal-gate-setup-transaction' -or $journal.PlanId -cnotmatch '^[a-f0-9]{32}$') { throw 'Setup recovery identity is invalid' }
    if ([IO.Path]::GetFileName([IO.Path]::GetDirectoryName($full)) -cne $journal.PlanId -or [IO.Path]::GetFileName([IO.Path]::GetDirectoryName([IO.Path]::GetDirectoryName($full))) -cne 'setup-transactions') { throw 'Setup recovery path is outside its transaction' }
    if ($ExpectedRoots) {
        if (-not $journal.PSObject.Properties['Roots'] -or -not $journal.Roots) { throw 'Transaction is not bound to installation roots' }
        foreach ($name in @('InstallRoot','CodeRoot','TrustRoot','StateRoot','UserDataRoot')) {
            if ([string]$journal.Roots.$name -ine [string]$ExpectedRoots.$name) { throw 'Transaction installation roots differ' }
        }
        if (-not $journal.PSObject.Properties['OwnerSid'] -or [string]$journal.OwnerSid -cne [Security.Principal.WindowsIdentity]::GetCurrent().User.Value) { throw 'Transaction owner differs' }
    }
    $errors = New-Object Collections.Generic.List[string]
    $fileRecoveryAllowed = @{}
    foreach ($file in @($journal.Files)) {
        $allowed = $false
        try {
            if (-not $file.PSObject.Properties['AfterSha256'] -or [string]::IsNullOrEmpty([string]$file.AfterSha256)) {
                if (-not $file.Existed -and (Test-Path -LiteralPath $file.Path -PathType Leaf)) { throw 'Transaction has no completion evidence; refusing to delete file' }
                $allowed = $true
            } else {
                $currentHash = if (Test-Path -LiteralPath $file.Path -PathType Leaf) { (Get-FileHash -LiteralPath $file.Path -Algorithm SHA256).Hash } else { '' }
                if ($currentHash -cne $file.AfterSha256) { throw 'File changed after this transaction; manual recovery required' }
                $allowed = $true
            }
        } catch { $errors.Add('file-preflight ' + $file.Path + ': ' + $_.Exception.Message) }
        $fileRecoveryAllowed[[string]$file.Path] = $allowed
    }
    foreach ($rule in @($journal.Firewall)) {
        try {
            if (-not $rule.PSObject.Properties['AfterSha256']) { throw ('Firewall completion evidence is missing: ' + $rule.Name) }
            $current = @(Get-NetFirewallRule -PolicyStore PersistentStore -Name $rule.Name -ErrorAction SilentlyContinue)
            if ($current.Count -gt 1) { throw 'Firewall rule identity is ambiguous' }
            $currentHash = if ($current.Count -eq 1) { Get-CGSetupFirewallHash $current[0] } else { '' }
            if ($currentHash -cne [string]$rule.AfterSha256) { throw 'Firewall rule changed after this transaction' }
        } catch { $errors.Add('firewall-preflight ' + $rule.Name + ': ' + $_.Exception.Message) }
    }
    if ($journal.Task -and -not $journal.Task.Skipped) {
        try {
            if (-not $journal.Task.PSObject.Properties['AfterSha256']) { throw 'Task completion evidence is missing' }
            $currentTask = @(Get-ScheduledTask -TaskName $journal.Task.Name -TaskPath '\' -ErrorAction SilentlyContinue)
            if ($currentTask.Count -gt 1) { throw 'Task identity is ambiguous' }
            $currentXml = if ($currentTask.Count -eq 1) { Export-ScheduledTask -TaskName $journal.Task.Name -TaskPath '\' -ErrorAction Stop } else { '' }
            $currentHash = if ($currentXml) { Get-CGSetupBytesHash ([Text.Encoding]::Unicode.GetBytes($currentXml)) } else { '' }
            if ($currentHash -cne [string]$journal.Task.AfterSha256) { throw 'Task changed after this transaction' }
        } catch { $errors.Add('task-preflight: ' + $_.Exception.Message) }
    }
    if ($errors.Count) {
        $journal.Status = 'rollback-failed'; $journal.RollbackErrors = $errors.ToArray(); $journal.CompletedUtc = [datetime]::UtcNow.ToString('o')
        Write-CGSetupJournal $full $journal
        return [pscustomobject]@{ Succeeded = $false; Status = 'rollback-failed'; Errors = $errors.ToArray(); JournalPath = $full }
    }
    foreach ($rule in @($journal.Firewall)) {
        try {
            if ($rule.Existed) {
                if ((Get-FileHash -LiteralPath $rule.Backup).Hash -cne $rule.Sha256) { throw 'Firewall backup changed' }
                $current = Get-NetFirewallRule -PolicyStore PersistentStore -Name $rule.Name -ErrorAction SilentlyContinue
                if ($current) { Remove-NetFirewallRule -PolicyStore PersistentStore -Name $rule.Name -ErrorAction Stop }
                $snapshot = Get-Content -LiteralPath $rule.Backup -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
                $parameters = @{
                    PolicyStore = 'PersistentStore'; Name = [string]$snapshot.Name; DisplayName = [string]$snapshot.DisplayName
                    Group = [string]$snapshot.Group; Direction = [string]$snapshot.Direction; Action = [string]$snapshot.Action
                    Enabled = [string]$snapshot.Enabled; Profile = [string]$snapshot.Profile; Program = [string]$snapshot.Program
                    Protocol = [string]$snapshot.Protocol; LocalAddress = @($snapshot.LocalAddress); RemoteAddress = @($snapshot.RemoteAddress)
                    ErrorAction = 'Stop'
                }
                New-NetFirewallRule @parameters | Out-Null
            } else {
                Remove-NetFirewallRule -PolicyStore PersistentStore -Name $rule.Name -ErrorAction SilentlyContinue
            }
        } catch { $errors.Add('firewall ' + $rule.Name + ': ' + $_.Exception.Message) }
    }
    if ($journal.Task -and -not $journal.Task.Skipped) {
        try {
            if ($journal.Task.Existed) {
                if ((Get-FileHash -LiteralPath $journal.Task.Backup).Hash -cne $journal.Task.Sha256) { throw 'Task backup changed' }
                $xml = [IO.File]::ReadAllText($journal.Task.Backup, [Text.Encoding]::Unicode)
                Register-ScheduledTask -TaskName $journal.Task.Name -TaskPath '\' -Xml $xml -Force -ErrorAction Stop | Out-Null
            } else { Unregister-ScheduledTask -TaskName $journal.Task.Name -TaskPath '\' -Confirm:$false -ErrorAction SilentlyContinue }
        } catch { $errors.Add('task: ' + $_.Exception.Message) }
    }
    foreach ($file in @($journal.Files | Sort-Object { $_.Path.Length } -Descending)) {
        if (-not $fileRecoveryAllowed[[string]$file.Path]) { continue }
        try {
            if ($file.Existed) {
                if ((Get-FileHash -LiteralPath $file.Backup).Hash -cne $file.Sha256) { throw 'File backup changed' }
                $bytes = [IO.File]::ReadAllBytes($file.Backup)
                [IO.File]::WriteAllBytes($file.Path, $bytes)
            } elseif (Test-Path -LiteralPath $file.Path -PathType Leaf) { Remove-Item -LiteralPath $file.Path -Force -ErrorAction Stop }
        } catch { $errors.Add('file ' + $file.Path + ': ' + $_.Exception.Message) }
    }
    foreach ($directory in @($journal.Directories | Sort-Object { $_.Length } -Descending)) {
        try {
            if ((Test-Path -LiteralPath $directory -PathType Container) -and @(Get-ChildItem -LiteralPath $directory -Force -ErrorAction Stop).Count -eq 0) { Remove-Item -LiteralPath $directory -Force -ErrorAction Stop }
        } catch { $errors.Add('directory ' + $directory + ': ' + $_.Exception.Message) }
    }
    $journal.Status = $(if ($errors.Count) { 'rollback-failed' } else { 'rolled-back' })
    $journal.RollbackErrors = $errors.ToArray()
    $journal.CompletedUtc = [datetime]::UtcNow.ToString('o')
    Write-CGSetupJournal $full $journal
    [pscustomobject]@{ Succeeded = ($errors.Count -eq 0); Status = $journal.Status; Errors = $errors.ToArray(); JournalPath = $full }
}
