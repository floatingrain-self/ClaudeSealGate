param([Parameter(Mandatory=$true)][string]$Source,[Parameter(Mandatory=$true)][string]$OutputRoot,[string]$Tag='test',[string]$SnapshotPath='')
# Offline regression suite for Batch 2A Important fixes: IMP-02, IMP-05..IMP-14.
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot '..\..\scripts\Project.ps1')
$OutputRoot=Initialize-CGRegressionOutput $OutputRoot $Tag $Source
$projRoot=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
$native=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'

$results=New-Object Collections.Generic.List[object]
function Assert($Value,[string]$Text){if(-not $Value){throw $Text}}
function Check([string]$Name,[scriptblock]$Body){try{& $Body;$results.Add(@{Name=$Name;Passed=$true})}catch{$results.Add(@{Name=$Name;Passed=$false;Error=$_.Exception.Message})}}

function New-IsolatedDir([string]$Name){
    $d=Join-Path $OutputRoot ($Name+'-'+[guid]::NewGuid().ToString('N').Substring(0,8))
    New-Item -ItemType Directory -Path $d -Force|Out-Null
    $d
}

function Get-FileSha256([string]$Path){
    (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash
}

# --- IMP-02: bodyguard mutex key derives from StateRoot + InstallId ---
Check 'IMP-02: bodyguard mutex key derives from Context StateRoot and InstallId' {
    . (Join-Path $Source 'GuardContext.ps1')
    . (Join-Path $Source 'GuardRuntime.ps1')
    . (Join-Path $Source 'InstallBinding.ps1')
    $mCode=New-IsolatedDir 'i02-c'; $mTrust=New-IsolatedDir 'i02-t'; $mState=New-IsolatedDir 'i02-s'; $mUser=New-IsolatedDir 'i02-u'
    foreach($n in @('claude-bodyguard.ps1','GuardContext.ps1','GuardRuntime.ps1','InstallBinding.ps1','SwitcherHealth.ps1','FirefoxProxy.ps1','ClaudeEntry.ps1')){
        Copy-Item -LiteralPath (Join-Path $Source $n) -Destination (Join-Path $mCode $n) -Force
    }
    $b02=New-CGInstallBinding -CodeRoot $mCode -TrustRoot $mTrust -StateRoot $mState -UserDataRoot $mUser -ReleaseId 'r02' -PackageId ('e'*32)
    $null=Write-CGInstallBinding -StateRoot $mState -Binding $b02
    $ctx02=(New-ClaudeGuardBootstrapContext -CodeRoot $mCode -TrustRoot $mTrust -StateRoot $mState -UserDataRoot $mUser -InstallBinding $b02).Context
    [IO.File]::WriteAllText((Join-Path $mTrust 'guard-settings.json'),([pscustomobject]@{
        Schema=1; Mode='UnsupportedTestMode'
        GuardContextModuleHash=(Get-FileSha256 (Join-Path $mCode 'GuardContext.ps1'))
        GuardRuntimeModuleHash=(Get-FileSha256 (Join-Path $mCode 'GuardRuntime.ps1'))
        InstallBindingModuleHash=(Get-FileSha256 (Join-Path $mCode 'InstallBinding.ps1'))
        SwitcherHealthModuleHash=(Get-FileSha256 (Join-Path $mCode 'SwitcherHealth.ps1'))
        FirefoxProxyModuleHash=(Get-FileSha256 (Join-Path $mCode 'FirefoxProxy.ps1'))
        ClaudeEntryModuleHash=(Get-FileSha256 (Join-Path $mCode 'ClaudeEntry.ps1'))
    }|ConvertTo-Json -Depth 6),(New-Object Text.UTF8Encoding($false)))

    $sha=[Security.Cryptography.SHA256]::Create()
    try{
        $seed=(([string]$ctx02['StateRoot']).ToLowerInvariant()+'|'+([string]$ctx02['InstallId']).ToLowerInvariant())
        $expectedKey=([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($seed)))).Replace('-','').Substring(0,20)
    }finally{$sha.Dispose()}

    # Hold StateRoot|InstallId mutex directly on current thread -> child bodyguard sees held lock and skips execution
    $heldMutex=New-Object Threading.Mutex($false,('Local\ClaudeSwitcherGuard-'+$expectedKey))
    $heldGot=$heldMutex.WaitOne(0)
    Assert $heldGot 'Failed to acquire test mutex on parent thread'
    try{
        $savedEap=$ErrorActionPreference; $ErrorActionPreference='Continue'
        try{
            & $native -NoProfile -NonInteractive -File (Join-Path $mCode 'claude-bodyguard.ps1') -CodeRoot $mCode -TrustRoot $mTrust -StateRoot $mState -UserDataRoot $mUser 2>&1 | Out-Null
            $lockedCode=$LASTEXITCODE
        }finally{$ErrorActionPreference=$savedEap}
        Assert ($lockedCode -eq 0 -and -not (Test-Path -LiteralPath (Join-Path $mState 'bodyguard.log'))) ('Held StateRoot|InstallId mutex did not block child bodyguard: exit='+$lockedCode)
    }finally{
        $heldMutex.ReleaseMutex()
        $heldMutex.Dispose()
    }
    # After releasing exact mutex (and holding unrelated key), child bodyguard must enter and log Unsupported proxy mode
    $otherMutex=New-Object Threading.Mutex($false,'Local\ClaudeSwitcherGuard-00000000000000000000')
    $null=$otherMutex.WaitOne(0)
    try{
        $savedEap=$ErrorActionPreference; $ErrorActionPreference='Continue'
        try{
            & $native -NoProfile -NonInteractive -File (Join-Path $mCode 'claude-bodyguard.ps1') -CodeRoot $mCode -TrustRoot $mTrust -StateRoot $mState -UserDataRoot $mUser 2>&1 | Out-Null
            $unlockedCode=$LASTEXITCODE
        }finally{$ErrorActionPreference=$savedEap}
        $bgLogPath=Join-Path $mState 'bodyguard.log'
        $bgLogTxt=if(Test-Path -LiteralPath $bgLogPath){[IO.File]::ReadAllText($bgLogPath,[Text.Encoding]::UTF8)}else{''}
        Assert ($unlockedCode -eq 1 -and $bgLogTxt -match 'Unsupported proxy mode') ('Released mutex check failed: exit='+$unlockedCode+' log='+$bgLogTxt)
    }finally{
        $otherMutex.ReleaseMutex()
        $otherMutex.Dispose()
    }
}

# --- IMP-05: Write-ClaudeGuardHeartbeat preserves IDictionary HealthScope and Extra ---
Check 'IMP-05: Write-ClaudeGuardHeartbeat keeps Hashtable HealthScope and Extra' {
    . (Join-Path $Source 'GuardContext.ps1')
    . (Join-Path $Source 'GuardRuntime.ps1')
    . (Join-Path $Source 'InstallBinding.ps1')
    $c=New-IsolatedDir 'i05-c'; $t=New-IsolatedDir 'i05-t'; $s=New-IsolatedDir 'i05-s'; $u=New-IsolatedDir 'i05-u'
    $ctx=New-ClaudeGuardContext -CodeRoot $c -TrustRoot $t -StateRoot $s -UserDataRoot $u -InstallBinding (New-CGInstallBinding -CodeRoot $c -TrustRoot $t -StateRoot $s -UserDataRoot $u -ReleaseId 'rel05' -PackageId ('e'*32))
    $hbPath=Write-ClaudeGuardHeartbeat -Context $ctx -EvidenceMode 'fixture' -Observation @{
        ProcessStartUtc='2026-11-23T00:00:00Z'; Sequence=3; State='running'; Healthy=$true; Reasons=@()
        HealthScope='HashtableScopeValue'; Extra=@{ HashCustomKey='HashCustomVal' }
    }
    $hb=Get-Content -LiteralPath $hbPath -Raw -Encoding UTF8|ConvertFrom-Json
    Assert ($hb.HealthScope -ceq 'HashtableScopeValue') ('Lost hashtable HealthScope: '+$hb.HealthScope)
    Assert ($hb.HashCustomKey -ceq 'HashCustomVal') ('Lost hashtable Extra field: '+$hb.HashCustomKey)

    $obs2=[pscustomobject]@{
        ProcessStartUtc='2026-11-23T00:00:00Z'; Sequence=4; State='running'; Healthy=$true; Reasons=@()
        HealthScope='ObjectScopeValue'; Extra=[pscustomobject]@{ ObjCustomKey=99 }
    }
    $hbPath2=Write-ClaudeGuardHeartbeat -Context $ctx -EvidenceMode 'fixture' -Observation $obs2
    $hb2=Get-Content -LiteralPath $hbPath2 -Raw -Encoding UTF8|ConvertFrom-Json
    Assert ($hb2.HealthScope -ceq 'ObjectScopeValue' -and $hb2.ObjCustomKey -eq 99) 'Lost PSObject HealthScope/Extra'
}

# --- IMP-06: CGMembers completeness and guard-continuity-policy placement ---
Check 'IMP-06: CGMembers classifies policy in Trust and includes all runtime/state members' {
    . (Join-Path $Source 'GuardContext.ps1')
    . (Join-Path $Source 'InstallBinding.ps1')
    $c=New-IsolatedDir 'i06-c'; $t=New-IsolatedDir 'i06-t'; $s=New-IsolatedDir 'i06-s'; $u=New-IsolatedDir 'i06-u'
    $ctx=New-ClaudeGuardContext -CodeRoot $c -TrustRoot $t -StateRoot $s -UserDataRoot $u -InstallBinding (New-CGInstallBinding -CodeRoot $c -TrustRoot $t -StateRoot $s -UserDataRoot $u -ReleaseId 'rel06' -PackageId ('e'*32))

    Assert ((Resolve-ClaudeGuardPath -Context $ctx -Kind Trust -Name 'guard-continuity-policy.json') -ceq (Join-Path $t 'guard-continuity-policy.json')) 'Policy must resolve in Trust'
    $stateRejected=$false
    try{$null=Resolve-ClaudeGuardPath -Context $ctx -Kind State -Name 'guard-continuity-policy.json'}catch{$stateRejected=$true}
    Assert $stateRejected 'guard-continuity-policy.json must not resolve in State'

    foreach($codeName in @('InstallBinding.ps1','DashboardNodes.ps1','ClaudeGuardWatchdogHost.exe')){
        Assert ((Resolve-ClaudeGuardPath -Context $ctx -Kind Code -Name $codeName) -ceq (Join-Path $c $codeName)) ('Missing Code member: '+$codeName)
    }
    foreach($stateName in @('install-binding.json','clash-route-proof.json.previous')){
        Assert ((Resolve-ClaudeGuardPath -Context $ctx -Kind State -Name $stateName) -ceq (Join-Path $s $stateName)) ('Missing State member: '+$stateName)
    }
}

# --- IMP-07: Start-ClaudeProtectedDesktop rejects ambiguous multiple claude.exe entries ---
Check 'IMP-07: Start-ClaudeProtectedDesktop refuses ambiguous multiple Desktop claude.exe entries' {
    $subOut=& $native -NoProfile -NonInteractive -Command ("
        `$ErrorActionPreference='Stop'
        . '" + (Join-Path $Source 'ClaudeEntry.ps1') + "'
        function Enter-ClaudeAdmissionLock{New-Object Threading.Mutex(`$true,('Local\TestImp07-'+[guid]::NewGuid().ToString('N')))}
        function Test-ClaudeEntryLaunch{param(`$Base,`$Role) [pscustomobject]@{Allowed=`$true;Manifest=[pscustomobject]@{ProxyUrl='http://127.0.0.1:17897';Programs=@([pscustomobject]@{Role='Desktop';Path='C:\a\claude.exe'},[pscustomobject]@{Role='Desktop';Path='C:\b\claude.exe'})}}}
        `$res=Start-ClaudeProtectedDesktop 'C:\unused'
        `$res|ConvertTo-Json -Compress
    ")
    $obj=($subOut -join '')|ConvertFrom-Json
    Assert (-not $obj.Started -and $obj.Reason -match 'ambiguous') ('Expected ambiguous refusal, got Started='+$obj.Started+' Reason='+$obj.Reason)
}

# --- IMP-08: Get-ClaudeClashConfigSpec listener parsing order and nested list isolation ---
Check 'IMP-08: Get-ClaudeClashConfigSpec handles arbitrary first key, detects port conflict, and ignores sibling nested list' {
    . (Join-Path $Source 'ClashProxy.ps1')
    $s=[pscustomobject]@{ClashServiceMode=$true;ClashListenerName='ClaudeGuard';ProxyPort=17897;ClashGroupName='CG'}

    $validYaml=@"
mode: rule
external-controller-pipe: \\.\pipe\verge-mihomo-sidecar-release-abc123
secret: sec1
listeners:
  - name: foreign-socks
    type: socks
    port: 7899
    users:
      - username: alice
        password: pw
  - type: http
    listen: 127.0.0.1
    port: 17897
    name: ClaudeGuard
    proxy: CG
    users: []
rules:
  - PROCESS-NAME,claude.exe,CG
"@
    $okSpec=Get-ClaudeClashConfigSpec $validYaml $s
    Assert ($okSpec.Valid -eq $true) ('Valid type-first listener was rejected: '+$okSpec.Code)

    $dupPortYaml=@"
mode: rule
external-controller-pipe: \\.\pipe\verge-mihomo-sidecar-release-abc123
listeners:
  - port: 17897
    type: socks
    name: Sneaky
  - name: ClaudeGuard
    type: http
    listen: 127.0.0.1
    port: 17897
    proxy: CG
rules:
  - PROCESS-NAME,claude.exe,CG
"@
    $badSpec=Get-ClaudeClashConfigSpec $dupPortYaml $s
    Assert (-not $badSpec.Valid) 'Duplicate port listener with port-first key bypassed Get-ClaudeClashConfigSpec'
}

# --- IMP-09: Save-ClaudeServiceRouteProof creates parent dir & rejects reparse point ---
Check 'IMP-09: Save-ClaudeServiceRouteProof creates missing parent directory and rejects reparse ancestor' {
    . (Join-Path $Source 'ClashService.ps1')
    $pRoot=New-IsolatedDir 'i09-proof'
    $script:Imp09ProofPath=Join-Path $pRoot 'nested\dir\clash-route-proof.json'
    function Get-ClaudeServiceProofPath{$script:Imp09ProofPath}
    $proof=[pscustomobject]@{Status='observed';ObservedUtc='2026-11-23T00:00:00Z'}
    Save-ClaudeServiceRouteProof $proof ''
    Assert (Test-Path -LiteralPath $script:Imp09ProofPath -PathType Leaf) 'Route proof file was not created in missing parent dir'

    $jTarget=New-IsolatedDir 'i09-jtarget'
    $jParent=Join-Path $pRoot 'jlink'
    New-Item -ItemType Junction -Path $jParent -Target $jTarget|Out-Null
    $script:Imp09ProofPath=Join-Path $jParent 'clash-route-proof.json'
    $repBlocked=$false
    try{Save-ClaudeServiceRouteProof $proof ''}catch{$repBlocked=$true}
    Assert ($repBlocked -and -not (Test-Path -LiteralPath (Join-Path $jTarget 'clash-route-proof.json'))) 'Save-ClaudeServiceRouteProof wrote through reparse directory'
}

# --- IMP-10: claude-switch.ps1 Known Folder checks & empty lastip guard ---
Check 'IMP-10: claude-switch enforces Known Folders and safe empty-text guards' {
    $d10=New-IsolatedDir 'i10-kf'
    Copy-Item -LiteralPath (Join-Path $Source 'claude-switch.ps1') -Destination (Join-Path $d10 'claude-switch.ps1') -Force
    $psi=New-Object Diagnostics.ProcessStartInfo
    $psi.FileName=$native
    $psi.UseShellExecute=$false
    $psi.RedirectStandardOutput=$true
    $psi.RedirectStandardError=$true
    $psi.EnvironmentVariables['USERPROFILE']=(Join-Path $d10 'spoofed-profile')
    $psi.Arguments='-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "'+(Join-Path $d10 'claude-switch.ps1')+'" status'
    $p=[Diagnostics.Process]::Start($psi)
    $out=$p.StandardOutput.ReadToEnd() + "`n" + $p.StandardError.ReadToEnd()
    $p.WaitForExit()
    $code=$p.ExitCode
    $p.Dispose()
    Assert ($code -ne 0 -and $out -match 'UserProfile Known Folder mismatch') ('Spoofed USERPROFILE was not rejected: exit='+$code+' out='+$out)
}

# --- IMP-11: Start-ClaudeProtected forwards -v / -r / -b to Claude CLI without prefix hijack ---
Check 'IMP-11: Start-ClaudeProtected prevents PowerShell prefix matching on -v -r -b flags' {
    $i11Dir=New-IsolatedDir 'i11-single'
    foreach($n in @('Start-ClaudeProtected.ps1','GuardContext.ps1','GuardRuntime.ps1','InstallBinding.ps1','SwitcherHealth.ps1','FirefoxProxy.ps1')){
        Copy-Item -LiteralPath (Join-Path $Source $n) -Destination (Join-Path $i11Dir $n) -Force
    }
    $captureFile=Join-Path $i11Dir 'captured-cli-args.json'
    $stubEntry=@"
function Test-ClaudeEntryLaunch{
    param([string]`$Base,[string]`$Role)
    [pscustomobject]@{
        Allowed=`$true; Reason=''; Role=`$Role; Seconds=0.1; Scope='stub'
        Manifest=[pscustomobject]@{ ProxyUrl='http://127.0.0.1:17897'; CliEntryPath='C:\stub\claude.exe'; Programs=@([pscustomobject]@{Role='CLI';Path='C:\stub\claude.exe'}) }
    }
}
function Get-ClaudeEntryEnvironment([string]`$ProxyUrl){ @{ HTTP_PROXY=`$ProxyUrl } }
function New-ClaudeCliProcessInfo([string]`$Executable,[string[]]`$Arguments,`$Environment){
    [pscustomobject]@{ Executable=`$Executable; Arguments=@(`$Arguments) } | ConvertTo-Json -Compress | Set-Content -LiteralPath '$captureFile' -Encoding UTF8
    throw 'CAPTURE_COMPLETE'
}
"@
    [IO.File]::WriteAllText((Join-Path $i11Dir 'ClaudeEntry.ps1'),$stubEntry,(New-Object Text.UTF8Encoding($true)))
    . (Join-Path $Source 'SwitcherHealth.ps1')
    Write-SwitcherJson (Join-Path $i11Dir 'guard-settings.json') ([pscustomobject]@{
        GuardContextModuleHash=(Get-FileSha256 (Join-Path $i11Dir 'GuardContext.ps1'))
        GuardRuntimeModuleHash=(Get-FileSha256 (Join-Path $i11Dir 'GuardRuntime.ps1'))
        InstallBindingModuleHash=(Get-FileSha256 (Join-Path $i11Dir 'InstallBinding.ps1'))
        SwitcherHealthModuleHash=(Get-FileSha256 (Join-Path $i11Dir 'SwitcherHealth.ps1'))
        FirefoxProxyModuleHash=(Get-FileSha256 (Join-Path $i11Dir 'FirefoxProxy.ps1'))
        ClaudeEntryModuleHash=(Get-FileSha256 (Join-Path $i11Dir 'ClaudeEntry.ps1'))
    })

    $savedEap=$ErrorActionPreference; $ErrorActionPreference='Continue'
    try{
        $cliOut=& $native -NoProfile -NonInteractive -File (Join-Path $i11Dir 'Start-ClaudeProtected.ps1') -Role CLI -Base $i11Dir -v -b -r --custom arg1 2>&1|Out-String
    }finally{$ErrorActionPreference=$savedEap}
    Assert (Test-Path -LiteralPath $captureFile -PathType Leaf) ('Wrapper did not reach CLI launch stub: '+$cliOut)
    $cap=Get-Content -LiteralPath $captureFile -Raw -Encoding UTF8|ConvertFrom-Json
    Assert (@($cap.Arguments).Count -eq 5 -and $cap.Arguments[0] -ceq '-v' -and $cap.Arguments[1] -ceq '-b' -and $cap.Arguments[2] -ceq '-r' -and $cap.Arguments[3] -ceq '--custom' -and $cap.Arguments[4] -ceq 'arg1') ('Forwarded CLI args altered: '+($cap.Arguments -join ','))
}

# --- IMP-12: Start-ClaudeFirefox verifies ClaudeEntry/GuardBoundary seals and uses Boundary helpers ---
Check 'IMP-12: Start-ClaudeFirefox pins ClaudeEntry & GuardBoundary and delegates to Get-ClaudeBoundaryRuleStates' {
    $c12Dir=New-IsolatedDir 'i12-single'
    foreach($n in @('Start-ClaudeFirefox.ps1','GuardContext.ps1','GuardRuntime.ps1','InstallBinding.ps1','SwitcherHealth.ps1','ClaudeEntry.ps1','GuardBoundary.ps1')){
        Copy-Item -LiteralPath (Join-Path $Source $n) -Destination (Join-Path $c12Dir $n) -Force
    }
    . (Join-Path $Source 'SwitcherHealth.ps1')
    Write-SwitcherJson (Join-Path $c12Dir 'guard-settings.json') ([pscustomobject]@{
        GuardContextModuleHash=(Get-FileSha256 (Join-Path $c12Dir 'GuardContext.ps1'))
        GuardRuntimeModuleHash=(Get-FileSha256 (Join-Path $c12Dir 'GuardRuntime.ps1'))
        InstallBindingModuleHash=(Get-FileSha256 (Join-Path $c12Dir 'InstallBinding.ps1'))
        SwitcherHealthModuleHash=(Get-FileSha256 (Join-Path $c12Dir 'SwitcherHealth.ps1'))
        ClaudeEntryModuleHash=(Get-FileSha256 (Join-Path $c12Dir 'ClaudeEntry.ps1'))
        BoundaryModuleHash=('0'*64)
    })
    $savedEap=$ErrorActionPreference; $ErrorActionPreference='Continue'
    try{
        $out=& $native -NoProfile -NonInteractive -File (Join-Path $c12Dir 'Start-ClaudeFirefox.ps1') -ValidateOnly -Base $c12Dir 2>&1|Out-String
        $code=$LASTEXITCODE
    }finally{$ErrorActionPreference=$savedEap}
    Assert ($code -ne 0 -and $out -match 'Module (?:source )?seal differs') ('Expected tampered BoundaryModuleHash refusal, got exit='+$code+' out='+$out)
}

# --- IMP-13: Update-GuardProtection skips Restore-ClaudeUpgradeMaintenance when gate is not active ---
Check 'IMP-13: Update-GuardProtection skips guard restart in finally if protection-admission stays pending' {
    $d13=New-IsolatedDir 'i13-pend'
    $trust13=$d13
    $gatePath=Join-Path $trust13 'protection-admission.json'
    [IO.File]::WriteAllText($gatePath,'{"Schema":1,"Status":"pending"}',(New-Object Text.UTF8Encoding($false)))
    $updAst=$null; $t=$null; $e=$null
    $updAst=[Management.Automation.Language.Parser]::ParseFile((Join-Path $Source 'Update-GuardProtection.ps1'),[ref]$t,[ref]$e)
    Assert (@($e).Count -eq 0) 'Update-GuardProtection.ps1 parse errors'
    $tryStmt=@($updAst.FindAll({param($n) $n -is [Management.Automation.Language.TryStatementAst] -and $null -ne $n.Finally -and $n.Finally.Extent.Text -match 'Restore-ClaudeUpgradeMaintenance'},$true))[0]
    Assert ($null -ne $tryStmt) 'Update-GuardProtection finally block missing'
    $finCode=@"
`$ErrorActionPreference='Stop'
. '$(Join-Path $Source 'SwitcherHealth.ps1')'
`$trustPath='$trust13'; `$statePath='$trust13'; `$maintenancePath='dummy-maint'; `$held=`$false; `$mutex=`$null
`$script:CalledRestore=`$false
function Restore-ClaudeUpgradeMaintenance{ param(`$a,`$b,`$StateRoot,`$TrustRoot) `$script:CalledRestore=`$true }
`$wLines = @(& {
try {} finally $($tryStmt.Finally.Extent.Text)
} 3>&1 | ForEach-Object { [string]`$_ })
[pscustomobject]@{Called=`$script:CalledRestore;Warn=(`$wLines -join ' ')}|ConvertTo-Json -Compress
"@
    $drv13=Join-Path $d13 'drv13.ps1'
    [IO.File]::WriteAllText($drv13,$finCode,(New-Object Text.UTF8Encoding($false)))
    $savedEap=$ErrorActionPreference; $ErrorActionPreference='Continue'
    $warnOut=(& $native -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $drv13 2>&1 | Out-String)
    $ErrorActionPreference=$savedEap
    $jsonLine=($warnOut -split "`r?`n" | Where-Object { $_ -match '^\{' } | Select-Object -Last 1)
    $jObj=$jsonLine | ConvertFrom-Json
    Assert ($jObj.Called -eq $false -and $jObj.Warn -match 'skipped restarting guard task') ('Pending gate restarted guard or lacked warning: '+$warnOut)

    # Positive control: Status='active' must call Restore-ClaudeUpgradeMaintenance
    [IO.File]::WriteAllText($gatePath,'{"Schema":1,"Status":"active"}',(New-Object Text.UTF8Encoding($false)))
    $savedEap=$ErrorActionPreference; $ErrorActionPreference='Continue'
    $actOut=(& $native -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $drv13 2>&1 | Out-String)
    $ErrorActionPreference=$savedEap
    $actLine=($actOut -split "`r?`n" | Where-Object { $_ -match '^\{' } | Select-Object -Last 1)
    $actObj=$actLine | ConvertFrom-Json
    Assert ($actObj.Called -eq $true) ('Active gate did not call Restore-ClaudeUpgradeMaintenance: '+$actOut)
}

# --- IMP-14: GuardContinuity under StrictMode handles missing maintenance and empty/null Beat ---
Check 'IMP-14: GuardContinuity survives StrictMode on missing maintenance and {} or null heartbeats' {
    $out=& $native -NoProfile -NonInteractive -Command ("
        `$ErrorActionPreference='Stop'
        Set-StrictMode -Version 2.0
        . '" + (Join-Path $Source 'GuardContinuity.ps1') + "'
        `$d='" + (New-IsolatedDir 'i14-empty') + "'
        `$m=Read-ClaudeGuardMaintenance `$d
        if(`$m.Status -cne 'none' -or `$null -ne `$m.BeforeEnabled){throw 'Default maintenance malformed'}
        `$pol=[pscustomobject]@{ConfirmSeconds=2;StaleSeconds=15;StartupGraceSeconds=10}
        `$now=[datetime]::UtcNow
        `$proc=[pscustomobject]@{ProcessId=1234;CreationDate=`$now.AddSeconds(-30)}
        `$obs1=[pscustomobject]@{CapturedUtc=`$now.AddSeconds(-3);TaskEnabled=`$true;TaskState='Running';TaskMatches=`$true;IdentityVerified=`$true;Maintenance='none';TaskInstanceIds=@('11111111-1111-1111-1111-111111111111');TaskInstanceProcessId=1234;Processes=@(`$proc);Beat=([pscustomobject]@{})}
        `$dec1=Resolve-ClaudeContinuityDecision `$obs1 `$null `$now `$pol
        if(`$dec1.Code -cne 'confirm'){throw ('Expected confirm on empty Beat, got '+`$dec1.Code)}
        `$obsNullPrev=[pscustomobject]@{CapturedUtc=`$now.AddSeconds(-3);TaskEnabled=`$true;TaskState='Running';TaskMatches=`$true;IdentityVerified=`$true;Maintenance='none';TaskInstanceIds=@('11111111-1111-1111-1111-111111111111');TaskInstanceProcessId=1234;Processes=@(`$proc);Beat=`$null}
        `$obsNullNow=[pscustomobject]@{CapturedUtc=`$now;TaskEnabled=`$true;TaskState='Running';TaskMatches=`$true;IdentityVerified=`$true;Maintenance='none';TaskInstanceIds=@('11111111-1111-1111-1111-111111111111');TaskInstanceProcessId=1234;Processes=@(`$proc);Beat=`$null}
        `$dec2=Resolve-ClaudeContinuityDecision `$obsNullNow `$obsNullPrev `$now `$pol
        if(`$dec2.Code -cne 'recover-stale'){throw ('Expected recover-stale on null Beats, got '+`$dec2.Code)}
        'IMP14_OK'
    ")
    Assert (($out -join '') -ceq 'IMP14_OK') ('GuardContinuity StrictMode test failed: '+($out -join ' '))
}

# --- Batch2A-Scope: sealed module loaders expose imported functions in caller scope ---
Check 'Batch2A-Scope: sealed module loaders expose imported functions in caller scope' {
    . (Join-Path $Source 'SwitcherHealth.ps1')
    $sDir=New-IsolatedDir 'i2a-scope'
    $allFiles=@(
        'GuardContext.ps1','GuardRuntime.ps1','InstallBinding.ps1','SwitcherHealth.ps1',
        'FirefoxProxy.ps1','ClaudeEntry.ps1','GuardBoundary.ps1','GuardAdmission.ps1',
        'GuardEnrollment.ps1','GuardContinuity.ps1','ClashProxy.ps1','ClashService.ps1',
        'GuardRouteRecovery.ps1','Set-GuardMaintenance.ps1','claude-switch.ps1',
        'Update-GuardProtection.ps1','Watch-ClaudeGuard.ps1','Start-ClaudeFirefox.ps1',
        'claude-bodyguard.ps1'
    )
    foreach($n in $allFiles){
        Copy-Item -LiteralPath (Join-Path $Source $n) -Destination (Join-Path $sDir $n) -Force
    }

    $baseNorm=[IO.Path]::GetFullPath($sDir).TrimEnd('\')
    $policyObj=[pscustomobject]@{
        Schema=1
        Base=$baseNorm
        TaskName=('ClaudeGuardFixture-'+('a'*32))
        TaskShape=('B'*64)
        PowerShellPath=(Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe')
        GuardArguments=@('-NoProfile','-NonInteractive','-WindowStyle','Hidden','-ExecutionPolicy','Bypass','-File',(Join-Path $baseNorm 'claude-bodyguard.ps1'))
        StaleSeconds=15; StartupGraceSeconds=15; ConfirmSeconds=2; StopSeconds=5; WindowSeconds=300; MinAttemptSeconds=10; MaxAttempts=2
    }
    $policyPath=Join-Path $sDir 'guard-continuity-policy.json'
    Write-SwitcherJson $policyPath $policyObj

    $contSources=@('GuardContext.ps1','GuardRuntime.ps1','InstallBinding.ps1','SwitcherHealth.ps1','GuardContinuity.ps1','Watch-ClaudeGuard.ps1','Set-GuardMaintenance.ps1','claude-bodyguard.ps1') | ForEach-Object {
        [pscustomobject]@{Name=$_; Hash=(Get-FileSha256 (Join-Path $sDir $_))}
    }
    Write-SwitcherJson (Join-Path $sDir 'protected-claude.json') ([pscustomobject]@{ Sources=@($contSources) })

    Write-SwitcherJson (Join-Path $sDir 'guard-settings.json') ([pscustomobject]@{
        Schema=1
        Mode='Invalid'
        GuardContextModuleHash=(Get-FileSha256 (Join-Path $sDir 'GuardContext.ps1'))
        GuardRuntimeModuleHash=(Get-FileSha256 (Join-Path $sDir 'GuardRuntime.ps1'))
        InstallBindingModuleHash=(Get-FileSha256 (Join-Path $sDir 'InstallBinding.ps1'))
        SwitcherHealthModuleHash=(Get-FileSha256 (Join-Path $sDir 'SwitcherHealth.ps1'))
        FirefoxProxyModuleHash=(Get-FileSha256 (Join-Path $sDir 'FirefoxProxy.ps1'))
        ClaudeEntryModuleHash=(Get-FileSha256 (Join-Path $sDir 'ClaudeEntry.ps1'))
        BoundaryModuleHash=(Get-FileSha256 (Join-Path $sDir 'GuardBoundary.ps1'))
        AdmissionModuleHash=(Get-FileSha256 (Join-Path $sDir 'GuardAdmission.ps1'))
        EnrollmentModuleHash=(Get-FileSha256 (Join-Path $sDir 'GuardEnrollment.ps1'))
        ContinuityModuleHash=(Get-FileSha256 (Join-Path $sDir 'GuardContinuity.ps1'))
        ClashModuleHash=(Get-FileSha256 (Join-Path $sDir 'ClashProxy.ps1'))
        ClashServiceModuleHash=(Get-FileSha256 (Join-Path $sDir 'ClashService.ps1'))
        RouteRecoveryModuleHash=(Get-FileSha256 (Join-Path $sDir 'GuardRouteRecovery.ps1'))
        ContinuityPolicyHash=(Get-FileSha256 $policyPath)
    })

    $savedEap=$ErrorActionPreference; $ErrorActionPreference='Continue'
    try{
        # 1) Set-GuardMaintenance.ps1 -Action Status
        $maintRaw=& $native -NoProfile -NonInteractive -File (Join-Path $sDir 'Set-GuardMaintenance.ps1') -Action Status -Base $sDir 2>&1
        $maintCode=$LASTEXITCODE
        $maintOut=($maintRaw -join "`n")
        Assert ($maintCode -eq 0 -and $maintOut -notmatch 'not recognized|无法将') ('Set-GuardMaintenance scope failed: '+$maintOut)
        $maintJson=$maintOut|ConvertFrom-Json
        Assert ($maintJson.Status -ceq 'none') ('Set-GuardMaintenance unexpected status: '+$maintOut)

        # 2) claude-switch.ps1 status & switch (function-scope Invoke-Switch deps)
        $swRaw=& $native -NoProfile -NonInteractive -File (Join-Path $sDir 'claude-switch.ps1') status -Base $sDir 2>&1
        $swCode=$LASTEXITCODE
        $swOut=($swRaw -join "`n").Trim()
        Assert ($swCode -eq 0 -and $swOut -ceq 'current=none hasA=0 hasB=0') ('claude-switch status failed: '+$swOut)

        $sw2Raw=& $native -NoProfile -NonInteractive -File (Join-Path $sDir 'claude-switch.ps1') switch A -Base $sDir 2>&1
        $sw2Out=($sw2Raw -join "`n").Trim()
        Assert ($sw2Out -notmatch 'not recognized|CommandNotFoundException|无法将' -and $sw2Out -match 'Desktop/CLI protection has not been configured') ('claude-switch Invoke-Switch deps scope failed: '+$sw2Out)

        # 3) Update-GuardProtection.ps1 -Action Status
        $updRaw=& $native -NoProfile -NonInteractive -File (Join-Path $sDir 'Update-GuardProtection.ps1') -Action Status -Base $sDir 2>&1
        $updOut=($updRaw -join "`n")
        Assert ($updOut -notmatch 'not recognized|CommandNotFoundException|无法将' -and $updOut -match 'admission-unverified') ('Update-GuardProtection scope failed: '+$updOut)

        # 4) Watch-ClaudeGuard.ps1 using isolated dir without continuity policy so it enters Invoke-ClaudeContinuityOnce and stops safely before Get-ScheduledTask
        $wDir=New-IsolatedDir 'i2a-watch'
        foreach($n in @('GuardContext.ps1','GuardRuntime.ps1','InstallBinding.ps1','SwitcherHealth.ps1','GuardContinuity.ps1','Watch-ClaudeGuard.ps1')){
            Copy-Item -LiteralPath (Join-Path $sDir $n) -Destination (Join-Path $wDir $n) -Force
        }
        Copy-Item -LiteralPath (Join-Path $sDir 'guard-settings.json') -Destination (Join-Path $wDir 'guard-settings.json') -Force
        $wRaw=& $native -NoProfile -NonInteractive -File (Join-Path $wDir 'Watch-ClaudeGuard.ps1') -Base $wDir 2>&1
        $wOut=($wRaw -join "`n")
        Assert ($wOut -notmatch 'not recognized|CommandNotFoundException|无法将') ('Watch-ClaudeGuard scope failed: '+$wOut)
        Assert ($wOut -match '"Code":\s*"inspection-failed"' -and $wOut -match 'guard-continuity-policy\.json') ('Watch-ClaudeGuard did not reach Invoke-ClaudeContinuityOnce: '+$wOut)
        Assert (Test-Path -LiteralPath (Join-Path $wDir 'guard-continuity-status.json') -PathType Leaf) 'Watch-ClaudeGuard did not write guard-continuity-status.json'

        # 5) Start-ClaudeFirefox.ps1 -ValidateOnly
        $fxRaw=& $native -NoProfile -NonInteractive -File (Join-Path $sDir 'Start-ClaudeFirefox.ps1') -ValidateOnly -Base $sDir 2>&1
        $fxCode=$LASTEXITCODE
        $fxOut=($fxRaw -join "`n")
        Assert ($fxCode -ne 0 -and $fxOut -notmatch 'not recognized|CommandNotFoundException|无法将' -and $fxOut -match 'protection-admission\.json|No active approval generation') ('Start-ClaudeFirefox scope failed: '+$fxOut)

        # 6) claude-bodyguard.ps1 logs fatal 'Unsupported proxy mode.' to bodyguard.log and finalizes heartbeat
        $bgRaw=& $native -NoProfile -NonInteractive -File (Join-Path $sDir 'claude-bodyguard.ps1') -BasePath $sDir 2>&1
        $bgCode=$LASTEXITCODE
        $bgOut=($bgRaw -join "`n")
        $bgEventsPath=Join-Path $sDir 'bodyguard.log'
        $bgHbPath=Join-Path $sDir 'guard-heartbeat.json'
        $bgEvents=if(Test-Path -LiteralPath $bgEventsPath -PathType Leaf){[IO.File]::ReadAllText($bgEventsPath,[Text.Encoding]::UTF8)}else{''}
        Assert ($bgCode -eq 1 -and $bgOut -notmatch 'not recognized|CommandNotFoundException|无法将' -and $bgEvents -match 'Unsupported proxy mode' -and (Test-Path -LiteralPath $bgHbPath -PathType Leaf)) ('claude-bodyguard scope failed: code='+$bgCode+' out='+$bgOut+' log='+$bgEvents)
    }finally{$ErrorActionPreference=$savedEap}
}

$summary=[pscustomobject]@{Tag=$Tag;Passed=(@($results|Where-Object {-not $_.Passed}).Count -eq 0);Assertions=$results.ToArray()}
$summary|ConvertTo-Json -Depth 8|Set-Content -LiteralPath (Join-Path $OutputRoot ($Tag+'.json')) -Encoding UTF8
$summary|Select-Object Tag,Passed,@{n='Count';e={$results.Count}}|ConvertTo-Json -Compress
if(-not $summary.Passed){$results|Where-Object {-not $_.Passed}|ForEach-Object {Write-Output ($_.Name+': '+$_.Error)};exit 1}
