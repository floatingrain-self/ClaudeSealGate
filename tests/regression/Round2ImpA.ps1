param([Parameter(Mandatory=$true)][string]$Source,[Parameter(Mandatory=$true)][string]$OutputRoot,[string]$Tag='round2impa',[string]$SnapshotPath='')
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot '..\..\scripts\Project.ps1')
$OutputRoot=Initialize-CGRegressionOutput $OutputRoot $Tag $Source

$work=Join-Path $OutputRoot 'work'
New-Item -ItemType Directory -Path $work -Force|Out-Null

. (Join-Path $PSScriptRoot '..\Regression.ps1')
$rows=New-Object Collections.Generic.List[object]
function New-IsoDir([string]$Name){$p=Join-Path $work $Name;New-Item -ItemType Directory -Path $p -Force|Out-Null;$p}
function Get-Sha([string]$Path){(Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash}

# --- REV-IMP-01: GuardRouteRecovery seals SwitcherHealth and ClaudeEntry when full settings provided ---
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'REV-IMP-01: Get-ClaudeRouteRecoveryFileSeals enforces SwitcherHealth and ClaudeEntry seals on full settings' {
    . (Join-Path $Source 'GuardRouteRecovery.ps1')
    $c1=New-IsoDir 'i01-c'; $t1=New-IsoDir 'i01-t'
    Get-ChildItem -LiteralPath $Source -File | Copy-Item -Destination (Join-Path $c1 $n) -Force
    [IO.File]::WriteAllText((Join-Path $t1 'protected-claude.json'),'{}')
    [IO.File]::WriteAllText((Join-Path $t1 'protected-firefox.json'),'{}')
    $fullS=[pscustomobject]@{
        Mode='Clash'
        RouteRecoveryModuleHash=(Get-Sha (Join-Path $c1 'GuardRouteRecovery.ps1'))
        ClashServiceModuleHash=(Get-Sha (Join-Path $c1 'ClashService.ps1'))
        ClashModuleHash=(Get-Sha (Join-Path $c1 'ClashProxy.ps1'))
        BoundaryModuleHash=(Get-Sha (Join-Path $c1 'GuardBoundary.ps1'))
        GuardBoundaryQueryModuleHash=(Get-Sha (Join-Path $c1 'GuardBoundaryQuery.ps1'))
        GuardMaintenanceQueryModuleHash=(Get-Sha (Join-Path $c1 'GuardMaintenanceQuery.ps1'))
        SwitcherHealthModuleHash=(Get-Sha (Join-Path $c1 'SwitcherHealth.ps1'))
        GuardEntryQueryModuleHash=(Get-Sha (Join-Path $c1 'GuardEntryQuery.ps1'))
    }
    $okSeals=Get-ClaudeRouteRecoveryFileSeals $t1 $fullS -CodeRoot $c1 -TrustRoot $t1
    Assert (@($okSeals).Count -eq 9) 'Expected 9 seals with valid hashes'

    $badSh=$fullS.PSObject.Copy(); $badSh.SwitcherHealthModuleHash=('0'*64)
    $rej1=$false; try{$null=Get-ClaudeRouteRecoveryFileSeals $t1 $badSh -CodeRoot $c1 -TrustRoot $t1}catch{$rej1=($_.Exception.Message -match 'Recovery module seal changed')}
    Assert $rej1 'Tampered SwitcherHealthModuleHash was accepted'

    $missCe=[pscustomobject]@{
        Mode='Clash'
        RouteRecoveryModuleHash=$fullS.RouteRecoveryModuleHash; ClashServiceModuleHash=$fullS.ClashServiceModuleHash
        ClashModuleHash=$fullS.ClashModuleHash; BoundaryModuleHash=$fullS.BoundaryModuleHash
        GuardBoundaryQueryModuleHash=$fullS.GuardBoundaryQueryModuleHash
        GuardMaintenanceQueryModuleHash=$fullS.GuardMaintenanceQueryModuleHash
        SwitcherHealthModuleHash=$fullS.SwitcherHealthModuleHash
    }
    $rej2=$false; try{$null=Get-ClaudeRouteRecoveryFileSeals $t1 $missCe -CodeRoot $c1 -TrustRoot $t1}catch{$rej2=($_.Exception.Message -match 'Recovery module seal changed')}
    Assert $rej2 'Missing GuardEntryQueryModuleHash on Mode=Clash settings was accepted'
}

# --- REV-IMP-02: Bodyguard deadline keeps $boundaryRescanImmediate until Stopped cleanup ---
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'REV-IMP-02: claude-bodyguard deadline preserves $boundaryRescanImmediate until boundaryJob cleanup' {
    $bgFile=Join-Path $Source 'claude-bodyguard.ps1'
    $tokens=$null; $errors=$null
    $ast=[Management.Automation.Language.Parser]::ParseFile($bgFile,[ref]$tokens,[ref]$errors)
    Assert ($errors.Count -eq 0) 'claude-bodyguard parse error'
    $ifs=@($ast.FindAll({param($n) $n -is [Management.Automation.Language.IfStatementAst]},$true))
    $cleanupIf=$ifs | Where-Object { $_.Clauses[0].Item1.Extent.Text.Contains('$boundaryJob.State -in') } | Select-Object -First 1
    $deadlineIf=$ifs | Where-Object { $_.Clauses[0].Item1.Extent.Text.Contains('-not $boundaryAborted') } | Select-Object -First 1
    Assert ($null -ne $cleanupIf -and $null -ne $deadlineIf) 'Boundary if-blocks not found in AST'

    $boundaryJob=[pscustomobject]@{State='Running'}
    $boundaryAborted=$false
    $boundaryStarted=[datetime]::UtcNow.AddSeconds(-120)
    $boundaryLimit=90
    $boundaryRescanImmediate=$true
    $nextBoundary=[datetime]::UtcNow.AddSeconds(999)
    $boundaryNonce=''
    function Stop-Stub{}
    . ([scriptblock]::Create($deadlineIf.Extent.Text.Replace('[ClaudeBoundaryRoute]::StopScanAsync($boundaryJob)','Stop-Stub')))
    Assert ($boundaryAborted -eq $true -and $boundaryRescanImmediate -eq $true) '$boundaryRescanImmediate was cleared prematurely in deadline block'

    $boundaryJob=[pscustomobject]@{State='Stopped'}
    function Receive-Job{param($Job,[string]$ErrorAction) [pscustomobject]@{Healthy=$false;Inventory=@{HashesVerified=$false}} }
    function Test-ClaudeBoundaryScanResult{$false}
    function Remove-Job{param($Job,[switch]$Force,[string]$ErrorAction)}
    . ([scriptblock]::Create($cleanupIf.Extent.Text))
    Assert ($nextBoundary -eq [datetime]::MinValue -and $boundaryRescanImmediate -eq $false) ('Cleanup block did not trigger immediate rescan: next='+$nextBoundary)
}

# --- REV-IMP-03: Enter-ClaudeAdmissionLock blocks cross-thread re-entry and hardlinked locks ---
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'REV-IMP-03: ClaudeAdmissionFileLock blocks cross-thread re-entry, hardlinks, and handles drive roots safely' {
    . (Join-Path $Source 'SwitcherHealth.ps1')
    Assert-SwitcherSafeAncestors ($env:SystemDrive + '\') 'DriveRootAncestor'

    $d3=New-IsoDir 'i03'
    $lockMain=Enter-ClaudeAdmissionLock -StateRoot $d3
    try{
        $lockRe=Enter-ClaudeAdmissionLock -StateRoot $d3
        $lockRe.ReleaseMutex(); $lockRe.Dispose()

        $ps=[powershell]::Create()
        try{
            $null=$ps.AddScript("param(`$src,`$dir) . (Join-Path `$src 'SwitcherHealth.ps1'); Enter-ClaudeAdmissionLock -StateRoot `$dir").AddArgument($Source).AddArgument($d3)
            $async=$ps.BeginInvoke()
            $crossFailed=$false; $crossMsg=''
            try{ $null=$ps.EndInvoke($async) }catch{ $crossFailed=$true; $crossMsg=$_.Exception.GetBaseException().Message }
            Assert ($crossFailed -and $crossMsg -match 'another protected entry is active') ('Cross-thread lock re-entry succeeded or wrong error: '+$crossMsg)
        }finally{ $ps.Dispose() }
    }finally{
        $lockMain.ReleaseMutex(); $lockMain.Dispose()
    }

    # Verify hard-linked .claude-admission.lock is refused
    $d3hl=New-IsoDir 'i03-hl'
    $targetFile=Join-Path $work 'i03-hl-target.txt'
    [IO.File]::WriteAllText($targetFile,'seed')
    $lockFile=Join-Path $d3hl '.claude-admission.lock'
    cmd /c ('fsutil hardlink create "' + $lockFile + '" "' + $targetFile + '"') | Out-Null
    $hlRejected=$false; try{ $tmpL=Enter-ClaudeAdmissionLock -StateRoot $d3hl; $tmpL.Dispose() }catch{ $hlRejected=$true }
    Assert $hlRejected 'Hard-linked .claude-admission.lock was accepted'
}

# --- REV-IMP-04: Start-ClaudeProtectedDesktop validates Context before mkdir/lock creation ---
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'REV-IMP-04: Start-ClaudeProtectedDesktop refuses forged Context before creating StateRoot or lock' {
    . (Join-Path $Source 'GuardContext.ps1')
    . (Join-Path $Source 'GuardRuntime.ps1')
    . (Join-Path $Source 'InstallBinding.ps1')
    . (Join-Path $Source 'SwitcherHealth.ps1')
    . (Join-Path $Source 'ClaudeEntry.ps1')
    $missingState=Join-Path $work 'i04-uncreated-state'
    $forged=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
    $forged['CodeRoot']=New-IsoDir 'i04-c'
    $forged['TrustRoot']=New-IsoDir 'i04-t'
    $forged['StateRoot']=$missingState
    $forged['UserDataRoot']=New-IsoDir 'i04-u'
    $forged['Mode']='strict'
    $forged['InstallId']='a'*32
    $forged['OwnerSid']=([Security.Principal.WindowsIdentity]::GetCurrent().User.Value)
    $forged['ReleaseId']='r'
    $forged['Generation']='b'*64
    $forged['BindingDigest']='0'*64
    $res=Start-ClaudeProtectedDesktop -Context ([System.Collections.ObjectModel.ReadOnlyDictionary[string,object]]::new($forged))
    Assert (-not $res.Started) 'Start-ClaudeProtectedDesktop started with forged context'
    Assert (-not (Test-Path -LiteralPath $missingState)) 'Start-ClaudeProtectedDesktop created StateRoot directory for forged context'
}

# --- REV-IMP-05: New-ClaudeGuardContext rejects file collisions on StateRoot/UserDataRoot and checks missing ancestor physical path ---
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'REV-IMP-05: New-ClaudeGuardContext refuses file target for StateRoot and checks ancestor physical path for missing roots' {
    . (Join-Path $Source 'GuardContext.ps1')
    . (Join-Path $Source 'InstallBinding.ps1')
    $c5=New-IsoDir 'i05-c'; $t5=New-IsoDir 'i05-t'; $u5=New-IsoDir 'i05-u'
    $fileState=Join-Path $work 'i05-file-as-state.txt'
    [IO.File]::WriteAllText($fileState,'not-a-dir')
    $b5=New-CGInstallBinding -CodeRoot $c5 -TrustRoot $t5 -StateRoot $fileState -UserDataRoot $u5 -PackageId ('a'*32) -ReleaseId 'r5'
    $leafRej=$false; try{ $null=New-ClaudeGuardContext -CodeRoot $c5 -TrustRoot $t5 -StateRoot $fileState -UserDataRoot $u5 -InstallBinding $b5 -Mode 'strict' }catch{ $leafRej=($_.Exception.Message -match 'not a directory') }
    Assert $leafRej 'New-ClaudeGuardContext accepted a regular file as StateRoot'

    $longParent=New-IsoDir 'verylongfoldername123456'
    $shortParent=$null
    try{ $shortParent=(New-Object -ComObject Scripting.FileSystemObject).GetFolder($longParent).ShortPath }catch{}
    if($shortParent -and ($shortParent -ine $longParent)){
        $missingChild=Join-Path $shortParent 'missing-state'
        $b5s=New-CGInstallBinding -CodeRoot $c5 -TrustRoot $t5 -StateRoot $missingChild -UserDataRoot $u5 -PackageId ('a'*32) -ReleaseId 'r5s'
        $shortRej=$false; try{ $null=New-ClaudeGuardContext -CodeRoot $c5 -TrustRoot $t5 -StateRoot $missingChild -UserDataRoot $u5 -InstallBinding $b5s -Mode 'strict' }catch{ $shortRej=($_.Exception.Message -match 'canonical form|physical path differs') }
        Assert $shortRej 'New-ClaudeGuardContext allowed 8.3 short ancestor for non-existent StateRoot'
        Assert (-not (Test-Path -LiteralPath $missingChild)) 'New-ClaudeGuardContext created missing child'
    }

    $usedDrives=@([IO.DriveInfo]::GetDrives() | ForEach-Object { $_.Name.Substring(0,1).ToUpperInvariant() })
    $subDrv=@('Z','Y','X','W','V','U','T','S','R','Q','P','N','M' | Where-Object { $_ -notin $usedDrives }) | Select-Object -First 1
    if($subDrv){
        $drvSpec=$subDrv + ':'
        & subst $drvSpec $longParent | Out-Null
        if($LASTEXITCODE -eq 0){
            try{
                $missingSubst=$drvSpec + '\missing-state'
                $b5sub=New-CGInstallBinding -CodeRoot $c5 -TrustRoot $t5 -StateRoot $missingSubst -UserDataRoot $u5 -PackageId ('a'*32) -ReleaseId 'r5sub'
                $subRej=$false; $subMsg=''
                try{ $null=New-ClaudeGuardContext -CodeRoot $c5 -TrustRoot $t5 -StateRoot $missingSubst -UserDataRoot $u5 -InstallBinding $b5sub -Mode 'strict' }catch{ $subMsg=$_.Exception.Message; $subRej=($subMsg -match 'ancestor physical path differs') }
                Assert $subRej ('New-ClaudeGuardContext allowed subst ancestor for non-existent StateRoot: ' + $subMsg)
                Assert (-not (Test-Path -LiteralPath $missingSubst)) 'New-ClaudeGuardContext created missing subst child'
            }finally{
                & subst $drvSpec /D | Out-Null
            }
        }
    }
}

# --- REV-IMP-06: Get-ProxyHealth falls back to RecoveryPrerequisites LiveTun and CorePid ---
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'REV-IMP-06: Get-ProxyHealth falls back to RecoveryPrerequisites LiveTun and CorePid on pending route proof' {
    $h06Dir=New-IsoDir 'i06'
    Get-ChildItem -LiteralPath $Source -File | Copy-Item -Destination (Join-Path $h06Dir $n) -Force
    [IO.File]::WriteAllText((Join-Path $h06Dir 'FirefoxProxy.ps1'),@'
function Get-ClaudeFirefoxProxyStatus($Settings,[string]$TrustRoot='',[string]$StateRoot=''){
    [pscustomobject]@{
        Healthy=$false; Code='listener-binding-unverified'
        Reasons=@('Clash service verification: listener-binding-unverified')
        RecoveryPrerequisites=[pscustomobject]@{ CorePid=4321; LiveTun=$null }
    }
}
'@,(New-Object Text.UTF8Encoding($false)))
    $ps06=[powershell]::Create()
    try{
        $null=$ps06.AddScript(@'
param($Dir)
. (Join-Path $Dir 'SwitcherHealth.ps1')
$sha = { param($p) (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash }
$settings=[pscustomobject]@{
    Mode='Clash'; ClashServiceMode=$true; RequireClashTun=$false
    FirefoxProxyModuleHash=(& $sha (Join-Path $Dir 'FirefoxProxy.ps1'))
    BoundaryModuleHash=(& $sha (Join-Path $Dir 'GuardBoundary.ps1'))
    GuardBoundaryQueryModuleHash=(& $sha (Join-Path $Dir 'GuardBoundaryQuery.ps1'))
}
Get-ProxyHealth $settings $Dir $Dir
'@).AddArgument($h06Dir)
        $res=@($ps06.Invoke())[0]
        Assert ($res.Observed.ClashCorePid -eq 4321 -and ($res.Observed.Processes -contains 'verge-mihomo')) ('RecoveryPrerequisites CorePid fallback failed: '+($res.Observed|ConvertTo-Json -Compress))
    }finally{$ps06.Dispose()}
}

# --- REV-IMP-07: InstallBinding and GuardContext root nesting / trailing slash / hardlink alignment ---
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'REV-IMP-07: New-CGInstallBinding, Test-CGInstallBinding, Read/Write-CGInstallBinding, and Assert-CGDistinctRoots enforce consistent root and hardlink checks' {
    . (Join-Path $Source 'GuardContext.ps1')
    . (Join-Path $Source 'InstallBinding.ps1')
    $b7=New-IsoDir 'i07'
    $c7=Join-Path $b7 'c'; $t7=Join-Path $b7 't'; $s7=Join-Path $c7 'nested-state'; $u7=Join-Path $b7 'u'
    foreach($d in @($c7,$t7,$s7,$u7)){New-Item -ItemType Directory -Path $d -Force|Out-Null}

    $newRej=$false; try{ $null=New-CGInstallBinding -CodeRoot $c7 -TrustRoot $t7 -StateRoot $s7 -UserDataRoot $u7 -PackageId ('a'*32) -ReleaseId 'r7' }catch{ $newRej=$true }
    Assert $newRej 'New-CGInstallBinding accepted nested StateRoot inside CodeRoot'

    $s7ok=New-IsoDir 'i07-sok'
    $validB=New-CGInstallBinding -CodeRoot $c7 -TrustRoot $t7 -StateRoot $s7ok -UserDataRoot $u7 -PackageId ('a'*32) -ReleaseId 'r7'
    $validB.CodeRoot = $c7 + '\'
    $tcTamper=Test-CGInstallBinding -Binding $validB
    Assert (-not $tcTamper.Valid -and $tcTamper.Code -ceq 'binding-tampered') ('Expected binding-tampered after unsealed mutation: '+$tcTamper.Code)
    $validB.BindingDigest = Get-CGInstallBindingDigest $validB
    $tc=Test-CGInstallBinding -Binding $validB
    Assert (-not $tc.Valid -and $tc.Code -ceq 'binding-root') ('Test-CGInstallBinding accepted trailing backslash root: '+$tc.Code)

    $distinctRej=$false; try{ Assert-CGDistinctRoots -Code $c7 -Trust $s7 -State $s7ok -User $u7 -Mode 'strict' }catch{ $distinctRej=$true }
    Assert $distinctRej 'Assert-CGDistinctRoots accepted TrustRoot nested inside CodeRoot'

    $hlDir=New-IsoDir 'i07-hl'; $hlTarget=Join-Path $work 'i07-hl-src.txt'; [IO.File]::WriteAllText($hlTarget,'{"Schema":1}')
    $hlBind=Join-Path $hlDir 'install-binding.json'
    cmd /c ('fsutil hardlink create "' + $hlBind + '" "' + $hlTarget + '"') | Out-Null
    $rc=Read-CGInstallBinding -StateRoot $hlDir
    Assert (-not $rc.Valid -and $rc.Code -ceq 'binding-linked') ('Read-CGInstallBinding accepted hardlinked binding: '+$rc.Code)
    $bClean=New-CGInstallBinding -CodeRoot $c7 -TrustRoot $t7 -StateRoot $hlDir -UserDataRoot $u7 -PackageId ('a'*32) -ReleaseId 'r7b'
    $wrRej=$false; try{ $null=Write-CGInstallBinding -StateRoot $hlDir -Binding $bClean }catch{ $wrRej=$true }
    Assert $wrRej 'Write-CGInstallBinding overwrote a hard-linked install-binding.json'
}

# --- REV-IMP-08: Get-ClaudeServiceProofPath and Save-ClaudeServiceRouteProof respect StateRoot ---
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'REV-IMP-08: Get-ClaudeServiceProofPath and Save-ClaudeServiceRouteProof use custom StateRoot' {
    . (Join-Path $Source 'ClashService.ps1')
    $s8=New-IsoDir 'i08-state'
    $expectedProof=Join-Path $s8 'clash-route-proof.json'
    Assert ((Get-ClaudeServiceProofPath -StateRoot $s8) -ceq $expectedProof) 'Get-ClaudeServiceProofPath ignored StateRoot'
    Save-ClaudeServiceRouteProof ([pscustomobject]@{Status='observed';ObservedUtc='2026-11-23T00:00:00Z'}) '' -StateRoot $s8
    Assert (Test-Path -LiteralPath $expectedProof -PathType Leaf) 'Save-ClaudeServiceRouteProof did not write into StateRoot'
}

# --- REV-IMP-09: Initialize-ClaudeServiceFullWorker validates module seals against Settings ---
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'REV-IMP-09: Initialize-ClaudeServiceFullWorker validates module seals against $Settings when Mode or seal properties exist' {
    . (Join-Path $Source 'ClashService.ps1')
    $c9=New-IsoDir 'i09-c'; $t9=New-IsoDir 'i09-t'; $s9=New-IsoDir 'i09-s'
    Get-ChildItem -LiteralPath $Source -File | Copy-Item -Destination (Join-Path $c9 $n) -Force
    [IO.File]::WriteAllText((Join-Path $t9 'guard-settings.json'),'{"Schema":1}')
    $st9=New-ClaudeServiceFullWorkerState $s9 @{} $c9 $t9 $s9

    $badS9=[pscustomobject]@{
        Mode='Clash'
        GuardMaintenanceQueryModuleHash=(Get-Sha (Join-Path $c9 'GuardMaintenanceQuery.ps1'))
        SwitcherHealthModuleHash=('0'*64)
        ClashModuleHash=(Get-Sha (Join-Path $c9 'ClashProxy.ps1'))
        ClashServiceModuleHash=(Get-Sha (Join-Path $c9 'ClashService.ps1'))
    }
    $rej9=$false; try{ Initialize-ClaudeServiceFullWorker $st9 $badS9 }catch{ $rej9=($_.Exception.Message -match 'Full worker module seal differs: SwitcherHealth\.ps1') }
    Assert $rej9 'Initialize-ClaudeServiceFullWorker accepted tampered SwitcherHealthModuleHash'

    $okS9=[pscustomobject]@{
        Mode='Clash'
        GuardMaintenanceQueryModuleHash=(Get-Sha (Join-Path $c9 'GuardMaintenanceQuery.ps1'))
        SwitcherHealthModuleHash=(Get-Sha (Join-Path $c9 'SwitcherHealth.ps1'))
        ClashModuleHash=(Get-Sha (Join-Path $c9 'ClashProxy.ps1'))
        ClashServiceModuleHash=(Get-Sha (Join-Path $c9 'ClashService.ps1'))
    }
    Initialize-ClaudeServiceFullWorker $st9 $okS9
    Assert ($st9.Initialized -eq $true -and $st9.StateRoot -ceq $s9) 'Initialize-ClaudeServiceFullWorker failed on valid seals'
}

Complete-CGRegression -Tag $Tag -OutputRoot $OutputRoot -Rows $rows.ToArray() -Metadata ([ordered]@{PublicRequests=0;ProductionActions=0}) -Depth 8 -SummaryTag None -OmitReceiptTag
