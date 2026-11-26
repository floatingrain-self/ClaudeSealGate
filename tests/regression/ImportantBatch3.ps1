param([Parameter(Mandatory=$true)][string]$Source,[Parameter(Mandatory=$true)][string]$OutputRoot,[string]$Tag='importantbatch3',[string]$SnapshotPath='')
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot '..\..\scripts\Project.ps1')
$OutputRoot=Initialize-CGRegressionOutput $OutputRoot $Tag $Source

$projRoot=$script:CGProjectRoot
$native=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$work=Join-Path $OutputRoot 'work'
New-Item -ItemType Directory -Path $work -Force|Out-Null

$rows=New-Object Collections.Generic.List[object]
function Assert($Ok,$Message){if(-not $Ok){throw $Message}}
function Check($Name,[scriptblock]$Body){try{& $Body;$rows.Add([pscustomobject]@{Name=$Name;Passed=$true;Error=''})}catch{$rows.Add([pscustomobject]@{Name=$Name;Passed=$false;Error=$_.Exception.Message})}}
function New-IsoDir([string]$Name){$p=Join-Path $work $Name;New-Item -ItemType Directory -Path $p -Force|Out-Null;$p}
function Get-Sha([string]$Path){(Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash}
function Has-Utf8Bom([string]$Path){$b=[IO.File]::ReadAllBytes($Path);return ($b.Length -ge 3 -and $b[0] -eq 0xEF -and $b[1] -eq 0xBB -and $b[2] -eq 0xBF)}
function Invoke-ChildPs([string[]]$ArgList,[string]$WorkingDir=''){
    $psi=New-Object Diagnostics.ProcessStartInfo
    $psi.FileName=$native
    if($WorkingDir){$psi.WorkingDirectory=$WorkingDir}
    $psi.UseShellExecute=$false
    $psi.RedirectStandardOutput=$true
    $psi.RedirectStandardError=$true
    $psi.Arguments=(@($ArgList|ForEach-Object {'"'+($_ -replace '"','\"')+'"'}) -join ' ')
    $p=[Diagnostics.Process]::Start($psi)
    $out=$p.StandardOutput.ReadToEnd()
    $err=$p.StandardError.ReadToEnd()
    $p.WaitForExit()
    $code=$p.ExitCode
    $p.Dispose()
    [pscustomobject]@{ExitCode=$code;Output=($out+"`n"+$err).Trim()}
}

# --- IMP-01: Sealed module stream pinning & verification before dot-sourcing ---
Check 'IMP-01: Open-ClaudeSealedModuleStream pins verified modules and rejects tamper/unpinned loads' {
    . (Join-Path $Source 'SwitcherHealth.ps1')
    $d1=New-IsoDir 'imp01-pin'
    $modPath=Join-Path $d1 'DashboardModel.ps1'
    Copy-Item -LiteralPath (Join-Path $Source 'DashboardModel.ps1') -Destination $modPath -Force
    $hash=Get-Sha $modPath

    $st=Open-ClaudeSealedModuleStream $modPath $hash -CaseSensitiveHash
    try{
        Assert $st.CanRead 'Returned pinned stream must be readable'
        $writeBlocked=$false
        try{
            $w=[IO.File]::Open($modPath,[IO.FileMode]::Open,[IO.FileAccess]::Write,[IO.FileShare]::None)
            $w.Dispose()
        }catch{$writeBlocked=$true}
        Assert $writeBlocked 'Open sealed module stream failed to block concurrent writers'
    }finally{$st.Dispose()}

    $badHash=$false
    try{$null=Open-ClaudeSealedModuleStream $modPath ('0'*64) -CaseSensitiveHash}catch{$badHash=($_.Exception.Message -ceq 'Module source seal differs')}
    Assert $badHash 'Open-ClaudeSealedModuleStream accepted tampered hash'

    $missHash=$false
    try{$null=Open-ClaudeSealedModuleStream $modPath '' -CaseSensitiveHash}catch{$missHash=($_.Exception.Message -ceq 'Module source seal missing')}
    Assert $missHash 'Open-ClaudeSealedModuleStream accepted missing hash'

    $blk=Get-ClaudeVerifiedModuleBlock $modPath $hash -CaseSensitiveHash
    Assert ($null -ne $blk) 'Get-ClaudeVerifiedModuleBlock failed on valid sealed module'
    $blkTamper=$false
    try{$null=Get-ClaudeVerifiedModuleBlock $modPath ('0'*64) -CaseSensitiveHash}catch{$blkTamper=$true}
    Assert $blkTamper 'Get-ClaudeVerifiedModuleBlock accepted wrong hash'

    $badPx=Get-ProxyHealth ([pscustomobject]@{Mode='Clash';FirefoxProxyModuleHash='not-a-hash'}) $d1
    Assert (-not $badPx.Healthy -and (($badPx.Reasons -join '; ') -match 'FirefoxProxy observer seal')) ('Get-ProxyHealth did not block invalid FirefoxProxyModuleHash: '+($badPx.Reasons -join '; '))

    # Behaviorally verify FirefoxProxy, ClashProxy, GuardBoundary, GuardContinuity, GuardRouteRecovery, and DashboardPanelProbe fail closed on tampered seals BEFORE dot-sourcing
    $dTamper=New-IsoDir 'imp01-behav'
    foreach($n in @('FirefoxProxy.ps1','ClashProxy.ps1','GuardBoundary.ps1','GuardContinuity.ps1','GuardRouteRecovery.ps1','SwitcherHealth.ps1','DashboardPanelModel.ps1','DashboardPaths.ps1','DashboardPanelProbe.ps1','DashboardWorker.ps1')){
        Copy-Item -LiteralPath (Join-Path $Source $n) -Destination $dTamper -Force
    }
    $pwnFile=Join-Path $dTamper 'dot-sourced-pwn.txt'
    $evilBody="Set-Content -LiteralPath '$pwnFile' -Value 'PWN' -Encoding UTF8`r`n"
    foreach($evilName in @('ClashProxy.ps1','ClashService.ps1','GuardAdmission.ps1')){
        [IO.File]::WriteAllText((Join-Path $dTamper $evilName),$evilBody,(New-Object Text.UTF8Encoding($false)))
    }
    # 1) FirefoxProxy Invoke-ClaudeClashCheck rejects tampered ClashProxy.ps1
    $drvFx=Join-Path $dTamper 'drv-fx.ps1'
    [IO.File]::WriteAllText($drvFx,@"
`$ErrorActionPreference='Stop'
. '$(Join-Path $dTamper 'SwitcherHealth.ps1')'
. '$(Join-Path $dTamper 'FirefoxProxy.ps1')'
`$threw=`$false; try{ `$null=Invoke-ClaudeClashCheck ([pscustomobject]@{ClashModuleHash=('A'*64)}) 'Full' `$null }catch{ `$threw=`$true }
if(-not `$threw -or (Test-Path -LiteralPath '$pwnFile')){ throw 'FirefoxProxy dot-sourced unverified ClashProxy' }
"@,(New-Object Text.UTF8Encoding($false)))
    $rFx=Invoke-ChildPs @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',$drvFx)
    Assert ($rFx.ExitCode -eq 0 -and -not (Test-Path -LiteralPath $pwnFile)) ('FirefoxProxy failed seal test: '+$rFx.Output)

    # 2) ClashProxy Invoke-ClaudeClashServiceBridge rejects tampered ClashService.ps1
    $dClash=New-IsoDir 'imp01-clash'
    Copy-Item -LiteralPath (Join-Path $Source 'ClashProxy.ps1') -Destination $dClash -Force
    $pwnClash=Join-Path $dClash 'clash-pwn.txt'
    [IO.File]::WriteAllText((Join-Path $dClash 'ClashService.ps1'),"Set-Content -LiteralPath '$pwnClash' -Value 'PWN' -Encoding UTF8`r`n",(New-Object Text.UTF8Encoding($false)))
    $drvClash=Join-Path $dClash 'drv-clash.ps1'
    [IO.File]::WriteAllText($drvClash,@"
`$ErrorActionPreference='Stop'
. '$(Join-Path $dClash 'ClashProxy.ps1')'
`$rSvc=Invoke-ClaudeClashServiceBridge ([pscustomobject]@{ClashServiceModuleHash=('A'*64)}) 'Full' `$null
if(`$rSvc.Healthy -or `$rSvc.Code -cne 'service-adapter-unverified' -or (Test-Path -LiteralPath '$pwnClash')){ throw ('ClashProxy executed tampered ClashService: '+`$rSvc.Code) }
"@,(New-Object Text.UTF8Encoding($false)))
    $rcClash=Invoke-ChildPs @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',$drvClash)
    Assert ($rcClash.ExitCode -eq 0 -and -not (Test-Path -LiteralPath $pwnClash)) ('ClashProxy failed seal test: '+$rcClash.Output)

    # 3) GuardBoundary & GuardContinuity reject tampered GuardAdmission.ps1 before dot-sourcing
    . (Join-Path $dTamper 'GuardBoundary.ps1')
    . (Join-Path $dTamper 'GuardContinuity.ps1')
    $inv=Get-ClaudeBoundaryInventoryStatus $dTamper ([pscustomobject]@{AdmissionModuleHash=('A'*64)}) $false
    Assert (-not $inv.Healthy -and -not (Test-Path -LiteralPath $pwnFile)) 'GuardBoundary executed tampered GuardAdmission'
    [IO.File]::WriteAllText((Join-Path $dTamper 'guard-settings.json'),([pscustomobject]@{AdmissionModuleHash=('A'*64)}|ConvertTo-Json),(New-Object Text.UTF8Encoding($false)))
    $qThrew=$false; try{ Assert-ClaudeContinuityClientQuiescence $dTamper ([pscustomobject]@{TaskName='ClaudeBodyguard'}) }catch{ $qThrew=$true }
    Assert ($qThrew -and -not (Test-Path -LiteralPath $pwnFile)) 'GuardContinuity executed tampered GuardAdmission'

    # 4) DashboardPanelProbe rejects tampered FirefoxProxy.ps1 before dot-sourcing
    [IO.File]::WriteAllText((Join-Path $dTamper 'FirefoxProxy.ps1'),$evilBody,(New-Object Text.UTF8Encoding($false)))
    [IO.File]::WriteAllText((Join-Path $dTamper 'protected-firefox.json'),(@{Schema=1;Status='configured';Group='ClaudeNoDirect-v3-20261026';Rules=@();PolicyPath=(Join-Path $dTamper 'p.json');PolicyHash=('A'*64);ProxyModuleHash=('A'*64);TimeUtc='now'}|ConvertTo-Json),(New-Object Text.UTF8Encoding($false)))
    [IO.File]::WriteAllText((Join-Path $dTamper 'SwitcherHealth.ps1'),"function Read-SwitcherJson(`$p){[IO.File]::ReadAllText(`$p,[Text.Encoding]::UTF8).TrimStart([char]0xFEFF)|ConvertFrom-Json}; function Get-GuardStatus(`$b){@{code='ok';detail='ok';Heartbeat=`$null}}; function Get-ProxyHealth(`$s,`$t=''){[pscustomobject]@{Healthy=`$false;Reasons=@();Observed=`$null;Config=`$null}}",(New-Object Text.UTF8Encoding($false)))
    $runPp=New-IsoDir 'imp01-pprun'
    $rPp=Invoke-ChildPs @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',(Join-Path $dTamper 'DashboardPanelProbe.ps1'),'-RunId',('e'*32),'-Mode','Local','-RunDirectory',$runPp,'-InstallBase',$dTamper)
    Assert ($rPp.ExitCode -eq 0 -and -not (Test-Path -LiteralPath $pwnFile)) ('DashboardPanelProbe executed tampered FirefoxProxy: '+$rPp.Output)
}

# --- IMP-27: Setup.ps1 writes guard-continuity-policy.json & ContinuityPolicyHash even under -SkipTask ---
Check 'IMP-27: Setup.ps1 continuity policy and hash backfill run unconditionally outside SkipTask else branch' {
    $setupPath=Join-Path $projRoot 'scripts\Setup.ps1'
    $tokens=$null;$errors=$null
    $ast=[Management.Automation.Language.Parser]::ParseFile($setupPath,[ref]$tokens,[ref]$errors)
    Assert (@($errors).Count -eq 0) 'Setup.ps1 has parse errors'

    $writeStmts=@($ast.FindAll({
        param($n)
        $n -is [Management.Automation.Language.CommandAst] -and
        $n.Extent.Text.Contains('Write-JsonAtomic') -and
        $n.Extent.Text.Contains('$continuityPolicy')
    },$true))
    Assert ($writeStmts.Count -eq 1) 'Expected single Write-JsonAtomic for $continuityPolicy in Setup.ps1'
    $p=$writeStmts[0].Parent
    $insideIf=$false
    while($null -ne $p){
        if($p -is [Management.Automation.Language.IfStatementAst]){ $insideIf=$true; break }
        $p=$p.Parent
    }
    Assert (-not $insideIf) 'Continuity policy generation in Setup.ps1 is still trapped inside an if/else branch'

    $setupRaw=[IO.File]::ReadAllText($setupPath,[Text.Encoding]::UTF8)
    Assert ($setupRaw -match 'if\s*\(\$SkipTask\)\s*\{\s*\r?\n\s*\$taskShape\s*=\s*\(''0''\s*\*\s*64\)') 'Setup.ps1 does not short-circuit live scheduled task lookup when -SkipTask is true'
}

# --- IMP-28: Reseal.ps1 preserves BOM/no-BOM, detects Sources additions/removals, unique backup dirs, and auto-rollbacks ---
Check 'IMP-28: Reseal.ps1 preserves BOM vs no-BOM, avoids backup collisions, and rolls back partial failures' {
    $rCode=New-IsoDir 'r28-code'
    $rTrust=New-IsoDir 'r28-trust'
    Get-ChildItem -LiteralPath $Source -File -Force | Copy-Item -Destination $rCode -Force

    $policyObj=[ordered]@{Schema=1;Generation=('a'*32)}
    $policyPath=Join-Path $rTrust 'admission-policy.json'
    [IO.File]::WriteAllText($policyPath, ($policyObj|ConvertTo-Json -Depth 6), (New-Object Text.UTF8Encoding($false)))
    $policyHash=Get-Sha $policyPath

    $settingsObj=[ordered]@{
        Schema=1
        AdmissionPolicyHash=$policyHash
        RouteRepairHash=''
        SwitcherHealthModuleHash=('0'*64)
    }
    $settingsPath=Join-Path $rTrust 'guard-settings.json'
    [IO.File]::WriteAllText($settingsPath, ($settingsObj|ConvertTo-Json -Depth 12), (New-Object Text.UTF8Encoding($true)))

    $manifestObj=[ordered]@{
        Schema=1
        Programs=@([ordered]@{Role='Desktop';Path='C:\stub\Claude.exe'})
        ModuleHashes=[ordered]@{}
        Sources=@(
            [ordered]@{Name='GuardContext.ps1';Hash=('0'*64)},
            [ordered]@{Name='ExtraRemovedLegacy.ps1';Hash=('0'*64)}
        )
    }
    $manifestPath=Join-Path $rTrust 'protected-claude.json'
    [IO.File]::WriteAllText($manifestPath, ($manifestObj|ConvertTo-Json -Depth 12), (New-Object Text.UTF8Encoding($true)))

    $fxObj=[ordered]@{
        Schema=1
        Rules=@([ordered]@{Role='Browser';Program='C:\stub\firefox.exe'})
        ProxyModuleHash=''
    }
    $fxPath=Join-Path $rTrust 'protected-firefox.json'
    [IO.File]::WriteAllText($fxPath, ($fxObj|ConvertTo-Json -Depth 12), (New-Object Text.UTF8Encoding($false)))

    $gateObj=[ordered]@{
        Schema=1
        ExpectedCount=2
        PolicyHash=$policyHash
        ClaudeHash=''
        FirefoxHash=''
    }
    $gatePath=Join-Path $rTrust 'protection-admission.json'
    [IO.File]::WriteAllText($gatePath, ($gateObj|ConvertTo-Json -Depth 12), (New-Object Text.UTF8Encoding($false)))

    $resealScript=Join-Path $projRoot 'scripts\Reseal.ps1'
    $r1=& $resealScript -CodeRoot $rCode -TrustRoot $rTrust -Apply
    Assert ($r1.Applied -and $r1.Reason -ceq 'applied') 'Reseal.ps1 first -Apply did not succeed'
    Assert (Has-Utf8Bom $settingsPath) 'Reseal dropped UTF-8 BOM from guard-settings.json'
    Assert (Has-Utf8Bom $manifestPath) 'Reseal dropped UTF-8 BOM from protected-claude.json'
    Assert (-not (Has-Utf8Bom $fxPath)) 'Reseal added UTF-8 BOM to BOM-less protected-firefox.json'
    Assert (-not (Has-Utf8Bom $gatePath)) 'Reseal added UTF-8 BOM to BOM-less protection-admission.json'

    $sealDef=Get-Content -LiteralPath (Join-Path $projRoot 'config\seal-manifest.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    $mAfter=Get-Content -LiteralPath $manifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
    Assert (@($mAfter.Sources).Count -eq @($sealDef.Layer2.Sources).Count) ('Sources count mismatch after reseal: '+@($mAfter.Sources).Count)
    Assert (@($mAfter.Sources|Where-Object Name -ceq 'ExtraRemovedLegacy.ps1').Count -eq 0) 'Stale extra Sources entry was not removed'

    $sAfter=Get-Content -LiteralPath $settingsPath -Raw -Encoding UTF8 | ConvertFrom-Json
    Assert ($sAfter.RouteRepairHash -ceq (Get-Sha (Join-Path $rCode 'Verify-ClaudeClashRoute.ps1'))) 'RouteRepairHash mismatch'
    $fAfter=Get-Content -LiteralPath $fxPath -Raw -Encoding UTF8 | ConvertFrom-Json
    Assert ($fAfter.ProxyModuleHash -ceq (Get-Sha (Join-Path $rCode 'FirefoxProxy.ps1'))) 'ProxyModuleHash mismatch'
    $gAfter=Get-Content -LiteralPath $gatePath -Raw -Encoding UTF8 | ConvertFrom-Json
    Assert ($gAfter.ClaudeHash -ceq (Get-Sha $manifestPath) -and $gAfter.FirefoxHash -ceq (Get-Sha $fxPath)) 'Layer 3 gate hashes mismatch'

    # Trigger a second reseal right away -> millisecond+hex backup dir must not collide
    $sAfter.RouteRepairHash=('1'*64)
    $sAfter | Add-Member -NotePropertyName RouteRepairHash -NotePropertyValue ('1'*64) -Force
    [IO.File]::WriteAllText($settingsPath, ($sAfter|ConvertTo-Json -Depth 12), (New-Object Text.UTF8Encoding($true)))
    $r2=& $resealScript -CodeRoot $rCode -TrustRoot $rTrust -Apply
    Assert ($r2.Applied -and $r2.Backup -cne $r1.Backup -and (Test-Path -LiteralPath $r1.Backup) -and (Test-Path -LiteralPath $r2.Backup)) 'Back-to-back reseal backups collided'

    # Rollback test: make Layer 1/2 stale, hold exclusive handle on gatePath so Layer 3 Replace fails -> Layer 1/2 must roll back
    $sAfter=Get-Content -LiteralPath $settingsPath -Raw -Encoding UTF8 | ConvertFrom-Json
    $sAfter.RouteRepairHash=('2'*64)
    [IO.File]::WriteAllText($settingsPath, ($sAfter|ConvertTo-Json -Depth 12), (New-Object Text.UTF8Encoding($true)))
    $mAfter=Get-Content -LiteralPath $manifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
    $mAfter.ModuleHashes.'SwitcherHealth.ps1'=('2'*64)
    [IO.File]::WriteAllText($manifestPath, ($mAfter|ConvertTo-Json -Depth 12), (New-Object Text.UTF8Encoding($true)))
    $preSetSha=Get-Sha $settingsPath
    $preManSha=Get-Sha $manifestPath

    $gateLock=[IO.File]::Open($gatePath,[IO.FileMode]::Open,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
    $rbThrew=$false
    try{
        $null=& $resealScript -CodeRoot $rCode -TrustRoot $rTrust -Apply -SkipBackup
    }catch{$rbThrew=$true}finally{$gateLock.Dispose()}
    Assert $rbThrew 'Reseal succeeded despite locked Layer 3 gate file'
    Assert ((Get-Sha $settingsPath) -ceq $preSetSha) 'Reseal failed to roll back guard-settings.json on Layer 3 failure'
    Assert ((Get-Sha $manifestPath) -ceq $preManSha) 'Reseal failed to roll back protected-claude.json on Layer 3 failure'
}

# --- IMP-29: Install.ps1 containment, package root check, target hardlink rejection, CodeRoot backup & rollback ---
Check 'IMP-29: Install.ps1 validates containment and package roots, rejects target links, backs up CodeRoot, and rolls back on failure' {
    $iBase=New-IsoDir 'i29'
    $iCode=Join-Path $iBase 'code'
    $iTrust=Join-Path $iBase 'trust'
    $iState=Join-Path $iBase 'state'
    $iUser=Join-Path $iBase 'user'
    $pkgId=[guid]::NewGuid().ToString('N')
    $builtPkg=$null
    $installScript=Join-Path $projRoot 'scripts\Install.ps1'
    try{
        $builtPkg=& (Join-Path $projRoot 'scripts\Build.ps1') -PackageId $pkgId -CodeRoot $iCode -StateRoot $iState

        # 1) Nested roots rejected
        $rNest=& $installScript -PackagePath $builtPkg.PackagePath -CodeRoot $iCode -TrustRoot (Join-Path $iCode 'nested-trust') -StateRoot $iState -UserDataRoot $iUser
        Assert (-not $rNest.Installed -and $rNest.Code -ceq 'roots-invalid') ('Expected roots-invalid on nested roots, got '+$rNest.Code)

        # 2) Mismatched package CodeRoot/StateRoot rejected before writing anything
        $otherCode=Join-Path $iBase 'other-code'
        $rMis=& $installScript -PackagePath $builtPkg.PackagePath -CodeRoot $otherCode -TrustRoot $iTrust -StateRoot $iState -UserDataRoot $iUser
        Assert (-not $rMis.Installed -and $rMis.Code -ceq 'package-root-mismatch' -and -not (Test-Path -LiteralPath $otherCode)) ('Expected package-root-mismatch, got '+$rMis.Code)

        # 3) Target hardlink in CodeRoot rejected before overwrite
        [void][IO.Directory]::CreateDirectory($iCode)
        $sentinel=Join-Path $iBase 'sentinel-install.txt'
        [IO.File]::WriteAllText($sentinel,'keep-untouched',(New-Object Text.UTF8Encoding($false)))
        $preSentinel=Get-Sha $sentinel
        $hlTarget=Join-Path $iCode 'Dashboard.xaml'
        New-Item -ItemType HardLink -Path $hlTarget -Target $sentinel | Out-Null
        $rLink=& $installScript -PackagePath $builtPkg.PackagePath -CodeRoot $iCode -TrustRoot $iTrust -StateRoot $iState -UserDataRoot $iUser -Execute
        Assert (-not $rLink.Installed -and $rLink.Code -ceq 'target-unsafe' -and (Get-Sha $sentinel) -ceq $preSentinel) ('Hardlink target not refused cleanly: '+$rLink.Code)
        Remove-Item -LiteralPath $hlTarget -Force

        # 4) Rollback when Step 7 fails after Step 6 overwrote pre-existing CodeRoot files
        $preExisting=Join-Path $iCode 'Dashboard.xaml'
        [IO.File]::WriteAllText($preExisting,'OLD-CODE-BYTES',(New-Object Text.UTF8Encoding($false)))
        $preSha=Get-Sha $preExisting
        $instLines=Get-Content -LiteralPath $installScript
        $bpLine=0
        for($li=0;$li -lt $instLines.Count;$li++){if($instLines[$li] -match '\$binding\s*=\s*New-CGInstallBinding'){$bpLine=$li+1;break}}
        Assert ($bpLine -gt 0) 'Install binding line anchor missing'
        $bindBlockDir=Join-Path $iState 'install-binding.json'
        $childCode="
            `$ErrorActionPreference='Stop'
            `$global:CGImp29Block='" + $bindBlockDir.Replace("'","''") + "'
            `$bp=Set-PSBreakpoint -Script '" + $installScript.Replace("'","''") + "' -Line " + $bpLine + " -Action { New-Item -ItemType Directory -Path `$global:CGImp29Block -Force | Out-Null }
            try{
                `$res=& '" + $installScript.Replace("'","''") + "' -PackagePath '" + $builtPkg.PackagePath.Replace("'","''") + "' -CodeRoot '" + $iCode.Replace("'","''") + "' -TrustRoot '" + $iTrust.Replace("'","''") + "' -StateRoot '" + $iState.Replace("'","''") + "' -UserDataRoot '" + $iUser.Replace("'","''") + "' -Execute
                `$res | ConvertTo-Json -Compress
            }finally{ Remove-PSBreakpoint -Breakpoint `$bp -ErrorAction SilentlyContinue }
        "
        $rbOut=(& $native -NoProfile -NonInteractive -Command $childCode | Select-Object -Last 1) | ConvertFrom-Json
        Assert (-not $rbOut.Installed -and $rbOut.Code -ceq 'binding-failed') ('Expected binding-failed rollback, got '+($rbOut|ConvertTo-Json -Compress))
        Assert ((Test-Path -LiteralPath $preExisting) -and (Get-Sha $preExisting) -ceq $preSha) 'Pre-existing CodeRoot file was not rolled back'
        Assert (-not (Test-Path -LiteralPath (Join-Path $iCode 'Watch-ClaudeGuard.ps1'))) 'Newly installed CodeRoot file was not cleaned up during rollback'
        Assert (-not (Test-Path -LiteralPath $bindBlockDir -PathType Leaf)) 'Binding file remained after rollback'
        if(Test-Path -LiteralPath $bindBlockDir -PathType Container){Remove-Item -LiteralPath $bindBlockDir -Recurse -Force}

        # 5) Clean install + upgrade backup includes code\, install-binding.json, and TrustRoot manifests
        $rOk1=& $installScript -PackagePath $builtPkg.PackagePath -CodeRoot $iCode -TrustRoot $iTrust -StateRoot $iState -UserDataRoot $iUser -ReleaseId 'r1' -Execute
        Assert ($rOk1.Installed -and (Test-Path -LiteralPath (Join-Path $iState 'install-binding.json'))) 'Clean install failed'
        [void][IO.Directory]::CreateDirectory($iTrust)
        [IO.File]::WriteAllText((Join-Path $iTrust 'guard-settings.json'),'{"Schema":1}',(New-Object Text.UTF8Encoding($false)))
        $rOk2=& $installScript -PackagePath $builtPkg.PackagePath -CodeRoot $iCode -TrustRoot $iTrust -StateRoot $iState -UserDataRoot $iUser -ReleaseId 'r2' -Execute
        Assert ($rOk2.Installed -and $rOk2.BackupPath) 'Upgrade install did not create backup'
        Assert (Test-Path -LiteralPath (Join-Path $rOk2.BackupPath 'install-binding.json') -PathType Leaf) 'Backup missing install-binding.json'
        Assert (Test-Path -LiteralPath (Join-Path $rOk2.BackupPath 'guard-settings.json') -PathType Leaf) 'Backup missing TrustRoot manifest'
        Assert (Test-Path -LiteralPath (Join-Path $rOk2.BackupPath 'code\Dashboard.xaml') -PathType Leaf) 'Backup missing CodeRoot runtime files'
    }finally{
        if($builtPkg -and $builtPkg.PackagePath -and (Test-Path -LiteralPath $builtPkg.PackagePath)){
            Remove-Item -LiteralPath $builtPkg.PackagePath -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

# --- IMP-30: Package-Atomic.ps1 handles nested .perch, runs Test-Source, and restores partial move failures ---
Check 'IMP-30: Package-Atomic handles nested .perch, enforces Test-Source, and preserves partial moved files' {
    $mini=Join-Path $projRoot ('.artifacts\b3\'+[guid]::NewGuid().ToString('N').Substring(0,8))
    New-Item -ItemType Directory -Path $mini -Force|Out-Null
    try{
        foreach($d in @('src','scripts','tests','config','docs')){Copy-Item -LiteralPath (Join-Path $projRoot $d) -Destination $mini -Recurse}
        Get-ChildItem -LiteralPath $projRoot -File -Force|Copy-Item -Destination $mini
        $paScript=Join-Path $mini 'scripts\Package-Atomic.ps1'

        # Case A: normal + nested .perch
        $outerPerch=Join-Path $mini 'src\.perch'
        $innerPerch=Join-Path $outerPerch '.perch'
        New-Item -ItemType Directory -Path $innerPerch -Force|Out-Null
        [IO.File]::WriteAllText((Join-Path $outerPerch 'a.txt'),'outer-keep',(New-Object Text.UTF8Encoding($false)))
        [IO.File]::WriteAllText((Join-Path $innerPerch 'b.txt'),'inner-keep',(New-Object Text.UTF8Encoding($false)))
        $rec1=Join-Path $mini '.artifacts\r1.json'
        $c1=Invoke-ChildPs @('-NoProfile','-NonInteractive','-File',$paScript,'-RuntimeRoot',(Join-Path $work 'pa-rt1'),'-ReceiptPath',$rec1)
        Assert ($c1.ExitCode -eq 0) ('Package-Atomic nested .perch failed: '+$c1.Output)
        Assert (([IO.File]::ReadAllText((Join-Path $outerPerch 'a.txt')) -ceq 'outer-keep') -and ([IO.File]::ReadAllText((Join-Path $innerPerch 'b.txt')) -ceq 'inner-keep')) 'Nested .perch contents were altered or lost'
        $r1Obj=Get-Content -LiteralPath $rec1 -Raw -Encoding UTF8|ConvertFrom-Json
        Assert ($r1Obj.Passed -and $r1Obj.PerchRestored) 'Package-Atomic receipt did not confirm restore'
        Assert (@(Get-ChildItem -LiteralPath (Join-Path $mini '.artifacts') -Directory -Filter 'perch-hold-*' -ErrorAction SilentlyContinue).Count -eq 0) 'Stale perch-hold remained after successful restore'

        # Case B: partial Move-PerchOut failure across two .perch dirs & locked file must restore already-moved files
        Remove-Item -LiteralPath $outerPerch -Recurse -Force
        $firstPerch=Join-Path $mini 'docs\.perch'
        $secondPerch=Join-Path $mini 'tests\regression\.perch'
        New-Item -ItemType Directory -Path $firstPerch,$secondPerch -Force|Out-Null
        [IO.File]::WriteAllText((Join-Path $firstPerch 'first.txt'),'first-precious',(New-Object Text.UTF8Encoding($false)))
        [IO.File]::WriteAllText((Join-Path $secondPerch 'a_unlocked.txt'),'second-precious',(New-Object Text.UTF8Encoding($false)))
        $lockedPath=Join-Path $secondPerch 'z_locked.txt'
        [IO.File]::WriteAllText($lockedPath,'locked-precious',(New-Object Text.UTF8Encoding($false)))
        $rec2=Join-Path $mini '.artifacts\r2.json'
        $lockStream=[IO.File]::Open($lockedPath,[IO.FileMode]::Open,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
        try{
            $c2=Invoke-ChildPs @('-NoProfile','-NonInteractive','-File',$paScript,'-RuntimeRoot',(Join-Path $work 'pa-rt2'),'-ReceiptPath',$rec2)
        }finally{$lockStream.Dispose()}
        Assert ($c2.ExitCode -ne 0) 'Package-Atomic unexpectedly passed despite locked .perch file'
        Assert ([IO.File]::ReadAllText((Join-Path $firstPerch 'first.txt')) -ceq 'first-precious') 'Already-moved first .perch file was permanently lost on partial failure'
        Assert ([IO.File]::ReadAllText((Join-Path $secondPerch 'a_unlocked.txt')) -ceq 'second-precious') 'Already-moved unlocked sibling in failing .perch was lost'
        Assert ([IO.File]::ReadAllText($lockedPath) -ceq 'locked-precious') 'Locked file altered'

        # Clean up .perch dirs and verify Test-Source enforcement inside clean window
        Remove-Item -LiteralPath $firstPerch,$secondPerch -Recurse -Force
        $badJson=Join-Path $mini 'config\empty-bad.json'
        [IO.File]::WriteAllBytes($badJson,[byte[]]@())
        $rec3=Join-Path $mini '.artifacts\r3.json'
        $c3=Invoke-ChildPs @('-NoProfile','-NonInteractive','-File',$paScript,'-RuntimeRoot',(Join-Path $work 'pa-rt3'),'-ReceiptPath',$rec3)
        Assert ($c3.ExitCode -ne 0) 'Package-Atomic did not enforce Test-Source before Build'
    }finally{
        if(Test-Path -LiteralPath $mini){Remove-Item -LiteralPath $mini -Recurse -Force -ErrorAction SilentlyContinue}
    }
}

# --- IMP-31: Project.ps1 StrictMode/overflow/pattern, Build.ps1 early root checks, Test-Source empty JSON ---
Check 'IMP-31: Project StrictMode/large number/pattern, Build early rejection, and Test-Source empty JSON work' {
    # 1) StrictMode + optional property + 1e30 + trailing newline pattern check in child PS
    $projEsc=(Join-Path $projRoot 'scripts\Project.ps1').Replace("'","''")
    $strictRes=Invoke-ChildPs @('-NoProfile','-NonInteractive','-Command',@"
`$ErrorActionPreference='Stop'
Set-StrictMode -Version 2.0
. '$projEsc'
Assert-CGSchemaValue -Value ([pscustomobject]@{Req='ok'}) -Schema ([pscustomobject]@{type='object';required=@('Req');properties=[pscustomobject]@{Req=[pscustomobject]@{type='string'};Opt=[pscustomobject]@{type='string'}}}) -Path 'strict'
`$nullErr=`$false
try{Assert-CGSchemaValue -Value ([pscustomobject]@{Req='ok';Opt=`$null}) -Schema ([pscustomobject]@{type='object';properties=[pscustomobject]@{Opt=[pscustomobject]@{type='string'}}}) -Path 'nullopt'}catch{`$nullErr=`$true}
if(-not `$nullErr){throw 'present-null accepted'}
if(-not (Test-CGJsonValueEqual 1e30 1e30)){throw '1e30 eq failed'}
if(Test-CGJsonValueEqual 1e30 2e30){throw '1e30 ne failed'}
`$nlFail=`$false
try{Assert-CGSchemaValue -Value (('A'*64)+"`n") -Schema ([pscustomobject]@{type='string';pattern='^[A-F0-9]{64}$'}) -Path 'nl'}catch{`$nlFail=`$true}
if(-not `$nlFail){throw 'trailing newline accepted'}
'STRICT_OK'
"@)
    Assert ($strictRes.ExitCode -eq 0 -and $strictRes.Output -match 'STRICT_OK') ('StrictMode/schema check failed: '+$strictRes.Output)

    # 2) Build.ps1 mismatched RuntimeRoot vs CodeRoot throws before creating package dir
    $badId=[guid]::NewGuid().ToString('N')
    $orphanDir=Join-Path $projRoot ('.artifacts\packages\'+$badId)
    $misRejected=$false
    try{
        $null=& (Join-Path $projRoot 'scripts\Build.ps1') -PackageId $badId -RuntimeRoot (Join-Path $work 'br1') -CodeRoot (Join-Path $work 'bc1') -StateRoot (Join-Path $work 'bs1')
    }catch{$misRejected=$true}
    Assert ($misRejected -and -not (Test-Path -LiteralPath $orphanDir)) 'Build.ps1 created orphan package directory on RuntimeRoot/CodeRoot mismatch'

    # 3) Build.ps1 nested CodeRoot/StateRoot throws before creating package dir
    $badId2=[guid]::NewGuid().ToString('N')
    $orphanDir2=Join-Path $projRoot ('.artifacts\packages\'+$badId2)
    $nestRejected=$false
    try{
        $cRoot=Join-Path $work 'bc2'
        $null=& (Join-Path $projRoot 'scripts\Build.ps1') -PackageId $badId2 -CodeRoot $cRoot -StateRoot (Join-Path $cRoot 'state')
    }catch{$nestRejected=$true}
    Assert ($nestRejected -and -not (Test-Path -LiteralPath $orphanDir2)) 'Build.ps1 created orphan package directory on nested CodeRoot/StateRoot'

    # 4) Test-Source rejects 0-byte .json
    $tsFix=Join-Path $projRoot ('.artifacts\b3\'+[guid]::NewGuid().ToString('N').Substring(0,8))
    New-Item -ItemType Directory -Path $tsFix -Force|Out-Null
    try{
        foreach($d in @('src','scripts','tests','config','docs')){Copy-Item -LiteralPath (Join-Path $projRoot $d) -Destination $tsFix -Recurse}
        Get-ChildItem -LiteralPath $projRoot -File -Force|Copy-Item -Destination $tsFix
        [IO.File]::WriteAllBytes((Join-Path $tsFix 'config\zero.json'),[byte[]]@())
        $tsRun=Invoke-ChildPs @('-NoProfile','-NonInteractive','-File',(Join-Path $tsFix 'scripts\Test-Source.ps1'))
        Assert ($tsRun.ExitCode -ne 0 -and $tsRun.Output -match 'Empty JSON file') ('Test-Source failed to reject 0-byte JSON: '+$tsRun.Output)
    }finally{
        if(Test-Path -LiteralPath $tsFix){Remove-Item -LiteralPath $tsFix -Recurse -Force -ErrorAction SilentlyContinue}
    }
}

# --- IMP-32: Verify corrected regression checks no longer swallow failures ---
Check 'IMP-32: Corrected false-green checks enforce throws/exits and BOM-less retention' {
    $ctxRaw=[IO.File]::ReadAllText((Join-Path $projRoot 'tests\regression\Context.ps1'),[Text.Encoding]::UTF8)
    Assert ($ctxRaw.Contains('-MaxIterations 1') -and $ctxRaw.Contains('unexpected throw')) 'Context.ps1 P2-4 still allows blind catch pass or -MaxIterations 2'
    Assert ($ctxRaw.Contains('$jCreated -and $jThrew') -and $ctxRaw.Contains('$logJCreated -and $logThrew')) 'Context.ps1 P1-3 or F3 still allows non-throwing pass'
    Assert ($ctxRaw.Contains('$d2aThrew') -and $ctxRaw.Contains('$d2bWriteOk')) 'Context.ps1 D2a or D2b still allows silent catch'
    $contRaw=[IO.File]::ReadAllText((Join-Path $projRoot 'tests\regression\Continuity.ps1'),[Text.Encoding]::UTF8)
    Assert ($contRaw.Contains('Reviewed plan size outside bounds')) 'Continuity.ps1 oversized check does not assert exact size error'
    $nmRaw=[IO.File]::ReadAllText((Join-Path $projRoot 'tests\regression\NodeModel.ps1'),[Text.Encoding]::UTF8)
    Assert ($nmRaw.Contains('guard-settings-nobom.json')) 'NodeModel.ps1 does not cover BOM-less settings retention'
}

$result=[pscustomobject]@{Passed=(@($rows|Where-Object {-not $_.Passed}).Count -eq 0);Assertions=$rows.ToArray();ProductionActions=0;PublicRequests=0}
$result|ConvertTo-Json -Depth 8|Set-Content -LiteralPath (Join-Path $OutputRoot ($Tag+'.json')) -Encoding UTF8
$result|Select-Object Passed,@{n='Count';e={@($_.Assertions).Count}}|ConvertTo-Json -Compress
if(-not $result.Passed){$rows|Where-Object {-not $_.Passed}|ForEach-Object {Write-Output ($_.Name+': '+$_.Error)};exit 1}
