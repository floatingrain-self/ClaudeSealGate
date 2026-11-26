param([Parameter(Mandatory=$true)][string]$Source,[Parameter(Mandatory=$true)][string]$OutputRoot,[string]$Tag='test',[string]$SnapshotPath='')
# Offline regression suite verifying fixes for CRIT-01..CRIT-19.
$ErrorActionPreference='Stop'
try { [Console]::OutputEncoding = [Text.Encoding]::UTF8 } catch {}
. (Join-Path $PSScriptRoot '..\..\scripts\Project.ps1')
$OutputRoot=Initialize-CGRegressionOutput $OutputRoot $Tag $Source
$projRoot=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
$native=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'

$results=New-Object Collections.Generic.List[object]
function Assert($Value,[string]$Text){if(-not $Value){throw $Text}}
function Check([string]$Name,[scriptblock]$Body){try{& $Body;$results.Add(@{Name=$Name;Passed=$true})}catch{$results.Add(@{Name=$Name;Passed=$false;Error=$_.Exception.Message})}}

function New-IsolatedCopy([string]$Name){
    $dir=Join-Path $OutputRoot ($Name+'-'+[guid]::NewGuid().ToString('N').Substring(0,8))
    New-Item -ItemType Directory -Path $dir -Force|Out-Null
    $dir
}

function Seal-CodeModuleHash([string]$Path){
    (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash
}

function Invoke-NativeChild([string[]]$ArgList){
    $savedEap=$ErrorActionPreference
    $ErrorActionPreference='Continue'
    try{
        $out=& $native @ArgList 2>&1 | ForEach-Object { [string]$_ }
        [pscustomobject]@{ ExitCode=$LASTEXITCODE; Output=($out -join "`n") }
    }finally{
        $ErrorActionPreference=$savedEap
    }
}

$work=New-IsolatedCopy 'crit'

# --- CRIT-01: Assert-CGDistinctRoots legacy vs strict executable modules ---
Check 'CRIT-01: legacy mode allows code modules in single root and strict rejects them in StateRoot' {
    $legacyDir=New-IsolatedCopy 'c01-legacy'
    foreach($n in @('GuardContext.ps1','GuardRuntime.ps1','InstallBinding.ps1')){
        Copy-Item -LiteralPath (Join-Path $Source $n) -Destination (Join-Path $legacyDir $n) -Force
    }
    . (Join-Path $Source 'GuardContext.ps1')
    . (Join-Path $Source 'GuardRuntime.ps1')
    . (Join-Path $Source 'InstallBinding.ps1')
    $boot=New-ClaudeGuardBootstrapContext -BasePath $legacyDir
    Assert ($boot.Context['Mode'] -ceq 'legacy') 'Expected legacy mode'

    $mismatch=$false
    try{Assert-CGDistinctRoots -Code $legacyDir -Trust (New-IsolatedCopy 'c01-m') -State $legacyDir -User $legacyDir -Mode 'legacy'}catch{$mismatch=$true}
    Assert $mismatch 'Legacy mode must reject non-identical roots'

    $sCode=New-IsolatedCopy 'c01-sc'; $sTrust=New-IsolatedCopy 'c01-st'; $sState=New-IsolatedCopy 'c01-ss'; $sUser=New-IsolatedCopy 'c01-su'
    Copy-Item -LiteralPath (Join-Path $Source 'InstallBinding.ps1') -Destination (Join-Path $sState 'InstallBinding.ps1') -Force
    $strictBlocked=$false
    try{Assert-CGDistinctRoots -Code $sCode -Trust $sTrust -State $sState -User $sUser -Mode 'strict'}catch{$strictBlocked=$true}
    Assert $strictBlocked 'Strict mode must reject executable modules placed in StateRoot'
}

# --- CRIT-02: Positional parameters for maintenance, admission, continuity observation, entry ---
Check 'CRIT-02: positional arguments bind cleanly across health, entry, and continuity APIs' {
    . (Join-Path $Source 'GuardContext.ps1')
    . (Join-Path $Source 'SwitcherHealth.ps1')
    . (Join-Path $Source 'GuardContinuity.ps1')
    . (Join-Path $Source 'ClaudeEntry.ps1')

    $c02=New-IsolatedCopy 'c02'
    $adm=Invoke-ClaudeAdmissionCheck $c02 'Generation'
    Assert (-not $adm.Healthy -and $adm.Code -ceq 'admission-unverified') ('Unexpected admission result: '+$adm.Code)

    $entry=Test-ClaudeEntryLaunch $c02 'Desktop'
    Assert (-not $entry.Allowed -and $entry.Reason -notmatch 'PositionalParameterNotFound') ('Unexpected entry reason: '+$entry.Reason)

    $maintRejectedReason=''
    try{ $null=Invoke-ClaudeGuardMaintenance $c02 'Status' }catch{ $maintRejectedReason=$_.Exception.Message }
    Assert ($maintRejectedReason -notmatch 'PositionalParameterNotFound') ('Positional binding failed: '+$maintRejectedReason)

    $obsCmd=Get-Command Get-ClaudeContinuityObservation
    $policyPos=$obsCmd.Parameters['Policy'].Attributes | Where-Object { $_ -is [System.Management.Automation.ParameterAttribute] } | Select-Object -First 1
    Assert ($policyPos.Position -eq 1) ('Expected Policy Position=1, got '+$policyPos.Position)
}

# --- CRIT-03: No StrictMode 2.0 leakage & safe optional property reads under StrictMode 2.0 ---
Check 'CRIT-03: bootstrap modules do not leak StrictMode and core evaluators survive explicit StrictMode 2.0' {
    $probeOut=& $native -NoProfile -NonInteractive -Command ("`$ErrorActionPreference='Stop'; . '" + (Join-Path $Source 'GuardContext.ps1') + "'; . '" + (Join-Path $Source 'GuardRuntime.ps1') + "'; . '" + (Join-Path $Source 'InstallBinding.ps1') + "'; `$o=[pscustomobject]@{a=1}; if(`$null -eq `$o.Missing){'LEAKFREE'}")
    Assert (($probeOut -join '') -ceq 'LEAKFREE') 'Sourcing core bootstrap modules enabled StrictMode in caller'

    $c03Gs=New-IsolatedCopy 'c03-gs'
    Set-Content -LiteralPath (Join-Path $c03Gs 'guard-settings.json') -Value '{"Schema":1}' -Encoding UTF8
    Set-Content -LiteralPath (Join-Path $c03Gs 'guard-heartbeat.json') -Value '{}' -Encoding UTF8
    $subOut=& $native -NoProfile -NonInteractive -Command ("
        `$ErrorActionPreference='Stop'
        Set-StrictMode -Version 2.0
        . '" + (Join-Path $Source 'SwitcherHealth.ps1') + "'
        . '" + (Join-Path $Source 'GuardBoundary.ps1') + "'
        . '" + (Join-Path $Source 'GuardRouteRecovery.ps1') + "'
        function Test-ProxyOutbound(`$O,`$T,`$E){return `$true}
        function Test-ClaudeEntryRule(`$S,`$P){return `$true}
        `$route=Resolve-DomainRoute @([pscustomobject]@{domain_suffix=@('claude.ai');outbound='proxy'}) @() 'claude.ai' 'sing' 'rule'
        if(`$route -cne 'ok'){throw ('Resolve-DomainRoute='+`$route)}
        `$tun=Test-ClaudeBoundaryTunSnapshot ([pscustomobject]@{enable=`$false}) @() 0 'Mihomo' `$true
        if(`$tun.Code -cne 'live-strict-tun-unverified'){throw ('TunCode='+`$tun.Code)}
        `$ruleOk=Test-ClaudeBoundaryEffectiveRule ([pscustomobject]@{Name='R1';PrimaryStatus='OK';EnforcementStatus=@('Enforced')}) `$null 'claude.exe' @()
        if(-not `$ruleOk){throw 'Test-ClaudeBoundaryEffectiveRule failed on missing optional props'}
        `$rec=Test-ClaudeRouteRecoveryBoundary ([pscustomobject]@{Nonce='n';Healthy=`$true;Rules=[pscustomobject]@{Healthy=`$true;Count=24};Inventory=[pscustomobject]@{Healthy=`$true};CheckedUtc=[datetime]::UtcNow.ToString('o')}) `$true ([datetime]::UtcNow)
        if(-not `$rec){throw 'Test-ClaudeRouteRecoveryBoundary failed without ExpectedCount'}
        `$gs=Get-GuardStatus '" + $c03Gs + "'
        if(`$gs.detail -cne '升级准入代次未确认或正在变更'){throw ('Get-GuardStatus='+`$gs.detail)}
        'STRICT_OK'
    ")
    Assert (($subOut -join '') -ceq 'STRICT_OK') ('StrictMode test output: '+($subOut -join ' '))
}

# --- CRIT-04: Test-ClaudeClashRuntimeGroup leaf Vless node under StrictMode 2.0 ---
Check 'CRIT-04: Test-ClaudeClashRuntimeGroup handles leaf Vless nodes lacking now/all under StrictMode' {
    $out=& $native -NoProfile -NonInteractive -Command ("
        `$ErrorActionPreference='Stop'
        Set-StrictMode -Version 2.0
        . '" + (Join-Path $Source 'ClashProxy.ps1') + "'
        `$s=[pscustomobject]@{ClashGroupName='CG';ClashNodeName='NodeV'}
        `$d=[pscustomobject]@{proxies=[pscustomobject]@{CG=[pscustomobject]@{type='Selector';all=@('NodeV');now='NodeV'};NodeV=[pscustomobject]@{type='Vless';udp=`$true}}}
        if(-not (Test-ClaudeClashRuntimeGroup `$d `$s)){throw 'Leaf Vless check failed'}
        `$dBad=[pscustomobject]@{proxies=[pscustomobject]@{CG=[pscustomobject]@{type='Selector';all=@('DIRECT');now='DIRECT'};DIRECT=[pscustomobject]@{type='Vless'}}}
        if(Test-ClaudeClashRuntimeGroup `$dBad @{ClashGroupName='CG';ClashNodeName='DIRECT'}){throw 'DIRECT must be rejected'}
        'PROXY_OK'
    ")
    Assert (($out -join '') -ceq 'PROXY_OK') ('CRIT-04 output: '+($out -join ' '))
}

# --- CRIT-05: Get-ClaudeBoundaryInventoryStatus with separated CodeRoot and TrustRoot ---
Check 'CRIT-05: Get-ClaudeBoundaryInventoryStatus respects separated TrustRoot and CodeRoot' {
    . (Join-Path $Source 'SwitcherHealth.ps1')
    . (Join-Path $Source 'GuardBoundary.ps1')
    $c05Code=New-IsolatedCopy 'c05-code'; $c05Trust=New-IsolatedCopy 'c05-trust'
    Copy-Item -LiteralPath (Join-Path $Source 'GuardAdmission.ps1') -Destination (Join-Path $c05Code 'GuardAdmission.ps1') -Force
    $admHash=Seal-CodeModuleHash (Join-Path $c05Code 'GuardAdmission.ps1')
    Write-SwitcherJson (Join-Path $c05Trust 'guard-settings.json') ([pscustomobject]@{AdmissionModuleHash=$admHash})
    $res=Get-ClaudeBoundaryInventoryStatus $null $null $false -TrustRoot $c05Trust -CodeRoot $c05Code
    Assert ($res.Code -ceq 'admission-inventory-needs-review') ('Expected GuardAdmission execution in separated TrustRoot, got Code='+$res.Code+' Reason='+$res.Reason)

    Write-SwitcherJson (Join-Path $c05Trust 'guard-settings.json') ([pscustomobject]@{AdmissionModuleHash=('0'*64)})
    $tamper=Get-ClaudeBoundaryInventoryStatus $null $null $false -TrustRoot $c05Trust -CodeRoot $c05Code
    Assert (-not $tamper.Healthy -and $tamper.Code -ceq 'admission-unverified') 'Tampered AdmissionModuleHash must refuse'
}

# --- CRIT-06: GuardRouteRecovery splits CodeRoot (.ps1) and TrustRoot (.json) ---
Check 'CRIT-06: GuardRouteRecovery seals separate .ps1 in CodeRoot and .json in TrustRoot' {
    . (Join-Path $Source 'SwitcherHealth.ps1')
    . (Join-Path $Source 'GuardRouteRecovery.ps1')
    $c06Code=New-IsolatedCopy 'c06-code'; $c06Trust=New-IsolatedCopy 'c06-trust'; $c06Fake=New-IsolatedCopy 'c06-fake'
    foreach($n in @('GuardRouteRecovery.ps1','ClashService.ps1','ClashProxy.ps1','GuardBoundary.ps1','SwitcherHealth.ps1','ClaudeEntry.ps1')){
        Copy-Item -LiteralPath (Join-Path $Source $n) -Destination (Join-Path $c06Code $n) -Force
    }
    Write-SwitcherJson (Join-Path $c06Trust 'protected-claude.json') ([pscustomobject]@{Schema=1})
    Write-SwitcherJson (Join-Path $c06Trust 'protected-firefox.json') ([pscustomobject]@{Schema=1})
    $s=[pscustomobject]@{
        RouteRecoveryModuleHash=(Seal-CodeModuleHash (Join-Path $c06Code 'GuardRouteRecovery.ps1'))
        ClashServiceModuleHash=(Seal-CodeModuleHash (Join-Path $c06Code 'ClashService.ps1'))
        ClashModuleHash=(Seal-CodeModuleHash (Join-Path $c06Code 'ClashProxy.ps1'))
        BoundaryModuleHash=(Seal-CodeModuleHash (Join-Path $c06Code 'GuardBoundary.ps1'))
    }
    $seals=Get-ClaudeRouteRecoveryFileSeals $c06Fake $s -CodeRoot $c06Code -TrustRoot $c06Trust
    Assert (@($seals).Count -eq 8) ('Expected 8 seals, got '+@($seals).Count)
    Assert (Test-ClaudeRouteRecoveryFileSeals $c06Fake $seals -CodeRoot $c06Code -TrustRoot $c06Trust) 'Valid separated seals rejected'
    Write-SwitcherJson (Join-Path $c06Trust 'protected-firefox.json') ([pscustomobject]@{Schema=2})
    Assert (-not (Test-ClaudeRouteRecoveryFileSeals $c06Fake $seals -CodeRoot $c06Code -TrustRoot $c06Trust)) 'Tampered TrustRoot JSON not detected'
}

# --- CRIT-07: ClashService full worker & launch probe support CodeRoot / TrustRoot ---
Check 'CRIT-07: ClashService full worker input stamp and launch full status support separated roots' {
    . (Join-Path $Source 'ClashService.ps1')
    $c07Code=New-IsolatedCopy 'c07-code'; $c07Trust=New-IsolatedCopy 'c07-trust'; $c07Base=New-IsolatedCopy 'c07-emptybase'
    foreach($n in @('SwitcherHealth.ps1','ClashProxy.ps1','ClashService.ps1')){
        Copy-Item -LiteralPath (Join-Path $Source $n) -Destination (Join-Path $c07Code $n) -Force
    }
    Set-Content -LiteralPath (Join-Path $c07Trust 'guard-settings.json') -Value '{"Schema":1}' -Encoding UTF8
    $st=New-ClaudeServiceFullWorkerState $c07Base @{} $c07Code $c07Trust
    Initialize-ClaudeServiceFullWorker $st @{}
    $stamp=Get-ClaudeServiceFullWorkerInputStamp $st 'proxy-stamp'
    Assert ($stamp -match 'guard-settings\.json:\d+:\d+\|SwitcherHealth\.ps1:') ('Unexpected worker input stamp: '+$stamp)
    $launchCmd=Get-Command Get-ClaudeServiceLaunchFullStatus
    Assert ($launchCmd.Parameters.ContainsKey('TrustRoot')) 'Get-ClaudeServiceLaunchFullStatus lacks -TrustRoot parameter'
}

# --- CRIT-08: OpenOrCreateForAppendVerified blocks hard links, path drift, and reparse points ---
Check 'CRIT-08: File probe blocks reparse/directory/drift/hardlink targets without leaking writes' {
    . (Join-Path $Source 'GuardContext.ps1')
    . (Join-Path $Source 'GuardRuntime.ps1')
    . (Join-Path $Source 'InstallBinding.ps1')
    Initialize-CGFileProbe
    Initialize-CGPathProbe

    $c08=New-IsolatedCopy 'c08'
    $phys=[ClaudeGuardPathProbe]::Resolve($c08).TrimEnd('\')
    $normal=Join-Path $c08 'normal.log'
    $links=0
    $h=[ClaudeGuardFileProbe]::OpenOrCreateForAppendVerified($normal,(Join-Path $phys 'normal.log'),[ref]$links)
    try{
        Assert ($links -eq 1) ('Expected links=1, got '+$links)
        $fs=New-Object IO.FileStream($h,[IO.FileAccess]::Write); try{$b=[Text.Encoding]::UTF8.GetBytes("ok`n");$fs.Write($b,0,$b.Length)}finally{$fs.Dispose()};$h=$null
    }finally{if($h){$h.Dispose()}}
    Assert ((Get-Content -LiteralPath $normal -Raw) -ceq "ok`n") 'Normal append failed'

    $driftThrown=$false
    try{$tmpH=[ClaudeGuardFileProbe]::OpenOrCreateForAppendVerified($normal,(Join-Path $phys 'other.log'),[ref]$links);$tmpH.Dispose()}catch{$driftThrown=$true}
    Assert $driftThrown 'Final path drift was not rejected'

    $targetDir=New-IsolatedCopy 'c08-jtarget'
    $junc=Join-Path $c08 'dirlink.log'
    New-Item -ItemType Junction -Path $junc -Target $targetDir|Out-Null
    $repThrown=$false
    try{$tmpH2=[ClaudeGuardFileProbe]::OpenOrCreateForAppendVerified($junc,(Join-Path $phys 'dirlink.log'),[ref]$links);$tmpH2.Dispose()}catch{$repThrown=$true}
    Assert $repThrown 'Reparse point target was not rejected'

    $s08C=New-IsolatedCopy 'c08-c'; $s08T=New-IsolatedCopy 'c08-t'; $s08S=New-IsolatedCopy 'c08-s'; $s08U=New-IsolatedCopy 'c08-u'
    $ctx08=(New-ClaudeGuardBootstrapContext -CodeRoot $s08C -TrustRoot $s08T -StateRoot $s08S -UserDataRoot $s08U -InstallBinding (New-CGInstallBinding -CodeRoot $s08C -TrustRoot $s08T -StateRoot $s08S -UserDataRoot $s08U -ReleaseId 'rel08' -PackageId ('d'*32))).Context
    $sentinel=Join-Path $c08 'sentinel.txt'; Set-Content -LiteralPath $sentinel -Value 'stay' -NoNewline -Encoding UTF8
    $sHash=(Get-FileHash -LiteralPath $sentinel).Hash
    New-Item -ItemType HardLink -Path (Join-Path $s08S 'bodyguard.log') -Target $sentinel|Out-Null
    $hlRejected=$false
    try{Write-ClaudeGuardRuntimeLog -Context $ctx08 -Event 'probe' -Data @{v=1}}catch{$hlRejected=$true}
    Assert ($hlRejected -and (Get-FileHash -LiteralPath $sentinel).Hash -ceq $sHash) 'Hardlink write was not safely rejected'
}

# --- CRIT-09: Entry scripts verify seals pre-dot-source and reject partial 4-root args ---
Check 'CRIT-09: entry scripts reject partial roots and check module seals before dot-sourcing' {
    $c09Code=New-IsolatedCopy 'c09-code'; $c09Trust=New-IsolatedCopy 'c09-trust'
    $pwn=Join-Path $c09Code 'pwned.txt'
    foreach($n in @('Start-ClaudeProtected.ps1','Start-ClaudeFirefox.ps1','Verify-ClaudeClashRoute.ps1')){
        Copy-Item -LiteralPath (Join-Path $Source $n) -Destination (Join-Path $c09Code $n) -Force
    }
    foreach($n in @('GuardContext.ps1','GuardRuntime.ps1','InstallBinding.ps1','FirefoxProxy.ps1','ClaudeEntry.ps1')){
        Copy-Item -LiteralPath (Join-Path $Source $n) -Destination (Join-Path $c09Code $n) -Force
    }
    Set-Content -LiteralPath (Join-Path $c09Code 'SwitcherHealth.ps1') -Value ("Set-Content -LiteralPath '" + $pwn + "' -Value 'RAN' -Encoding UTF8") -Encoding UTF8
    . (Join-Path $Source 'SwitcherHealth.ps1')
    Write-SwitcherJson (Join-Path $c09Trust 'guard-settings.json') ([pscustomobject]@{
        GuardContextModuleHash=(Seal-CodeModuleHash (Join-Path $c09Code 'GuardContext.ps1'))
        GuardRuntimeModuleHash=(Seal-CodeModuleHash (Join-Path $c09Code 'GuardRuntime.ps1'))
        InstallBindingModuleHash=(Seal-CodeModuleHash (Join-Path $c09Code 'InstallBinding.ps1'))
        SwitcherHealthModuleHash=('0'*64)
        FirefoxProxyModuleHash=(Seal-CodeModuleHash (Join-Path $c09Code 'FirefoxProxy.ps1'))
        ClaudeEntryModuleHash=(Seal-CodeModuleHash (Join-Path $c09Code 'ClaudeEntry.ps1'))
    })
    foreach($entryName in @('Start-ClaudeProtected.ps1','Start-ClaudeFirefox.ps1')){
        $ep=Join-Path $c09Code $entryName
        $rPart=Invoke-NativeChild @('-NoProfile','-NonInteractive','-File',$ep,'-ValidateOnly','-Base',$c09Trust,'-CodeRoot',$c09Code)
        Assert ($rPart.ExitCode -ne 0) ($entryName+' accepted partial CodeRoot')
        $rSeal=Invoke-NativeChild @('-NoProfile','-NonInteractive','-File',$ep,'-ValidateOnly','-CodeRoot',$c09Code,'-TrustRoot',$c09Trust,'-StateRoot',(New-IsolatedCopy 'c09-s'),'-UserDataRoot',(New-IsolatedCopy 'c09-u'))
        Assert ($rSeal.ExitCode -ne 0 -and -not (Test-Path -LiteralPath $pwn)) ($entryName+' dot-sourced unverified module before seal check')
    }
    $vOut=& $native -NoProfile -NonInteractive -Command ("`$r=& '" + (Join-Path $c09Code 'Verify-ClaudeClashRoute.ps1') + "' -CodeRoot '" + $c09Code + "' -TrustRoot '" + $c09Trust + "' -StateRoot '" + (New-IsolatedCopy 'c09-vs') + "' -UserDataRoot '" + (New-IsolatedCopy 'c09-vu') + "'; `$r|ConvertTo-Json -Compress")
    $vObj=($vOut -join '')|ConvertFrom-Json
    Assert (-not $vObj.Healthy -and $vObj.Code -ceq 'explicit-verification-failed' -and -not (Test-Path -LiteralPath $pwn)) 'Verify-ClaudeClashRoute failed to enforce pre-dot-source seal'
}

# --- CRIT-10: claude-switch target allowlist & 0-byte/invalid current.txt ---
Check 'CRIT-10: claude-switch rejects invalid targets and survives 0-byte current.txt' {
    . (Join-Path $Source 'SwitcherHealth.ps1')
    $swCode=New-IsolatedCopy 'c10-code'; $swBase=New-IsolatedCopy 'c10-base'
    Copy-Item -LiteralPath (Join-Path $Source 'claude-switch.ps1') -Destination (Join-Path $swCode 'claude-switch.ps1') -Force
    foreach($n in @('GuardContext.ps1','GuardRuntime.ps1','InstallBinding.ps1','SwitcherHealth.ps1')){
        Copy-Item -LiteralPath (Join-Path $Source $n) -Destination (Join-Path $swBase $n) -Force
    }
    Write-SwitcherJson (Join-Path $swBase 'guard-settings.json') ([pscustomobject]@{
        GuardContextModuleHash=(Seal-CodeModuleHash (Join-Path $swBase 'GuardContext.ps1'))
        GuardRuntimeModuleHash=(Seal-CodeModuleHash (Join-Path $swBase 'GuardRuntime.ps1'))
        InstallBindingModuleHash=(Seal-CodeModuleHash (Join-Path $swBase 'InstallBinding.ps1'))
        SwitcherHealthModuleHash=(Seal-CodeModuleHash (Join-Path $swBase 'SwitcherHealth.ps1'))
    })
    $accA=Join-Path $swBase 'accounts\A'; $accB=Join-Path $swBase 'accounts\B'
    New-Item -ItemType Directory -Path $accA,$accB -Force|Out-Null
    Set-Content -LiteralPath (Join-Path $accA 'a.txt') -Value 'A' -Encoding UTF8
    Set-Content -LiteralPath (Join-Path $accB 'b.txt') -Value 'B' -Encoding UTF8
    [IO.File]::WriteAllBytes((Join-Path $swBase 'current.txt'),[byte[]]@())
    $swPath=Join-Path $swCode 'claude-switch.ps1'

    $stOut=& $native -NoProfile -NonInteractive -File $swPath status -Base $swBase
    Assert (($stOut -join '') -ceq 'current=none hasA=1 hasB=1') ('Unexpected status output on 0-byte current.txt: '+($stOut -join ' '))

    foreach($bad in @('','C','../evil')){
        $rOut=& $native -NoProfile -NonInteractive -File $swPath switch $bad -Base $swBase
        Assert (($rOut -join '') -match '^FAIL:') ('Invalid switch target not rejected: '+$bad+' => '+($rOut -join ' '))
    }
    Assert ((Test-Path (Join-Path $accA 'a.txt')) -and (Test-Path (Join-Path $accB 'b.txt')) -and ((Get-Item (Join-Path $swBase 'current.txt')).Length -eq 0)) 'Invalid switch touched state'

    Set-Content -LiteralPath (Join-Path $swBase 'current.txt') -Value 'CORRUPT' -Encoding UTF8
    $rBad=Invoke-NativeChild @('-NoProfile','-NonInteractive','-File',$swPath,'status','-Base',$swBase)
    Assert ($rBad.ExitCode -ne 0) 'Invalid current.txt marker must be rejected'
}

# --- CRIT-11: Update-GuardProtection & GuardEnrollment handle pending Gate lacking Programs ---
Check 'CRIT-11: pending admission gate lacking Programs does not crash rollback root enumeration' {
    . (Join-Path $Source 'GuardAdmission.ps1')
    . (Join-Path $Source 'GuardEnrollment.ps1')
    $manifest=[pscustomobject]@{PackageRoot=(New-IsolatedCopy 'c11-pkg')}
    $policy=[pscustomobject]@{FirefoxRoot=(New-IsolatedCopy 'c11-fx');CliRoots=@();InstallationRoots=@()}
    $pkg=[pscustomobject]@{InstallLocation=$manifest.PackageRoot}
    $pendingGate=[pscustomobject]@{Schema=1;Status='pending';Generation=('a'*32)}
    $roots=Get-ClaudeUpgradeProtectedRoots $manifest $policy $pkg $pendingGate
    Assert ($roots.Count -ge 2) 'Expected protected roots when Gate.Programs is missing'
}

# --- CRIT-12: GuardEnrollment & Update-GuardProtection separate StateRoot/TrustRoot/CodeRoot ---
Check 'CRIT-12: GuardEnrollment maintenance separates TrustRoot metadata journal and CodeRoot process check' {
    . (Join-Path $Source 'SwitcherHealth.ps1')
    . (Join-Path $Source 'GuardEnrollment.ps1')
    $c12S=New-IsolatedCopy 'c12-state'; $c12T=New-IsolatedCopy 'c12-trust'; $c12B=New-IsolatedCopy 'c12-base'
    $gen='b'*32
    $mDir=Join-Path $c12S ('upgrade-maintenance\'+$gen)
    New-Item -ItemType Directory -Path $mDir -Force|Out-Null
    $xml='<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"><Settings><Enabled>true</Enabled></Settings></Task>'
    $backup=Join-Path $mDir 'task.xml'; [IO.File]::WriteAllText($backup,$xml,[Text.Encoding]::Unicode)
    $j=[pscustomobject]@{Schema=1;Base=[IO.Path]::GetFullPath($c12S);Generation=$gen;Status='paused';BeforeEnabled=$true;TaskXmlHash=(Seal-CodeModuleHash $backup);TaskShape=(Get-ClaudeUpgradeTaskShape $xml);BeforeInputs=@{}}
    $jPath=Join-Path $mDir 'journal.json'; Write-SwitcherJson $jPath $j
    $read=Read-ClaudeUpgradeMaintenance $c12B $jPath -StateRoot $c12S -TrustRoot $c12T
    $expectedMeta=Join-Path $c12T ('upgrade-transactions\'+$gen+'\journal.json')
    Assert ($read.MetadataJournal -ceq $expectedMeta) ('MetadataJournal drifted: '+$read.MetadataJournal)

    # Behaviorally verify New-ClaudeUpgradeMaintenance reads manifests from TrustRoot and Suspend checks CodeRoot path
    foreach($mn in @('protected-claude.json','protected-firefox.json','protection-admission.json')){
        [IO.File]::WriteAllText((Join-Path $c12T $mn),('{"trust":"'+$mn+'"}'),(New-Object Text.UTF8Encoding($false)))
        [IO.File]::WriteAllText((Join-Path $c12S $mn),('{"wrong-state":"'+$mn+'"}'),(New-Object Text.UTF8Encoding($false)))
    }
    $expT=[ordered]@{}
    foreach($mn in @('protected-claude.json','protected-firefox.json','protection-admission.json')){$expT[$mn]=Seal-CodeModuleHash (Join-Path $c12T $mn)}
    $c12C=New-IsolatedCopy 'c12-code'
    $pol12=[pscustomobject]@{Schema=1;Base=$c12T;TaskName='ClaudeBodyguard';TaskShape=(Get-ClaudeUpgradeTaskShape $xml);PowerShellPath=$native;GuardArguments=@('-NoProfile','-NonInteractive','-WindowStyle','Hidden','-ExecutionPolicy','Bypass','-File',(Join-Path $c12C 'claude-bodyguard.ps1'));StaleSeconds=15;StartupGraceSeconds=15;ConfirmSeconds=2;StopSeconds=5;WindowSeconds=300;MinAttemptSeconds=10;MaxAttempts=2}
    [IO.File]::WriteAllText((Join-Path $c12T 'guard-continuity-policy.json'),($pol12|ConvertTo-Json -Depth 6),(New-Object Text.UTF8Encoding($false)))
    $script:c12Xml=$xml; $script:c12Task='ClaudeBodyguard'
    function Get-ScheduledTask{param([string]$TaskName,[string]$TaskPath,[string]$ErrorAction) [pscustomobject]@{TaskName=$TaskName;Settings=[pscustomobject]@{Enabled=$true}} }
    function Export-ScheduledTask{param([string]$TaskName,[string]$TaskPath,[string]$ErrorAction) $script:c12Xml }
    function Disable-ScheduledTask{param([string]$TaskName,[string]$TaskPath,[string]$ErrorAction) $null }
    function Stop-ScheduledTask{param([string]$TaskName,[string]$TaskPath,[string]$ErrorAction) $null }
    function Get-CimInstance{param([string]$ClassName,[string]$Filter,[string]$ErrorAction) @([pscustomobject]@{ProcessId=99999;CommandLine=('"'+$native+'" -File "'+(Join-Path $c12B 'claude-bodyguard.ps1')+'"')}) }
    $gen2='e'*32
    $jNew=New-ClaudeUpgradeMaintenance $c12B $gen2 -StateRoot $c12S -TrustRoot $c12T
    $jNewObj=Get-Content -LiteralPath $jNew -Raw -Encoding UTF8|ConvertFrom-Json
    Assert ($jNewObj.BeforeInputs.'protected-claude.json' -ceq $expT.'protected-claude.json') 'New-ClaudeUpgradeMaintenance did not hash TrustRoot manifest'
    Suspend-ClaudeUpgradeMaintenance $c12B $jNew -StateRoot $c12S -CodeRoot $c12C -TrustRoot $c12T
    $jPaused=Get-Content -LiteralPath $jNew -Raw -Encoding UTF8|ConvertFrom-Json
    Assert ($jPaused.Status -ceq 'paused') 'Suspend-ClaudeUpgradeMaintenance failed when unrelated Base process existed'
}

# --- CRIT-13: QuietHost, Watch-ClaudeGuard, and Set-GuardMaintenance separated roots ---
Check 'CRIT-13: continuity watchdog writes status to StateRoot and validates seals under separated roots' {
    . (Join-Path $Source 'GuardContext.ps1')
    . (Join-Path $Source 'GuardRuntime.ps1')
    . (Join-Path $Source 'InstallBinding.ps1')
    . (Join-Path $Source 'SwitcherHealth.ps1')

    # Compile real QuietHost.cs with separated CodeRoot != StateRoot and capture forwarded Watch-ClaudeGuard args
    $csc=Join-Path $env:SystemRoot 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
    Assert (Test-Path -LiteralPath $csc -PathType Leaf) 'Missing 64-bit csc.exe for QuietHost CRIT-13'
    $qhBuild=New-IsolatedCopy 'c13-qhbuild'; $qhCode=New-IsolatedCopy 'c13-qhcode'; $qhState=New-IsolatedCopy 'c13-qhstate'
    $argsOut=Join-Path $qhState 'forwarded-args.txt'
    $watchStub=Join-Path $qhCode 'Watch-ClaudeGuard.ps1'
    [IO.File]::WriteAllText($watchStub,@"
[IO.File]::WriteAllText('$argsOut', (`$args -join '|'), (New-Object Text.UTF8Encoding(`$false)))
`$res=[ordered]@{Schema=1;FinalState='alive';Code='alive';ActionTaken=`$false;Action='none';Reason='ok';ObservationCount=1;TimestampUtc=[datetime]::UtcNow.ToString('o');CompletedUtc=[datetime]::UtcNow.ToString('o');ElapsedMs=1;Result=[ordered]@{Code='alive'}}
[IO.File]::WriteAllText((Join-Path '$qhState' 'guard-continuity-status.json'), (`$res|ConvertTo-Json -Depth 5), (New-Object Text.UTF8Encoding(`$false)))
exit 0
"@,(New-Object Text.UTF8Encoding($true)))
    $wSha=Seal-CodeModuleHash $watchStub
    $qhExe=Join-Path $qhCode 'QuietHostTest.exe'
    $qhBindings=Join-Path $qhBuild 'Bindings.cs'
    $cEsc=$qhCode.Replace('"','""'); $sEsc=$qhState.Replace('"','""')
    [IO.File]::WriteAllText($qhBindings,('internal static class Bindings { internal const string CodeRoot=@"'+$cEsc+'"; internal const string StateRoot=@"'+$sEsc+'"; internal const string ScriptSha256="'+$wSha+'"; internal const int BudgetMs=10000; }'),(New-Object Text.UTF8Encoding($true)))
    $cRes=& $csc /nologo /target:winexe /r:System.Runtime.Serialization.dll /out:$qhExe $qhBindings (Join-Path $projRoot 'src\continuity\QuietHost.cs') 2>&1
    Assert ($LASTEXITCODE -eq 0 -and (Test-Path -LiteralPath $qhExe -PathType Leaf)) ('QuietHost CRIT-13 compile failed: '+($cRes -join ' '))
    $qhProc=Start-Process -FilePath $qhExe -NoNewWindow -Wait -PassThru
    Assert ($qhProc.ExitCode -eq 0 -and (Test-Path -LiteralPath $argsOut -PathType Leaf)) ('QuietHost CRIT-13 failed: exit='+$qhProc.ExitCode)
    $fwdArgs=[IO.File]::ReadAllText($argsOut,[Text.Encoding]::UTF8)
    Assert ($fwdArgs -match '(?i)-CodeRoot\|' -and $fwdArgs.Contains($qhCode) -and $fwdArgs -match '(?i)-StateRoot\|' -and $fwdArgs.Contains($qhState)) ('QuietHost did not forward separated roots: '+$fwdArgs)

    $c13C=New-IsolatedCopy 'c13-code'; $c13T=New-IsolatedCopy 'c13-trust'; $c13S=New-IsolatedCopy 'c13-state'; $c13U=New-IsolatedCopy 'c13-user'
    foreach($n in @('Watch-ClaudeGuard.ps1','Set-GuardMaintenance.ps1','GuardContext.ps1','GuardRuntime.ps1','InstallBinding.ps1','SwitcherHealth.ps1','GuardContinuity.ps1')){
        Copy-Item -LiteralPath (Join-Path $Source $n) -Destination (Join-Path $c13C $n) -Force
    }
    $bind=New-CGInstallBinding -CodeRoot $c13C -TrustRoot $c13T -StateRoot $c13S -UserDataRoot $c13U -ReleaseId 'rel13' -PackageId ('d'*32)
    Write-CGInstallBinding -StateRoot $c13S -Binding $bind
    Write-SwitcherJson (Join-Path $c13T 'guard-settings.json') ([pscustomobject]@{
        GuardContextModuleHash=(Seal-CodeModuleHash (Join-Path $c13C 'GuardContext.ps1'))
        GuardRuntimeModuleHash=(Seal-CodeModuleHash (Join-Path $c13C 'GuardRuntime.ps1'))
        InstallBindingModuleHash=(Seal-CodeModuleHash (Join-Path $c13C 'InstallBinding.ps1'))
        SwitcherHealthModuleHash=(Seal-CodeModuleHash (Join-Path $c13C 'SwitcherHealth.ps1'))
        ContinuityModuleHash=('0'*64)
    })
    $wRes=Invoke-NativeChild @('-NoProfile','-NonInteractive','-File',(Join-Path $c13C 'Watch-ClaudeGuard.ps1'),'-CodeRoot',$c13C,'-StateRoot',$c13S)
    Assert ($wRes.ExitCode -ne 0) 'Watch-ClaudeGuard accepted tampered ContinuityModuleHash'
    Assert (-not (Test-Path (Join-Path $c13C 'guard-continuity-status.json'))) 'Watch-ClaudeGuard wrote status into CodeRoot'
    Assert (Test-Path (Join-Path $c13S 'guard-continuity-status.json')) 'Watch-ClaudeGuard did not write status to StateRoot'
    $stObj=Get-Content -LiteralPath (Join-Path $c13S 'guard-continuity-status.json') -Raw -Encoding UTF8|ConvertFrom-Json
    Assert ($stObj.Result.Code -ceq 'inspection-failed') ('Expected inspection-failed, got '+$stObj.Result.Code)
}

# --- CRIT-14 & CRIT-15: UI helpers legacy vs separated roots ---
Check 'CRIT-14 & CRIT-15: DashboardPaths & UI scripts handle legacy empty rootArgs and separated Context' {
    . (Join-Path $Source 'DashboardPaths.ps1')
    $lDir=New-IsolatedCopy 'c14-leg'
    $lPaths=New-DashboardPaths -InstallBase $lDir
    Assert ((Get-DashboardRootArgs $lPaths) -ceq '') 'Legacy mode must emit empty rootArgs'
    Assert ($null -eq (New-DashboardGuardContext $lPaths)) 'Legacy mode must return null GuardContext'

    $sBase=New-IsolatedCopy 'c14-sep'
    $sc=Join-Path $sBase 'c'; $st=Join-Path $sBase 't'; $ss=Join-Path $sBase 's'; $su=Join-Path $sBase 'u'
    foreach($d in @($sc,$st,$ss,$su)){New-Item -ItemType Directory -Path $d -Force|Out-Null}
    foreach($n in @('GuardContext.ps1','GuardRuntime.ps1','InstallBinding.ps1')){Copy-Item -LiteralPath (Join-Path $Source $n) -Destination (Join-Path $sc $n) -Force}
    . (Join-Path $sc 'GuardContext.ps1'); . (Join-Path $sc 'GuardRuntime.ps1'); . (Join-Path $sc 'InstallBinding.ps1')
    $b=New-CGInstallBinding -CodeRoot $sc -TrustRoot $st -StateRoot $ss -UserDataRoot $su -ReleaseId 'rel15' -PackageId ('d'*32)
    Write-CGInstallBinding -StateRoot $ss -Binding $b
    $sPaths=New-DashboardPaths -CodeRoot $sc -TrustRoot $st -StateRoot $ss -UserDataRoot $su
    $rArgs=Get-DashboardRootArgs $sPaths
    Assert ($rArgs -match '-CodeRoot "' -and $rArgs -match '-StateRoot "') 'Separated rootArgs incomplete'
    $gc=New-DashboardGuardContext $sPaths
    Assert ($null -ne $gc -and $gc['Mode'] -ceq 'strict' -and $gc['TrustRoot'] -ceq $st) 'New-DashboardGuardContext failed for separated roots'
    Assert ((Resolve-DashboardPath $sPaths 'dashboard-history.json') -ceq (Join-Path $ss 'dashboard-history.json')) 'DashboardPaths failed to route dashboard-history.json to StateRoot'

    # Behaviorally verify New-DashboardRtcContext loads from CodeRoot/TrustRoot and Read-DashboardRtcAdmission calls Get-GuardStatus -Context
    foreach($n in @('DashboardPanelModel.ps1','DashboardPaths.ps1','SwitcherHealth.ps1','ClashProxy.ps1','ClashService.ps1','GuardBoundary.ps1','DashboardRtcProbe.ps1')){
        Copy-Item -LiteralPath (Join-Path $Source $n) -Destination (Join-Path $sc $n) -Force
    }
    [IO.File]::WriteAllText((Join-Path $st 'guard-settings.json'),([pscustomobject]@{
        Schema=1; Mode='Clash'; ClashServiceMode=$true; ProxyPort=17897
        SwitcherHealthModuleHash=(Seal-CodeModuleHash (Join-Path $sc 'SwitcherHealth.ps1'))
        ClashModuleHash=(Seal-CodeModuleHash (Join-Path $sc 'ClashProxy.ps1'))
        ClashServiceModuleHash=(Seal-CodeModuleHash (Join-Path $sc 'ClashService.ps1'))
        BoundaryModuleHash=(Seal-CodeModuleHash (Join-Path $sc 'GuardBoundary.ps1'))
        GuardContextModuleHash=(Seal-CodeModuleHash (Join-Path $sc 'GuardContext.ps1'))
        GuardRuntimeModuleHash=(Seal-CodeModuleHash (Join-Path $sc 'GuardRuntime.ps1'))
        InstallBindingModuleHash=(Seal-CodeModuleHash (Join-Path $sc 'InstallBinding.ps1'))
    }|ConvertTo-Json -Depth 6),(New-Object Text.UTF8Encoding($false)))
    . (Join-Path $sc 'DashboardPanelModel.ps1')
    . (Join-Path $sc 'DashboardRtcProbe.ps1')
    $rtcCtx=New-DashboardRtcContext -CodeRoot $sc -TrustRoot $st -StateRoot $ss -UserDataRoot $su
    try{
        $ctxCheck=& $rtcCtx { $script:RtcTrust + '|' + $script:RtcGuardContext['StateRoot'] }
        Assert ($ctxCheck -ceq ($st + '|' + $ss)) ('New-DashboardRtcContext failed separated plumbing: '+$ctxCheck)
        $admRes=Read-DashboardRtcAdmission $rtcCtx
        Assert ($admRes.Code -ceq 'guard-unverified') ('Expected guard-unverified via separated Get-GuardStatus -Context, got '+$admRes.Code)
    }finally{
        Close-DashboardRtcContext $rtcCtx
    }
}

# --- CRIT-16 & CRIT-17: Setup order and manifest fields + Entry fallbacks ---
Check 'CRIT-16 & CRIT-17: Setup validates Script.js before trust writes and writes complete manifests' {
    $setupPath=Join-Path $projRoot 'scripts\Setup.ps1'
    $sTokens=$null; $sErr=$null
    $sAst=[Management.Automation.Language.Parser]::ParseFile($setupPath,[ref]$sTokens,[ref]$sErr)
    Assert (@($sErr).Count -eq 0) 'Setup.ps1 parse errors'
    $portNode=@($sAst.FindAll({param($n) $n -is [Management.Automation.Language.CommandAst] -and $n.Extent.Text -match 'Get-ClashScriptConstant' -and $n.Extent.Text -match 'listenerPort'},$true))[0]
    $staleNode=@($sAst.FindAll({param($n) $n -is [Management.Automation.Language.CommandAst] -and $n.Extent.Text -match 'Remove-Item\s+-LiteralPath\s+\$staleGate'},$true))[0]
    $manNode=@($sAst.FindAll({param($n) $n -is [Management.Automation.Language.CommandAst] -and $n.Extent.Text -match 'Write-JsonAtomic\s+\$manifestPath'},$true))[0]
    $fxNode=@($sAst.FindAll({param($n) $n -is [Management.Automation.Language.CommandAst] -and $n.Extent.Text -match 'Write-JsonAtomic\s+\$firefoxPath'},$true))[0]
    Assert ($portNode -and $staleNode -and $manNode -and $fxNode -and $portNode.Extent.StartOffset -lt $staleNode.Extent.StartOffset -and $portNode.Extent.StartOffset -lt $manNode.Extent.StartOffset -and $portNode.Extent.StartOffset -lt $fxNode.Extent.StartOffset) 'Setup extracts listenerPort after mutating trust files'
    foreach($fld in @('CliEntryPath','PolicyHash','ProxyModuleHash','RemoteAddress')){
        $hit=@($sAst.FindAll({param($n) ($n -is [Management.Automation.Language.HashtableAst] -and ($n.KeyValuePairs|Where-Object {$_.Item1.Extent.Text -ceq $fld})) -or ($n -is [Management.Automation.Language.StringConstantExpressionAst] -and $n.Value -ceq $fld) -or ($n -is [Management.Automation.Language.MemberExpressionAst] -and $n.Member.Extent.Text -ceq $fld)},$true))
        Assert ($hit.Count -gt 0) ('Setup AST missing required manifest field: '+$fld)
    }

    # Behaviorally verify Start-ClaudeProtected falls back to claude.exe when CliEntryPath is absent
    $p17=New-IsolatedCopy 'c17-prot'
    foreach($n in @('Start-ClaudeProtected.ps1','GuardContext.ps1','GuardRuntime.ps1','InstallBinding.ps1','SwitcherHealth.ps1','FirefoxProxy.ps1')){
        Copy-Item -LiteralPath (Join-Path $Source $n) -Destination (Join-Path $p17 $n) -Force
    }
    $cap17=Join-Path $p17 'cli-fallback.txt'
    [IO.File]::WriteAllText((Join-Path $p17 'ClaudeEntry.ps1'),@"
function Test-ClaudeEntryLaunch{ param([string]`$Base,[string]`$Role) [pscustomobject]@{Allowed=`$true;Reason='';Role='CLI';Manifest=[pscustomobject]@{ProxyUrl='http://127.0.0.1:17897';Programs=@([pscustomobject]@{Role='CLI';Path='C:\stub\fallback\claude.exe'})}} }
function Get-ClaudeEntryEnvironment([string]`$u){ @{HTTP_PROXY=`$u} }
function New-ClaudeCliProcessInfo([string]`$Exe,[string[]]`$A,`$E){ [IO.File]::WriteAllText('$cap17',`$Exe,(New-Object Text.UTF8Encoding(`$false))); throw 'CLI_CAPTURED' }
"@,(New-Object Text.UTF8Encoding($false)))
    [IO.File]::WriteAllText((Join-Path $p17 'guard-settings.json'),([pscustomobject]@{
        GuardContextModuleHash=(Seal-CodeModuleHash (Join-Path $p17 'GuardContext.ps1'))
        GuardRuntimeModuleHash=(Seal-CodeModuleHash (Join-Path $p17 'GuardRuntime.ps1'))
        InstallBindingModuleHash=(Seal-CodeModuleHash (Join-Path $p17 'InstallBinding.ps1'))
        SwitcherHealthModuleHash=(Seal-CodeModuleHash (Join-Path $p17 'SwitcherHealth.ps1'))
        FirefoxProxyModuleHash=(Seal-CodeModuleHash (Join-Path $p17 'FirefoxProxy.ps1'))
        ClaudeEntryModuleHash=(Seal-CodeModuleHash (Join-Path $p17 'ClaudeEntry.ps1'))
    }|ConvertTo-Json -Depth 6),(New-Object Text.UTF8Encoding($false)))
    $null=Invoke-NativeChild @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',(Join-Path $p17 'Start-ClaudeProtected.ps1'),'-Role','CLI','-Base',$p17)
    Assert ((Test-Path -LiteralPath $cap17 -PathType Leaf) -and ([IO.File]::ReadAllText($cap17,[Text.Encoding]::UTF8) -ceq 'C:\stub\fallback\claude.exe')) 'Start-ClaudeProtected CLI fallback failed when CliEntryPath absent'

    # Behaviorally verify Start-ClaudeFirefox accepts Firefox-<8hex> group pattern
    $f17=New-IsolatedCopy 'c17-fx'; $fxRoot17=New-IsolatedCopy 'c17-fxroot'
    $fxDist17=Join-Path $fxRoot17 'distribution'; New-Item -ItemType Directory -Path $fxDist17 -Force|Out-Null
    [IO.File]::WriteAllText((Join-Path $fxDist17 'policies.json'),'{}',(New-Object Text.UTF8Encoding($false)))
    $fxBin17=Join-Path $fxRoot17 'firefox.exe'; [IO.File]::WriteAllBytes($fxBin17,[byte[]](0x4D,0x5A))
    foreach($n in @('Start-ClaudeFirefox.ps1','GuardContext.ps1','GuardRuntime.ps1','InstallBinding.ps1','ClaudeEntry.ps1','GuardBoundary.ps1','FirefoxProxy.ps1')){
        Copy-Item -LiteralPath (Join-Path $Source $n) -Destination (Join-Path $f17 $n) -Force
    }
    [IO.File]::WriteAllText((Join-Path $f17 'SwitcherHealth.ps1'),@'
function Open-ClaudeSealedModuleStream([string]$LiteralPath,[string]$ExpectedHash,[switch]$CaseSensitiveHash){
    $st=[IO.File]::Open($LiteralPath,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try{$sha=[Security.Cryptography.SHA256]::Create();try{$act=([BitConverter]::ToString($sha.ComputeHash($st))).Replace('-','')}finally{$sha.Dispose()};if($act -cne $ExpectedHash){throw 'Module source seal differs'};return $st}catch{$st.Dispose();throw}
}
function Read-SwitcherJson([string]$Path){ [IO.File]::ReadAllText($Path,[Text.Encoding]::UTF8).TrimStart([char]0xFEFF)|ConvertFrom-Json }
function Enter-ClaudeAdmissionLock([string]$StateRoot){ [pscustomobject]@{} | Add-Member -MemberType ScriptMethod ReleaseMutex {} -PassThru | Add-Member -MemberType ScriptMethod Dispose {} -PassThru }
function Invoke-ClaudeAdmissionCheck($Base,[string]$Op){ @{Healthy=$true;Reason=''} }
'@,(New-Object Text.UTF8Encoding($false)))
    $pol17=Join-Path $f17 'admission-policy.json'
    [IO.File]::WriteAllText($pol17,(@{Schema=1;FirefoxRoot=$fxRoot17}|ConvertTo-Json -Depth 4),(New-Object Text.UTF8Encoding($false)))
    [IO.File]::WriteAllText((Join-Path $f17 'protected-firefox.json'),(@{Schema=1;Status='configured';Group='Firefox-1234abcd';FirefoxSource=$fxBin17;PolicyPath=(Join-Path $fxRoot17 'distribution\policies.json');PolicyHash=('a'*64);ProxyPort=17897;ProxyModuleHash=(Seal-CodeModuleHash (Join-Path $f17 'FirefoxProxy.ps1'))}|ConvertTo-Json -Depth 4),(New-Object Text.UTF8Encoding($false)))
    [IO.File]::WriteAllText((Join-Path $f17 'guard-settings.json'),([pscustomobject]@{
        GuardContextModuleHash=(Seal-CodeModuleHash (Join-Path $f17 'GuardContext.ps1'))
        GuardRuntimeModuleHash=(Seal-CodeModuleHash (Join-Path $f17 'GuardRuntime.ps1'))
        InstallBindingModuleHash=(Seal-CodeModuleHash (Join-Path $f17 'InstallBinding.ps1'))
        SwitcherHealthModuleHash=(Seal-CodeModuleHash (Join-Path $f17 'SwitcherHealth.ps1'))
        ClaudeEntryModuleHash=(Seal-CodeModuleHash (Join-Path $f17 'ClaudeEntry.ps1'))
        BoundaryModuleHash=(Seal-CodeModuleHash (Join-Path $f17 'GuardBoundary.ps1'))
        AdmissionPolicyHash=(Seal-CodeModuleHash $pol17)
        FirefoxProxyModuleHash=(Seal-CodeModuleHash (Join-Path $f17 'FirefoxProxy.ps1'))
    }|ConvertTo-Json -Depth 6),(New-Object Text.UTF8Encoding($false)))
    $rFx17=Invoke-NativeChild @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',(Join-Path $f17 'Start-ClaudeFirefox.ps1'),'-ValidateOnly','-Base',$f17)
    Assert ($rFx17.ExitCode -ne 0 -and $rFx17.Output -match 'Firefox 专用策略缺失或改变') ('Start-ClaudeFirefox did not accept Firefox-1234abcd past group check: '+$rFx17.Output)
}

# --- CRIT-18 & CRIT-19: seal-manifest completeness + Reseal.ps1 end-to-end separated test ---
Check 'CRIT-18 & CRIT-19: seal-manifest & Reseal update RouteRepairHash, all 34 Sources, and Firefox ProxyModuleHash' {
    $sm=[IO.File]::ReadAllText((Join-Path $projRoot 'config\seal-manifest.json'),[Text.Encoding]::UTF8).TrimStart([char]0xFEFF)|ConvertFrom-Json
    foreach($req in @('RouteRepairHash','GuardContextModuleHash','GuardRuntimeModuleHash','InstallBindingModuleHash','FirefoxProxyModuleHash','ClaudeEntryModuleHash')){
        Assert ($null -ne $sm.Layer1.Fields.PSObject.Properties[$req]) ('Layer1 missing '+$req)
    }
    Assert (@($sm.Layer2.Sources).Count -eq 34) ('Expected 34 Layer2.Sources, got '+@($sm.Layer2.Sources).Count)
    foreach($mod in @('InstallBinding.ps1','GuardRouteRecovery.ps1','GuardEnrollment.ps1','GuardContinuity.ps1','Update-GuardProtection.ps1','claude-bodyguard.ps1')){
        Assert ($mod -in @($sm.LegacyStateModules.Names)) ('LegacyStateModules missing '+$mod)
    }

    $rCode=New-IsolatedCopy 'c18-code'; $rTrust=New-IsolatedCopy 'c18-trust'
    Get-ChildItem -LiteralPath $Source -File|Copy-Item -Destination $rCode -Force
    . (Join-Path $Source 'SwitcherHealth.ps1')
    $polObj=[pscustomobject]@{Schema=1}
    $polPath=Join-Path $rTrust 'admission-policy.json'; Write-SwitcherJson $polPath $polObj
    $polHash=Seal-CodeModuleHash $polPath
    # Intentionally omit new Layer1 keys & leave RouteRepairHash empty, partial Sources, empty Firefox ProxyModuleHash
    Write-SwitcherJson (Join-Path $rTrust 'guard-settings.json') ([pscustomobject]@{
        Mode='Clash'; RouteRepairHash=''; AdmissionPolicyHash=$polHash
        ClashModuleHash=('A'*64); ClashServiceModuleHash=('A'*64); BoundaryModuleHash=('A'*64)
        AdmissionModuleHash=('A'*64); EnrollmentModuleHash=('A'*64); RouteRecoveryModuleHash=('A'*64)
        SwitcherHealthModuleHash=('A'*64); ContinuityModuleHash=('A'*64)
    })
    Write-SwitcherJson (Join-Path $rTrust 'protected-claude.json') ([pscustomobject]@{
        Schema=1; Status='configured'; Programs=@([pscustomobject]@{Role='Desktop';Path='C:\stub.exe'})
        ModuleHashes=[pscustomobject]@{ 'ClaudeEntry.ps1'=('A'*64) }
        Sources=@([pscustomobject]@{Name='ClaudeEntry.ps1';Hash=('A'*64)})
    })
    Write-SwitcherJson (Join-Path $rTrust 'protected-firefox.json') ([pscustomobject]@{
        Schema=1; Status='configured'; ProxyModuleHash=''
        Rules=@([pscustomobject]@{Name='R1';Role='Browser';Program='C:\fx.exe'})
    })
    Write-SwitcherJson (Join-Path $rTrust 'protection-admission.json') ([pscustomobject]@{
        Schema=1; Status='active'; ExpectedCount=2; PolicyHash=$polHash; ClaudeHash=('A'*64); FirefoxHash=('A'*64)
    })

    $reseal=Join-Path $projRoot 'scripts\Reseal.ps1'
    $r1File=Join-Path $rTrust 'reseal1.json'; $r2File=Join-Path $rTrust 'reseal2.json'
    $r1Res=Invoke-NativeChild @('-NoProfile','-NonInteractive','-Command',("`$ErrorActionPreference='Stop'; `$r=& '" + $reseal + "' -CodeRoot '" + $rCode + "' -TrustRoot '" + $rTrust + "' -Apply -SkipBackup; `$r|Select-Object Applied,Reason,Changes|ConvertTo-Json -Compress|Set-Content -LiteralPath '" + $r1File + "' -Encoding UTF8"))
    Assert ($r1Res.ExitCode -eq 0 -and (Test-Path -LiteralPath $r1File)) ('Reseal invocation failed: '+$r1Res.Output)
    $r1Obj=Get-Content -LiteralPath $r1File -Raw -Encoding UTF8|ConvertFrom-Json
    Assert ($r1Obj.Applied -eq $true -and $r1Obj.Reason -ceq 'applied') ('Reseal failed: '+$r1Obj.Reason)

    $sAfter=Read-SwitcherJson (Join-Path $rTrust 'guard-settings.json')
    Assert ($sAfter.RouteRepairHash -ceq (Seal-CodeModuleHash (Join-Path $rCode 'Verify-ClaudeClashRoute.ps1'))) 'RouteRepairHash not updated'
    Assert ($sAfter.GuardContextModuleHash -ceq (Seal-CodeModuleHash (Join-Path $rCode 'GuardContext.ps1'))) 'GuardContextModuleHash not updated'
    $mAfter=Read-SwitcherJson (Join-Path $rTrust 'protected-claude.json')
    Assert (@($mAfter.Sources).Count -eq 34) ('Sources not synced to 34 items, got '+@($mAfter.Sources).Count)
    $fxAfter=Read-SwitcherJson (Join-Path $rTrust 'protected-firefox.json')
    Assert ($fxAfter.ProxyModuleHash -ceq (Seal-CodeModuleHash (Join-Path $rCode 'FirefoxProxy.ps1'))) 'protected-firefox ProxyModuleHash not updated'
    $gAfter=Read-SwitcherJson (Join-Path $rTrust 'protection-admission.json')
    Assert ($gAfter.ClaudeHash -ceq (Seal-CodeModuleHash (Join-Path $rTrust 'protected-claude.json')) -and $gAfter.FirefoxHash -ceq (Seal-CodeModuleHash (Join-Path $rTrust 'protected-firefox.json'))) 'Layer3 hashes mismatched'

    $r2Res=Invoke-NativeChild @('-NoProfile','-NonInteractive','-Command',("`$ErrorActionPreference='Stop'; `$r=& '" + $reseal + "' -CodeRoot '" + $rCode + "' -TrustRoot '" + $rTrust + "'; `$r|Select-Object Applied,Reason,Changes|ConvertTo-Json -Compress|Set-Content -LiteralPath '" + $r2File + "' -Encoding UTF8"))
    Assert ($r2Res.ExitCode -eq 0 -and (Test-Path -LiteralPath $r2File)) ('Second Reseal failed: '+$r2Res.Output)
    $r2Obj=Get-Content -LiteralPath $r2File -Raw -Encoding UTF8|ConvertFrom-Json
    Assert ($r2Obj.Applied -eq $false -and $r2Obj.Reason -ceq 'already-current' -and $r2Obj.Changes -eq 0) ('Second Reseal not idempotent: '+$r2Obj.Reason)
}

$summary=[pscustomobject]@{Tag=$Tag;Passed=(@($results|Where-Object {-not $_.Passed}).Count -eq 0);Assertions=$results.ToArray()}
$summary|ConvertTo-Json -Depth 8|Set-Content -LiteralPath (Join-Path $OutputRoot ($Tag+'.json')) -Encoding UTF8
$summary|Select-Object Tag,Passed,@{n='Count';e={$results.Count}}|ConvertTo-Json -Compress
if(-not $summary.Passed){$results|Where-Object {-not $_.Passed}|ForEach-Object {Write-Output ($_.Name+': '+$_.Error)};exit 1}
