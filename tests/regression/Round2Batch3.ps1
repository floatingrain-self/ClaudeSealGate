param([Parameter(Mandatory=$true)][string]$Source,[Parameter(Mandatory=$true)][string]$OutputRoot,[string]$Tag='round2batch3',[string]$SnapshotPath='')
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot '..\..\scripts\Project.ps1')
$OutputRoot=Initialize-CGRegressionOutput $OutputRoot $Tag $Source
$projRoot=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))

$work=Join-Path $OutputRoot 'work'
New-Item -ItemType Directory -Path $work -Force|Out-Null
$native=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'

$rows=New-Object Collections.Generic.List[object]
function Assert($Ok,$Message){if(-not $Ok){throw $Message}}
function Check($Name,[scriptblock]$Body){try{& $Body;$rows.Add([pscustomobject]@{Name=$Name;Passed=$true;Error=''})}catch{$rows.Add([pscustomobject]@{Name=$Name;Passed=$false;Error=$_.Exception.Message})}}
function New-IsoDir([string]$Name){$p=Join-Path $work $Name;New-Item -ItemType Directory -Path $p -Force|Out-Null;$p}
function Get-Sha([string]$Path){(Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash}
function Write-JsonNoBom([string]$Path,$Obj){[IO.File]::WriteAllText($Path,($Obj|ConvertTo-Json -Depth 10),(New-Object Text.UTF8Encoding($false)))}
function Run-PsChild([string[]]$ArgList){
    $tmpOut=Join-Path $work ('out-'+[guid]::NewGuid().ToString('N')+'.txt')
    $tmpErr=Join-Path $work ('err-'+[guid]::NewGuid().ToString('N')+'.txt')
    $quoted=@($ArgList|ForEach-Object {if($_ -match '[\s"]'){'"{0}"' -f ($_ -replace '"','\"')}else{$_}}) -join ' '
    $p=Start-Process -FilePath $native -ArgumentList $quoted -NoNewWindow -Wait -PassThru -RedirectStandardOutput $tmpOut -RedirectStandardError $tmpErr
    try{
        $stdout=if(Test-Path -LiteralPath $tmpOut){[IO.File]::ReadAllText($tmpOut,[Text.Encoding]::UTF8)}else{''}
        $stderr=if(Test-Path -LiteralPath $tmpErr){[IO.File]::ReadAllText($tmpErr,[Text.Encoding]::UTF8)}else{''}
        [pscustomobject]@{ExitCode=$p.ExitCode;Stdout=$stdout;Stderr=$stderr}
    }finally{
        Remove-Item -LiteralPath $tmpOut,$tmpErr -Force -ErrorAction SilentlyContinue
    }
}

# --- REV-IMP-18: Setup early checks/rollback, Reseal continuity hash, Package-Atomic roots, Install backup/rollback ---
Check 'REV-IMP-18: Setup pre-validation/rollback, Reseal ContinuityPolicyHash, Package-Atomic roots, Install full CodeRoot backup' {
    # 1) Setup.ps1: early -TaskName rejection before dir creation, subdir reparse rejection, and Step 4-8 rollback
    $depRoot=New-IsoDir 'imp18-deps'
    $fakePf=Join-Path $depRoot 'pf'; $fakeFx=Join-Path $fakePf 'Mozilla Firefox'; $fakeClash=Join-Path $fakePf 'Clash Verge'
    $fakeApp=Join-Path $depRoot 'app'; $fakeCfg=Join-Path $fakeApp 'io.github.clash-verge-rev.clash-verge-rev'; $fakeProf=Join-Path $fakeCfg 'profiles'
    $fakeCli=Join-Path $depRoot 'cli'; $fakeLoc=Join-Path $depRoot 'loc'
    foreach($mk in @($fakeFx,$fakeClash,$fakeProf,$fakeCli,$fakeLoc)){ New-Item -ItemType Directory -Path $mk -Force|Out-Null }
    $mzBytes=[IO.File]::ReadAllBytes($native)[0..255]
    [IO.File]::WriteAllBytes((Join-Path $fakeFx 'firefox.exe'),$mzBytes)
    [IO.File]::WriteAllBytes((Join-Path $fakeClash 'verge-mihomo.exe'),$mzBytes)
    [IO.File]::WriteAllBytes((Join-Path $fakeCli 'claude.exe'),$mzBytes)
    [IO.File]::WriteAllText((Join-Path $fakeCfg 'clash-verge.yaml'),"proxy-groups:`r`n- name: ClaudeFixed`r`n  - NodeA`r`n",(New-Object Text.UTF8Encoding($false)))
    [IO.File]::WriteAllText((Join-Path $fakeCfg 'profiles.yaml'),"profiles:`r`n  selected:`r`n    - name: ClaudeFixed`r`n      now: NodeA`r`n",(New-Object Text.UTF8Encoding($false)))
    [IO.File]::WriteAllText((Join-Path $fakeProf 'Script.js'),"const groupName='ClaudeFixed';`r`nconst listenerName='ClaudeDedicated';`r`nconst listenerPort=17897;`r`nfunction main(config, profileName){ return config; } // empty-fallback`r`n",(New-Object Text.UTF8Encoding($false)))

    $setupScript=Join-Path $projRoot 'scripts\Setup.ps1'
    $instBadTask=Join-Path $depRoot 'inst-badtask'
    $instSubJunc=Join-Path $depRoot 'inst-subjunc'; New-Item -ItemType Directory -Path $instSubJunc -Force|Out-Null
    $jTgt=New-IsoDir 'imp18-jtgt'
    New-Item -ItemType Junction -Path (Join-Path $instSubJunc 'code') -Target $jTgt|Out-Null

    $instRollback=Join-Path $depRoot 'inst-rb'
    $setupLines=Get-Content -LiteralPath $setupScript
    $buildCallLine=0
    for($si=0;$si -lt $setupLines.Count;$si++){if($setupLines[$si] -match '\$built\s*=\s*&\s*\$buildScript'){$buildCallLine=$si+1;break}}
    Assert ($buildCallLine -gt 0) 'Setup Build.ps1 line anchor missing'

    $setupDrv=Join-Path $depRoot 'drv-setup.ps1'
    [IO.File]::WriteAllText($setupDrv,@"
`$ErrorActionPreference='Stop'
`$env:ProgramFiles='$fakePf'; `${env:ProgramFiles(x86)}='$fakePf'
`$env:APPDATA='$fakeApp'; `$env:LOCALAPPDATA='$fakeLoc'; `$env:PATH='$fakeCli;' + `$env:PATH
function Get-AppxPackage{ param([string]`$Name) [pscustomobject]@{PackageFamilyName='Claude_pzs8sxrjxfjjc';Publisher='CN=Test';SignatureKind=3;Status=0;InstallLocation='$fakeCli'} }
function Get-Service{ param([string]`$Name) throw 'no svc' }
`$rTask=& '$setupScript' -InstallRoot '$instBadTask' -Execute -SkipTask -TaskName 'EvilTaskName'
`$juncThrew=`$false; try{ `$null=& '$setupScript' -InstallRoot '$instSubJunc' }catch{ `$juncThrew=`$true }
`$rbThrew=`$false
`$bp=Set-PSBreakpoint -Script '$setupScript' -Line $buildCallLine -Action { Set-Variable -Name buildScript -Value (Join-Path `$env:TEMP ('missing-build-' + [guid]::NewGuid().ToString('N') + '.ps1')) -Scope 1 }
try{
    `$null=& '$setupScript' -InstallRoot '$instRollback' -Execute -SkipTask
}catch{ `$rbThrew=`$true }finally{ Remove-PSBreakpoint -Breakpoint `$bp -ErrorAction SilentlyContinue }
[pscustomobject]@{TaskReason=`$rTask.Reason;BadTaskExists=(Test-Path -LiteralPath '$instBadTask');JuncThrew=`$juncThrew;RbThrew=`$rbThrew;RbTrustExists=(Test-Path -LiteralPath (Join-Path '$instRollback' 'trust'));RbCodeExists=(Test-Path -LiteralPath (Join-Path '$instRollback' 'code'))}|ConvertTo-Json -Compress
"@,(New-Object Text.UTF8Encoding($true)))
    $rSetup=Run-PsChild @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',$setupDrv)
    $sJson=($rSetup.Stdout -split "`r?`n" | Where-Object { $_ -match '^\{' } | Select-Object -Last 1)
    Assert $sJson ('Setup behavioral driver failed: err='+$rSetup.Stderr+' out='+$rSetup.Stdout)
    $sObj=$sJson | ConvertFrom-Json
    Assert ($sObj.TaskReason -ceq 'task-name-rejected' -and -not $sObj.BadTaskExists) ('Invalid TaskName created files or wrong reason: '+$sJson)
    Assert $sObj.JuncThrew 'Setup failed to reject junction child dir (code)'
    Assert ($sObj.RbThrew -and -not $sObj.RbTrustExists -and -not $sObj.RbCodeExists) ('Setup partial-failure rollback left trust/code dirs behind: '+$sJson)

    # 2) Reseal.ps1 backs up guard-continuity-policy.json and updates ContinuityPolicyHash
    $rCode=New-IsoDir 'imp18-rc'; $rTrust=New-IsoDir 'imp18-rt'
    Get-ChildItem -LiteralPath $Source -File -Force|Copy-Item -Destination $rCode -Force
    $rPolPath=Join-Path $rTrust 'admission-policy.json'; Write-JsonNoBom $rPolPath @{Schema=1;Generation=('a'*32)}
    $rPolHash=Get-Sha $rPolPath
    $rContPath=Join-Path $rTrust 'guard-continuity-policy.json'; Write-JsonNoBom $rContPath @{Schema=1;TaskName='ClaudeBodyguard'}
    $rContHash=Get-Sha $rContPath
    $rSetPath=Join-Path $rTrust 'guard-settings.json'
    Write-JsonNoBom $rSetPath @{Schema=1;AdmissionPolicyHash=$rPolHash;ContinuityPolicyHash=('0'*64)}
    $rManPath=Join-Path $rTrust 'protected-claude.json'
    Write-JsonNoBom $rManPath @{Schema=1;Programs=@([ordered]@{Role='Desktop';Path='C:\stub\Claude.exe'});ModuleHashes=@{};Sources=@()}
    $rFxPath=Join-Path $rTrust 'protected-firefox.json'
    Write-JsonNoBom $rFxPath @{Schema=1;Rules=@([ordered]@{Role='Browser';Program='C:\stub\firefox.exe'});ProxyModuleHash=''}
    $rGatePath=Join-Path $rTrust 'protection-admission.json'
    Write-JsonNoBom $rGatePath @{Schema=1;ExpectedCount=2;PolicyHash=$rPolHash;ClaudeHash='';FirefoxHash=''}
    $resReseal=& (Join-Path $projRoot 'scripts\Reseal.ps1') -CodeRoot $rCode -TrustRoot $rTrust -Apply
    Assert ($resReseal.Applied -and (Test-Path -LiteralPath (Join-Path $resReseal.Backup 'guard-continuity-policy.json') -PathType Leaf)) 'Reseal did not back up guard-continuity-policy.json'
    $bIdx=Get-Content -LiteralPath (Join-Path $resReseal.Backup 'backup-index.json') -Raw -Encoding UTF8|ConvertFrom-Json
    Assert ($bIdx.Files.'guard-continuity-policy.json' -ceq $rContHash) 'Reseal backup-index missing guard-continuity-policy.json hash'
    $rSetAfter=Get-Content -LiteralPath $rSetPath -Raw -Encoding UTF8|ConvertFrom-Json
    Assert ($rSetAfter.ContinuityPolicyHash -ceq $rContHash) ('Reseal did not update ContinuityPolicyHash: '+$rSetAfter.ContinuityPolicyHash)

    # 3) Package-Atomic.ps1 forwards -CodeRoot & -StateRoot and Install.ps1 backs up extra CodeRoot files + cleans empty StateRoot
    $mini=Join-Path $projRoot ('.artifacts\b3-' + [guid]::NewGuid().ToString('N').Substring(0,8))
    New-Item -ItemType Directory -Path $mini -Force|Out-Null
    try{
        foreach($d in @('src','scripts','tests','config','docs')){Copy-Item -LiteralPath (Join-Path $projRoot $d) -Destination $mini -Recurse}
        Get-ChildItem -LiteralPath $projRoot -File -Force|Copy-Item -Destination $mini
        $paBase=New-IsoDir 'imp18-pa'
        $paCode=Join-Path $paBase 'code'; $paTrust=Join-Path $paBase 'trust'; $paState=Join-Path $paBase 'state'; $paUser=Join-Path $paBase 'user'
        $rPa=Run-PsChild @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',(Join-Path $mini 'scripts\Package-Atomic.ps1'),'-CodeRoot',$paCode,'-StateRoot',$paState)
        Assert ($rPa.ExitCode -eq 0) ('Package-Atomic with separated CodeRoot/StateRoot failed: '+$rPa.Stdout+' '+$rPa.Stderr)
        $paReceipt=@(Get-ChildItem -LiteralPath (Join-Path $mini '.artifacts') -Filter 'atomic-package-*.json'|Sort-Object LastWriteTime -Descending|Select-Object -First 1)
        Assert ($paReceipt.Count -eq 1) 'Missing Package-Atomic receipt'
        $paJson=Get-Content -LiteralPath $paReceipt[0].FullName -Raw -Encoding UTF8|ConvertFrom-Json
        $pkgPath=$paJson.PackagePath

        # Install clean -> place extra file in CodeRoot -> upgrade -> verify extra file backed up!
        $instScript=Join-Path $projRoot 'scripts\Install.ps1'
        $miniInst=Join-Path $mini 'scripts\Install.ps1'
        $i1=& $miniInst -PackagePath $pkgPath -CodeRoot $paCode -TrustRoot $paTrust -StateRoot $paState -UserDataRoot $paUser -ReleaseId 'r1' -Execute
        Assert $i1.Installed ('Install.ps1 failed on Package-Atomic separated package: '+$i1.Reason)
        [IO.File]::WriteAllText((Join-Path $paCode 'extra-legacy-helper.ps1'),'# extra',(New-Object Text.UTF8Encoding($false)))
        $i2=& $miniInst -PackagePath $pkgPath -CodeRoot $paCode -TrustRoot $paTrust -StateRoot $paState -UserDataRoot $paUser -ReleaseId 'r2' -Execute
        Assert ($i2.Installed -and (Test-Path -LiteralPath (Join-Path $i2.BackupPath 'code\extra-legacy-helper.ps1') -PathType Leaf)) 'Install upgrade backup omitted pre-existing extra CodeRoot file'

        # Rollback when StateRoot did not exist before binding step -> empty StateRoot must be cleaned up
        $rbBase=New-IsoDir 'imp18-inst-rb'
        $rbC=Join-Path $rbBase 'c'; $rbT=Join-Path $rbBase 't'; $rbS=Join-Path $rbBase 's'; $rbU=Join-Path $rbBase 'u'
        $builtRb=& (Join-Path $projRoot 'scripts\Build.ps1') -CodeRoot $rbC -StateRoot $rbS
        try{
            $instLines=Get-Content -LiteralPath $instScript
            $bLine=0; for($li=0;$li -lt $instLines.Count;$li++){if($instLines[$li] -match '\$bindingPath\s*=\s*Write-CGInstallBinding'){$bLine=$li+1;break}}
            Assert ($bLine -gt 0) 'Install Write-CGInstallBinding anchor missing'
            $rbDrv=Join-Path $rbBase 'drv-inst-rb.ps1'
            [IO.File]::WriteAllText($rbDrv,@"
`$ErrorActionPreference='Stop'
`$bp=Set-PSBreakpoint -Script '$instScript' -Line $bLine -Action { [void][IO.Directory]::CreateDirectory('$rbS'); Set-Variable -Name binding -Value `$null -Scope 1 }
try{
    `$res=& '$instScript' -PackagePath '$($builtRb.PackagePath)' -CodeRoot '$rbC' -TrustRoot '$rbT' -StateRoot '$rbS' -UserDataRoot '$rbU' -Execute
    `$res|ConvertTo-Json -Compress
}finally{ Remove-PSBreakpoint -Breakpoint `$bp -ErrorAction SilentlyContinue }
"@,(New-Object Text.UTF8Encoding($true)))
            $rRb=Run-PsChild @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',$rbDrv)
            $rbObj=($rRb.Stdout -split "`r?`n"|Where-Object {$_ -match '^\{'}|Select-Object -Last 1)|ConvertFrom-Json
            Assert (-not $rbObj.Installed -and -not (Test-Path -LiteralPath $rbS) -and -not (Test-Path -LiteralPath $rbC)) ('Install rollback left newly created empty StateRoot/CodeRoot: '+$rRb.Stdout)
        }finally{
            if($builtRb.PackagePath -and (Test-Path -LiteralPath $builtRb.PackagePath)){Remove-Item -LiteralPath $builtRb.PackagePath -Recurse -Force -ErrorAction SilentlyContinue}
        }
    }finally{
        if(Test-Path -LiteralPath $mini){Remove-Item -LiteralPath $mini -Recurse -Force -ErrorAction SilentlyContinue}
    }
}

# --- REV-MIN-01: Repository hygiene (BOM, CRLF, 2-space source-map.json) ---
Check 'REV-MIN-01: ImportantBatch3 has UTF-8 BOM, zero mixed CRLF/LF ps1 files, and 2-space source-map.json' {
    $ib3Bytes=[IO.File]::ReadAllBytes((Join-Path $projRoot 'tests\regression\ImportantBatch3.ps1'))
    Assert ($ib3Bytes.Length -ge 3 -and $ib3Bytes[0] -eq 0xEF -and $ib3Bytes[1] -eq 0xBB -and $ib3Bytes[2] -eq 0xBF) 'ImportantBatch3.ps1 missing UTF-8 BOM'
    foreach($sub in @('src','tests')){
        foreach($f in @(Get-ChildItem -LiteralPath (Join-Path $projRoot $sub) -Recurse -Filter '*.ps1' -File)){
            $raw=[IO.File]::ReadAllText($f.FullName,[Text.Encoding]::UTF8)
            Assert (-not [regex]::IsMatch($raw,'(?<!\r)\n')) ('Bare LF line ending found in '+$f.FullName)
            $bytes=[IO.File]::ReadAllBytes($f.FullName)
            $hasBom=($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF)
            $nonAscii=($null -ne ($bytes | Where-Object { $_ -gt 0x7F } | Select-Object -First 1))
            if($nonAscii){ Assert $hasBom ('Non-ASCII script missing UTF-8 BOM: '+$f.FullName) }
        }
    }
    $smRaw=[IO.File]::ReadAllText((Join-Path $projRoot 'config\source-map.json'),[Text.Encoding]::UTF8)
    Assert ($smRaw -match '(?m)^  "Schema": 1,\r?$' -and -not ($smRaw -match '":  ')) 'config/source-map.json is not formatted with 2-space indent and single-space colons'
}

# --- REV-MIN-02: LegacyStateModules & GuardContext include all 33 executable runtime files ---
Check 'REV-MIN-02: Assert-CGDistinctRoots strict blocks all 33 executable runtime files in StateRoot' {
    . (Join-Path $Source 'GuardContext.ps1')
    $base02=New-IsoDir 'min02'
    $c02=Join-Path $base02 'c'; $t02=Join-Path $base02 't'; $s02=Join-Path $base02 's'; $u02=Join-Path $base02 'u'
    foreach($d in @($c02,$t02,$s02,$u02)){New-Item -ItemType Directory -Path $d -Force|Out-Null}
    foreach($newlyCovered in @('Watch-ClaudeGuard.ps1','SwitcherUI.ps1','Start-ClaudeProtected.ps1','DashboardPanelProbe.ps1','ClaudeGuardWatchdogHost.exe')){
        $probeFile=Join-Path $s02 $newlyCovered
        [IO.File]::WriteAllText($probeFile,'stub',(New-Object Text.UTF8Encoding($false)))
        $threw=$false
        try{ Assert-CGDistinctRoots -Code $c02 -Trust $t02 -State $s02 -User $u02 -Mode 'strict' }catch{ $threw=($_.Exception.Message -match [regex]::Escape($newlyCovered)) }
        Remove-Item -LiteralPath $probeFile -Force
        Assert $threw ('Assert-CGDistinctRoots allowed executable runtime file in strict StateRoot: '+$newlyCovered)
    }
}

# --- REV-MIN-03: Reseal ancestor/hardlink rejection & Project Assert-CGSchemaValue null check ---
Check 'REV-MIN-03: Reseal rejects ancestor junction and hardlinks; Assert-CGSchemaValue handles null cleanly' {
    $d03=New-IsoDir 'min03'
    $rC03=Join-Path $d03 'c'; $rTReal=Join-Path $d03 't-real'; $rTJunc=Join-Path $d03 't-junc'
    New-Item -ItemType Directory -Path $rC03,$rTReal -Force|Out-Null
    Get-ChildItem -LiteralPath $Source -File -Force|Copy-Item -Destination $rC03 -Force
    New-Item -ItemType Junction -Path $rTJunc -Target $rTReal|Out-Null
    $rTSub=Join-Path $rTJunc 'trust'
    New-Item -ItemType Directory -Path $rTSub -Force|Out-Null
    $p03=Join-Path $rTSub 'admission-policy.json'; Write-JsonNoBom $p03 @{Schema=1;Generation=('a'*32)}
    $pHash=Get-Sha $p03
    Write-JsonNoBom (Join-Path $rTSub 'guard-settings.json') @{Schema=1;AdmissionPolicyHash=$pHash}
    Write-JsonNoBom (Join-Path $rTSub 'protected-claude.json') @{Schema=1;Programs=@();ModuleHashes=@{};Sources=@()}
    Write-JsonNoBom (Join-Path $rTSub 'protected-firefox.json') @{Schema=1;Rules=@();ProxyModuleHash=''}
    Write-JsonNoBom (Join-Path $rTSub 'protection-admission.json') @{Schema=1;ExpectedCount=0;PolicyHash=$pHash;ClaudeHash='';FirefoxHash=''}

    $reseal=Join-Path $projRoot 'scripts\Reseal.ps1'
    $juncErr=''
    try{ $null=& $reseal -CodeRoot $rC03 -TrustRoot $rTSub -Apply }catch{ $juncErr=$_.Exception.Message }
    Assert ($juncErr -match 'Reparse point refused') ('Reseal traversed ancestor junction: '+$juncErr)

    $rTHl=New-IsoDir 'min03-hl'
    Get-ChildItem -LiteralPath $rTSub -Force | Copy-Item -Destination $rTHl -Force
    $sentinel=Join-Path $d03 'sentinel03.json'
    Copy-Item -LiteralPath (Join-Path $rTHl 'guard-settings.json') -Destination $sentinel -Force
    $senHash=Get-Sha $sentinel
    Remove-Item -LiteralPath (Join-Path $rTHl 'guard-settings.json') -Force
    $null=& cmd.exe /c mklink /H "$(Join-Path $rTHl 'guard-settings.json')" "$sentinel" 2>&1
    $hlErr=''
    try{ $null=& $reseal -CodeRoot $rC03 -TrustRoot $rTHl -Apply }catch{ $hlErr=$_.Exception.Message }
    Assert ($hlErr -match 'Hard-linked target refused' -and (Get-Sha $sentinel) -ceq $senHash) ('Reseal modified or failed to refuse hardlinked manifest: '+$hlErr)

    # Assert-CGSchemaValue under StrictMode 2.0 when schema omits 'type' and value is $null
    Set-StrictMode -Version 2.0
    try{
        $nullErr=''
        try{ Assert-CGSchemaValue -Value $null -Schema ([pscustomobject]@{properties=[pscustomobject]@{a=[pscustomobject]@{type='string'}}}) -Path 'root' }catch{ $nullErr=$_.Exception.Message }
        Assert ($nullErr -match 'Schema object expected at root, got null') ('Assert-CGSchemaValue crashed with wrong error on null: '+$nullErr)
    }finally{ Set-StrictMode -Off }
}

# --- REV-MIN-04: Heartbeat binding verification, RouteRecovery StrictMode/BoundaryHash, bodyguard CodeRoot lock ---
Check 'REV-MIN-04: Get-GuardStatus checks heartbeat binding, RouteRecovery handles partial Full, bodyguard checks CodeRoot' {
    . (Join-Path $Source 'GuardContext.ps1')
    . (Join-Path $Source 'GuardRuntime.ps1')
    . (Join-Path $Source 'InstallBinding.ps1')
    . (Join-Path $Source 'SwitcherHealth.ps1')
    . (Join-Path $Source 'GuardBoundary.ps1')
    . (Join-Path $Source 'GuardRouteRecovery.ps1')

    $b04=New-IsoDir 'min04'
    $c04=Join-Path $b04 'c'; $t04=Join-Path $b04 't'; $s04=Join-Path $b04 's'; $u04=Join-Path $b04 'u'
    foreach($d in @($c04,$t04,$s04,$u04)){New-Item -ItemType Directory -Path $d -Force|Out-Null}
    $bind04=New-CGInstallBinding -CodeRoot $c04 -TrustRoot $t04 -StateRoot $s04 -UserDataRoot $u04 -ReleaseId 'r04' -PackageId ('e'*32)
    $ctx04=(New-ClaudeGuardBootstrapContext -CodeRoot $c04 -TrustRoot $t04 -StateRoot $s04 -UserDataRoot $u04 -InstallBinding $bind04).Context
    Write-JsonNoBom (Join-Path $t04 'guard-settings.json') @{Schema=1}

    $procStartUtc=(Get-Process -Id $PID).StartTime.ToUniversalTime()
    $beatObj=[ordered]@{Schema=1;Version='entries-20261026';Pid=$PID;ProcessStartUtc=$procStartUtc.ToString('o');HeartbeatUtc=[datetime]::UtcNow.ToString('o');Sequence=1;State='running';Healthy=$true;AdmissionGeneration=('a'*32);ExpectedCount=2;BindingDigest=('0'*64);InstallId=[string]$ctx04['InstallId']}
    Write-JsonNoBom (Join-Path $s04 'guard-heartbeat.json') $beatObj

    function Get-ClaudeGuardMaintenanceStatus{ param($Base,$Context) @{Mode='none'} }
    function Get-ScheduledTask{ param($TaskName,$TaskPath,$ErrorAction) [pscustomobject]@{State='Running';Settings=[pscustomobject]@{Enabled=$true}} }
    function Get-CimInstance{ param($ClassName,$Filter,$ErrorAction) @([pscustomobject]@{ProcessId=$PID;CreationDate=$procStartUtc;CommandLine=('"'+$native+'" -File "'+(Join-Path $c04 'claude-bodyguard.ps1')+'"')}) }
    function Invoke-ClaudeAdmissionCheck{ param($Base,$Operation,$Context) @{Healthy=$true;Generation=('a'*32);ExpectedCount=2} }

    $gsBadBind=Get-GuardStatus -Context $ctx04
    Assert ($gsBadBind.code -ceq 'fail' -and $gsBadBind.detail -ceq '守护心跳安装绑定与当前上下文不一致') ('Expected heartbeat binding mismatch fail, got '+$gsBadBind.detail)

    $beatObj.BindingDigest=[string]$ctx04['BindingDigest']; $beatObj.InstallId=('f'*32)
    Write-JsonNoBom (Join-Path $s04 'guard-heartbeat.json') $beatObj
    $gsBadInst=Get-GuardStatus -Context $ctx04
    Assert ($gsBadInst.code -ceq 'fail' -and $gsBadInst.detail -ceq '守护心跳安装绑定与当前上下文不一致') ('Expected heartbeat InstallId mismatch fail, got '+$gsBadInst.detail)

    $beatObj.InstallId=[string]$ctx04['InstallId']
    Write-JsonNoBom (Join-Path $s04 'guard-heartbeat.json') $beatObj
    $gsGood=Get-GuardStatus -Context $ctx04
    Assert ($gsGood.code -ceq 'ok') ('Expected ok on matching heartbeat binding, got '+$gsGood.detail)

    # GuardRouteRecovery under StrictMode 2.0 + BoundaryModuleHash enforcement
    Set-StrictMode -Version 2.0
    try{
        $now04=[datetime]::UtcNow
        $st04=New-ClaudeRouteRecoveryState
        $bnd04=[pscustomobject]@{CheckedUtc=$now04.ToString('o');Nonce='n1';ModuleHash=('A'*64);Healthy=$true;ExpectedCount=24;Rules=[pscustomobject]@{Healthy=$true;Count=24};Inventory=[pscustomobject]@{Healthy=$true}}
        $decNull=Get-ClaudeRouteRecoveryDecision $st04 ([pscustomobject]@{}) $bnd04 $true $true $now04 ('A'*64)
        Assert ($decNull.Action -ceq 'wait') ('Expected wait on empty Full under StrictMode, got '+$decNull.Action)
        $fullUnver=[pscustomobject]@{Healthy=$false;Code='listener-binding-unverified';CheckedUtc=$now04.ToString('o');RecoveryPrerequisites=[pscustomobject]@{CorePid=1;CoreStartUtc='x';ServicePid=2;ServiceGeneration=1;DesiredGeneration=1;ConfigSha256='h';ScriptSha256='h';SettingsFingerprint='h';ConfigStamp=[pscustomobject]@{Length=1;LastWriteTicks=1}}}
        $decWrongHash=Get-ClaudeRouteRecoveryDecision $st04 $fullUnver $bnd04 $true $true $now04 ('B'*64)
        Assert ($decWrongHash.Action -ceq 'wait') 'RouteRecoveryDecision started recovery despite mismatched BoundaryModuleHash'
    }finally{ Set-StrictMode -Off }

    # claude-bodyguard rejects explicit CodeRoot != $PSScriptRoot
    $bgCode=New-IsoDir 'min04-bgc'; $bgWrong=New-IsoDir 'min04-bgw'
    Copy-Item -LiteralPath (Join-Path $Source 'claude-bodyguard.ps1') -Destination $bgCode -Force
    $rBg=Run-PsChild @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',(Join-Path $bgCode 'claude-bodyguard.ps1'),'-CodeRoot',$bgWrong,'-TrustRoot',$t04,'-StateRoot',$s04,'-UserDataRoot',$u04)
    Assert ($rBg.ExitCode -ne 0 -and $rBg.Stderr -match 'Explicit CodeRoot must match script directory') ('claude-bodyguard accepted mismatched CodeRoot: '+$rBg.Stderr)
}

# --- REV-MIN-05: GuardEnrollment TaskPath/ErrorAction + Update-GuardProtection CreateNew/Apply plan programs ---
Check 'REV-MIN-05: GuardEnrollment passes -TaskPath \ and Update-GuardProtection enforces CreateNew and Apply process check' {
    . (Join-Path $Source 'SwitcherHealth.ps1')
    . (Join-Path $Source 'GuardContinuity.ps1')
    . (Join-Path $Source 'GuardAdmission.ps1')
    . (Join-Path $Source 'GuardEnrollment.ps1')

    $d05=New-IsoDir 'min05'
    foreach($mn in @('protected-claude.json','protected-firefox.json','protection-admission.json')){
        [IO.File]::WriteAllText((Join-Path $d05 $mn),'{"Schema":1}',(New-Object Text.UTF8Encoding($false)))
    }
    $xml05='<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"><Settings><Enabled>true</Enabled></Settings></Task>'
    $shape05=Get-ClaudeUpgradeTaskShape $xml05
    Write-JsonNoBom (Join-Path $d05 'guard-continuity-policy.json') @{Schema=1;TaskName='ClaudeBodyguard'}
    $script:Calls05=New-Object Collections.Generic.List[string]
    function Get-ScheduledTask{param([string]$TaskName,[string]$TaskPath='',[string]$ErrorAction='') $script:Calls05.Add("Get:$TaskPath`:$ErrorAction"); [pscustomobject]@{Settings=[pscustomobject]@{Enabled=$true}} }
    function Export-ScheduledTask{param([string]$TaskName,[string]$TaskPath='',[string]$ErrorAction='') $script:Calls05.Add("Export:$TaskPath`:$ErrorAction"); $xml05 }
    function Disable-ScheduledTask{param([string]$TaskName,[string]$TaskPath='',[string]$ErrorAction='') $script:Calls05.Add("Disable:$TaskPath`:$ErrorAction"); $null }
    function Stop-ScheduledTask{param([string]$TaskName,[string]$TaskPath='',[string]$ErrorAction='') $script:Calls05.Add("Stop:$TaskPath`:$ErrorAction"); $null }
    function Enable-ScheduledTask{param([string]$TaskName,[string]$TaskPath='',[string]$ErrorAction='') $script:Calls05.Add("Enable:$TaskPath`:$ErrorAction"); $null }
    function Start-ScheduledTask{param([string]$TaskName,[string]$TaskPath='',[string]$ErrorAction='') $script:Calls05.Add("Start:$TaskPath`:$ErrorAction"); $null }
    function Get-CimInstance{param($ClassName,$Filter,$ErrorAction) @() }

    $j05=New-ClaudeUpgradeMaintenance $d05 ('b'*32)
    Suspend-ClaudeUpgradeMaintenance $d05 $j05 -StateRoot $d05 -CodeRoot $d05 -TrustRoot $d05
    $null=Restore-ClaudeUpgradeMaintenance $d05 $j05
    Assert (@($script:Calls05 | Where-Object { $_ -notmatch ':\\:Stop$' }).Count -eq 0 -and $script:Calls05.Count -eq 9) ('Missing -TaskPath \ -ErrorAction Stop on GuardEnrollment calls: '+($script:Calls05 -join '; '))

    # Update-GuardProtection Preview refuses existing file via CreateNew & Apply evaluates $plan BEFORE Win32_Process loop
    $u05=New-IsoDir 'min05-upd'
    foreach($n in @('Update-GuardProtection.ps1','GuardContext.ps1','GuardRuntime.ps1','InstallBinding.ps1','SwitcherHealth.ps1','GuardAdmission.ps1')){
        Copy-Item -LiteralPath (Join-Path $Source $n) -Destination $u05 -Force
    }
    [IO.File]::WriteAllText((Join-Path $u05 'GuardEnrollment.ps1'),@'
function Get-ClaudeAdmissionGenerationStatus($t,$s){ @{Healthy=$true;Manifest=[pscustomobject]@{PackageRoot='C:\stub';Programs=@()};Firefox=[pscustomobject]@{Rules=@()};Policy=[pscustomobject]@{};Gate=[pscustomobject]@{};Generation=('a'*32);ExpectedCount=0} }
function New-ClaudeUpgradePlan($b,$Settings,[string]$TrustRoot=''){ [pscustomobject]@{Schema=1;ExpectedCount=0;Added=@();Changed=@();Removed=@()} }
function ConvertTo-ClaudeUpgradeBytes($v){ (New-Object Text.UTF8Encoding($false)).GetBytes(($v|ConvertTo-Json -Depth 6)) }
'@,(New-Object Text.UTF8Encoding($false)))
    $existingPlan=Join-Path $u05 'existing-plan.json'
    [IO.File]::WriteAllText($existingPlan,'KEEP_PLAN',(New-Object Text.UTF8Encoding($false)))
    Write-JsonNoBom (Join-Path $u05 'guard-settings.json') @{
        GuardContextModuleHash=(Get-Sha (Join-Path $u05 'GuardContext.ps1'))
        GuardRuntimeModuleHash=(Get-Sha (Join-Path $u05 'GuardRuntime.ps1'))
        InstallBindingModuleHash=(Get-Sha (Join-Path $u05 'InstallBinding.ps1'))
        SwitcherHealthModuleHash=(Get-Sha (Join-Path $u05 'SwitcherHealth.ps1'))
        AdmissionModuleHash=(Get-Sha (Join-Path $u05 'GuardAdmission.ps1'))
        EnrollmentModuleHash=(Get-Sha (Join-Path $u05 'GuardEnrollment.ps1'))
    }
    $rPrev=Run-PsChild @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',(Join-Path $u05 'Update-GuardProtection.ps1'),'-Action','Preview','-PlanPath',$existingPlan,'-Base',$u05)
    Assert ($rPrev.ExitCode -ne 0 -and ([IO.File]::ReadAllText($existingPlan) -ceq 'KEEP_PLAN')) 'Update-GuardProtection Preview overwrote existing plan file'

    $updTok=$null; $updErr=$null
    $updAst=[Management.Automation.Language.Parser]::ParseFile((Join-Path $Source 'Update-GuardProtection.ps1'),[ref]$updTok,[ref]$updErr)
    $tryAst=@($updAst.FindAll({param($n) $n -is [Management.Automation.Language.TryStatementAst] -and $n.Extent.Text -match 'Read-ClaudeUpgradeReviewedPlan'},$true))[0]
    $readPlanAst=@($tryAst.Body.FindAll({param($n) $n -is [Management.Automation.Language.CommandAst] -and $n.Extent.Text -match 'Read-ClaudeUpgradeReviewedPlan'},$true))[0]
    $cimLoopAst=@($tryAst.Body.FindAll({param($n) $n -is [Management.Automation.Language.CommandAst] -and $n.Extent.Text -match 'Win32_Process'},$true))[0]
    Assert ($readPlanAst -and $cimLoopAst -and $readPlanAst.Extent.StartOffset -lt $cimLoopAst.Extent.StartOffset) 'Update-GuardProtection still reads $plan after Win32_Process loop'
}

# --- REV-MIN-06: claude-switch STUN reserved byte/length, Test-WebRTC warn, Invoke-CheckDetail Clash label ---
Check 'REV-MIN-06: claude-switch hardens STUN bounds, Test-WebRTC warn, and Clash Invoke-CheckDetail label' {
    $swTok=$null; $swErr=$null
    $swAst=[Management.Automation.Language.Parser]::ParseFile((Join-Path $Source 'claude-switch.ps1'),[ref]$swTok,[ref]$swErr)
    foreach($fnName in @('Get-StunPublicIP','Test-WebRTC','Invoke-CheckDetail')){
        $fn=@($swAst.FindAll({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $fnName},$true))[0]
        Assert ($null -ne $fn) ('Missing function: '+$fnName)
        . ([scriptblock]::Create($fn.Extent.Text))
    }

    if(-not ('CGStunMin06Loopback' -as [type])){
        Add-Type -TypeDefinition @'
using System; using System.Net; using System.Net.Sockets; using System.Threading;
public sealed class CGStunMin06Loopback : IDisposable {
    readonly UdpClient udp;
    public int Port { get; private set; }
    public CGStunMin06Loopback() { udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0)); udp.Client.ReceiveTimeout = 2000; Port = ((IPEndPoint)udp.Client.LocalEndPoint).Port; }
    public Thread Respond(string mode) {
        var t = new Thread(() => {
            try {
                IPEndPoint rem = null; byte[] req = udp.Receive(ref rem);
                byte[] r = new byte[mode == "trailing" ? 36 : 32];
                r[0]=0x01; r[1]=0x01; r[2]=0x00; r[3]=0x0C; r[4]=0x21; r[5]=0x12; r[6]=0xA4; r[7]=0x42;
                Array.Copy(req, 8, r, 8, 12);
                r[20]=0x00; r[21]=0x20; r[22]=0x00; r[23]=0x08;
                r[24]=(byte)(mode == "badreserved" ? 0x01 : 0x00); r[25]=0x01; r[26]=0x12; r[27]=0x34;
                r[28]=(byte)(198^0x21); r[29]=(byte)(51^0x12); r[30]=(byte)(100^0xA4); r[31]=(byte)(7^0x42);
                udp.Send(r, r.Length, rem);
            } catch {}
        });
        t.IsBackground = true; t.Start(); return t;
    }
    public void Dispose() { udp.Close(); }
}
'@
    }
    $srv=[CGStunMin06Loopback]::new()
    try{
        foreach($bad in @('trailing','badreserved')){
            $th=$srv.Respond($bad); $got=Get-StunPublicIP '127.0.0.1' $srv.Port 500; $th.Join(1000)|Out-Null
            Assert ($null -eq $got) ('Get-StunPublicIP accepted invalid STUN mode='+$bad+' got='+$got)
        }
        $thOk=$srv.Respond('ok'); $good=Get-StunPublicIP '127.0.0.1' $srv.Port 500; $thOk.Join(1000)|Out-Null
        Assert ($good -ceq '198.51.100.7') ('Expected 198.51.100.7, got '+$good)
    }finally{ $srv.Dispose() }

    function Get-StunPublicIP($s,$p){ $null }
    $w0=Test-WebRTC '198.51.100.7'
    Assert ($w0.code -ceq 'warn') ('Test-WebRTC returned '+$w0.code+' on empty STUN response')

    $trustPath='C:\stub-t'; $statePath='C:\stub-s'; $hasExplicitRoots=$false; $TZ_TARGET='UTC'
    function Read-SwitcherJson($p){ [pscustomobject]@{Mode='Clash'} }
    function Get-ProxyHealth($s,$t,[string]$StateRoot=''){ [pscustomobject]@{Healthy=$true;Config=[pscustomobject]@{Routes=@{code='ok';detail='ok'};Dns=@{code='ok';detail='ok'}}} }
    function Get-TunStatus{ @{up=$true;detail='ok'} }
    function Get-GuardStatus($b){ @{code='ok';detail='ok'} }
    function Get-Egress{ @{ip='';loc=''} }
    function Get-NetAdapterBinding{ @() }
    $det=@(Invoke-CheckDetail)
    Assert (@($det | Where-Object { $_ -ceq '代理内核=ok:Clash 专用代理路径正常' }).Count -eq 1) ('Invoke-CheckDetail wrong Clash label: '+($det -join ' | '))
}

# --- REV-MIN-07: GuardContinuity Unspecified $NowUtc at count=0, Read/Get ancestors, Policy codePath norm ---
Check 'REV-MIN-07: GuardContinuity validates NowUtc at count=0, safe ancestors on read, and normalizes codePath' {
    . (Join-Path $Source 'SwitcherHealth.ps1')
    . (Join-Path $Source 'GuardContinuity.ps1')

    $pol07=[pscustomobject]@{ConfirmSeconds=3;StaleSeconds=30;StartupGraceSeconds=60;WindowSeconds=1800;MinAttemptSeconds=120;MaxAttempts=3}
    $obs0=[pscustomobject]@{TaskEnabled=$true;TaskMatches=$true;IdentityVerified=$true;Maintenance='none';TaskState='Ready';TaskInstanceIds=@();TaskInstanceProcessId=0;Processes=@();Beat=$null}
    $unspec=[datetime]::SpecifyKind([datetime]'2026-01-01T12:00:00',[DateTimeKind]::Unspecified)
    $dec0=Resolve-ClaudeContinuityDecision $obs0 $null $unspec $pol07
    Assert ($dec0.Code -ceq 'clock-unverified') ('Expected clock-unverified for Unspecified NowUtc at count=0, got '+$dec0.Code)

    $jReal=New-IsoDir 'min07-real'; $jLink=Join-Path $work 'min07-junc'
    New-Item -ItemType Junction -Path $jLink -Target $jReal|Out-Null
    $rErr=''; try{ $null=Read-ClaudeGuardMaintenance -StateRoot (Join-Path $jLink 'sub') }catch{ $rErr=$_.Exception.Message }
    Assert ($rErr -match 'reparse point') ('Read-ClaudeGuardMaintenance followed junction ancestor: '+$rErr)
    $oErr=''; try{ $null=Get-ClaudeContinuityObservation -StateRoot (Join-Path $jLink 'sub') -Policy ([pscustomobject]@{TaskName='ClaudeBodyguard'}) }catch{ $oErr=$_.Exception.Message }
    Assert ($oErr -match 'reparse point') ('Get-ClaudeContinuityObservation followed junction ancestor: '+$oErr)

    $c07=New-IsoDir 'min07-c'; $t07=New-IsoDir 'min07-t'
    Copy-Item -LiteralPath (Join-Path $Source 'GuardContinuity.ps1') -Destination $c07 -Force
    $psExe=Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $pFile=Join-Path $t07 'guard-continuity-policy.json'
    Write-JsonNoBom $pFile @{Schema=1;Base=$t07;TaskName='ClaudeBodyguard';TaskShape=('A'*64);PowerShellPath=$psExe;GuardArguments=@('-NoProfile','-NonInteractive','-WindowStyle','Hidden','-ExecutionPolicy','Bypass','-File',(Join-Path $c07 'claude-bodyguard.ps1'));StaleSeconds=30;StartupGraceSeconds=60;ConfirmSeconds=3;StopSeconds=5;WindowSeconds=1800;MinAttemptSeconds=120;MaxAttempts=3}
    Write-JsonNoBom (Join-Path $t07 'guard-settings.json') @{ContinuityModuleHash=(Get-Sha (Join-Path $c07 'GuardContinuity.ps1'));ContinuityPolicyHash=(Get-Sha $pFile)}
    $pLoaded=Read-ClaudeContinuityPolicy -CodeRoot ($c07 + '\') -TrustRoot $t07
    Assert ($pLoaded.TaskName -ceq 'ClaudeBodyguard') 'Read-ClaudeContinuityPolicy failed with trailing backslash on CodeRoot'
}

# --- REV-MIN-08: Scripts reuse Open-ClaudeSealedModuleStream -CaseSensitiveHash after SwitcherHealth ---
Check 'REV-MIN-08: Scripts reuse SwitcherHealth Open-ClaudeSealedModuleStream -CaseSensitiveHash' {
    $d08=New-IsoDir 'min08'
    foreach($n in @('Start-ClaudeProtected.ps1','Start-ClaudeFirefox.ps1','Verify-ClaudeClashRoute.ps1','GuardContext.ps1','GuardRuntime.ps1','InstallBinding.ps1','SwitcherHealth.ps1','FirefoxProxy.ps1','ClashProxy.ps1','ClashService.ps1','ClaudeEntry.ps1','GuardBoundary.ps1','GuardContinuity.ps1','GuardAdmission.ps1','GuardEnrollment.ps1','Update-GuardProtection.ps1','claude-switch.ps1')){
        Copy-Item -LiteralPath (Join-Path $Source $n) -Destination $d08 -Force
    }
    # Tamper ClaudeEntry.ps1 while SwitcherHealth.ps1 is valid -> entry script must emit Open-ClaudeSealedModuleStream error ('Module source seal differs')
    [IO.File]::WriteAllText((Join-Path $d08 'ClaudeEntry.ps1'),'# tampered',(New-Object Text.UTF8Encoding($false)))
    Write-JsonNoBom (Join-Path $d08 'guard-settings.json') @{
        GuardContextModuleHash=(Get-Sha (Join-Path $d08 'GuardContext.ps1'))
        GuardRuntimeModuleHash=(Get-Sha (Join-Path $d08 'GuardRuntime.ps1'))
        InstallBindingModuleHash=(Get-Sha (Join-Path $d08 'InstallBinding.ps1'))
        SwitcherHealthModuleHash=(Get-Sha (Join-Path $d08 'SwitcherHealth.ps1'))
        FirefoxProxyModuleHash=(Get-Sha (Join-Path $d08 'FirefoxProxy.ps1'))
        ClaudeEntryModuleHash=('0'*64)
        BoundaryModuleHash=('0'*64)
        ClashModuleHash=(Get-Sha (Join-Path $d08 'ClashProxy.ps1'))
        ClashServiceModuleHash=(Get-Sha (Join-Path $d08 'ClashService.ps1'))
        AdmissionModuleHash=(Get-Sha (Join-Path $d08 'GuardAdmission.ps1'))
        EnrollmentModuleHash=(Get-Sha (Join-Path $d08 'GuardEnrollment.ps1'))
    }
    $rProt=Run-PsChild @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',(Join-Path $d08 'Start-ClaudeProtected.ps1'),'-ValidateOnly','-Base',$d08)
    Assert ($rProt.ExitCode -ne 0 -and $rProt.Stderr -match 'Module source seal differs') ('Start-ClaudeProtected did not delegate to Open-ClaudeSealedModuleStream: '+$rProt.Stderr)

    $rFx=Run-PsChild @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',(Join-Path $d08 'Start-ClaudeFirefox.ps1'),'-ValidateOnly','-Base',$d08)
    Assert ($rFx.ExitCode -ne 0 -and $rFx.Stderr -match 'Module source seal differs') ('Start-ClaudeFirefox did not delegate to Open-ClaudeSealedModuleStream: '+$rFx.Stderr)

    $vOut=Run-PsChild @('-NoProfile','-NonInteractive','-Command',("`$r=& '$(Join-Path $d08 'Verify-ClaudeClashRoute.ps1')' -Base '$d08'; `$r|ConvertTo-Json -Compress"))
    $vObj=$vOut.Stdout.Trim()|ConvertFrom-Json
    Assert (-not $vObj.Healthy -and $vObj.Detail -match 'Module source seal (?:missing|differs)') ('Verify-ClaudeClashRoute did not delegate to Open-ClaudeSealedModuleStream: '+$vOut.Stdout)

    # Verify Update-GuardProtection delegates post-SwitcherHealth opens to Open-ClaudeSealedModuleStream
    Write-JsonNoBom (Join-Path $d08 'guard-settings.json') @{
        GuardContextModuleHash=('0'*64)
        SwitcherHealthModuleHash=(Get-Sha (Join-Path $d08 'SwitcherHealth.ps1'))
    }
    $rUpd=Run-PsChild @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',(Join-Path $d08 'Update-GuardProtection.ps1'),'-Action','Status','-Base',$d08)
    Assert ($rUpd.ExitCode -ne 0 -and $rUpd.Stderr -match 'Module source seal differs') ('Update-GuardProtection did not delegate to Open-ClaudeSealedModuleStream: '+$rUpd.Stderr)

    # Verify FirefoxProxy delegates to Open-ClaudeSealedModuleStream when SwitcherHealth is loaded
    $rFp=Run-PsChild @('-NoProfile','-NonInteractive','-Command',("`$ErrorActionPreference='Stop'; . '$(Join-Path $d08 'SwitcherHealth.ps1')'; . '$(Join-Path $d08 'FirefoxProxy.ps1')'; Invoke-ClaudeClashCheck ([pscustomobject]@{ClashModuleHash=('0'*64)}) 'Full' `$null"))
    Assert ($rFp.ExitCode -ne 0 -and $rFp.Stderr -match 'Module source seal differs') ('FirefoxProxy did not delegate to Open-ClaudeSealedModuleStream: '+$rFp.Stderr)
}

$summary=[pscustomobject]@{Tag=$Tag;Passed=(@($rows|Where-Object {-not $_.Passed}).Count -eq 0);Assertions=$rows.ToArray();ProductionActions=0;PublicRequests=0}
$summary|ConvertTo-Json -Depth 8|Set-Content -LiteralPath (Join-Path $OutputRoot ($Tag+'.json')) -Encoding UTF8
$summary|Select-Object Tag,Passed,@{n='Count';e={$rows.Count}}|ConvertTo-Json -Compress
if(-not $summary.Passed){$rows|Where-Object {-not $_.Passed}|ForEach-Object {Write-Output ($_.Name+': '+$_.Error)};exit 1}
