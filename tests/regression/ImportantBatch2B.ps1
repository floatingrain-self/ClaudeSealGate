param([Parameter(Mandatory=$true)][string]$Source,[Parameter(Mandatory=$true)][string]$OutputRoot,[string]$Tag='test',[string]$SnapshotPath='')
# Offline regression suite for Batch 2B Important fixes: IMP-03, IMP-04, IMP-15..IMP-17, IMP-21..IMP-26.
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot '..\..\scripts\Project.ps1')
$OutputRoot=Initialize-CGRegressionOutput $OutputRoot $Tag $Source
$projRoot=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
$native=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'

$results=New-Object Collections.Generic.List[object]
function Assert($Value,[string]$Text){if(-not $Value){throw $Text}}
function Check([string]$Name,[scriptblock]$Body){$sw=[Diagnostics.Stopwatch]::StartNew();try{& $Body;$results.Add(@{Name=$Name;Passed=$true;ElapsedMs=[math]::Round($sw.Elapsed.TotalMilliseconds,1)})}catch{$results.Add(@{Name=$Name;Passed=$false;Error=$_.Exception.Message;ElapsedMs=[math]::Round($sw.Elapsed.TotalMilliseconds,1)})}}
function New-IsolatedDir([string]$Name){
    $d=Join-Path $OutputRoot ($Name+'-'+[guid]::NewGuid().ToString('N').Substring(0,8))
    New-Item -ItemType Directory -Path $d -Force|Out-Null
    $d
}

# --- IMP-03: Write-SwitcherJson rejects hard links / junctions & leaks zero .tmp ---
Check 'IMP-03: Write-SwitcherJson refuses hard links and junctions without overwriting sentinel or leaking .tmp' {
    . (Join-Path $Source 'SwitcherHealth.ps1')
    $d=New-IsolatedDir 'i03'
    $sentinel=Join-Path $d 'sentinel.txt'
    $target=Join-Path $d 'target.json'
    [IO.File]::WriteAllText($sentinel,'KEEP_ME',(New-Object Text.UTF8Encoding($false)))
    $null=& cmd.exe /c mklink /H "$target" "$sentinel" 2>&1
    Assert ($LASTEXITCODE -eq 0 -and (Test-Path -LiteralPath $target -PathType Leaf)) 'Failed to create NTFS hard link fixture'

    $threw=$false
    try{Write-SwitcherJson $target @{ Tamper=$true }}catch{$threw=$true}
    Assert $threw 'Write-SwitcherJson overwrote hard-linked target'
    Assert (([IO.File]::ReadAllText($sentinel)) -ceq 'KEEP_ME') 'Hard-linked sentinel was altered'
    Assert (@(Get-ChildItem -LiteralPath $d -Filter '*.tmp' -Force).Count -eq 0) 'Temporary files leaked after hard-link refusal'

    $jTarget=New-IsolatedDir 'i03-jtarget'
    $jLink=Join-Path $d 'jlink'
    New-Item -ItemType Junction -Path $jLink -Target $jTarget|Out-Null
    $threwJ=$false
    try{Write-SwitcherJson (Join-Path $jLink 'out.json') @{ Y=2 }}catch{$threwJ=$true}
    Assert ($threwJ -and -not (Test-Path -LiteralPath (Join-Path $jTarget 'out.json'))) 'Write-SwitcherJson wrote through junction directory'
}

# --- IMP-04: GuardRuntime checks ancestors before CreateDirectory & rotates hidden >1MB log safely ---
Check 'IMP-04: GuardRuntime refuses junction ancestors before directory creation and rotates hidden >1MB log' {
    . (Join-Path $Source 'GuardContext.ps1')
    . (Join-Path $Source 'GuardRuntime.ps1')
    . (Join-Path $Source 'InstallBinding.ps1')

    $base=New-IsolatedDir 'i04-jbase'
    $jTarget=New-IsolatedDir 'i04-jtarget'
    $jParent=Join-Path $base 'jstate'
    New-Item -ItemType Junction -Path $jParent -Target $jTarget|Out-Null
    $badState=Join-Path $jParent 'nested\deep'
    $cDir=New-IsolatedDir 'i04-c'; $tDir=New-IsolatedDir 'i04-t'; $uDir=New-IsolatedDir 'i04-u'
    $jBlocked=$false
    try{
        $null=New-ClaudeGuardBootstrapContext -CodeRoot $cDir -TrustRoot $tDir -StateRoot $badState -UserDataRoot $uDir `
            -InstallBinding (New-CGInstallBinding -CodeRoot $cDir -TrustRoot $tDir -StateRoot $badState -UserDataRoot $uDir -ReleaseId 'rel04' -PackageId ('a'*32))
    }catch{$jBlocked=$true}
    Assert ($jBlocked -and -not (Test-Path -LiteralPath (Join-Path $jTarget 'nested'))) 'Bootstrap created directory under junction StateRoot ancestor'

    $sc=New-IsolatedDir 'i04-sc'; $st=New-IsolatedDir 'i04-st'; $ss=New-IsolatedDir 'i04-ss'; $su=New-IsolatedDir 'i04-su'
    $ctx=New-ClaudeGuardContext -CodeRoot $sc -TrustRoot $st -StateRoot $ss -UserDataRoot $su -InstallBinding (New-CGInstallBinding -CodeRoot $sc -TrustRoot $st -StateRoot $ss -UserDataRoot $su -ReleaseId 'rel04b' -PackageId ('b'*32))
    $logPath=Join-Path $ss 'bodyguard.log'
    [IO.File]::WriteAllText($logPath,('X'*1100000),(New-Object Text.UTF8Encoding($false)))
    (Get-Item -LiteralPath $logPath -Force).Attributes=[IO.FileAttributes]::Hidden
    Write-ClaudeGuardRuntimeLog -Context $ctx -Event 'rot-check' -Data @{ Ok=$true }
    $prevPath=Join-Path $ss 'bodyguard.log.previous'
    Assert ((Test-Path -LiteralPath $prevPath) -and (Get-Item -LiteralPath $prevPath -Force).Length -gt 1000000) 'Hidden >1MB log did not rotate'
    Assert (((Get-Item -LiteralPath $logPath -Force).Length -lt 10000) -and (([IO.File]::ReadAllText($logPath)) -match 'rot-check')) 'Fresh log not created after rotation'

    Remove-Item -LiteralPath $logPath -Force
    New-Item -ItemType Directory -Path $logPath -Force|Out-Null
    $dirBlocked=$false
    try{Write-ClaudeGuardRuntimeLog -Context $ctx -Event 'dir-check' -Data @{}}catch{$dirBlocked=$true}
    Assert $dirBlocked 'Directory bodyguard.log target was not rejected'
}

# --- IMP-15: QuietHost sets assigned = true only after IsProcessInJob succeeds ---
Check 'IMP-15: QuietHost marks job assigned only after IsProcessInJob verification succeeds' {
    $csc=Join-Path $env:SystemRoot 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
    Assert (Test-Path -LiteralPath $csc -PathType Leaf) 'Missing 64-bit csc.exe'
    $d15=New-IsolatedDir 'i15-qh'
    $c15=Join-Path $d15 'code'; $s15=Join-Path $d15 'state'
    New-Item -ItemType Directory -Path $c15,$s15 -Force|Out-Null
    $w15=Join-Path $c15 'Watch-ClaudeGuard.ps1'
    [IO.File]::WriteAllText($w15,"Write-Output 'alive'; exit 0`r`n",(New-Object Text.UTF8Encoding($true)))
    $w15Sha=(Get-FileHash -LiteralPath $w15 -Algorithm SHA256).Hash
    $b15=Join-Path $d15 'Bindings.cs'
    $qC=$c15.Replace('"','""'); $qS=$s15.Replace('"','""')
    [IO.File]::WriteAllText($b15,('internal static class Bindings { internal const string CodeRoot=@"'+$qC+'"; internal const string StateRoot=@"'+$qS+'"; internal const string ScriptSha256="'+$w15Sha+'"; internal const int BudgetMs=10000; }'),(New-Object Text.UTF8Encoding($true)))
    $exe15=Join-Path $c15 'ClaudeGuardWatchdogHost.exe'
    $cOut=& $csc /nologo /target:winexe /r:System.Runtime.Serialization.dll /out:$exe15 $b15 (Join-Path $projRoot 'src\continuity\QuietHost.cs') 2>&1
    Assert ($LASTEXITCODE -eq 0 -and (Test-Path -LiteralPath $exe15 -PathType Leaf)) ('QuietHost compile failed: '+($cOut -join ' '))
    $p15=Start-Process -FilePath $exe15 -NoNewWindow -Wait -PassThru
    $rc15=Get-Content -LiteralPath (Join-Path $s15 'guard-watchdog-host-status.json') -Raw -Encoding UTF8|ConvertFrom-Json
    Assert ($p15.ExitCode -eq 0 -and $rc15.Code -ceq 'child-exit' -and $rc15.ChildPid -gt 0 -and $rc15.FinalExitCode -eq 0 -and $rc15.ChildExitVerified -eq $true -and $rc15.OutputDrainCompleted -eq $true) ('QuietHost job launch failed: exit='+$p15.ExitCode+' code='+$rc15.Code+' drain='+$rc15.OutputDrainCompleted)
}

# --- IMP-16: QuietHost and GuardContinuity harden ancestors, history dir, and .previous targets ---
Check 'IMP-16: QuietHost and GuardContinuity enforce ancestor, .previous, and history junction checks' {
    $csc=Join-Path $env:SystemRoot 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
    $d16=New-IsolatedDir 'i16-qh'
    $c16q=Join-Path $d16 'code'; $s16Real=Join-Path $d16 'state-real'; $s16Junc=Join-Path $d16 'state-junc'
    New-Item -ItemType Directory -Path $c16q,$s16Real -Force|Out-Null
    $w16=Join-Path $c16q 'Watch-ClaudeGuard.ps1'
    [IO.File]::WriteAllText($w16,"exit 0`r`n",(New-Object Text.UTF8Encoding($true)))
    $w16Sha=(Get-FileHash -LiteralPath $w16 -Algorithm SHA256).Hash
    $sentinelPrev=Join-Path $d16 'sentinel-prev.txt'
    [IO.File]::WriteAllText($sentinelPrev,'KEEP_PREV',(New-Object Text.UTF8Encoding($false)))
    $prevSha=(Get-FileHash -LiteralPath $sentinelPrev -Algorithm SHA256).Hash
    $prevPath=Join-Path $s16Real 'guard-watchdog-host-status.json.previous'
    $null=& cmd.exe /c mklink /H "$prevPath" "$sentinelPrev" 2>&1
    Assert ($LASTEXITCODE -eq 0 -and (Test-Path -LiteralPath $prevPath -PathType Leaf)) 'Failed to hardlink .previous receipt'

    $b16a=Join-Path $d16 'BindingsPrev.cs'
    $qC16=$c16q.Replace('"','""'); $qS16=$s16Real.Replace('"','""')
    [IO.File]::WriteAllText($b16a,('internal static class Bindings { internal const string CodeRoot=@"'+$qC16+'"; internal const string StateRoot=@"'+$qS16+'"; internal const string ScriptSha256="'+$w16Sha+'"; internal const int BudgetMs=10000; }'),(New-Object Text.UTF8Encoding($true)))
    $exe16a=Join-Path $c16q 'HostPrevTest.exe'
    $null=& $csc /nologo /target:winexe /r:System.Runtime.Serialization.dll /out:$exe16a $b16a (Join-Path $projRoot 'src\continuity\QuietHost.cs') 2>&1
    $pPrev=Start-Process -FilePath $exe16a -NoNewWindow -Wait -PassThru
    Assert ($pPrev.ExitCode -ne 0 -and ((Get-FileHash -LiteralPath $sentinelPrev -Algorithm SHA256).Hash -ceq $prevSha)) ('QuietHost accepted hardlinked .previous receipt: exit='+$pPrev.ExitCode)

    New-Item -ItemType Junction -Path $s16Junc -Target $s16Real|Out-Null
    $b16b=Join-Path $d16 'BindingsJunc.cs'
    $qS16J=(Join-Path $s16Junc 'sub').Replace('"','""')
    [IO.File]::WriteAllText($b16b,('internal static class Bindings { internal const string CodeRoot=@"'+$qC16+'"; internal const string StateRoot=@"'+$qS16J+'"; internal const string ScriptSha256="'+$w16Sha+'"; internal const int BudgetMs=10000; }'),(New-Object Text.UTF8Encoding($true)))
    $exe16b=Join-Path $c16q 'HostJuncTest.exe'
    $null=& $csc /nologo /target:winexe /r:System.Runtime.Serialization.dll /out:$exe16b $b16b (Join-Path $projRoot 'src\continuity\QuietHost.cs') 2>&1
    $pJunc=Start-Process -FilePath $exe16b -NoNewWindow -Wait -PassThru
    Assert ($pJunc.ExitCode -ne 0 -and -not (Test-Path -LiteralPath (Join-Path $s16Real 'sub'))) ('QuietHost traversed junction ancestor: exit='+$pJunc.ExitCode)

    $c16=New-IsolatedDir 'i16-maint'
    Get-ChildItem -LiteralPath $Source -File | Copy-Item -Destination (Join-Path $c16 $n) -Force
    . (Join-Path $Source 'SwitcherHealth.ps1')
    . (Join-Path $Source 'GuardContinuity.ps1')
    $taskXml='<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"><Settings><Enabled>true</Enabled></Settings></Task>'
    $shape=Get-ClaudeContinuityTaskShape $taskXml
    $pol=[pscustomobject]@{
        Schema=1; Base=$c16; TaskName=('ClaudeGuardFixture-'+('c'*32)); TaskShape=$shape
        PowerShellPath=$native
        GuardArguments=@('-NoProfile','-NonInteractive','-WindowStyle','Hidden','-ExecutionPolicy','Bypass','-File',(Join-Path $c16 'claude-bodyguard.ps1'))
        StaleSeconds=15; StartupGraceSeconds=15; ConfirmSeconds=2; StopSeconds=5; WindowSeconds=300; MinAttemptSeconds=10; MaxAttempts=2
    }
    $polPath=Join-Path $c16 'guard-continuity-policy.json'
    Write-SwitcherJson $polPath $pol
    $srcs=@('GuardContext.ps1','GuardRuntime.ps1','InstallBinding.ps1','GuardContracts.ps1','GuardStateStore.ps1','GuardModuleLoader.ps1','GuardCoordination.ps1','GuardQuery.ps1','GuardStateQuery.ps1','GuardMaintenanceQuery.ps1','GuardContinuity.ps1','Watch-ClaudeGuard.ps1','Set-GuardMaintenance.ps1','claude-bodyguard.ps1')|ForEach-Object {
        [pscustomobject]@{Name=$_; Hash=(Get-FileHash -LiteralPath (Join-Path $c16 $_) -Algorithm SHA256).Hash}
    }
    Write-SwitcherJson (Join-Path $c16 'protected-claude.json') ([pscustomobject]@{Sources=@($srcs)})
    Write-SwitcherJson (Join-Path $c16 'guard-settings.json') ([pscustomobject]@{
        ContinuityModuleHash=(Get-FileHash -LiteralPath (Join-Path $c16 'GuardContinuity.ps1') -Algorithm SHA256).Hash
        ContinuityPolicyHash=(Get-FileHash -LiteralPath $polPath -Algorithm SHA256).Hash
    })
    $taskXmlHash=Get-ClaudeContinuityHash ([Text.Encoding]::Unicode.GetBytes($taskXml))
    Write-SwitcherJson (Join-Path $c16 'guard-maintenance.json') ([pscustomobject]@{
        Schema=1; Base=$c16; Id=('a'*32); Status='closed'; BeforeEnabled=$true; TaskShape=$shape; TaskXml=$taskXml; TaskXmlHash=$taskXmlHash
    })
    $histOutside=New-IsolatedDir 'i16-outside'
    New-Item -ItemType Junction -Path (Join-Path $c16 'guard-maintenance-history') -Target $histOutside|Out-Null

    $cmd="
        `$ErrorActionPreference='Stop'
        . '" + (Join-Path $c16 'SwitcherHealth.ps1') + "'
        . '" + (Join-Path $c16 'GuardContinuity.ps1') + "'
        function Get-ScheduledTask{param(`$TaskName,`$TaskPath) [pscustomobject]@{Settings=[pscustomobject]@{Enabled=`$true}}}
        function Export-ScheduledTask{param(`$TaskName,`$TaskPath) (Get-Content -LiteralPath (Join-Path '$c16' 'guard-maintenance.json') -Raw -Encoding UTF8|ConvertFrom-Json).TaskXml}
        function Assert-ClaudeContinuityClientQuiescence{param(`$Base)}
        Invoke-ClaudeGuardMaintenance '$c16' Pause
    "
    $savedEap=$ErrorActionPreference; $ErrorActionPreference='Continue'
    try{$out=& $native -NoProfile -NonInteractive -Command $cmd 2>&1|Out-String; $code=$LASTEXITCODE}finally{$ErrorActionPreference=$savedEap}
    Assert ($code -ne 0 -and $out -match 'Linked maintenance history refused|traverses a reparse point' -and @(Get-ChildItem -LiteralPath $histOutside -Force).Count -eq 0) ('Junction maintenance history was not refused: '+$out)
}

# --- IMP-17: Enter-ClaudeAdmissionLock -StateRoot is cross-process exclusive per StateRoot & re-entrant ---
Check 'IMP-17: Enter-ClaudeAdmissionLock enforces per-StateRoot cross-process lock and same-process re-entrancy' {
    . (Join-Path $Source 'GuardContext.ps1')
    . (Join-Path $Source 'SwitcherHealth.ps1')
    . (Join-Path $Source 'InstallBinding.ps1')
    $s1=New-IsolatedDir 'i17-s1'; $s2=New-IsolatedDir 'i17-s2'
    $c1=New-IsolatedDir 'i17-c1'; $t1=New-IsolatedDir 'i17-t1'; $u1=New-IsolatedDir 'i17-u1'
    $ctx=New-ClaudeGuardContext -CodeRoot $c1 -TrustRoot $t1 -StateRoot $s1 -UserDataRoot $u1 -InstallBinding (New-CGInstallBinding -CodeRoot $c1 -TrustRoot $t1 -StateRoot $s1 -UserDataRoot $u1 -ReleaseId 'rel17' -PackageId ('d'*32))
    Assert ((Resolve-ClaudeGuardPath -Context $ctx -Kind State -Name '.claude-admission.lock') -ceq (Join-Path $s1 '.claude-admission.lock')) '.claude-admission.lock missing from State allowlist'

    $l1=Enter-ClaudeAdmissionLock -StateRoot $s1
    try{
        $l2=Enter-ClaudeAdmissionLock -StateRoot $s1
        $l2.ReleaseMutex(); $l2.Dispose()

        $probeSame="`$ErrorActionPreference='Stop'; . '" + (Join-Path $Source 'SwitcherHealth.ps1') + "'; `$x=Enter-ClaudeAdmissionLock -StateRoot '$s1'; `$x.ReleaseMutex(); `$x.Dispose(); 'ACQUIRED'"
        $savedEap=$ErrorActionPreference; $ErrorActionPreference='Continue'
        try{$rSame=(& $native -NoProfile -NonInteractive -Command $probeSame 2>&1|Out-String); $cSame=$LASTEXITCODE}finally{$ErrorActionPreference=$savedEap}
        Assert ($cSame -ne 0 -and $rSame -match 'active') ('Child process bypassed StateRoot lock: '+$rSame)

        $probeOther="`$ErrorActionPreference='Stop'; . '" + (Join-Path $Source 'SwitcherHealth.ps1') + "'; `$x=Enter-ClaudeAdmissionLock -StateRoot '$s2'; `$x.ReleaseMutex(); `$x.Dispose(); 'OTHER_OK'"
        $rOther=(& $native -NoProfile -NonInteractive -Command $probeOther 2>&1|Out-String).Trim()
        Assert ($LASTEXITCODE -eq 0 -and $rOther -match 'OTHER_OK') ('Independent StateRoot collided on lock: '+$rOther)
    }finally{
        $l1.ReleaseMutex(); $l1.Dispose()
    }

    $probeAfter="`$ErrorActionPreference='Stop'; . '" + (Join-Path $Source 'SwitcherHealth.ps1') + "'; `$x=Enter-ClaudeAdmissionLock -StateRoot '$s1'; `$x.ReleaseMutex(); `$x.Dispose(); 'RELEASED_OK'"
    $rAfter=(& $native -NoProfile -NonInteractive -Command $probeAfter 2>&1|Out-String).Trim()
    Assert ($LASTEXITCODE -eq 0 -and $rAfter -match 'RELEASED_OK') ('Lock was not released properly: '+$rAfter)
}

# --- IMP-21: SwitcherUI Card mode marks only $CheckId pending/unknown ---
Check 'IMP-21: SwitcherUI Card mode marks only CheckId pending and preserves prerequisite cards on launch failure' {
    $fix=New-IsolatedDir 'i21-ui'
    Get-ChildItem -LiteralPath $Source -File|Copy-Item -Destination $fix
    [IO.File]::WriteAllText((Join-Path $fix 'guard-settings.json'),([pscustomobject]@{GuardMaintenanceQueryModuleHash=(Get-FileHash -LiteralPath (Join-Path $fix 'GuardMaintenanceQuery.ps1') -Algorithm SHA256).Hash}|ConvertTo-Json -Compress),(New-Object Text.UTF8Encoding($false)))
    $body=[IO.File]::ReadAllText((Join-Path $fix 'SwitcherUI.ps1'),[Text.Encoding]::UTF8)
    $body=$body.Replace('$win.Show();', '$win.WindowStartupLocation="Manual";$win.ShowActivated=$false;$win.ShowInTaskbar=$false;$win.Left=-32000;$win.Top=-32000;$win.Show();')
    $driver=@'
    foreach($id in @('guard','core','tun','routes','dns','ipv6')){
        $rec=@($script:Records|Where-Object Id -eq $id)[0]; $rec.State='pass'; $rec.Value='ok'
    }
    function Start-DashboardProcess{param($FilePath,$ArgumentList,[switch]$NoNewWindow,[switch]$PassThru,[string]$RedirectStandardError)
        [pscustomobject]@{Id=999;HasExited=$true;ExitCode=0}
    }
    Begin-Probe -Mode Card -CheckId webrtc
    $pendStates=@{}
    foreach($id in @('guard','core','tun','routes','dns','ipv6','webrtc')){
        $pendStates[$id]=(@($script:Records|Where-Object Id -eq $id)[0]).State
    }
    $jobTargets=@($script:CurrentJob.Targets)
    $script:CurrentJob=$null
    function Start-DashboardProcess{param($FilePath,$ArgumentList,[switch]$NoNewWindow,[switch]$PassThru,[string]$RedirectStandardError) throw 'launch-fail' }
    Begin-Probe -Mode Card -CheckId webrtc
    $failStates=@{}
    foreach($id in @('guard','core','tun','routes','dns','ipv6','webrtc')){
        $failStates[$id]=(@($script:Records|Where-Object Id -eq $id)[0]).State
    }
    [pscustomobject]@{Pending=$pendStates;Targets=$jobTargets;OnFail=$failStates}|ConvertTo-Json -Depth 5|Set-Content -LiteralPath (Join-Path $InstallBase 'imp21.json') -Encoding UTF8
    $win.Close(); exit 0
'@
    Assert ($body.Contains('$win.Close();exit 0')) 'UI test anchor missing'
    $body=$body.Replace('$win.Close();exit 0',$driver)
    [IO.File]::WriteAllText((Join-Path $fix 'SwitcherUI.ps1'),$body,(New-Object Text.UTF8Encoding($true)))
    $savedEap=$ErrorActionPreference; $ErrorActionPreference='Continue'
    try{& $native -NoProfile -STA -File (Join-Path $fix 'SwitcherUI.ps1') -RenderOnly -InstallBase $fix -SnapshotPath $SnapshotPath -PreviewWidth 1000 -PreviewHeight 700 2>&1|Out-Null}finally{$ErrorActionPreference=$savedEap}
    $outPath=Join-Path $fix 'imp21.json'
    Assert (Test-Path -LiteralPath $outPath -PathType Leaf) 'SwitcherUI IMP-21 driver produced no output'
    $res=Get-Content -LiteralPath $outPath -Raw -Encoding UTF8|ConvertFrom-Json
    Assert ($res.Pending.webrtc -ceq 'pending' -and $res.Pending.dns -ceq 'pass' -and $res.Pending.ipv6 -ceq 'pass' -and $res.Pending.routes -ceq 'pass') 'Card mode overwrote prerequisite cards to pending'
    Assert (@($res.Targets).Count -eq 1 -and $res.Targets[0] -ceq 'webrtc') 'CurrentJob.Targets included prerequisite cards'
    Assert ($res.OnFail.webrtc -ceq 'unknown' -and $res.OnFail.dns -ceq 'pass' -and $res.OnFail.ipv6 -ceq 'pass') 'Card launch failure wiped prerequisite cards'
}

# --- IMP-22: DashboardRtcProbe uses $Initial.ProxyPort dynamically instead of hardcoded 17897 ---
Check 'IMP-22: DashboardRtcProbe dials Initial.ProxyPort instead of hardcoded 17897' {
    $rtcPath=Join-Path $Source 'DashboardRtcProbe.ps1'
    $rTokens=$null; $rErr=$null
    $null=[Management.Automation.Language.Parser]::ParseFile($rtcPath,[ref]$rTokens,[ref]$rErr)
    Assert (@($rErr).Count -eq 0) 'DashboardRtcProbe.ps1 parse errors'
    Assert (@($rTokens|Where-Object { $_.Kind -eq 'Number' -and $_.Value -eq 17897 }).Count -eq 0) 'Hardcoded 17897 literal still present in DashboardRtcProbe.ps1'

    $listener=[Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,0)
    $listener.Start()
    $port=([Net.IPEndPoint]$listener.LocalEndpoint).Port
    Assert ($port -ne 17897) 'Ephemeral port unexpectedly hit 17897'
    $psChild=$null
    try{
        $psChild=[PowerShell]::Create()
        [void]$psChild.AddScript({
            param($RtcPath,$Port,$CancelPath)
            . $RtcPath
            function Read-DashboardRtcAdmission($Context){ [pscustomobject]@{Admission=[pscustomobject]@{UdpAllowed=$true};Identity='id1'} }
            function Test-DashboardRtcSameIdentity($a,$b){ $true }
            $init=[pscustomobject]@{ProxyPort=$Port;Admission=[pscustomobject]@{UdpAllowed=$true};Identity='id1'}
            Get-DashboardRtcStunAddress $init 'ctx' $CancelPath
        }).AddArgument($rtcPath).AddArgument($port).AddArgument((Join-Path (New-IsolatedDir 'i22') 'cancel'))
        $async=$psChild.BeginInvoke()
        $acceptTask=$listener.AcceptTcpClientAsync()
        Assert ($acceptTask.Wait(4000)) ('Get-DashboardRtcStunAddress did not connect to dynamic ProxyPort '+$port)
        if($acceptTask.IsCompleted -and -not $acceptTask.IsFaulted){
            $cli=$acceptTask.Result
            try{
                $ns=$cli.GetStream()
                $ns.ReadTimeout=1000
                $buf=New-Object byte[] 1024
                try{$null=$ns.Read($buf,0,$buf.Length)}catch{}
                $resp=[Text.Encoding]::ASCII.GetBytes("HTTP/1.1 502 Bad Gateway`r`nConnection: close`r`n`r`n")
                $ns.Write($resp,0,$resp.Length); $ns.Flush()
                $ns.Dispose()
            }catch{}finally{try{$cli.Close()}catch{}}
        }
        [void]$psChild.EndInvoke($async)
    }finally{
        if($psChild){$psChild.Dispose()}
        $listener.Stop()
    }
}

# --- IMP-23: New-DashboardPaths rejects partial, case-duplicate, nested, and reparse roots ---
Check 'IMP-23: New-DashboardPaths rejects partial, case-duplicate, nested, and junction roots' {
    . (Join-Path $Source 'DashboardPaths.ps1')
    $b=New-IsolatedDir 'i23'
    $d1=New-IsolatedDir 'i23-1'; $d2=New-IsolatedDir 'i23-2'; $d3=New-IsolatedDir 'i23-3'

    $partial=$false
    try{$null=New-DashboardPaths -InstallBase $b -CodeRoot $d1 -TrustRoot $d2}catch{$partial=$true}
    Assert $partial 'Accepted partial explicit roots'

    $caseDup=$false
    try{$null=New-DashboardPaths -CodeRoot $d1 -TrustRoot $d1.ToUpperInvariant() -StateRoot $d2 -UserDataRoot $d3}catch{$caseDup=$true}
    Assert $caseDup 'Accepted case-differing duplicate explicit roots'

    $nestedSub=Join-Path $d1 'nested-state'
    New-Item -ItemType Directory -Path $nestedSub -Force|Out-Null
    $nested=$false
    try{$null=New-DashboardPaths -CodeRoot $d1 -TrustRoot $d2 -StateRoot $nestedSub -UserDataRoot $d3}catch{$nested=$true}
    Assert $nested 'Accepted nested explicit roots'

    $jTarget=New-IsolatedDir 'i23-jt'
    $jRoot=Join-Path $b 'jroot'
    New-Item -ItemType Junction -Path $jRoot -Target $jTarget|Out-Null
    $juncRej=$false
    try{$null=New-DashboardPaths -InstallBase $jRoot}catch{$juncRej=$true}
    Assert $juncRej 'Accepted junction InstallBase'
}

# --- IMP-24: Read-Job forces final snapshot read on exit even within the same NTFS timestamp tick ---
Check 'IMP-24: SwitcherUI Read-Job catches terminal snapshot completed within identical LastWriteTimeUtc.Ticks' {
    $fix=New-IsolatedDir 'i24-ui'
    Get-ChildItem -LiteralPath $Source -File|Copy-Item -Destination $fix
    [IO.File]::WriteAllText((Join-Path $fix 'guard-settings.json'),([pscustomobject]@{GuardMaintenanceQueryModuleHash=(Get-FileHash -LiteralPath (Join-Path $fix 'GuardMaintenanceQuery.ps1') -Algorithm SHA256).Hash}|ConvertTo-Json -Compress),(New-Object Text.UTF8Encoding($false)))
    $body=[IO.File]::ReadAllText((Join-Path $fix 'SwitcherUI.ps1'),[Text.Encoding]::UTF8)
    $body=$body.Replace('$win.Show();', '$win.WindowStartupLocation="Manual";$win.ShowActivated=$false;$win.ShowInTaskbar=$false;$win.Left=-32000;$win.Top=-32000;$win.Show();')
    $driver=@'
    $jDir=Join-Path $InstallBase 'job-tick'
    New-Item -ItemType Directory -Path $jDir -Force|Out-Null
    $runId=('f'*32)
    $snapPath=Join-Path $jDir 'snapshot.json'
    $snap1=New-DashboardSnapshot $runId 'Local'
    $snap1.Status='running'
    Write-DashboardJson $snapPath $snap1
    $fixedUtc=[IO.File]::GetLastWriteTimeUtc($snapPath)

    $proc=[pscustomobject]@{Id=888;HasExited=$false;ExitCode=0}
    $proc|Add-Member ScriptMethod Refresh {}
    $job=@{Id=$runId;Mode='Local';Directory=$jDir;Process=$proc;Deadline=(Get-Date).AddMinutes(1);LastStamp=0;Terminal=$false;CheckId='';Targets=@('dns');ReuseIds=@()}
    $r1=Read-Job $job
    $midTerminal=[bool]$job.Terminal

    function Close-DashboardWorker($Job,[bool]$Kill=$false){ $true }
    $snap2=New-DashboardSnapshot $runId 'Local'
    $snap2.Status='completed'
    ($snap2.Records|Where-Object Id -eq 'dns')[0].State='pass'
    ($snap2.Records|Where-Object Id -eq 'dns')[0].Value='same-tick-ok'
    Write-DashboardJson $snapPath $snap2
    [IO.File]::SetLastWriteTimeUtc($snapPath,$fixedUtc)
    $proc.HasExited=$true

    $r2=Read-Job $job
    $dnsState=(@($script:Records|Where-Object Id -eq 'dns')[0]).State
    $dnsVal=(@($script:Records|Where-Object Id -eq 'dns')[0]).Value
    [pscustomobject]@{FirstDone=$r1;MidTerminal=$midTerminal;SecondDone=$r2;FinalTerminal=[bool]$job.Terminal;DnsState=$dnsState;DnsVal=$dnsVal}|ConvertTo-Json -Compress|Set-Content -LiteralPath (Join-Path $InstallBase 'imp24.json') -Encoding UTF8
    $win.Close(); exit 0
'@
    Assert ($body.Contains('$win.Close();exit 0')) 'UI test anchor missing'
    $body=$body.Replace('$win.Close();exit 0',$driver)
    [IO.File]::WriteAllText((Join-Path $fix 'SwitcherUI.ps1'),$body,(New-Object Text.UTF8Encoding($true)))
    $savedEap=$ErrorActionPreference; $ErrorActionPreference='Continue'
    try{& $native -NoProfile -STA -File (Join-Path $fix 'SwitcherUI.ps1') -RenderOnly -InstallBase $fix -SnapshotPath $SnapshotPath -PreviewWidth 1000 -PreviewHeight 700 2>&1|Out-Null}finally{$ErrorActionPreference=$savedEap}
    $res=Get-Content -LiteralPath (Join-Path $fix 'imp24.json') -Raw -Encoding UTF8|ConvertFrom-Json
    Assert ((-not $res.FirstDone) -and (-not $res.MidTerminal) -and $res.SecondDone -and $res.FinalTerminal -and $res.DnsState -ceq 'pass' -and $res.DnsVal -ceq 'same-tick-ok') ('Read-Job missed same-tick completion: '+($res|ConvertTo-Json -Compress))
}

# --- IMP-25: guard is excluded from Get-DashboardReusableIds & ReuseFile ---
Check 'IMP-25: Incremental Full check never reuses guard record' {
    . (Join-Path $Source 'DashboardPanelModel.ps1')
    $guardRec=New-DashboardRecord 'guard' 'pass' 'ok' ''
    $tzRec=New-DashboardRecord 'timezone' 'info' 'CachedTZ' ''
    $ids=@(Get-DashboardReusableIds @($guardRec,$tzRec) ([datetime]::UtcNow))
    Assert ($ids -notcontains 'guard' -and $ids -contains 'timezone') ('guard unexpectedly reused: '+($ids -join ','))

    $p25=New-IsolatedDir 'i25-probe'
    Get-ChildItem -LiteralPath $Source -File | Copy-Item -Destination (Join-Path $p25 $n) -Force
    [IO.File]::WriteAllText((Join-Path $p25 'SwitcherHealth.ps1'),@'
function Read-SwitcherJson([string]$Path){ [IO.File]::ReadAllText($Path,[Text.Encoding]::UTF8).TrimStart([char]0xFEFF)|ConvertFrom-Json }
function Get-GuardStatus($Base){ [pscustomobject]@{code='fail';detail='live-guard-fail';Heartbeat=$null} }
function Get-ProxyHealth($Settings,$TrustRoot=''){ [pscustomobject]@{Healthy=$false;Reasons=@('live-proxy-fail');Observed=$null;Config=$null} }
'@,(New-Object Text.UTF8Encoding($true)))
    [IO.File]::WriteAllText((Join-Path $p25 'DashboardRtcProbe.ps1'),'param([string]$RunId,[string]$RunDirectory,[string]$InstallBase,[switch]$EnableTls) exit 0',(New-Object Text.UTF8Encoding($false)))
    $snapTpl=New-DashboardSnapshot ('c'*32) 'Full'
    $gEntry=@($snapTpl.Records|Where-Object Id -eq 'guard')[0]; $gEntry.State='pass'; $gEntry.Value='FORGED_CACHED_GUARD'
    $tEntry=@($snapTpl.Records|Where-Object Id -eq 'timezone')[0]; $tEntry.State='info'; $tEntry.Value='CachedTZ'
    $reuseObj=@{ReuseIds=@('guard','timezone');Records=@($gEntry,$tEntry)}
    $reuseFile=Join-Path $p25 'reuse.json'
    [IO.File]::WriteAllText($reuseFile,($reuseObj|ConvertTo-Json -Depth 8),(New-Object Text.UTF8Encoding($false)))
    $run25=New-IsolatedDir 'i25-run'
    $rid25=('d'*32)
    $p25Proc=Start-Process -FilePath $native -ArgumentList ("-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `""+(Join-Path $p25 'DashboardPanelProbe.ps1')+"`" -RunId $rid25 -Mode Full -RunDirectory `"$run25`" -InstallBase `"$p25`" -ReuseFile `"$reuseFile`"") -NoNewWindow -Wait -PassThru
    $snap25=Get-Content -LiteralPath (Join-Path $run25 'snapshot.json') -Raw -Encoding UTF8|ConvertFrom-Json
    $gAfter=@($snap25.Records|Where-Object Id -eq 'guard')[0]
    $tAfter=@($snap25.Records|Where-Object Id -eq 'timezone')[0]
    Assert ($tAfter.Value -ceq 'CachedTZ') ('Expected timezone reuse CachedTZ, got '+$tAfter.Value)
    Assert ($gAfter.State -ceq 'fail' -and $gAfter.Value -cne 'FORGED_CACHED_GUARD') ('DashboardPanelProbe reused forged guard record: state='+$gAfter.State+' val='+$gAfter.Value)
}

# --- IMP-26: Cancel waits briefly for DashboardRtcProbe cleanup & skips Put 'webrtc' ---
Check 'IMP-26: Cancelling probe waits for RTC child profile cleanup and skips partial Put webrtc' {
    $pDir=New-IsolatedDir 'i26-probe'
    Get-ChildItem -LiteralPath $Source -File | Copy-Item -Destination (Join-Path $pDir $n) -Force
    Add-Content -LiteralPath (Join-Path $pDir 'DashboardPanelModel.ps1') -Value "`nfunction Get-DashboardProbeIds([string]`$CheckId){ @('guard','core','tun','routes','webrtc') }" -Encoding UTF8
    [IO.File]::WriteAllText((Join-Path $pDir 'SwitcherHealth.ps1'),@'
function Read-SwitcherJson([string]$Path){ [pscustomobject]@{Mode='v2rayN';ProxyPort=17897;TunName='tun0'} }
function Get-GuardStatus($Base){ [pscustomobject]@{code='ok';detail='ok';Heartbeat=$null} }
function Get-ProxyHealth($Settings,$TrustRoot=''){ [pscustomobject]@{Healthy=$true;Reasons=@();Observed=[pscustomobject]@{Provider='v2rayN';Processes=@('v2rayN');ListenerOwnerIsXray=$true};Config=[pscustomobject]@{Mode='v2rayN';Routes=@{code='ok';detail='ok'};Dns=@{Mode='stub'}}} }
'@,(New-Object Text.UTF8Encoding($true)))

    [IO.File]::WriteAllText((Join-Path $pDir 'DashboardRtcProbe.ps1'),@'
param([string]$RunId,[string]$RunDirectory,[string]$InstallBase,[switch]$EnableTls)
$marker=Join-Path $RunDirectory 'cleanup-pending.marker'
[IO.File]::WriteAllText($marker,'pending')
try{
    $pFile=Join-Path $RunDirectory 'webrtc-result.json'
    [IO.File]::WriteAllText($pFile,(@{Schema=2;RunId=$RunId;Scope='local-ice-and-separate-proxy-stun';Stage='';Browser=@{Code='pending';Completed=$false;Candidates=@()};Stun=@{Udp=@{Code='pending';Attempts=0};Tls=@{Code='not-requested';Attempts=0}}} | ConvertTo-Json -Depth 6 -Compress))
    $sw=[Diagnostics.Stopwatch]::StartNew()
    while(-not [IO.File]::Exists((Join-Path $RunDirectory 'cancel')) -and $sw.ElapsedMilliseconds -lt 10000){ Start-Sleep -Milliseconds 40 }
    Start-Sleep -Milliseconds 300
}finally{
    if(Test-Path -LiteralPath $marker){ Remove-Item -LiteralPath $marker -Force }
}
'@,(New-Object Text.UTF8Encoding($true)))

    $runDir=Join-Path $pDir 'run'
    New-Item -ItemType Directory -Path $runDir -Force|Out-Null
    $runId=('b'*32)
    $proc=[Diagnostics.Process]::Start($native,("-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"" + (Join-Path $pDir 'DashboardPanelProbe.ps1') + "`" -RunId $runId -Mode Card -CheckId webrtc -RunDirectory `"$runDir`" -InstallBase `"$pDir`""))
    try{
        $sw=[Diagnostics.Stopwatch]::StartNew()
        $markerPath=Join-Path $runDir 'cleanup-pending.marker'
        while(-not (Test-Path -LiteralPath $markerPath) -and -not $proc.HasExited -and $sw.ElapsedMilliseconds -lt 8000){ Start-Sleep -Milliseconds 40 }
        Assert (Test-Path -LiteralPath $markerPath) 'Stub RTC child never started'
        [IO.File]::WriteAllText((Join-Path $runDir 'cancel'),'user-cancel')
        Assert ($proc.WaitForExit(10000)) 'DashboardPanelProbe did not exit promptly after cancel'
        Assert (-not (Test-Path -LiteralPath $markerPath)) 'RTC child finally cleanup was cut off before completion'
        $snap=Get-Content -LiteralPath (Join-Path $runDir 'snapshot.json') -Raw -Encoding UTF8|ConvertFrom-Json
        $wRec=@($snap.Records|Where-Object Id -eq 'webrtc')[0]
        Assert ($snap.Status -ceq 'cancelled' -and $wRec.State -ceq 'cancelled' -and $wRec.Value -cne '本次分层采样未完成' -and $wRec.Value -notmatch '^ICE ') ('Cancelled webrtc published partial state instead of skipping Put webrtc: status='+$snap.Status+' state='+$wRec.State+' value='+$wRec.Value)
    }finally{
        if(-not $proc.HasExited){ try{$proc.Kill()}catch{} }
        $proc.Dispose()
    }
}

$summary=[pscustomobject]@{Tag=$Tag;Passed=(@($results|Where-Object {-not $_.Passed}).Count -eq 0);Assertions=$results.ToArray()}
$summary|ConvertTo-Json -Depth 8|Set-Content -LiteralPath (Join-Path $OutputRoot ($Tag+'.json')) -Encoding UTF8
$summary|Select-Object Tag,Passed,@{n='Count';e={$results.Count}}|ConvertTo-Json -Compress
if(-not $summary.Passed){$results|Where-Object {-not $_.Passed}|ForEach-Object {Write-Output ($_.Name+': '+$_.Error)};exit 1}
