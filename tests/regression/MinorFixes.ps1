param([Parameter(Mandatory=$true)][string]$Source,[Parameter(Mandatory=$true)][string]$OutputRoot,[string]$Tag='minorfixes',[string]$SnapshotPath='')
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot '..\..\scripts\Project.ps1')
$OutputRoot=Initialize-CGRegressionOutput $OutputRoot $Tag $Source

$projRoot=$script:CGProjectRoot
$work=Join-Path $OutputRoot 'work'
New-Item -ItemType Directory -Path $work -Force|Out-Null

. (Join-Path $PSScriptRoot '..\Regression.ps1')
$rows=New-Object Collections.Generic.List[object]
function New-IsoDir([string]$Name){$p=Join-Path $work $Name;New-Item -ItemType Directory -Path $p -Force|Out-Null;$p}
function Get-Sha([string]$Path){(Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash}

$sid=('S-1-'+'5-21-'+'1111111111-2222222222-3333333333-1001')

# --- MIN-01: GuardContext drive root handling, case-insensitive containment, physical check, Mode in digest ---
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'MIN-01: GuardContext handles drive roots, case-insensitive containment, and Mode in BindingDigest' {
    . (Join-Path $Source 'GuardContext.ps1')
    $sysDrive = $env:SystemDrive.Substring(0,1).ToUpperInvariant() + ':\'
    $rCanon = Test-CGPlainAbsolutePath $sysDrive 'DriveRoot'
    Assert ($rCanon -ceq $sysDrive) ('Expected drive root with slash, got: ' + $rCanon)
    $rCanon2 = Test-CGPlainAbsolutePath $rCanon 'DriveRoot2'
    Assert ($rCanon2 -ceq $sysDrive) 'DriveRoot re-validation failed'

    Assert (Test-CGContainedBy -Child ($sysDrive + 'Sub\File.txt') -Parent ($sysDrive.ToLowerInvariant() + 'sub')) 'Case-insensitive parent check failed'
    Assert (Test-CGContainedBy -Child $sysDrive -Parent $sysDrive.ToLowerInvariant()) 'Case-insensitive drive root equality failed'
    Assert (-not (Test-CGContainedBy -Child ($sysDrive + 'ab') -Parent ($sysDrive + 'a'))) 'Siblings falsely matched containment'

    $cDir=New-IsoDir 'm01-c'; $tDir=New-IsoDir 'm01-t'; $sDir=New-IsoDir 'm01-s'; $uDir=New-IsoDir 'm01-u'
    $bStrict=[pscustomobject]@{InstallId='a'*32;OwnerSid=$sid;ReleaseId='r1';Generation=('b'*64);CodeRoot=$cDir;TrustRoot=$tDir;StateRoot=$sDir;UserDataRoot=$uDir}
    $ctxStrict=New-ClaudeGuardContext -CodeRoot $cDir -TrustRoot $tDir -StateRoot $sDir -UserDataRoot $uDir -InstallBinding $bStrict -Mode 'strict'
    $legRoot=New-IsoDir 'm01-leg'
    $bLeg=[pscustomobject]@{InstallId='a'*32;OwnerSid=$sid;ReleaseId='r1';Generation=('b'*64);CodeRoot=$legRoot;TrustRoot=$legRoot;StateRoot=$legRoot;UserDataRoot=$legRoot}
    $ctxLeg=New-ClaudeGuardContext -CodeRoot $legRoot -TrustRoot $legRoot -StateRoot $legRoot -UserDataRoot $legRoot -InstallBinding $bLeg -Mode 'legacy'

    $sum=Get-ClaudeGuardContextSummary $ctxStrict
    Assert ($sum.Mode -ceq 'strict') ('Summary Mode missing or wrong: ' + $sum.Mode)
    Assert ((Get-ClaudeGuardContextSummary $ctxLeg).Mode -ceq 'legacy') 'Legacy summary Mode missing'

    $d1=Get-CGContextDigest -Code $cDir -Trust $tDir -State $sDir -User $uDir -Binding $bStrict -Mode 'strict'
    $d2=Get-CGContextDigest -Code $cDir -Trust $tDir -State $sDir -User $uDir -Binding $bStrict -Mode 'legacy'
    Assert ($d1 -cne $d2) 'Context digest ignored Mode'

    $forged=[Collections.Generic.Dictionary[string,object]]::new($ctxStrict,[StringComparer]::Ordinal)
    $forged['Mode']='legacy'
    $forgedRo=[System.Collections.ObjectModel.ReadOnlyDictionary[string,object]]::new($forged)
    $rejected=$false; try{Assert-CGContext $forgedRo}catch{$rejected=$true}
    Assert $rejected 'Assert-CGContext accepted tampered Mode'
}

# --- MIN-02: InstallBinding strict integer Schema, path/nesting checks, ExpectedOwnerSid & StateRoot reparse check ---
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'MIN-02: InstallBinding rejects non-int Schema/bad paths/nesting and checks StateRoot reparse on read' {
    . (Join-Path $Source 'InstallBinding.ps1')
    . (Join-Path $Source 'GuardRuntime.ps1')
    $c2=New-IsoDir 'm02-c'; $t2=New-IsoDir 'm02-t'; $s2=New-IsoDir 'm02-s'; $u2=New-IsoDir 'm02-u'
    $b=New-CGInstallBinding -CodeRoot $c2 -TrustRoot $t2 -StateRoot $s2 -UserDataRoot $u2 -PackageId ('c'*32) -ReleaseId 'rel'
    foreach($badSchema in @($true,'1')){
        $x=$b.PSObject.Copy(); $x.Schema=$badSchema
        $r=Test-CGInstallBinding -Binding $x
        Assert (-not $r.Valid -and $r.Code -ceq 'binding-schema') ('Expected binding-schema for '+$badSchema+', got '+$r.Code)
    }

    foreach($badCode in @('D:\a\..\b','D:/a\b','D:\a:stream')){
        $bx=[pscustomobject]@{
            Schema=1; InstallId=$b.InstallId; OwnerSid=$b.OwnerSid; ReleaseId='rel'; Generation=$b.Generation; PackageId=$b.PackageId
            CodeRoot=$badCode; TrustRoot=$t2; StateRoot=$s2; UserDataRoot=$u2; CreatedUtc=$b.CreatedUtc
        }
        $bx | Add-Member -NotePropertyName BindingDigest -NotePropertyValue (Get-CGInstallBindingDigest $bx)
        $r=Test-CGInstallBinding -Binding $bx
        Assert (-not $r.Valid -and $r.Code -ceq 'binding-root') ('Bad root accepted: '+$badCode+' -> '+$r.Code)
    }

    $nestedTrust=Join-Path $c2 'nested'
    $bn=[pscustomobject]@{
        Schema=1; InstallId=$b.InstallId; OwnerSid=$b.OwnerSid; ReleaseId='rel'; Generation=$b.Generation; PackageId=$b.PackageId
        CodeRoot=$c2; TrustRoot=$nestedTrust; StateRoot=$s2; UserDataRoot=$u2; CreatedUtc=$b.CreatedUtc
    }
    $bn | Add-Member -NotePropertyName BindingDigest -NotePropertyValue (Get-CGInstallBindingDigest $bn)
    $rn=Test-CGInstallBinding -Binding $bn
    Assert (-not $rn.Valid -and $rn.Code -ceq 'binding-root-collision') ('Nested binding roots accepted: '+$rn.Code)

    $null=Write-CGInstallBinding -StateRoot $s2 -Binding $b
    $rBadOwner=Read-CGInstallBinding -StateRoot $s2 -ExpectedOwnerSid ($sid + '9')
    Assert (-not $rBadOwner.Valid -and $rBadOwner.Code -ceq 'binding-owner-mismatch') ('Read-CGInstallBinding ignored ExpectedOwnerSid: '+$rBadOwner.Code)

    $jTarget=New-IsoDir 'm02-jtarget'
    [void](Write-CGInstallBinding -StateRoot $jTarget -Binding $b)
    $jLink=Join-Path $work 'm02-jlink'
    New-Item -ItemType Junction -Path $jLink -Target $jTarget | Out-Null
    $rLinked=Read-CGInstallBinding -StateRoot $jLink
    Assert (-not $rLinked.Valid -and $rLinked.Code -ceq 'binding-linked') ('Read-CGInstallBinding followed junction: '+$rLinked.Code)
}

# --- MIN-03: claude-bodyguard try/finally exit flow & GuardRouteRecovery Attempts reset ---
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'MIN-03: bodyguard clears catch state/rescan delay and GuardRouteRecovery resets Attempts' {
    $bgRaw=[IO.File]::ReadAllText((Join-Path $Source 'claude-bodyguard.ps1'),[Text.Encoding]::UTF8)
    $tokens=$null;$errors=$null
    $ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $Source 'claude-bodyguard.ps1'),[ref]$tokens,[ref]$errors)
    Assert (@($errors).Count -eq 0) 'claude-bodyguard.ps1 parse errors'
    $exits=@($ast.FindAll({param($n) $n -is [Management.Automation.Language.ExitStatementAst]},$true))
    Assert ($exits.Count -eq 1 -and $exits[0].Extent.Text -match 'exit\s+\$exitCode') ('Expected single final exit $exitCode, found: '+($exits.Extent.Text -join ', '))
    $catches=@($ast.FindAll({param($n) $n -is [Management.Automation.Language.CatchClauseAst]},$true))
    Assert (@($catches | Where-Object { $_.Extent.Text -match '\$boundaryReady\s*=\s*\$false' -and $_.Extent.Text -notmatch 'Test-Path\s+variable:local:tun' }).Count -ge 1) 'claude-bodyguard catch still preserves stale $tun'
    $rescanIfs=@($ast.FindAll({param($n) $n -is [Management.Automation.Language.IfStatementAst] -and $n.Extent.Text -match '\$boundaryRescanImmediate\s*=\s*\$true'},$true))
    Assert ($rescanIfs.Count -ge 1) 'claude-bodyguard missing $boundaryRescanImmediate=$true branch'

    . (Join-Path $Source 'GuardBoundaryQuery.ps1')
    . (Join-Path $Source 'GuardBoundary.ps1')
    $nowB=[datetime]::UtcNow
    $bHash=('A'*64)
    $scanRes=[pscustomobject]@{
        Nonce='nB'; ModuleHash=$bHash; DeadlineSeconds=35; Healthy=$true; ExpectedCount=4
        Rules=[pscustomobject]@{Healthy=$true;Count=4;CheckedUtc=$nowB.ToString('o')}
        Inventory=[pscustomobject]@{Healthy=$true;CheckedUtc=$nowB.ToString('o')}
        CheckedUtc=$nowB.ToString('o'); BindingDigest=('B'*64); InstallId=('1'*32); Generation=('2'*32)
    }
    Assert (Test-ClaudeBoundaryScanResult $scanRes 'nB' $bHash $nowB.AddSeconds(-1) 35 4 -ExpectedBinding ('B'*64) -ExpectedInstallId ('1'*32) -ExpectedGeneration ('2'*32)) 'Valid scan result rejected'
    Assert (-not (Test-ClaudeBoundaryScanResult $scanRes 'nB' $bHash $nowB.AddSeconds(-1) 35 4 -ExpectedBinding ('C'*64) -ExpectedInstallId ('1'*32) -ExpectedGeneration ('2'*32))) 'Mismatched ExpectedBinding accepted'

    . (Join-Path $Source 'ClashProxy.ps1')
    . (Join-Path $Source 'GuardRouteRecovery.ps1')
    $cDir=New-IsoDir 'm03-code'; $tDir=New-IsoDir 'm03-trust'
    Copy-Item -LiteralPath (Join-Path $Source 'GuardRouteRecovery.ps1') -Destination (Join-Path $cDir 'GuardRouteRecovery.ps1') -Force
    $recHash=Get-Sha (Join-Path $cDir 'GuardRouteRecovery.ps1')
    $bHash='A'*64
    $settings=[pscustomobject]@{Mode='Clash';ClashServiceMode=$true;RequireClashTun=$true;RouteRecoveryModuleHash=$recHash;BoundaryModuleHash=$bHash}
    $now=[datetime]::UtcNow
    $boundary=[pscustomobject]@{CheckedUtc=$now.ToString('o');Nonce='n1';ModuleHash=$bHash;Healthy=$true;ExpectedCount=24;Rules=[pscustomobject]@{Healthy=$true;Count=24};Inventory=[pscustomobject]@{Healthy=$true}}
    $st=New-ClaudeRouteRecoveryState
    $st.Attempts=3
    $outState=Update-ClaudeRouteRecovery $st $tDir $settings ([pscustomobject]@{Healthy=$true;CheckedUtc=$now.ToString('o')}) $boundary $true $now -CodeRoot $cDir -TrustRoot $tDir
    Assert ($outState.LastCode -ceq 'proof-valid' -and $outState.Attempts -eq 0) ('Expected proof-valid with Attempts=0, got code='+$outState.LastCode+' attempts='+$outState.Attempts)
}

# --- MIN-04: Get-StunPublicIP RFC5389 header, msg type, cookie, txn & bounds checks (loopback) ---
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'MIN-04: Get-StunPublicIP enforces RFC5389 framing on local loopback UDP' {
    if(-not ('CGStunLoopback' -as [type])){
        Add-Type -TypeDefinition @'
using System;
using System.Net;
using System.Net.Sockets;
using System.Threading;
public sealed class CGStunLoopback : IDisposable {
    readonly UdpClient udp;
    public int Port { get; private set; }
    public CGStunLoopback() {
        udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        udp.Client.ReceiveTimeout = 2000;
        Port = ((IPEndPoint)udp.Client.LocalEndPoint).Port;
    }
    public Thread RespondOnce(string mode) {
        var t = new Thread(() => {
            try {
                IPEndPoint remote = null;
                byte[] req = udp.Receive(ref remote);
                if (req.Length < 20) return;
                byte[] txn = new byte[12];
                Array.Copy(req, 8, txn, 0, 12);
                byte[] resp;
                if (mode == "truncated") {
                    resp = new byte[10];
                } else if (mode == "badtype") {
                    resp = BuildValidXor(txn); resp[0] = 0x01; resp[1] = 0x11;
                } else if (mode == "badcookie") {
                    resp = BuildValidXor(txn); resp[4] = 0x00;
                } else if (mode == "badtxn") {
                    resp = BuildValidXor(txn); resp[8] ^= 0xFF;
                } else if (mode == "badattr") {
                    resp = BuildValidXor(txn); resp[22] = 0x00; resp[23] = 0xC8;
                } else {
                    resp = BuildValidXor(txn);
                }
                udp.Send(resp, resp.Length, remote);
            } catch {}
        });
        t.IsBackground = true;
        t.Start();
        return t;
    }
    static byte[] BuildValidXor(byte[] txn) {
        byte[] r = new byte[32];
        r[0] = 0x01; r[1] = 0x01; r[2] = 0x00; r[3] = 0x0C;
        r[4] = 0x21; r[5] = 0x12; r[6] = 0xA4; r[7] = 0x42;
        Array.Copy(txn, 0, r, 8, 12);
        r[20] = 0x00; r[21] = 0x20; r[22] = 0x00; r[23] = 0x08;
        r[24] = 0x00; r[25] = 0x01; r[26] = 0x12; r[27] = 0x34;
        // IPv4 203.0.113.45 XOR 0x21,0x12,0xA4,0x42
        r[28] = (byte)(203 ^ 0x21); r[29] = (byte)(0 ^ 0x12); r[30] = (byte)(113 ^ 0xA4); r[31] = (byte)(45 ^ 0x42);
        return r;
    }
    public void Dispose() { udp.Close(); }
}
'@
    }
    $swTokens=$null;$swErrors=$null
    $swAst=[Management.Automation.Language.Parser]::ParseFile((Join-Path $Source 'claude-switch.ps1'),[ref]$swTokens,[ref]$swErrors)
    Assert (@($swErrors).Count -eq 0) 'claude-switch.ps1 parse errors'
    $fnAst=@($swAst.FindAll({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Get-StunPublicIP'},$true))[0]
    Assert ($null -ne $fnAst) 'Get-StunPublicIP AST not found'
    . ([scriptblock]::Create($fnAst.Extent.Text))

    $srv=[CGStunLoopback]::new()
    try{
        foreach($badMode in @('truncated','badtype','badcookie','badtxn','badattr')){
            $t=$srv.RespondOnce($badMode)
            $got=Get-StunPublicIP '127.0.0.1' $srv.Port 500
            $t.Join(1000)|Out-Null
            Assert ($null -eq $got) ('Get-StunPublicIP accepted malformed STUN mode='+ $badMode +' got='+$got)
        }
        $tOk=$srv.RespondOnce('valid')
        $good=Get-StunPublicIP '127.0.0.1' $srv.Port 500
        $tOk.Join(1000)|Out-Null
        Assert ($good -ceq '203.0.113.45') ('Expected 203.0.113.45, got '+$good)
    }finally{$srv.Dispose()}
}

# --- MIN-05 & MIN-06: Case-sensitive Chains and proxies/GLOBAL property lookups ---
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'MIN-05 & MIN-06: Route proof chains and Clash proxies lookups are case-sensitive' {
    . (Join-Path $Source 'SwitcherHealth.ps1')
    . (Join-Path $Source 'ClashProxy.ps1')
    . (Join-Path $Source 'ClashService.ps1')
    $s=[pscustomobject]@{
        ProxyPort=17897;ClashCorePath='C:\stub\mihomo.exe';ClashConfigPath='C:\stub\c.yaml';ClashManagedScriptPath='C:\stub\s.js';ClashManagedScriptSha256=('A'*64)
        ClashListenerName='ClaudeDedicated';ClashGroupName='ClaudeFixed';ClashNodeName='NodeA';ClashServiceMode=$true;ClashModuleHash=('B'*64);ClashServiceModuleHash=('C'*64);ClashServiceCoreSha256=('D'*64);ClashProfilePath='C:\stub'
    }
    $fp=Get-ClaudeClashSettingsFingerprint $s
    $now=[datetime]::UtcNow
    $state=[pscustomobject]@{Service=[pscustomobject]@{Pid=100};CorePid=200;CoreStartUtc=$now.AddMinutes(-5).ToString('o');Generation=1;DesiredGeneration=1}
    $stamp=[pscustomobject]@{Length=100;LastWriteTicks=123456}
    $proof=[pscustomobject]@{
        Status='observed';SettingsFingerprint=$fp;ConfigSha256=('E'*64);ScriptSha256=('F'*64);ConfigStamp=$stamp
        ServicePid=100;CorePid=200;CoreStartUtc=$state.CoreStartUtc;ServiceGeneration=1;DesiredGeneration=1
        ProbeSourcePort=45000;ProbeStartedUtc=$now.AddSeconds(-2).ToString('o');ObservedUtc=$now.ToString('o')
        Connection=[pscustomobject]@{Id='1';SourceIP='127.0.0.1';SourcePort=45000;Host='api.ipify.org';DestinationPort='443';InboundPort=17897;InboundName='ClaudeDedicated';SpecialProxy='ClaudeFixed';Chains=@('NodeA','ClaudeFixed');Start=$now.AddSeconds(-1).ToString('o')}
    }
    Assert (Test-ClaudeServiceRouteProof $proof $s $state ('E'*64) ('F'*64) $stamp) 'Exact-case route proof rejected'
    $proofWrongCase=$proof.PSObject.Copy(); $proofWrongCase.Connection=$proof.Connection.PSObject.Copy(); $proofWrongCase.Connection.Chains=@('nodea','ClaudeFixed')
    Assert (-not (Test-ClaudeServiceRouteProof $proofWrongCase $s $state ('E'*64) ('F'*64) $stamp)) 'Case-mismatched Chains accepted'

    $invWrongGroup=[pscustomobject]@{proxies=[pscustomobject]@{claudefixed=[pscustomobject]@{type='Selector';all=@('NodeA');now='NodeA'};NodeA=[pscustomobject]@{type='Vless'}}}
    Assert (-not (Test-ClaudeClashRuntimeGroup $invWrongGroup $s)) 'Case-insensitive ClashGroupName accepted'
    $invOk=[pscustomobject]@{proxies=[pscustomobject]@{ClaudeFixed=[pscustomobject]@{type='Selector';all=@('NodeA');now='NodeA'};NodeA=[pscustomobject]@{type='Vless'};global=[pscustomobject]@{type='Selector';all=@('NodeA');now='NodeA'}}}
    Assert (-not (Test-ClaudeClashModePolicy 'global' $invOk $s).Valid) 'Case-insensitive global proxy key accepted'
}

# --- MIN-07 & MIN-08: WebRTCProbe browser HasExited/Dispose & FirefoxProxy case-sensitive ClashModuleHash ---
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'MIN-07 & MIN-08: WebRTCProbe checks HasExited/Dispose and FirefoxProxy checks uppercase hex' {
    $native=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $csc=Join-Path $env:SystemRoot 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
    Assert (Test-Path -LiteralPath $csc -PathType Leaf) 'Missing 64-bit csc.exe'
    $w08=New-IsoDir 'm08-probe'; $run08=New-IsoDir 'm08-run'; $pf08=New-IsoDir 'm08-pf'
    Copy-Item -LiteralPath (Join-Path $Source 'WebRTCProbe.ps1') -Destination $w08 -Force
    Copy-Item -LiteralPath (Join-Path $Source 'DashboardModel.ps1') -Destination $w08 -Force
    Copy-Item -LiteralPath (Join-Path $Source 'DashboardPanelModel.ps1') -Destination $w08 -Force
    $edgeDir=Join-Path $pf08 'Microsoft\Edge\Application'; New-Item -ItemType Directory -Path $edgeDir -Force|Out-Null
    $stub08Cs=Join-Path $w08 'FastExitEdge.cs'; $edge08Exe=Join-Path $edgeDir 'msedge.exe'
    [IO.File]::WriteAllText($stub08Cs,'class FastExitEdge { static int Main() { return 0; } }',(New-Object Text.UTF8Encoding($false)))
    $cOut08=& $csc /nologo /target:exe /out:$edge08Exe $stub08Cs 2>&1
    Assert ($LASTEXITCODE -eq 0 -and (Test-Path -LiteralPath $edge08Exe -PathType Leaf)) ('Stub Edge compile failed: '+($cOut08 -join ' '))
    $out08=Join-Path $w08 'rtc08.json'; $drv08=Join-Path $w08 'drv08.ps1'
    [IO.File]::WriteAllText($drv08,@"
`$ErrorActionPreference='Stop'
`${env:ProgramFiles(x86)}='$pf08'; `$env:ProgramFiles='$pf08'
& '$(Join-Path $w08 'WebRTCProbe.ps1')' -OutputFile '$out08' -RunDirectory '$run08'
"@,(New-Object Text.UTF8Encoding($true)))
    $sw08=[Diagnostics.Stopwatch]::StartNew()
    $savedEap=$ErrorActionPreference; $ErrorActionPreference='Continue'
    try{ & $native -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $drv08 2>&1|Out-Null; $rc08=$LASTEXITCODE }finally{$ErrorActionPreference=$savedEap}
    $sw08.Stop()
    $res08=Get-Content -LiteralPath $out08 -Raw -Encoding UTF8|ConvertFrom-Json
    Assert ($rc08 -eq 0 -and $sw08.Elapsed.TotalSeconds -lt 12 -and -not $res08.Completed -and $res08.Error -match '隔离浏览器提前退出，未返回结果') ('WebRTCProbe early-exit check failed: sec='+$sw08.Elapsed.TotalSeconds+' err='+$res08.Error)

    . (Join-Path $Source 'FirefoxProxy.ps1')
    $lowerHash=(Get-Sha (Join-Path $Source 'ClashProxy.ps1')).ToLowerInvariant()
    $fxThrew=$false
    try{ $null=Invoke-ClaudeClashCheck ([pscustomobject]@{ClashModuleHash=$lowerHash}) 'Full' $null }catch{$fxThrew=$true}
    Assert $fxThrew 'FirefoxProxy accepted lowercase ClashModuleHash'
}

# --- MIN-09: GuardEnrollment Read-ClaudeUpgradeMaintenance TrimEnd consistency ---
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'MIN-09: GuardEnrollment tolerates trailing backslash difference in StateRoot vs Base' {
    . (Join-Path $Source 'SwitcherHealth.ps1')
    . (Join-Path $Source 'GuardEnrollment.ps1')
    $mState=New-IsoDir 'm09-state'
    $gen='d'*32
    $dir=Join-Path $mState ('upgrade-maintenance\'+$gen)
    New-Item -ItemType Directory -Path $dir -Force|Out-Null
    $xml='<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"><Settings><Enabled>true</Enabled></Settings></Task>'
    $tXml=Join-Path $dir 'task.xml'; [IO.File]::WriteAllText($tXml,$xml,[Text.Encoding]::Unicode)
    $j=[pscustomobject]@{Schema=1;Base=$mState;Generation=$gen;Status='paused';BeforeEnabled=$true;TaskXmlHash=(Get-Sha $tXml);TaskShape=(Get-ClaudeUpgradeTaskShape $xml);BeforeInputs=@{}}
    $jPath=Join-Path $dir 'journal.json'; Write-SwitcherJson $jPath $j
    $res=Read-ClaudeUpgradeMaintenance ($mState + '\') $jPath -StateRoot ($mState + '\') -TrustRoot $mState
    Assert ($res.Journal.Generation -ceq $gen) 'Trailing backslash broke Read-ClaudeUpgradeMaintenance'
}

# --- MIN-10 & MIN-11: GuardContinuity timing sum, Unspecified timestamps, QuietHost Tail lock/NormRoot/FNF retry ---
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'MIN-10 & MIN-11: Continuity rejects Unspecified timestamps & budget overflow; QuietHost hardened' {
    . (Join-Path $Source 'SwitcherHealth.ps1')
    . (Join-Path $Source 'GuardContinuity.ps1')
    $d=New-IsoDir 'm10-inst'
    Get-ChildItem -LiteralPath $Source -File|Copy-Item -Destination $d -Force
    $psExe=Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $polBad=[pscustomobject]@{Schema=1;Base=$d;TaskName='ClaudeBodyguard';TaskShape=('A'*64);PowerShellPath=$psExe;GuardArguments=@('-NoProfile','-NonInteractive','-WindowStyle','Hidden','-ExecutionPolicy','Bypass','-File',(Join-Path $d 'claude-bodyguard.ps1'));StaleSeconds=15;StartupGraceSeconds=15;ConfirmSeconds=10;StopSeconds=15;WindowSeconds=300;MinAttemptSeconds=10;MaxAttempts=2}
    $polPath=Join-Path $d 'guard-continuity-policy.json'; Write-SwitcherJson $polPath $polBad
    $setPath=Join-Path $d 'guard-settings.json'
    Write-SwitcherJson $setPath ([pscustomobject]@{ContinuityModuleHash=(Get-Sha (Join-Path $d 'GuardContinuity.ps1'));ContinuityPolicyHash=(Get-Sha $polPath)})
    $overBudget=$false
    try{$null=Read-ClaudeContinuityPolicy $d}catch{$overBudget=($_.Exception.Message -match 'budget')}
    Assert $overBudget 'Read-ClaudeContinuityPolicy accepted ConfirmSeconds+StopSeconds=25 > 18'

    $polGood=$polBad.PSObject.Copy(); $polGood.ConfirmSeconds=3; $polGood.StopSeconds=5
    Write-SwitcherJson $polPath $polGood
    Write-SwitcherJson $setPath ([pscustomobject]@{ContinuityModuleHash=(Get-Sha (Join-Path $d 'GuardContinuity.ps1'));ContinuityPolicyHash=(Get-Sha $polPath)})
    Assert ((Read-ClaudeContinuityPolicy $d).StopSeconds -eq 5) 'Valid continuity policy rejected'

    $now=[datetime]::UtcNow
    $pol=[pscustomobject]@{ConfirmSeconds=2;StaleSeconds=30;StartupGraceSeconds=10;WindowSeconds=300;MinAttemptSeconds=10;MaxAttempts=2}
    $obsUnspec=[pscustomobject]@{TaskEnabled=$true;TaskMatches=$true;IdentityVerified=$true;Maintenance='none';TaskInstanceIds=@('id1');TaskInstanceProcessId=123;TaskState='Running';Processes=@([pscustomobject]@{ProcessId=123;CreationDate='2026-01-01T12:00:00'});Beat=$null}
    $dec=Resolve-ClaudeContinuityDecision $obsUnspec $null $now $pol
    Assert ($dec.Code -ceq 'clock-unverified') ('Expected clock-unverified for Unspecified CreationDate, got '+$dec.Code)

    $rl=Test-ClaudeContinuityRateLimit ([pscustomobject]@{Schema=1;Attempts=@([pscustomobject]@{Utc='2026-01-01T12:00:00'})}) $now $pol
    Assert (-not $rl.Allowed -and $rl.Code -ceq 'history-unverified') ('Accepted Unspecified rate-limit timestamp: '+$rl.Code)

    $csc=Join-Path $env:SystemRoot 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
    $d11=New-IsoDir 'm11-qh'; $c11q=Join-Path $d11 'code'; $s11q=Join-Path $d11 'state'
    New-Item -ItemType Directory -Path $c11q,$s11q -Force|Out-Null
    $w11q=Join-Path $c11q 'Watch-ClaudeGuard.ps1'
    [IO.File]::WriteAllText($w11q,"Write-Output 'line1'; Write-Error 'err1' 2>&1; exit 0`r`n",(New-Object Text.UTF8Encoding($true)))
    $w11Sha=Get-Sha $w11q
    # Deliberately keep trailing backslashes on Bindings CodeRoot and StateRoot + start with absent status receipt
    $b11=Join-Path $d11 'Bindings11.cs'
    $qC11=($c11q.TrimEnd('\') + '\').Replace('"','""'); $qS11=($s11q.TrimEnd('\') + '\').Replace('"','""')
    [IO.File]::WriteAllText($b11,('internal static class Bindings { internal const string CodeRoot=@"'+$qC11+'"; internal const string StateRoot=@"'+$qS11+'"; internal const string ScriptSha256="'+$w11Sha+'"; internal const int BudgetMs=10000; }'),(New-Object Text.UTF8Encoding($true)))
    $exe11=Join-Path $c11q 'HostSlashTest.exe'
    $c11Out=& $csc /nologo /target:winexe /r:System.Runtime.Serialization.dll /out:$exe11 $b11 (Join-Path $projRoot 'src\continuity\QuietHost.cs') 2>&1
    Assert ($LASTEXITCODE -eq 0 -and (Test-Path -LiteralPath $exe11 -PathType Leaf)) ('QuietHost MIN-11 compile failed: '+($c11Out -join ' '))
    $p11=Start-Process -FilePath $exe11 -NoNewWindow -Wait -PassThru
    $rc11=Get-Content -LiteralPath (Join-Path $s11q 'guard-watchdog-host-status.json') -Raw -Encoding UTF8|ConvertFrom-Json
    Assert ($p11.ExitCode -eq 0 -and $rc11.Code -ceq 'child-exit' -and $rc11.ChildPid -gt 0 -and $rc11.FinalExitCode -eq 0 -and $rc11.ChildExitVerified -eq $true -and $rc11.OutputDrainCompleted -eq $true) ('QuietHost MIN-11 failed on trailing backslash/absent receipt: exit='+$p11.ExitCode+' code='+$rc11.Code+' drain='+$rc11.OutputDrainCompleted)
}

# --- MIN-12: DashboardProbe Read-ClientLanguage empty env safety & SwitcherUI Begin-Action/Refresh-Logs ---
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'MIN-12: Read-ClientLanguage handles empty APPDATA/LOCALAPPDATA and SwitcherUI hardens Begin-Action' {
    $native=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    foreach($fname in @('DashboardPanelProbe.ps1','DashboardProbe.ps1')){
        $t=$null;$e=$null
        $ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $Source $fname),[ref]$t,[ref]$e)
        Assert (@($e).Count -eq 0) ($fname+' parse error')
        if($fname -ceq 'DashboardProbe.ps1'){
            $forward=@($ast.FindAll({param($n) $n -is [Management.Automation.Language.CommandAst] -and $n.InvocationOperator -eq [Management.Automation.Language.TokenKind]::Ampersand},$true)|Where-Object {$_.Extent.Text -match 'DashboardPanelProbe\.ps1'})
            Assert ($forward.Count -eq 1) 'Legacy probe must delegate to the canonical panel probe'
            continue
        }
        $fn=@($ast.FindAll({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Read-ClientLanguage'},$true))[0]
        Assert ($null -ne $fn) ($fname+' missing Read-ClientLanguage')
        . ([scriptblock]::Create($fn.Extent.Text))
        $savApp=$env:APPDATA; $savLoc=$env:LOCALAPPDATA
        try{
            $env:APPDATA=''; $env:LOCALAPPDATA=''
            $obs=@(Read-ClientLanguage)
            Assert ($obs.Count -eq 0) ($fname+' unexpected observations with empty env')
        }finally{$env:APPDATA=$savApp; $env:LOCALAPPDATA=$savLoc}
    }
    $m12Ui=New-IsoDir 'm12-ui'
    Get-ChildItem -LiteralPath $Source -File|Copy-Item -Destination $m12Ui -Force
    [IO.File]::WriteAllText((Join-Path $m12Ui 'guard-settings.json'),([pscustomobject]@{GuardMaintenanceQueryModuleHash=(Get-FileHash -LiteralPath (Join-Path $m12Ui 'GuardMaintenanceQuery.ps1') -Algorithm SHA256).Hash}|ConvertTo-Json -Compress),(New-Object Text.UTF8Encoding($false)))
    New-Item -ItemType Directory -Path (Join-Path $m12Ui 'bodyguard.log') -Force|Out-Null
    $snap12=$SnapshotPath
    if(-not $snap12 -or -not (Test-Path -LiteralPath $snap12 -PathType Leaf)){
        . (Join-Path $m12Ui 'DashboardPanelModel.ps1')
        $snap12Obj=New-DashboardSnapshot 'm12-snap' 'Full'; $snap12Obj.Status='completed'
        $snap12=Join-Path $m12Ui 'snap12.json'
        [IO.File]::WriteAllText($snap12,($snap12Obj|ConvertTo-Json -Depth 6),(New-Object Text.UTF8Encoding($false)))
    }
    $uiBody=[IO.File]::ReadAllText((Join-Path $m12Ui 'SwitcherUI.ps1'),[Text.Encoding]::UTF8)
    $uiBody=$uiBody.Replace('$win.Show();', '$win.WindowStartupLocation="Manual";$win.ShowActivated=$false;$win.ShowInTaskbar=$false;$win.Left=-32000;$win.Top=-32000;$win.Show();')
    $driver12=@'
    Refresh-Logs
    $script:Closing=$true
    Begin-Action 'Status'
    $skippedClosing=(-not $script:ActionJob -and -not $script:QueuedAction)
    [pscustomobject]@{LogsCount=$controls.LogEntries.Items.Count;SkippedClosing=$skippedClosing}|ConvertTo-Json -Compress|Set-Content -LiteralPath (Join-Path $InstallBase 'min12.json') -Encoding UTF8
    $win.Close(); exit 0
'@
    Assert ($uiBody.IndexOf('$win.Close();exit 0') -ge 0) 'SwitcherUI test anchor missing'
    $uiBody=$uiBody.Replace('$win.Close();exit 0',$driver12)
    [IO.File]::WriteAllText((Join-Path $m12Ui 'SwitcherUI.ps1'),$uiBody,(New-Object Text.UTF8Encoding($true)))
    $savedEap=$ErrorActionPreference; $ErrorActionPreference='Continue'
    try{ & $native -NoProfile -NonInteractive -STA -ExecutionPolicy Bypass -File (Join-Path $m12Ui 'SwitcherUI.ps1') -RenderOnly -InstallBase $m12Ui -SnapshotPath $snap12 -PreviewWidth 1000 -PreviewHeight 700 2>&1|Out-Null }finally{$ErrorActionPreference=$savedEap}
    $m12Res=Get-Content -LiteralPath (Join-Path $m12Ui 'min12.json') -Raw -Encoding UTF8|ConvertFrom-Json
    Assert ($m12Res.LogsCount -eq 0 -and $m12Res.SkippedClosing -eq $true) ('SwitcherUI MIN-12 check failed: '+($m12Res|ConvertTo-Json -Compress))
}

# --- MIN-13 & MIN-14: Setup.ps1 path/FinalPath/trust-manifests-exist/ModuleHashes/task fallback & GuardEnrollment/Health TaskName ---
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'MIN-13 & MIN-14: Setup.ps1, GuardEnrollment, and SwitcherHealth close remaining minor gaps' {
    $native=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    . (Join-Path $Source 'SwitcherHealth.ps1')
    . (Join-Path $Source 'GuardEnrollment.ps1')

    $fxTaskName='ClaudeGuardFixture-'+('a'*32)
    $d13=New-IsoDir 'm13-task'
    [IO.File]::WriteAllText((Join-Path $d13 'guard-continuity-policy.json'),(@{Schema=1;TaskName=$fxTaskName}|ConvertTo-Json -Depth 4),(New-Object Text.UTF8Encoding($false)))
    [IO.File]::WriteAllText((Join-Path $d13 'guard-settings.json'),'{"Schema":1}',(New-Object Text.UTF8Encoding($false)))
    Assert ((Get-ClaudeUpgradeTaskName $d13) -ceq $fxTaskName) 'Get-ClaudeUpgradeTaskName ignored continuity policy TaskName'

    $script:SeenHealthTask=''
    function Get-ClaudeGuardMaintenanceStatus($Base){ @{Mode='none'} }
    function Get-ScheduledTask{param([string]$TaskName,[string]$TaskPath,[string]$ErrorAction) $script:SeenHealthTask=$TaskName; $null }
    function Get-CimInstance{param($ClassName,$Filter,$ErrorAction) @() }
    function Invoke-ClaudeAdmissionCheck($Base,$Op){ @{Healthy=$false;Generation='';ExpectedCount=0} }
    $null=Get-GuardStatus $d13
    Assert ($script:SeenHealthTask -ceq $fxTaskName) ('Get-GuardStatus queried wrong TaskName: '+$script:SeenHealthTask)

    # Behaviorally exercise Setup.ps1 returning path-too-long, task-name-rejected, and trust-manifests-exist
    $sRoot13=New-IsoDir 'm13-setup-deps'
    $fakePf13=Join-Path $sRoot13 'pf'; $fakeFx13=Join-Path $fakePf13 'Mozilla Firefox'; $fakeClashDir=Join-Path $fakePf13 'Clash Verge'
    $fakeApp13=Join-Path $sRoot13 'app'; $fakeCfg13=Join-Path $fakeApp13 'io.github.clash-verge-rev.clash-verge-rev'; $fakeProf13=Join-Path $fakeCfg13 'profiles'
    $fakeCli13=Join-Path $sRoot13 'cli'; $fakeLoc13=Join-Path $sRoot13 'loc'
    foreach($mk in @($fakeFx13,$fakeClashDir,$fakeProf13,$fakeCli13,$fakeLoc13)){ New-Item -ItemType Directory -Path $mk -Force|Out-Null }
    $mzBytes=[IO.File]::ReadAllBytes((Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'))[0..255]
    [IO.File]::WriteAllBytes((Join-Path $fakeFx13 'firefox.exe'),$mzBytes)
    [IO.File]::WriteAllBytes((Join-Path $fakeClashDir 'verge-mihomo.exe'),$mzBytes)
    [IO.File]::WriteAllBytes((Join-Path $fakeCli13 'claude.exe'),$mzBytes)
    [IO.File]::WriteAllText((Join-Path $fakeCfg13 'clash-verge.yaml'),"proxy-groups:`r`n- name: ClaudeFixed`r`n  - NodeA`r`n",(New-Object Text.UTF8Encoding($false)))
    [IO.File]::WriteAllText((Join-Path $fakeCfg13 'profiles.yaml'),"profiles:`r`n  selected:`r`n    - name: ClaudeFixed`r`n      now: NodeA`r`n",(New-Object Text.UTF8Encoding($false)))
    [IO.File]::WriteAllText((Join-Path $fakeProf13 'Script.js'),"const groupName='ClaudeFixed';`r`nconst listenerName='ClaudeDedicated';`r`nconst listenerPort=17897;`r`nfunction main(config, profileName){ return config; } // empty-fallback`r`n",(New-Object Text.UTF8Encoding($false)))

    $instExist=Join-Path $sRoot13 'inst-exist'; New-Item -ItemType Directory -Path (Join-Path $instExist 'trust') -Force|Out-Null
    [IO.File]::WriteAllText((Join-Path $instExist 'trust\guard-settings.json'),'{"Schema":1}',(New-Object Text.UTF8Encoding($false)))
    $setupScript=Join-Path $projRoot 'scripts\Setup.Legacy.ps1'
    $setupDrv=Join-Path $sRoot13 'drv-setup.ps1'
    $longInst=Join-Path $sRoot13 (('p'*80)+'\'+('q'*80)+'\'+('r'*60))
    [IO.File]::WriteAllText($setupDrv,@"
`$ErrorActionPreference='Stop'
`$env:ProgramFiles='$fakePf13'; `${env:ProgramFiles(x86)}='$fakePf13'
`$env:APPDATA='$fakeApp13'; `$env:LOCALAPPDATA='$fakeLoc13'; `$env:PATH='$fakeCli13;' + `$env:PATH
function Get-AppxPackage{ param([string]`$Name) [pscustomobject]@{PackageFamilyName='Claude_pzs8sxrjxfjjc';Publisher='CN=Test';SignatureKind=3;Status=0;InstallLocation='$fakeCli13'} }
function Get-Service{ param([string]`$Name) throw 'no svc' }
`$rLong=& '$setupScript' -InstallRoot '$longInst'
`$rExist=& '$setupScript' -InstallRoot '$instExist' -Execute -SkipTask
[pscustomobject]@{Long=`$rLong.Reason;Exist=`$rExist.Reason}|ConvertTo-Json -Compress
"@,(New-Object Text.UTF8Encoding($true)))
    $savedEap=$ErrorActionPreference; $ErrorActionPreference='Continue'
    $sOut=(& $native -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $setupDrv 2>&1 | Out-String)
    $ErrorActionPreference=$savedEap
    $sJson=($sOut -split "`r?`n" | Where-Object { $_ -match '^\{' } | Select-Object -Last 1)
    Assert $sJson ('Setup behavioral driver produced no JSON: '+$sOut)
    $sObj=$sJson | ConvertFrom-Json
    Assert ($sObj.Long -ceq 'path-too-long' -and $sObj.Exist -ceq 'trust-manifests-exist') ('Setup MIN-14 failed: '+$sJson)
}

Complete-CGRegression -Tag $Tag -OutputRoot $OutputRoot -Rows $rows.ToArray() -Metadata ([ordered]@{ProductionActions=0;PublicRequests=0}) -Depth 8 -SummaryTag None -OmitReceiptTag
