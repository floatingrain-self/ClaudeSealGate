param([Parameter(Mandatory=$true)][string]$Source,[Parameter(Mandatory=$true)][string]$OutputRoot,[string]$Tag='round2impb',[string]$SnapshotPath='')
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot '..\..\scripts\Project.ps1')
$OutputRoot=Initialize-CGRegressionOutput $OutputRoot $Tag $Source
$projRoot=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))

$work=Join-Path $OutputRoot 'work'
New-Item -ItemType Directory -Path $work -Force|Out-Null
$native=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$csc=Join-Path $env:SystemRoot 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'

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

# --- REV-IMP-10: Verify-ClaudeClashRoute & claude-switch -Base resolve codePath from Base and validate separated roots ---
Check 'REV-IMP-10: Verify-ClaudeClashRoute and claude-switch resolve modules from Base and enforce explicit bootstrap context' {
    # 1) Legacy -Base for Verify-ClaudeClashRoute loads from $Base (not empty $PSScriptRoot) and dot-sources at script scope
    $v10Code=New-IsoDir 'i10-vcode'; $v10Base=New-IsoDir 'i10-vbase'
    Copy-Item -LiteralPath (Join-Path $Source 'Verify-ClaudeClashRoute.ps1') -Destination $v10Code -Force
    [IO.File]::WriteAllText((Join-Path $v10Base 'SwitcherHealth.ps1'),@'
function Open-ClaudeSealedModuleStream([string]$LiteralPath,[string]$ExpectedHash,[switch]$CaseSensitiveHash){
    if([string]::IsNullOrWhiteSpace($ExpectedHash) -or $ExpectedHash -cnotmatch '^[A-F0-9]{64}$'){throw 'Module source seal missing'}
    $st=[IO.File]::Open($LiteralPath,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try{$sha=[Security.Cryptography.SHA256]::Create();try{$act=([BitConverter]::ToString($sha.ComputeHash($st))).Replace('-','')}finally{$sha.Dispose()};if($act -cne $ExpectedHash){throw 'Module source seal differs'};return $st}catch{$st.Dispose();throw}
}
'@,(New-Object Text.UTF8Encoding($false)))
    [IO.File]::WriteAllText((Join-Path $v10Base 'ClashProxy.ps1'),@'
function Get-ClaudeClashProxyStatus($Settings,[string]$TrustRoot='',[string]$StateRoot=''){
    [pscustomobject]@{Healthy=$true;Code='ok';LiveTun=$true;SeenStateRoot=$StateRoot}
}
'@,(New-Object Text.UTF8Encoding($false)))
    [IO.File]::WriteAllText((Join-Path $v10Base 'ClashService.ps1'),'# hash-only',(New-Object Text.UTF8Encoding($false)))
    [IO.File]::WriteAllText((Join-Path $v10Base 'GuardBoundary.ps1'),@'
function Get-ClaudeBoundaryTunStatus($Settings,$LiveTun){
    [pscustomobject]@{Healthy=[bool]$LiveTun;Code='ok'}
}
'@,(New-Object Text.UTF8Encoding($false)))
    [IO.File]::WriteAllText((Join-Path $v10Code 'ClashProxy.ps1'),@'
function Get-ClaudeClashProxyStatus($Settings,[string]$TrustRoot='',[string]$StateRoot=''){
    [pscustomobject]@{Healthy=$false;Code='wrong-psscriptroot'}
}
'@,(New-Object Text.UTF8Encoding($false)))
    $s10=[pscustomobject]@{
        Schema=1
        SwitcherHealthModuleHash=(Get-Sha (Join-Path $v10Base 'SwitcherHealth.ps1'))
        ClashModuleHash=(Get-Sha (Join-Path $v10Base 'ClashProxy.ps1'))
        ClashServiceModuleHash=(Get-Sha (Join-Path $v10Base 'ClashService.ps1'))
        BoundaryModuleHash=(Get-Sha (Join-Path $v10Base 'GuardBoundary.ps1'))
    }
    Write-JsonNoBom (Join-Path $v10Base 'guard-settings.json') $s10

    $drv10=Join-Path $work 'i10-vdrv.ps1'
    [IO.File]::WriteAllText($drv10,@"
`$ErrorActionPreference='Stop'
function Invoke-ClaudeClashServiceBridge(`$Settings,[string]`$Op,`$Arg,[string]`$TrustRoot='',[string]`$StateRoot=''){
    [pscustomobject]@{Status='observed';ObservedUtc=('sr:'+[string]`$StateRoot)}
}
`$res=& '$(Join-Path $v10Code 'Verify-ClaudeClashRoute.ps1')' -Base '$v10Base'
`$res|ConvertTo-Json -Compress
"@,(New-Object Text.UTF8Encoding($true)))
    $rVBase=Run-PsChild @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',$drv10)
    Assert ($rVBase.ExitCode -eq 0) ('Verify-ClaudeClashRoute -Base failed: '+$rVBase.Stderr+' '+$rVBase.Stdout)
    $oVBase=$rVBase.Stdout.Trim()|ConvertFrom-Json
    Assert ($oVBase.Healthy -eq $true -and $oVBase.Code -ceq 'ok' -and $oVBase.Tun -ceq 'ok' -and $oVBase.ObservedUtc -ceq ('sr:'+$v10Base)) ('Verify-ClaudeClashRoute -Base loaded wrong root or lost script scope: '+$rVBase.Stdout)

    # 2) Explicit 4-root mode validates New-ClaudeGuardBootstrapContext (fails closed on missing install-binding.json)
    $v10eC=New-IsoDir 'i10-ec'; $v10eT=New-IsoDir 'i10-et'; $v10eS=New-IsoDir 'i10-es'; $v10eU=New-IsoDir 'i10-eu'
    foreach($n in @('Verify-ClaudeClashRoute.ps1','GuardContext.ps1','GuardRuntime.ps1','InstallBinding.ps1','SwitcherHealth.ps1','ClashProxy.ps1','ClashService.ps1','GuardBoundary.ps1')){
        Copy-Item -LiteralPath (Join-Path $Source $n) -Destination $v10eC -Force
    }
    Write-JsonNoBom (Join-Path $v10eT 'guard-settings.json') ([pscustomobject]@{
        Schema=1
        GuardContextModuleHash=(Get-Sha (Join-Path $v10eC 'GuardContext.ps1'))
        GuardRuntimeModuleHash=(Get-Sha (Join-Path $v10eC 'GuardRuntime.ps1'))
        InstallBindingModuleHash=(Get-Sha (Join-Path $v10eC 'InstallBinding.ps1'))
        SwitcherHealthModuleHash=(Get-Sha (Join-Path $v10eC 'SwitcherHealth.ps1'))
        ClashModuleHash=(Get-Sha (Join-Path $v10eC 'ClashProxy.ps1'))
        ClashServiceModuleHash=(Get-Sha (Join-Path $v10eC 'ClashService.ps1'))
        BoundaryModuleHash=(Get-Sha (Join-Path $v10eC 'GuardBoundary.ps1'))
    })
    $rVExp=Run-PsChild @('-NoProfile','-NonInteractive','-Command',("`$r=& '$(Join-Path $v10eC 'Verify-ClaudeClashRoute.ps1')' -CodeRoot '$v10eC' -TrustRoot '$v10eT' -StateRoot '$v10eS' -UserDataRoot '$v10eU'; `$r|ConvertTo-Json -Compress"))
    $oVExp=$rVExp.Stdout.Trim()|ConvertFrom-Json
    Assert (-not $oVExp.Healthy -and $oVExp.Code -ceq 'explicit-verification-failed' -and $oVExp.Detail -match 'binding|install-binding') ('Explicit Verify-ClaudeClashRoute did not enforce bootstrap context: '+$rVExp.Stdout)

    # 3) claude-switch -Base loads modules from $Base even when claude-switch.ps1 sits alone in a separate dir
    $swCode=New-IsoDir 'i10-swcode'; $swBase=New-IsoDir 'i10-swbase'
    Copy-Item -LiteralPath (Join-Path $Source 'claude-switch.ps1') -Destination $swCode -Force
    foreach($n in @('GuardContext.ps1','GuardRuntime.ps1','InstallBinding.ps1','SwitcherHealth.ps1')){
        Copy-Item -LiteralPath (Join-Path $Source $n) -Destination $swBase -Force
    }
    Write-JsonNoBom (Join-Path $swBase 'guard-settings.json') ([pscustomobject]@{
        Schema=1
        GuardContextModuleHash=(Get-Sha (Join-Path $swBase 'GuardContext.ps1'))
        GuardRuntimeModuleHash=(Get-Sha (Join-Path $swBase 'GuardRuntime.ps1'))
        InstallBindingModuleHash=(Get-Sha (Join-Path $swBase 'InstallBinding.ps1'))
        SwitcherHealthModuleHash=(Get-Sha (Join-Path $swBase 'SwitcherHealth.ps1'))
    })
    $rSw=Run-PsChild @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',(Join-Path $swCode 'claude-switch.ps1'),'status','-Base',$swBase)
    Assert ($rSw.ExitCode -eq 0 -and $rSw.Stdout.Trim() -ceq 'current=none hasA=0 hasB=0') ('claude-switch -Base failed to resolve codePath=Base: exit='+$rSw.ExitCode+' out='+$rSw.Stdout+' err='+$rSw.Stderr)
}

# --- REV-IMP-11: Invoke-Fix acquires lock, blocks under maintenance, and stream-locks route check ---
Check 'REV-IMP-11: claude-switch Invoke-Fix checks maintenance state and enforces admission lock' {
    . (Join-Path $Source 'SwitcherHealth.ps1')
    . (Join-Path $Source 'GuardContinuity.ps1')
    $c11=New-IsoDir 'i11'
    foreach($n in @('claude-switch.ps1','GuardContext.ps1','GuardRuntime.ps1','InstallBinding.ps1','SwitcherHealth.ps1','GuardContinuity.ps1')){
        Copy-Item -LiteralPath (Join-Path $Source $n) -Destination $c11 -Force
    }
    $xml='<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"><Settings><Enabled>true</Enabled></Settings></Task>'
    $shape=Get-ClaudeContinuityTaskShape $xml
    $xmlHash=Get-ClaudeContinuityHash ([Text.Encoding]::Unicode.GetBytes($xml))
    Write-JsonNoBom (Join-Path $c11 'guard-settings.json') ([pscustomobject]@{
        Schema=1; Mode='v2rayN'
        GuardContextModuleHash=(Get-Sha (Join-Path $c11 'GuardContext.ps1'))
        GuardRuntimeModuleHash=(Get-Sha (Join-Path $c11 'GuardRuntime.ps1'))
        InstallBindingModuleHash=(Get-Sha (Join-Path $c11 'InstallBinding.ps1'))
        SwitcherHealthModuleHash=(Get-Sha (Join-Path $c11 'SwitcherHealth.ps1'))
        ContinuityModuleHash=(Get-Sha (Join-Path $c11 'GuardContinuity.ps1'))
    })
    Write-JsonNoBom (Join-Path $c11 'guard-maintenance.json') ([pscustomobject]@{
        Schema=1; Base=$c11; Id=('a'*32); Status='paused'; BeforeEnabled=$true; TaskShape=$shape; TaskXml=$xml; TaskXmlHash=$xmlHash
    })
    $rMaint=Run-PsChild @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',(Join-Path $c11 'claude-switch.ps1'),'fix','-Base',$c11)
    Assert ($rMaint.ExitCode -eq 0 -and $rMaint.Stdout -match 'FIX:当前处于维护状态（paused）') ('Invoke-Fix did not refuse during maintenance: '+$rMaint.Stdout+' '+$rMaint.Stderr)

    Remove-Item -LiteralPath (Join-Path $c11 'guard-maintenance.json') -Force
    $lock11=Enter-ClaudeAdmissionLock -StateRoot $c11
    try{
        $rBusy=Run-PsChild @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',(Join-Path $c11 'claude-switch.ps1'),'fix','-Base',$c11)
        Assert ($rBusy.Stdout -match 'FIX:修复未完成：.*another protected entry is active') ('Invoke-Fix did not enforce admission lock: '+$rBusy.Stdout+' '+$rBusy.Stderr)
    }finally{
        $lock11.ReleaseMutex(); $lock11.Dispose()
    }
}

# --- REV-IMP-12: WebRTCProbe fails fast on invalid POST payload instead of waiting 40s timeout ---
Check 'REV-IMP-12: WebRTCProbe records POST validation error immediately without 40s timeout' {
    Assert (Test-Path -LiteralPath $csc -PathType Leaf) 'Missing 64-bit csc.exe'
    $w12=New-IsoDir 'i12'; $run12=New-IsoDir 'i12-run'
    Copy-Item -LiteralPath (Join-Path $Source 'WebRTCProbe.ps1') -Destination $w12 -Force
    Copy-Item -LiteralPath (Join-Path $Source 'DashboardModel.ps1') -Destination $w12 -Force
    $fakePf=New-IsoDir 'i12-pf'
    $edgeDir=Join-Path $fakePf 'Microsoft\Edge\Application'
    New-Item -ItemType Directory -Path $edgeDir -Force|Out-Null
    $stubCs=Join-Path $w12 'StubEdge.cs'
    $edgeExe=Join-Path $edgeDir 'msedge.exe'
    [IO.File]::WriteAllText($stubCs,@'
using System;
using System.Net;
using System.Text;
class StubEdge {
    static void Main(string[] args) {
        string appUrl = "";
        foreach (string a in args) {
            if (a.StartsWith("--app=")) { appUrl = a.Substring(6).Trim('"'); break; }
        }
        int idx = appUrl.IndexOf("/probe/");
        string origin = appUrl.Substring(0, idx);
        string token = appUrl.Substring(idx + 7);
        using (var wc = new WebClient()) {
            wc.Encoding = Encoding.UTF8;
            wc.DownloadString(appUrl);
            wc.Headers.Add("Origin", origin);
            wc.Headers.Add("Content-Type", "application/json");
            try {
                wc.UploadString(origin + "/result/" + token, "POST", "{\"candidates\":[{\"Type\":\"evil\",\"Address\":\"bad.invalid\",\"Protocol\":\"udp\"}]}");
            } catch (WebException) {}
        }
    }
}
'@,(New-Object Text.UTF8Encoding($false)))
    $cOut=& $csc /nologo /target:exe /out:$edgeExe $stubCs 2>&1
    Assert ($LASTEXITCODE -eq 0 -and (Test-Path -LiteralPath $edgeExe -PathType Leaf)) ('Failed to compile StubEdge: '+($cOut -join ' '))

    $out12=Join-Path $work 'i12-result.json'
    $drv12=Join-Path $w12 'run12.ps1'
    [IO.File]::WriteAllText($drv12,@"
`$ErrorActionPreference='Stop'
`${env:ProgramFiles(x86)} = '$fakePf'
`$env:ProgramFiles = '$fakePf'
& '$(Join-Path $w12 'WebRTCProbe.ps1')' -OutputFile '$out12' -RunDirectory '$run12'
"@,(New-Object Text.UTF8Encoding($true)))
    $sw12=[Diagnostics.Stopwatch]::StartNew()
    $r12=Run-PsChild @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',$drv12)
    $sw12.Stop()
    Assert ($r12.ExitCode -eq 0 -and $sw12.Elapsed.TotalSeconds -lt 15) ('WebRTCProbe hung or failed: sec='+[math]::Round($sw12.Elapsed.TotalSeconds,2)+' err='+$r12.Stderr)
    $res12=Get-Content -LiteralPath $out12 -Raw -Encoding UTF8|ConvertFrom-Json
    Assert (-not $res12.Completed -and -not $res12.TimedOut -and $res12.Error -ceq '浏览器候选数据未通过校验') ('WebRTCProbe masked POST validation error: '+($res12|ConvertTo-Json -Compress))
}

# --- REV-IMP-13: Start-ClaudeFirefox honors policy FirefoxRoot and requires FirefoxProxyModuleHash ---
Check 'REV-IMP-13: Start-ClaudeFirefox uses policy FirefoxRoot and refuses missing FirefoxProxyModuleHash' {
    $d13=New-IsoDir 'i13'; $fxRoot=New-IsoDir 'i13-custom-fx'
    $fxDist=Join-Path $fxRoot 'distribution'; New-Item -ItemType Directory -Path $fxDist -Force|Out-Null
    $fxExe=Join-Path $fxRoot 'firefox.exe'; [IO.File]::WriteAllBytes($fxExe,[byte[]](0x4D,0x5A,0x90,0x00))
    $polJsonPath=Join-Path $fxDist 'policies.json'; [IO.File]::WriteAllText($polJsonPath,'{"policies":{"DisableTelemetry":true}}',(New-Object Text.UTF8Encoding($false)))

    foreach($n in @('Start-ClaudeFirefox.ps1','GuardContext.ps1','GuardRuntime.ps1','InstallBinding.ps1','ClaudeEntry.ps1')){
        Copy-Item -LiteralPath (Join-Path $Source $n) -Destination $d13 -Force
    }
    [IO.File]::WriteAllText((Join-Path $d13 'SwitcherHealth.ps1'),@'
function Open-ClaudeSealedModuleStream([string]$LiteralPath,[string]$ExpectedHash,[switch]$CaseSensitiveHash){
    if([string]::IsNullOrWhiteSpace($ExpectedHash) -or $ExpectedHash -cnotmatch '^[A-F0-9]{64}$'){throw 'Module source seal missing'}
    $st=[IO.File]::Open($LiteralPath,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try{$sha=[Security.Cryptography.SHA256]::Create();try{$act=([BitConverter]::ToString($sha.ComputeHash($st))).Replace('-','')}finally{$sha.Dispose()};if($act -cne $ExpectedHash){throw 'Module source seal differs'};return $st}catch{$st.Dispose();throw}
}
function Read-SwitcherJson([string]$Path){ [IO.File]::ReadAllText($Path,[Text.Encoding]::UTF8).TrimStart([char]0xFEFF)|ConvertFrom-Json }
function Enter-ClaudeAdmissionLock([string]$StateRoot){ [pscustomobject]@{Released=$false} | Add-Member -MemberType ScriptMethod ReleaseMutex { $this.Released=$true } -PassThru | Add-Member -MemberType ScriptMethod Dispose {} -PassThru }
function Invoke-ClaudeAdmissionCheck($Base,[string]$Op){ @{Healthy=$true;Reason=''} }
function Get-GuardStatus($Base){ @{code='ok';detail='ok'} }
'@,(New-Object Text.UTF8Encoding($false)))
    [IO.File]::WriteAllText((Join-Path $d13 'GuardBoundary.ps1'),@'
function Get-ClaudeBoundaryRuleStates($Rules){ @(@{Rule=[pscustomobject]@{Name='R1'};Scope=[pscustomobject]@{RemoteAddress=@('0.0.0.0/0')}}) }
function Test-ClaudeBoundaryEffectiveRule($Rule,$Scope,$Program,$States){ $true }
'@,(New-Object Text.UTF8Encoding($false)))
    [IO.File]::WriteAllText((Join-Path $d13 'FirefoxProxy.ps1'),@'
function Get-ClaudeFirefoxProxyStatus($Settings,[string]$TrustRoot='',[string]$StateRoot=''){ [pscustomobject]@{Healthy=$true;Reasons=@();SeenState=$StateRoot} }
'@,(New-Object Text.UTF8Encoding($false)))

    $admPol=@{Schema=1;FirefoxRoot=$fxRoot}
    $admPolPath=Join-Path $d13 'admission-policy.json'
    Write-JsonNoBom $admPolPath $admPol
    $fxModHash=Get-Sha (Join-Path $d13 'FirefoxProxy.ps1')
    Write-JsonNoBom (Join-Path $d13 'protected-firefox.json') ([pscustomobject]@{
        Schema=1; Status='configured'; Group=('Firefox-'+('a'*8)); FirefoxSource=$fxExe
        PolicyPath=$polJsonPath; PolicyHash=(Get-Sha $polJsonPath); ProxyPort=17897; ProxyModuleHash=$fxModHash
        Rules=@([pscustomobject]@{Role='Browser';Name='R1';Program=$fxExe;RemoteAddress=@('0.0.0.0/0')})
    })
    $s13=[pscustomobject]@{
        Schema=1; ProxyPort=17897
        GuardContextModuleHash=(Get-Sha (Join-Path $d13 'GuardContext.ps1'))
        GuardRuntimeModuleHash=(Get-Sha (Join-Path $d13 'GuardRuntime.ps1'))
        InstallBindingModuleHash=(Get-Sha (Join-Path $d13 'InstallBinding.ps1'))
        SwitcherHealthModuleHash=(Get-Sha (Join-Path $d13 'SwitcherHealth.ps1'))
        ClaudeEntryModuleHash=(Get-Sha (Join-Path $d13 'ClaudeEntry.ps1'))
        BoundaryModuleHash=(Get-Sha (Join-Path $d13 'GuardBoundary.ps1'))
        AdmissionPolicyHash=(Get-Sha $admPolPath)
        FirefoxProxyModuleHash=$fxModHash
    }
    Write-JsonNoBom (Join-Path $d13 'guard-settings.json') $s13

    $drv13=Join-Path $d13 'drv13.ps1'
    [IO.File]::WriteAllText($drv13,@"
`$ErrorActionPreference='Stop'
function Get-AuthenticodeSignature{param([string]`$LiteralPath) [pscustomobject]@{Status='Valid';SignerCertificate=[pscustomobject]@{Subject='CN=Mozilla Corporation, O=Mozilla Corporation'}} }
function Get-NetFirewallRule{param(`$PolicyStore,`$Group,`$ErrorAction) @([pscustomobject]@{Name='R1'}) }
function Get-NetFirewallProfile{param(`$PolicyStore,`$ErrorAction) @('Domain','Private','Public'|ForEach-Object {[pscustomobject]@{Name=`$_;Enabled=`$true;AllowLocalFirewallRules='True'}}) }
function Get-Service{param(`$Name,`$ErrorAction) @('MpsSvc','BFE'|ForEach-Object {[pscustomobject]@{Name=`$_;Status='Running'}}) }
& '$(Join-Path $d13 'Start-ClaudeFirefox.ps1')' -ValidateOnly -Base '$d13' | ConvertTo-Json -Compress
"@,(New-Object Text.UTF8Encoding($true)))
    $rOk13=Run-PsChild @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',$drv13)
    Assert ($rOk13.ExitCode -eq 0) ('Custom FirefoxRoot failed validation: '+$rOk13.Stderr+' '+$rOk13.Stdout)
    $o13=$rOk13.Stdout.Trim()|ConvertFrom-Json
    Assert ($o13.Status -ceq 'pass' -and $o13.Proxy -eq $true) ('Unexpected Start-ClaudeFirefox pass result: '+$rOk13.Stdout)

    # Remove FirefoxProxyModuleHash -> must fail closed
    $s13NoFx=$s13|Select-Object * -ExcludeProperty FirefoxProxyModuleHash
    Write-JsonNoBom (Join-Path $d13 'guard-settings.json') $s13NoFx
    $rNoFx=Run-PsChild @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',$drv13)
    Assert ($rNoFx.ExitCode -ne 0 -and ($rNoFx.Stderr + $rNoFx.Stdout) -match '封印缺失或与全局封印不一致') ('Missing FirefoxProxyModuleHash did not fail closed: out='+$rNoFx.Stdout+' err='+$rNoFx.Stderr)
}

# --- REV-IMP-14: Start-ClaudeProtectedDesktop -Gate avoids duplicate Test-ClaudeEntryLaunch & Start-ClaudeProtected passes -Gate ---
Check 'REV-IMP-14: Start-ClaudeProtectedDesktop reuses pre-verified Desktop Gate and Start-ClaudeProtected forwards it' {
    . (Join-Path $Source 'GuardContext.ps1')
    . (Join-Path $Source 'GuardRuntime.ps1')
    . (Join-Path $Source 'InstallBinding.ps1')
    . (Join-Path $Source 'SwitcherHealth.ps1')
    . (Join-Path $Source 'ClaudeEntry.ps1')

    $d14=New-IsoDir 'i14'
    $script:GateCalls14=0
    function Test-ClaudeEntryLaunch{param($a,$b,[string]$Role='Desktop',$Context) $script:GateCalls14++; [pscustomobject]@{Allowed=$false;Reason='gate-ran'} }
    $preGate=[pscustomobject]@{Allowed=$true;Role='Desktop';Manifest=[pscustomobject]@{Programs=@();ProxyUrl='http://127.0.0.1:17897'}}
    $rSkip=Start-ClaudeProtectedDesktop -Base $d14 -Gate $preGate
    Assert (-not $rSkip.Started -and $script:GateCalls14 -eq 0 -and $rSkip.Reason -match 'Approved Desktop main executable') ('Pre-verified Gate triggered second gate call or wrong branch: count='+$script:GateCalls14+' reason='+$rSkip.Reason)

    $rRun=Start-ClaudeProtectedDesktop -Base $d14
    Assert (-not $rRun.Started -and $script:GateCalls14 -eq 1 -and $rRun.Reason -ceq 'gate-ran') ('Missing Gate did not run Test-ClaudeEntryLaunch: count='+$script:GateCalls14)

    # Also test Start-ClaudeProtected.ps1 forwards -Gate $gate to Start-ClaudeProtectedDesktop
    $e14=New-IsoDir 'i14-entry'
    Copy-Item -LiteralPath (Join-Path $Source 'Start-ClaudeProtected.ps1') -Destination $e14 -Force
    foreach($n in @('GuardContext.ps1','GuardRuntime.ps1','InstallBinding.ps1','FirefoxProxy.ps1')){[IO.File]::WriteAllText((Join-Path $e14 $n),'# stub',(New-Object Text.UTF8Encoding($false)))}
    [IO.File]::WriteAllText((Join-Path $e14 'SwitcherHealth.ps1'),@'
function Open-ClaudeSealedModuleStream([string]$LiteralPath,[string]$ExpectedHash,[switch]$CaseSensitiveHash){
    if([string]::IsNullOrWhiteSpace($ExpectedHash) -or $ExpectedHash -cnotmatch '^[A-F0-9]{64}$'){throw 'Module source seal missing'}
    $st=[IO.File]::Open($LiteralPath,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try{$sha=[Security.Cryptography.SHA256]::Create();try{$act=([BitConverter]::ToString($sha.ComputeHash($st))).Replace('-','')}finally{$sha.Dispose()};if($act -cne $ExpectedHash){throw 'Module source seal differs'};return $st}catch{$st.Dispose();throw}
}
'@,(New-Object Text.UTF8Encoding($false)))
    [IO.File]::WriteAllText((Join-Path $e14 'ClaudeEntry.ps1'),@'
$script:EntryGateCount=0
function Enter-ClaudeAdmissionLock([string]$StateRoot){ [pscustomobject]@{} | Add-Member -MemberType ScriptMethod ReleaseMutex {} -PassThru | Add-Member -MemberType ScriptMethod Dispose {} -PassThru }
function Test-ClaudeEntryLaunch([string]$Base,[string]$Role){ $script:EntryGateCount++; [pscustomobject]@{Allowed=$true;Role=$Role;Manifest=[pscustomobject]@{Programs=@();ProxyUrl='http://127.0.0.1:17897'}} }
function Start-ClaudeProtectedDesktop([string]$Base,[object]$Gate=$null){ [pscustomobject]@{Started=$true;HadGate=($null -ne $Gate);GateCount=$script:EntryGateCount;Reason=''} }
'@,(New-Object Text.UTF8Encoding($false)))
    Write-JsonNoBom (Join-Path $e14 'guard-settings.json') ([pscustomobject]@{
        GuardContextModuleHash=(Get-Sha (Join-Path $e14 'GuardContext.ps1'))
        GuardRuntimeModuleHash=(Get-Sha (Join-Path $e14 'GuardRuntime.ps1'))
        InstallBindingModuleHash=(Get-Sha (Join-Path $e14 'InstallBinding.ps1'))
        SwitcherHealthModuleHash=(Get-Sha (Join-Path $e14 'SwitcherHealth.ps1'))
        FirefoxProxyModuleHash=(Get-Sha (Join-Path $e14 'FirefoxProxy.ps1'))
        ClaudeEntryModuleHash=(Get-Sha (Join-Path $e14 'ClaudeEntry.ps1'))
    })
    [IO.File]::WriteAllText((Join-Path $e14 'ClaudeEntry.ps1'),@'
function Enter-ClaudeAdmissionLock([string]$StateRoot){ [pscustomobject]@{} | Add-Member -MemberType ScriptMethod ReleaseMutex {} -PassThru | Add-Member -MemberType ScriptMethod Dispose {} -PassThru }
function Test-ClaudeEntryLaunch([string]$Base,[string]$Role){ [pscustomobject]@{Allowed=$true;Role='Desktop';Manifest=[pscustomobject]@{Marker='PASSGATE';Programs=@()}} }
function Start-ClaudeProtectedDesktop([string]$Base,[object]$Gate=$null){
    [IO.File]::WriteAllText((Join-Path $Base 'gate-forwarded.txt'), $(if($Gate -and $Gate.Manifest.Marker -ceq 'PASSGATE'){'YES'}else{'NO'}))
    @{Started=$true;Reason='';Pid=0}
}
'@,(New-Object Text.UTF8Encoding($false)))
    $s14=Get-Content -LiteralPath (Join-Path $e14 'guard-settings.json') -Raw -Encoding UTF8|ConvertFrom-Json
    $s14.ClaudeEntryModuleHash=(Get-Sha (Join-Path $e14 'ClaudeEntry.ps1'))
    Write-JsonNoBom (Join-Path $e14 'guard-settings.json') $s14
    $rFwd=Run-PsChild @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',(Join-Path $e14 'Start-ClaudeProtected.ps1'),'-Role','Desktop','-Base',$e14)
    Assert ($rFwd.ExitCode -eq 0 -and ([IO.File]::ReadAllText((Join-Path $e14 'gate-forwarded.txt')) -ceq 'YES')) ('Start-ClaudeProtected did not forward -Gate: exit='+$rFwd.ExitCode+' err='+$rFwd.Stderr)
}

# --- REV-IMP-15: QuietHost single-handle script inspection + status sharing retry & GuardContinuity null ExecutablePath ---
Check 'REV-IMP-15: QuietHost rejects hardlinked Watch-ClaudeGuard and retries sharing conflict; GuardContinuity flags null ExecutablePath' {
    . (Join-Path $Source 'GuardContinuity.ps1')
    $pol15=[pscustomobject]@{
        PowerShellPath=$native
        GuardArguments=@('-NoProfile','-NonInteractive','-WindowStyle','Hidden','-ExecutionPolicy','Bypass','-File','C:\nonexistent\claude-bodyguard.ps1')
    }
    function Get-CimInstance{param($ClassName,$Filter,$ErrorAction) @([pscustomobject]@{ProcessId=98765;CommandLine=$null;ExecutablePath=$null}) }
    $pRes1=Get-ClaudeContinuityProcesses $pol15 -ExpectedEnginePid 98765
    Assert (-not $pRes1.Verified) 'GuardContinuity marked ExpectedEnginePid verified with null CommandLine'
    function Get-CimInstance{param($ClassName,$Filter,$ErrorAction) @([pscustomobject]@{ProcessId=98765;CommandLine=('"'+$native+'" -File C:\nonexistent\claude-bodyguard.ps1');ExecutablePath=$null}) }
    $pRes2=Get-ClaudeContinuityProcesses $pol15 -ExpectedEnginePid 98765
    Assert (-not $pRes2.Verified) 'GuardContinuity did not mark Verified=false when ExpectedEnginePid had null ExecutablePath'

    # Compile real QuietHost.cs with isolated test Bindings.cs and execute both hardlink & sharing retry checks
    $hCode=New-IsoDir 'i15-hcode'; $hState=New-IsoDir 'i15-hstate'
    $watchPath=Join-Path $hCode 'Watch-ClaudeGuard.ps1'
    [IO.File]::WriteAllText($watchPath,"Write-Output 'ok'; exit 0`r`n",(New-Object Text.UTF8Encoding($true)))
    $wHash=Get-Sha $watchPath
    $bindCs=Join-Path $work 'i15-bindings.cs'
    $qCode=$hCode.Replace('"','""'); $qState=$hState.Replace('"','""')
    [IO.File]::WriteAllText($bindCs,('internal static class Bindings { internal const string CodeRoot=@"'+$qCode+'"; internal const string StateRoot=@"'+$qState+'"; internal const string ScriptSha256="'+$wHash+'"; internal const int BudgetMs=10000; }'),(New-Object Text.UTF8Encoding($true)))
    $hostExe=Join-Path $hCode 'ClaudeGuardWatchdogHost.exe'
    $cOut=& $csc /nologo /target:winexe /r:System.Runtime.Serialization.dll /out:$hostExe $bindCs (Join-Path $projRoot 'src\continuity\QuietHost.cs') 2>&1
    Assert ($LASTEXITCODE -eq 0 -and (Test-Path -LiteralPath $hostExe -PathType Leaf)) ('QuietHost C# 5 compile failed: '+($cOut -join ' '))

    # 1) Hardlinked Watch-ClaudeGuard.ps1 must be refused via single-handle VerifyRegularFileHandle
    $hlSeed=Join-Path $work 'i15-seed.ps1'
    Copy-Item -LiteralPath $watchPath -Destination $hlSeed -Force
    Remove-Item -LiteralPath $watchPath -Force
    cmd /c ('fsutil hardlink create "' + $watchPath + '" "' + $hlSeed + '"') | Out-Null
    Assert (Test-Path -LiteralPath $watchPath -PathType Leaf) 'Failed to hardlink Watch-ClaudeGuard.ps1'
    $pHl=Start-Process -FilePath $hostExe -NoNewWindow -Wait -PassThru
    $rcHl=Get-Content -LiteralPath (Join-Path $hState 'guard-watchdog-host-status.json') -Raw -Encoding UTF8|ConvertFrom-Json
    Assert ($pHl.ExitCode -eq 125 -and $rcHl.Code -ceq 'source-unverified') ('QuietHost did not refuse hardlinked script: code='+$rcHl.Code+' exit='+$pHl.ExitCode)

    # Restore non-hardlinked Watch-ClaudeGuard.ps1 and hold transient FileShare.None lock (~15ms? No: FileShare.Read on target blocks CreateFile 0? Wait: PlainRegularFile uses share=7; FileShare.None on existing status blocks PlainRegularFile with err=32!)
    Remove-Item -LiteralPath $watchPath -Force
    Copy-Item -LiteralPath $hlSeed -Destination $watchPath -Force
    $statusFile=Join-Path $hState 'guard-watchdog-host-status.json'
    $fsLock=[IO.File]::Open($statusFile,[IO.FileMode]::Open,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
    $bgTask=[powershell]::Create()
    try{
        $null=$bgTask.AddScript("param(`$fs,`$dir) `$sw=[Diagnostics.Stopwatch]::StartNew(); while(-not @(Get-ChildItem -LiteralPath `$dir -Filter 'guard-watchdog-host-status.json.*.tmp' -ErrorAction SilentlyContinue).Count -and `$sw.ElapsedMilliseconds -lt 2000){ Start-Sleep -Milliseconds 5 }; Start-Sleep -Milliseconds 45; `$fs.Dispose()").AddArgument($fsLock).AddArgument($hState)
        $ar=$bgTask.BeginInvoke()
        $pSh=Start-Process -FilePath $hostExe -NoNewWindow -Wait -PassThru
        $null=$bgTask.EndInvoke($ar)
        $rcSh=Get-Content -LiteralPath $statusFile -Raw -Encoding UTF8|ConvertFrom-Json
        Assert ($pSh.ExitCode -eq 0 -and $rcSh.Code -ceq 'child-exit') ('QuietHost failed transient status lock retry: code='+$rcSh.Code+' exit='+$pSh.ExitCode+' err='+$rcSh.Error)
    }finally{
        try{$fsLock.Dispose()}catch{}
        $bgTask.Dispose()
    }
}

# --- REV-IMP-16: Full-mode PanelProbe updates network cards on gate failure or cancel instead of leaving '等待联网实测' ---
Check 'REV-IMP-16: DashboardPanelProbe Full mode keeps pending network cards until gate and propagates gate error or cancel' {
    $p16=New-IsoDir 'i16'; $r16a=New-IsoDir 'i16-runa'; $r16b=New-IsoDir 'i16-runb'
    foreach($n in @('DashboardModel.ps1','DashboardPanelModel.ps1','DashboardPaths.ps1','DashboardPanelProbe.ps1','DashboardWorker.ps1','DashboardRtcProbe.ps1','SwitcherHealth.ps1')){
        Copy-Item -LiteralPath (Join-Path $Source $n) -Destination $p16 -Force
    }
    Write-JsonNoBom (Join-Path $p16 'guard-settings.json') ([pscustomobject]@{
        Schema=1; Mode='Clash'; ProxyPort=17897; ClashGroupName='CG'; ClashNodeName='N1'; ClashConfigPath=(Join-Path $p16 'missing.yaml')
        SwitcherHealthModuleHash=(Get-Sha (Join-Path $p16 'SwitcherHealth.ps1'))
    })
    $res16a=Run-PsChild @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',(Join-Path $p16 'DashboardPanelProbe.ps1'),'-RunId',('1'*32),'-Mode','Full','-RunDirectory',$r16a,'-InstallBase',$p16)
    Assert ($res16a.ExitCode -eq 0) ('DashboardPanelProbe Full gate test exited non-zero: '+$res16a.Stderr)
    $snap16a=Get-Content -LiteralPath (Join-Path $r16a 'snapshot.json') -Raw -Encoding UTF8|ConvertFrom-Json
    Assert ($snap16a.Status -ceq 'error' -and $snap16a.Error -match '本机保护或代理路径未就绪') ('Unexpected snapshot status: '+$snap16a.Status+' '+$snap16a.Error)
    foreach($nid in @('egress','ip','dns','webrtc','asn','claude')){
        $rec=@($snap16a.Records|Where-Object Id -eq $nid)[0]
        Assert ($rec.State -ceq 'unknown' -and $rec.Summary -match '本机保护或代理路径未就绪' -and $rec.Value -ne '等待联网实测') ('Network card '+$nid+' stuck with Local placeholder: '+($rec|ConvertTo-Json -Compress))
    }

    [IO.File]::WriteAllText((Join-Path $r16b 'cancel'),'user-cancel',(New-Object Text.UTF8Encoding($false)))
    $res16b=Run-PsChild @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',(Join-Path $p16 'DashboardPanelProbe.ps1'),'-RunId',('2'*32),'-Mode','Full','-RunDirectory',$r16b,'-InstallBase',$p16)
    Assert ($res16b.ExitCode -eq 0) ('DashboardPanelProbe cancel test exited non-zero: '+$res16b.Stderr)
    $snap16b=Get-Content -LiteralPath (Join-Path $r16b 'snapshot.json') -Raw -Encoding UTF8|ConvertFrom-Json
    Assert ($snap16b.Status -ceq 'cancelled') ('Expected cancelled snapshot: '+$snap16b.Status)
    foreach($nid in @('egress','ip','dns','webrtc','asn','claude')){
        $rec=@($snap16b.Records|Where-Object Id -eq $nid)[0]
        Assert ($rec.State -ceq 'cancelled') ('Cancelled Full mode did not mark '+$nid+' as cancelled: '+$rec.State)
    }
}

# --- REV-IMP-17: DashboardNodes missing ClashNodeName & atomic restore, RtcContext mandatory roots, SwitcherUI concurrency & incremental targets ---
Check 'REV-IMP-17: DashboardNodes, DashboardRtcProbe, and SwitcherUI fix concurrency, atomic rollback, error prefix, and incremental targets' {
    . (Join-Path $Source 'DashboardNodes.ps1')
    . (Join-Path $Source 'DashboardRtcProbe.ps1')

    # 1) Set-DashboardConfiguredNode adds ClashNodeName cleanly when omitted
    $set17=Join-Path $work 'i17-settings.json'
    [IO.File]::WriteAllText($set17,'{"Schema":1,"Mode":"Clash","ProxyPort":17897}',(New-Object Text.UTF8Encoding($true)))
    $rNode=Set-DashboardConfiguredNode -SettingsPath $set17 -NodeName 'JP-Node-1' -Apply
    $saved17=Get-Content -LiteralPath $set17 -Raw -Encoding UTF8|ConvertFrom-Json
    Assert ($rNode.Applied -and $saved17.ClashNodeName -ceq 'JP-Node-1') 'Set-DashboardConfiguredNode failed on JSON missing ClashNodeName'

    # 2) Restore-DashboardNodesAtomicFromBackup restores bytes and blocks junction targets
    $bak17=Join-Path $work 'i17-bak.txt'; $tgt17=Join-Path $work 'i17-tgt.txt'
    [IO.File]::WriteAllText($bak17,'RESTORE_EXACT',(New-Object Text.UTF8Encoding($false)))
    [IO.File]::WriteAllText($tgt17,'STALE',(New-Object Text.UTF8Encoding($false)))
    Restore-DashboardNodesAtomicFromBackup -BackupPath $bak17 -TargetPath $tgt17
    Assert ([IO.File]::ReadAllText($tgt17) -ceq 'RESTORE_EXACT') 'Restore-DashboardNodesAtomicFromBackup did not restore content'
    $jOut17=New-IsoDir 'i17-jout'; $jLink17=Join-Path $work 'i17-jlink'
    New-Item -ItemType Junction -Path $jLink17 -Target $jOut17|Out-Null
    $jThrew17=$false; try{Restore-DashboardNodesAtomicFromBackup -BackupPath $bak17 -TargetPath (Join-Path $jLink17 'x.txt')}catch{$jThrew17=$true}
    Assert ($jThrew17 -and -not (Test-Path -LiteralPath (Join-Path $jOut17 'x.txt'))) 'Restore-DashboardNodesAtomicFromBackup followed junction'

    # 3) New-DashboardRtcContext requires StateRoot and UserDataRoot in Roots parameter set
    $rtcCmd=Get-Command New-DashboardRtcContext -ErrorAction Stop
    $srAttr=@($rtcCmd.Parameters['StateRoot'].Attributes|Where-Object {$_ -is [Management.Automation.ParameterAttribute] -and $_.ParameterSetName -ceq 'Roots' -and $_.Mandatory})
    $udAttr=@($rtcCmd.Parameters['UserDataRoot'].Attributes|Where-Object {$_ -is [Management.Automation.ParameterAttribute] -and $_.ParameterSetName -ceq 'Roots' -and $_.Mandatory})
    Assert ($srAttr.Count -eq 1 -and $udAttr.Count -eq 1) 'New-DashboardRtcContext StateRoot/UserDataRoot missing Mandatory attribute in Roots parameter set'
    $rRtc=Run-PsChild @('-NoProfile','-NonInteractive','-Command',(". '"+(Join-Path $Source 'DashboardRtcProbe.ps1')+"'; New-DashboardRtcContext -CodeRoot '"+(New-IsoDir 'i17-rc')+"' -TrustRoot '"+(New-IsoDir 'i17-rt')+"'"))
    Assert ($rRtc.ExitCode -ne 0 -and ($rRtc.Stderr + $rRtc.Stdout) -match 'StateRoot') ('New-DashboardRtcContext did not fail closed without StateRoot/UserDataRoot: '+$rRtc.Stderr+' '+$rRtc.Stdout)

    # 4) SwitcherUI headless WPF checks: busy disables node buttons + blocks Invoke-NodeChange + single error prefix + Begin-Action queues GuardJob + incremental Full targets
    $uiDir=New-IsoDir 'i17-ui'
    Get-ChildItem -LiteralPath $Source -File|Copy-Item -Destination $uiDir -Force
    $cfg17=Join-Path $uiDir 'standalone.yaml'
    $yaml17=@(
        'proxies:'
        '- name: node-old'
        '  type: vless'
        '  server: a.example'
        '  port: 443'
        '- name: node-new'
        '  type: vless'
        '  server: b.example'
        '  port: 443'
        'proxy-groups:'
        '- name: CG'
        '  type: select'
        '  proxies:'
        '  - node-old'
        '  - node-new'
    ) -join "`n"
    [IO.File]::WriteAllText($cfg17,$yaml17+"`n",(New-Object Text.UTF8Encoding($false)))
    $uiSet17=Join-Path $uiDir 'guard-settings.json'
    Write-JsonNoBom $uiSet17 ([pscustomobject]@{Schema=1;Mode='Clash';ProxyPort=17897;ClashConfigPath=$cfg17;ClashGroupName='CG';ClashNodeName='node-old'})
    $origYaml17=[IO.File]::ReadAllText($cfg17)

    $uiBody=[IO.File]::ReadAllText((Join-Path $uiDir 'SwitcherUI.ps1'),[Text.Encoding]::UTF8)
    $uiBody=$uiBody.Replace('$win.Show();','$win.WindowStartupLocation="Manual";$win.ShowActivated=$false;$win.ShowInTaskbar=$false;$win.Left=-32000;$win.Top=-32000;$win.Show();')
    $driver17=@'
    Update-NodePanel
    $controls.NodeList.SelectedItem = @($controls.NodeList.ItemsSource|Where-Object {$_.FullName -ceq 'node-new'})[0]
    $script:NodePick = $controls.NodeList.SelectedItem
    Update-NodePickState
    Show-NodeRiskConfirm
    $controls.NodeRiskAck.IsChecked = $true
    $controls.BtnNodeConfirm.IsEnabled = $true

    # Busy guard disables node controls and blocks Invoke-NodeChange
    $script:CurrentJob = [pscustomobject]@{Id='busy1';Directory=$BASE}
    Set-BusyControls
    $busyScan=$controls.BtnNodeScan.IsEnabled; $busyReq=$controls.BtnNodeRequest.IsEnabled; $busyConf=$controls.BtnNodeConfirm.IsEnabled
    Invoke-NodeChange
    $busyMsg=$controls.RunMessage.Text
    $script:CurrentJob = $null
    Set-BusyControls

    # Incremental Full preserves reused records (e.g. core/routes) in Targets=$pendingTargets
    foreach($r in $script:Records){ if($r.Kind -eq 'local'){ $r.State='pass'; $r.CheckedUtc=[datetime]::UtcNow.ToString('o') } }
    function Start-DashboardProcess{param($FilePath,$ArgumentList,[switch]$NoNewWindow,[switch]$PassThru,[string]$RedirectStandardError) [pscustomobject]@{Id=998;HasExited=$true;ExitCode=0} }
    Begin-Probe -Mode Full
    $incTargets=@($script:CurrentJob.Targets)
    Set-JobRecords $script:CurrentJob.Targets 'unknown' 'sim-fail'
    $coreStateAfterFail=(@($script:Records|Where-Object Id -eq 'core')[0]).State
    $script:CurrentJob=$null
    Set-BusyControls

    # Begin-Action queues when GuardJob is active
    $gDir=Join-Path $BASE 'guard-cancel-test'; New-Item -ItemType Directory -Path $gDir -Force|Out-Null
    $script:GuardJob=[pscustomobject]@{Id='g1';Directory=$gDir;Deadline=(Get-Date).AddSeconds(10)}
    Begin-Action 'fix'
    $queuedInfo=$script:QueuedAction
    $script:QueuedAction=$null; $script:GuardJob=$null
    Set-BusyControls

    # Invoke-NodeChange error uses atomic rollback & single '设置失败：' prefix
    function Set-DashboardConfiguredNode{param($SettingsPath,$NodeName,[switch]$Apply) throw 'settings write boom' }
    Invoke-NodeChange
    $errText=$controls.NodeChangeResult.Text

    [pscustomobject]@{
        BusyScan=$busyScan; BusyReq=$busyReq; BusyConf=$busyConf; BusyMsg=$busyMsg
        IncTargets=$incTargets; CoreAfterFail=$coreStateAfterFail; QueuedKind=$queuedInfo.Kind; QueuedVerb=$queuedInfo.Verb
        ErrText=$errText; CancelCreated=(Test-Path -LiteralPath (Join-Path $gDir 'cancel'))
    }|ConvertTo-Json -Compress|Set-Content -LiteralPath (Join-Path $InstallBase 'imp17.json') -Encoding UTF8
    $win.Close(); exit 0
'@
    Assert ($uiBody.Contains('$win.Close();exit 0')) 'UI anchor missing'
    $uiBody=$uiBody.Replace('$win.Close();exit 0',$driver17)
    [IO.File]::WriteAllText((Join-Path $uiDir 'SwitcherUI.ps1'),$uiBody,(New-Object Text.UTF8Encoding($true)))
    $rUI=Run-PsChild @('-NoProfile','-STA','-ExecutionPolicy','Bypass','-File',(Join-Path $uiDir 'SwitcherUI.ps1'),'-RenderOnly','-InstallBase',$uiDir,'-SnapshotPath',$SnapshotPath,'-PreviewWidth','1000','-PreviewHeight','700')
    $imp17JsonPath=Join-Path $uiDir 'imp17.json'
    Assert ($rUI.ExitCode -eq 0 -and (Test-Path -LiteralPath $imp17JsonPath -PathType Leaf)) ('SwitcherUI imp17 driver failed: '+$rUI.Stderr+' '+$rUI.Stdout)
    $res17=Get-Content -LiteralPath $imp17JsonPath -Raw -Encoding UTF8|ConvertFrom-Json
    Assert (-not $res17.BusyScan -and -not $res17.BusyReq -and -not $res17.BusyConf -and $res17.BusyMsg -match '正在进行') ('Busy controls/guard failed: '+($res17|ConvertTo-Json -Compress))
    Assert ($res17.QueuedKind -ceq 'Action' -and $res17.QueuedVerb -ceq 'fix' -and $res17.CancelCreated) ('Begin-Action GuardJob coordination failed: '+($res17|ConvertTo-Json -Compress))
    Assert (-not ($res17.IncTargets -contains 'core') -and -not ($res17.IncTargets -contains 'routes') -and ($res17.IncTargets -contains 'egress') -and $res17.CoreAfterFail -ceq 'pass') ('Incremental Full Targets overwrote reused cards: '+($res17|ConvertTo-Json -Compress))
    Assert ($res17.ErrText.StartsWith('设置失败：') -and -not $res17.ErrText.Contains('设置失败：设置失败：') -and $res17.ErrText -match '已回滚') ('Node change error/rollback wrong: '+$res17.ErrText)
    Assert ([IO.File]::ReadAllText($cfg17) -ceq $origYaml17) 'Atomic rollback altered YAML content'
}

$result=@{Passed=(@($rows|Where-Object {-not $_.Passed}).Count -eq 0);Assertions=$rows.ToArray();PublicRequests=0;ProductionActions=0}
$result|ConvertTo-Json -Depth 8|Set-Content -LiteralPath (Join-Path $OutputRoot ($Tag+'.json')) -Encoding UTF8
$result|Select-Object Passed,@{n='Count';e={$rows.Count}}|ConvertTo-Json -Compress
if(-not $result.Passed){$rows|Where-Object {-not $_.Passed}|ForEach-Object {Write-Output ($_.Name+': '+$_.Error)};exit 1}
