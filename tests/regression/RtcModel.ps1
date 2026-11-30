param([Parameter(Mandatory=$true)][string]$Source,[Parameter(Mandatory=$true)][string]$OutputRoot,[string]$Tag='test',[string]$SnapshotPath='')
# Artifact-bound test entry: validate all paths before the first write.
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot '..\..\scripts\Project.ps1')
$OutputRoot=Initialize-CGRegressionOutput $OutputRoot $Tag $Source

$ErrorActionPreference='Stop';. (Join-Path $Source 'DashboardPanelModel.ps1');. (Join-Path $PSScriptRoot '..\Regression.ps1');$rows=New-Object Collections.Generic.List[object]
function Input { @{Provider='Clash';GuardVerified=$true;ProxyVerified=$true;Stable=$true;AdapterVerified=$true;CoreMode='global';GlobalPolicyValid=$true;NodeUdp=$true;ManagedChromePolicySafe=$true} }
function Result($UdpCode='udp-rule-path-unverified',$TlsCode='not-requested'){@{Schema=2;Browser=@{Code='local-ice-complete';Completed=$true;Version='fixture';Candidates=@(@{Type='host';Address='192.168.5.2';Protocol='udp'});Policy=@{FirefoxDisabled=$true}};Stun=@{Udp=@{Code=$UdpCode;Address='';Port=0};Tls=@{Code=$TlsCode;Address='93.184.215.14';Port=3478}}}}
Invoke-CGRegressionCase -Rows $rows -Name 'Clash global is dynamically admitted rather than always skipped' {$a=Resolve-DashboardRtcAdmission (Input);Assert ($a.BrowserAllowed -and $a.UdpAllowed -and $a.ProxyTlsAllowed) 'Valid current evidence refused'}
Invoke-CGRegressionCase -Rows $rows -Name 'Rule does not borrow dedicated HTTP proof for UDP' {$i=Input;$i.CoreMode='rule';$a=Resolve-DashboardRtcAdmission $i;Assert (-not $a.UdpAllowed -and $a.UdpCode -eq 'udp-rule-path-unverified' -and $a.ProxyTlsAllowed) 'UDP borrowed HTTP proof'}
Invoke-CGRegressionCase -Rows $rows -Name 'Unknown core change and missing TUN never admit UDP' {foreach($key in @('GuardVerified','Stable','AdapterVerified','GlobalPolicyValid','NodeUdp')){$i=Input;$i[$key]=$false;Assert (-not (Resolve-DashboardRtcAdmission $i).UdpAllowed) ('Unsafe admission '+$key)}}
Invoke-CGRegressionCase -Rows $rows -Name 'Managed proxy conflict blocks Chrome independent of observations' {$i=Input;$i.ManagedChromePolicySafe=$false;$a=Resolve-DashboardRtcAdmission $i;Assert (-not $a.BrowserAllowed -and $a.BrowserCode -eq 'browser-policy-blocked') 'Managed policy bypassed'}
Invoke-CGRegressionCase -Rows $rows -Name 'Local ICE and blocked UDP remain separate limited results' {$r=Resolve-DashboardRtcCard (Result) '93.184.215.14';Assert ($r.State -in @('info','unknown','warn') -and $r.State -ne 'pass' -and $r.Summary -match 'ICE' -and $r.Summary -match 'UDP') 'Scope conflated'}
Invoke-CGRegressionCase -Rows $rows -Name 'TLS success never upgrades UDP' {$r=Resolve-DashboardRtcCard (Result 'udp-rule-path-unverified' 'ok') '93.184.215.14';Assert ($r.State -ne 'pass' -and $r.Summary -match 'TLS' -and $r.Summary -match 'UDP') 'TLS became UDP pass'}
Invoke-CGRegressionCase -Rows $rows -Name 'Different real UDP exit warns without calling it direct leakage' {$data=Result 'ok';$data.Stun.Udp.Address='93.184.215.15';$r=Resolve-DashboardRtcCard $data '93.184.215.14';Assert ($r.State -eq 'warn') 'Different exits not distinguished'}
Invoke-CGRegressionCase -Rows $rows -Name 'Empty ICE is never zero leakage success' {$data=Result 'ok';$data.Browser.Candidates=@();$r=Resolve-DashboardRtcCard $data '93.184.215.14';Assert ($r.State -ne 'pass') 'Empty ICE passed'}
Invoke-CGRegressionCase -Rows $rows -Name 'Different address families stay incomparable rather than a split route warning' {$data=Result 'udp-rule-path-unverified' 'ok';$data.Stun.Tls.Address='2606:4700:4700::1111';$r=Resolve-DashboardRtcCard $data '93.184.215.14';Assert ($r.State -eq 'info' -and $r.Summary -match '地址族不同') 'Cross family result treated as routing mismatch'}
Invoke-CGRegressionCase -Rows $rows -Name 'Shared regression harness preserves failure receipts and nonzero exit' {
 $fixture=Join-Path $OutputRoot ('harness-'+[guid]::NewGuid().ToString('N'));New-Item -ItemType Directory -Path $fixture -Force|Out-Null
 $driver=Join-Path $fixture 'negative.ps1'
 $content=". '$(Join-Path $PSScriptRoot '..\Regression.ps1')'`r`n`$rows=New-Object Collections.Generic.List[object]`r`nInvoke-CGRegressionCase -Rows `$rows -Name 'intentional failure' { Assert `$false 'injected' }`r`nComplete-CGRegression -Tag 'negative' -OutputRoot '$fixture' -Rows `$rows.ToArray()"
 [IO.File]::WriteAllText($driver,$content,(New-Object Text.UTF8Encoding($true)))
 $native=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
 & $native -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $driver | Out-Null
 Assert ($LASTEXITCODE -eq 1) 'Failure did not produce exit 1'
 $receipt=Get-Content -LiteralPath (Join-Path $fixture 'negative.json') -Raw -Encoding UTF8|ConvertFrom-Json
 Assert ($receipt.Passed -eq $false -and @($receipt.Assertions).Count -eq 1 -and $receipt.Assertions[0].Error -ceq 'injected') 'Failure receipt differs'
}
Complete-CGRegression -Tag $Tag -OutputRoot $OutputRoot -Rows $rows.ToArray()
