param([Parameter(Mandatory=$true)][string]$Source,[Parameter(Mandatory=$true)][string]$OutputRoot,[string]$Tag='dependency-download',[string]$SnapshotPath='')
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot '..\..\scripts\Project.ps1')
$OutputRoot=Initialize-CGRegressionOutput $OutputRoot $Tag $Source
$project=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
$work=Join-Path $OutputRoot 'work';New-Item -ItemType Directory -Path $work -Force|Out-Null
$rows=New-Object Collections.Generic.List[object]
. (Join-Path $PSScriptRoot '..\Regression.ps1')
function Reject([scriptblock]$Body,[string]$Contains=''){ $threw=$false;try{& $Body|Out-Null}catch{$threw=$true;if($Contains){Assert ($_.Exception.Message -like ('*'+$Contains+'*')) ('Wrong refusal: '+$_.Exception.Message)}};Assert $threw 'Unsafe operation accepted' }
. (Join-Path $project 'scripts\Setup.Acquire.ps1')
$env:CLAUDEGUARD_TEST_LOOPBACK='1'
$payload=[Text.Encoding]::UTF8.GetBytes('offline-synthetic-payload')
$sha=[Security.Cryptography.SHA256]::Create();try{$hash=([BitConverter]::ToString($sha.ComputeHash($payload))).Replace('-','')}finally{$sha.Dispose()}
function New-TestSource { [pscustomobject]@{Id='fixture';Kind='official-installer';AutoInstallSupported=$true;DownloadUri='https://example.com/fixture.exe';AllowedHosts=@('example.com');MaxBytes=1024;ExpectedSha256=$hash;Integrity='hash-only';RequiredSigner=''} }
function New-TestPlan { $s=New-TestSource;[pscustomobject]@{PlanId='a'*32;ProjectRoot=$project;Actions=@([pscustomobject]@{DependencyId='fixture';Operation='download-install';SourceId='fixture';DownloadUri=$s.DownloadUri;ExpectedSha256=$s.ExpectedSha256;Integrity=$s.Integrity;RequiredSigner=$s.RequiredSigner;MaxBytes=$s.MaxBytes;AllowedHosts=@($s.AllowedHosts);AutoInstallSupported=$true})} }
$catalogPath=Join-Path $work 'fixture-sources.json'
[IO.File]::WriteAllText($catalogPath,([pscustomobject]@{Schema=1;Sources=@((New-TestSource))}|ConvertTo-Json -Depth 8),(New-Object Text.UTF8Encoding($false)))

Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Unreviewed or unfixed sources cannot be acquired' {
 $s=New-TestSource;$s.AutoInstallSupported=$false;Reject {Assert-CGSetupSource $s} 'not approved'
 $s=New-TestSource;$s.ExpectedSha256='';Reject {Assert-CGSetupSource $s} 'fixed reviewed SHA256'
 $s=New-TestSource;$s.DownloadUri='http://example.com/fixture.exe';Reject {Assert-CGSetupSource $s} 'HTTPS'
 $s=New-TestSource;$s.DownloadUri='https://other.example/fixture.exe';Reject {Assert-CGSetupSource $s} 'host'
}

Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'No Execute performs no network and no third-party install' {
 $r=Invoke-CGSetupAcquisition (New-TestPlan) (Join-Path $work 'no-execute') -CatalogPath $catalogPath
 Assert (-not $r.Succeeded -and $r.PublicRequests -eq 0 -and $r.ThirdPartyInstalls -eq 0) 'Unapproved acquisition occurred'
 Assert ($r.Downloads[0].Code -ceq 'approval-required') 'Wrong approval state'
}

Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Offline mode uses only a verified cached payload' {
 $root=Join-Path $work 'offline';$r=Invoke-CGSetupAcquisition (New-TestPlan) $root -Offline -CatalogPath $catalogPath;Assert (-not $r.Succeeded -and $r.Downloads[0].Code -ceq 'offline-package-missing' -and $r.PublicRequests -eq 0) 'Offline miss did not fail closed'
 $target=Resolve-CGSetupDownloadTarget $root ('a'*32) 'fixture';[IO.File]::WriteAllBytes($target.Complete,$payload)
 $r=Invoke-CGSetupAcquisition (New-TestPlan) $root -Offline -CatalogPath $catalogPath;Assert ($r.Succeeded -and $r.Downloads[0].Code -ceq 'already-current' -and $r.PublicRequests -eq 0) 'Verified cache was not reused'
}

Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Cached hash mismatch never installs or reports success' {
 $root=Join-Path $work 'bad-cache';$target=Resolve-CGSetupDownloadTarget $root ('a'*32) 'fixture';[IO.File]::WriteAllText($target.Complete,'tampered');$r=Invoke-CGSetupAcquisition (New-TestPlan) $root -Offline -CatalogPath $catalogPath;Assert (-not $r.Succeeded -and $r.Downloads[0].Status -ceq 'failed' -and $r.ThirdPartyInstalls -eq 0) 'Tampered cache accepted'
}

Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'HTTP payload is bounded, hashed and atomically completed' {
 $fixture=Join-Path $PSScriptRoot '..\fixtures\LoopbackFixture.ps1'
 $native=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
 $process=Start-Process -FilePath $native -ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-File',$fixture,'-Port','18791','-Mode','payload') -NoNewWindow -PassThru
 try{
  Start-Sleep -Milliseconds 300
  $s=New-TestSource;$s.DownloadUri='http://127.0.0.1:18791/payload';$s.AllowedHosts=@('127.0.0.1')
  $partial=Join-Path $work 'http.partial';$r=Receive-CGSetupBoundedFile $s $partial -TimeoutSeconds 5 -MaxAttempts 1 -AllowLoopbackHttpFixture
  Assert ($r.Sha256 -ceq $hash -and (Get-FileHash -LiteralPath $partial).Hash -ceq $hash) 'Local HTTP bytes differ'
 }finally{if(-not $process.HasExited){$process.Kill();$process.WaitForExit()};if(Test-Path -LiteralPath (Join-Path $work 'http.partial')){Remove-Item -LiteralPath (Join-Path $work 'http.partial') -Force}}
}

Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Reviewed source drift is refused before any network request' {
 $drift=Get-Content -LiteralPath $catalogPath -Raw|ConvertFrom-Json;$drift.Sources[0].DownloadUri='https://example.com/changed.exe'
 $driftPath=Join-Path $work 'drift-sources.json';[IO.File]::WriteAllText($driftPath,($drift|ConvertTo-Json -Depth 8),(New-Object Text.UTF8Encoding($false)))
 Reject {Invoke-CGSetupAcquisition (New-TestPlan) (Join-Path $work 'drift') -CatalogPath $driftPath -Execute} 'Reviewed dependency source changed'
}

Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Retry preserves the verified payload after an earlier transient failure' {
 $fixture=Join-Path $PSScriptRoot '..\fixtures\LoopbackFixture.ps1';$native=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
 $process=Start-Process -FilePath $native -ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-File',$fixture,'-Port','18794','-Mode','retry') -NoNewWindow -PassThru
 try{
  Start-Sleep -Milliseconds 300
  $s=New-TestSource;$s.DownloadUri='http://127.0.0.1:18794/retry';$s.AllowedHosts=@('127.0.0.1');$partial=Join-Path $work 'retry.partial'
  $r=Receive-CGSetupBoundedFile $s $partial -TimeoutSeconds 5 -MaxAttempts 2 -AllowLoopbackHttpFixture
  Assert ($r.Attempts -eq 2 -and $r.Sha256 -ceq $hash -and (Test-Path -LiteralPath $partial)) 'Successful retry payload was deleted'
 }finally{if(-not $process.HasExited){$process.Kill();$process.WaitForExit()}}
}

Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Oversized response is removed and never renamed complete' {
 $fixture=Join-Path $PSScriptRoot '..\fixtures\LoopbackFixture.ps1';$native=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
 $process=Start-Process -FilePath $native -ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-File',$fixture,'-Port','18792','-Mode','large') -NoNewWindow -PassThru
 try{
  Start-Sleep -Milliseconds 300
  $s=New-TestSource;$s.DownloadUri='http://127.0.0.1:18792/large';$s.AllowedHosts=@('127.0.0.1');$partial=Join-Path $work 'large.partial';Reject {Receive-CGSetupBoundedFile $s $partial -TimeoutSeconds 5 -MaxAttempts 1 -AllowLoopbackHttpFixture} 'budget'
  Assert (-not(Test-Path -LiteralPath $partial)) 'Partial payload survived failure'
 }finally{if(-not $process.HasExited){$process.Kill();$process.WaitForExit()}}
}

Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Redirect to unapproved host is refused before payload acceptance' {
 $fixture=Join-Path $PSScriptRoot '..\fixtures\LoopbackFixture.ps1';$native=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
 $process=Start-Process -FilePath $native -ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-File',$fixture,'-Port','18793','-Mode','redirect') -NoNewWindow -PassThru
 try{
  Start-Sleep -Milliseconds 300
  $s=New-TestSource;$s.DownloadUri='http://127.0.0.1:18793/redirect';$s.AllowedHosts=@('127.0.0.1');$partial=Join-Path $work 'redirect.partial';Reject {Receive-CGSetupBoundedFile $s $partial -TimeoutSeconds 5 -MaxAttempts 1 -AllowLoopbackHttpFixture} 'Redirect'
  Assert (-not(Test-Path -LiteralPath $partial)) 'Redirect left a partial payload'
 }finally{if(-not $process.HasExited){$process.Kill();$process.WaitForExit()}}
}

Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Stalled response body times out and removes partial payload' {
 $fixture=Join-Path $PSScriptRoot '..\fixtures\LoopbackFixture.ps1';$native=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
 $process=Start-Process -FilePath $native -ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-File',$fixture,'-Port','18795','-Mode','stalled-body') -NoNewWindow -PassThru
 try{
  Start-Sleep -Milliseconds 300
  $s=New-TestSource;$s.DownloadUri='http://127.0.0.1:18795/stalled';$s.AllowedHosts=@('127.0.0.1');$partial=Join-Path $work 'stalled.partial'
  $watch=[Diagnostics.Stopwatch]::StartNew();Reject {Receive-CGSetupBoundedFile $s $partial -TimeoutSeconds 1 -MaxAttempts 1 -AllowLoopbackHttpFixture} 'deadline';$watch.Stop()
  Assert ($watch.Elapsed.TotalSeconds -lt 10) 'Stalled body bypassed the cumulative read deadline'
  Assert (-not(Test-Path -LiteralPath $partial)) 'Stalled body left a partial payload'
 }finally{if(-not $process.HasExited){$process.Kill();[void]$process.WaitForExit(5000)};$process.Dispose()}
}

Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Signature failure is fail-closed even with a matching hash' {
 $file=Join-Path $work 'unsigned.exe';[IO.File]::WriteAllBytes($file,$payload);$s=New-TestSource;$s.Integrity='authenticode';$s.RequiredSigner=''
 Reject {Test-CGSetupDownloadedFile $s $file} 'signature'
}

Complete-CGRegression -Tag $Tag -OutputRoot $OutputRoot -Rows $rows.ToArray() -Metadata ([ordered]@{ProductionActions=0;PublicRequests=0;NetworkScope='loopback HTTP fixtures only; no public requests'}) -Depth 8 -OmitReceiptTag
