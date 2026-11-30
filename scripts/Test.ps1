param([ValidatePattern('^[a-z0-9-]{1,60}$')][string]$Tag=([guid]::NewGuid().ToString('N')))
$ErrorActionPreference='Stop';if($Tag -cnotmatch '^[a-z0-9-]{1,60}$'){throw 'Tag must be 1-60 lowercase letters, digits, or hyphens'};. (Join-Path $PSScriptRoot 'Project.ps1')
$start=[Diagnostics.Stopwatch]::StartNew();$sourceCheck=& (Join-Path $PSScriptRoot 'Test-Source.ps1')
$map=Get-CGSourceMap;$before=@($map.RuntimeFiles|ForEach-Object {$_.Sha256})+@($map.Host.Sha256)
$suite=Resolve-CGChild $script:CGProjectRoot ('.artifacts/suites/'+$Tag)
if(Test-Path -LiteralPath $suite){throw 'Preserve existing suite'}
New-CGExclusiveDirectory $suite|Out-Null
$package=& (Join-Path $PSScriptRoot 'Build.ps1') -RuntimeRoot (Join-Path $suite 'unexecuted-runtime')
$source=Join-Path $package.PackagePath 'runtime'
. (Join-Path $source 'DashboardPanelModel.ps1')
$snapshot=New-DashboardSnapshot 'offline-source-fixture' 'Full';$snapshot.Status='completed'
foreach($record in $snapshot.Records){$record.Value='Offline fixture';$record.Summary='Constructed test input';$record.State='unknown'}
$snapshotPath=Join-Path $suite 'snapshot.json';Write-CGJson $snapshotPath $snapshot
. (Join-Path $source 'DashboardWorker.ps1')
$native=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$rows=New-Object Collections.Generic.List[object]
$names=@('Architecture','Continuity','CardModel','RtcModel','StunProtocol','RtcAdmission','Worker','Refresh','Buttons','Context','InstallBinding','Tooling','ReviewFixes','NodeModel','CriticalFixes','ImportantBatch2A','ImportantBatch2B','ImportantBatch2C','ImportantBatch3','MinorFixes','Round2Critical','Round2ImpA','Round2ImpB','Round2Batch3','SetupComposition','Round3Critical','Round3Remaining','Round4Fixes','AuditFixes','FirstRun','DependencyDownload','SetupTransaction')
# Most offline cases remain bounded at 120s. The isolated Setup composition
# acceptance builds and installs two temporary roots, so it has its own explicit bound.
foreach($name in $names){
 $timeoutSeconds=if($name -eq 'SetupComposition'){240}else{120}
 $out=New-CGExclusiveDirectory (Join-Path $suite $name)
 $test=if($name -eq 'Tooling'){Join-Path $script:CGProjectRoot 'tests\Tooling.ps1'}else{Join-Path $script:CGProjectRoot ('tests\regression\'+$name+'.ps1')}
 $testTag=$Tag+'-'+$name.ToLowerInvariant()
 $arguments='-NoProfile -NonInteractive -STA -ExecutionPolicy Bypass -File "'+$test+'" -Tag "'+$testTag+'"'
 if($name -ne 'Tooling'){$arguments+=' -Source "'+$source+'" -OutputRoot "'+$out+'" -SnapshotPath "'+$snapshotPath+'"'}
 $process=$null;$row=$null;$clock=[Diagnostics.Stopwatch]::StartNew()
 try{
  $process=Start-DashboardProcess -FilePath $native -ArgumentList $arguments -NoNewWindow -PassThru -RedirectStandardOutput (Join-Path $out 'output.log')
  while(-not $process.HasExited -and $clock.Elapsed.TotalSeconds -lt $timeoutSeconds){Start-Sleep -Milliseconds 50}
  if(-not $process.HasExited){throw ('Test exceeded '+$timeoutSeconds+' second bound')}
  $code=$process.ExitCode;$process.Complete()
  $receipt=if($name -eq 'Tooling'){Join-Path $script:CGProjectRoot ('.artifacts\tests\'+$testTag+'\result.json')}else{Join-Path $out ($testTag+'.json')}
  $r=Read-CGJson $receipt
  $row=[pscustomobject]@{Name=$name;Passed=($code -eq 0 -and $r.Passed -eq $true);Count=@($r.Assertions).Count;ElapsedMs=[math]::Round($clock.Elapsed.TotalMilliseconds,1);CpuMs=$process.CpuMs;PeakWorkingSetBytes=$process.PeakWorkingSetBytes;Receipt=$receipt;Error=''}
  if(-not $row.Passed){$row.Error=$process.OutputTail}
 }catch{$row=[pscustomobject]@{Name=$name;Passed=$false;Count=0;ElapsedMs=[math]::Round($clock.Elapsed.TotalMilliseconds,1);CpuMs=0;PeakWorkingSetBytes=0;Receipt='';Error=$_.Exception.Message}}
 finally{if($process){$process.Dispose()}}
 $rows.Add($row);$row|Select-Object Name,Passed,Count,ElapsedMs,Error|ConvertTo-Json -Compress
}
$afterMap=Get-CGSourceMap;$after=@($afterMap.RuntimeFiles|ForEach-Object {$_.Sha256})+@($afterMap.Host.Sha256)
$stable=($before|ConvertTo-Json -Compress) -ceq ($after|ConvertTo-Json -Compress)
$self=Get-Process -Id $PID
$result=[pscustomobject]@{Passed=($sourceCheck.Passed -and $stable -and @($rows|Where-Object {-not $_.Passed}).Count -eq 0);Groups=$rows.ToArray();Assertions=($rows|Measure-Object Count -Sum).Sum;SourceCheck=$sourceCheck;InputsStable=$stable;PackagePath=$package.PackagePath;BuildElapsedMs=$package.ElapsedMs;ElapsedMs=[math]::Round($start.Elapsed.TotalMilliseconds,1);RunnerCpuMs=$self.TotalProcessorTime.TotalMilliseconds;RunnerPeakWorkingSetBytes=$self.PeakWorkingSet64;PublicRequests=0;ProductionActions=0;WpfWindow='owned offscreen harness';Coverage='offline source/build/regression plus loopback HTTP fixtures; no public network, third-party install, or installed lifecycle acceptance'}
Write-CGJson (Join-Path $suite 'summary.json') $result
$result|Select-Object Passed,Assertions,InputsStable,ElapsedMs,BuildElapsedMs|ConvertTo-Json -Compress
if(-not $result.Passed){exit 1}
