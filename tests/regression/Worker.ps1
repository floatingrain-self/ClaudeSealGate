param([Parameter(Mandatory=$true)][string]$Source,[Parameter(Mandatory=$true)][string]$OutputRoot,[string]$Tag='test',[string]$SnapshotPath='')
# Artifact-bound test entry: validate all paths before the first write.
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot '..\..\scripts\Project.ps1')
$OutputRoot=Initialize-CGRegressionOutput $OutputRoot $Tag $Source

$ErrorActionPreference='Stop';$results=New-Object Collections.Generic.List[object]
function Assert($Value,$Text){if(-not $Value){throw $Text}}
function Check($Name,[scriptblock]$Body){try{& $Body;$results.Add(@{Name=$Name;Passed=$true})}catch{$results.Add(@{Name=$Name;Passed=$false;Error=$_.Exception.Message})}}
$fixture=Join-Path $OutputRoot ('worker-'+[guid]::NewGuid().ToString('N'));New-Item -ItemType Directory -Path $fixture|Out-Null
$child=Join-Path $fixture 'child.ps1'
@'
param([string]$Dir,[string]$Mode)
Add-Type 'using System;using System.Runtime.InteropServices;public static class ConsoleCheck{[DllImport("kernel32.dll")]public static extern IntPtr GetConsoleWindow();}'
@{Pid=$PID;Session=(Get-Process -Id $PID).SessionId;Console=[ConsoleCheck]::GetConsoleWindow().ToInt64()}|ConvertTo-Json|Set-Content -LiteralPath (Join-Path $Dir 'identity.json')
if($Mode -eq 'flood'){[Console]::Write(('x'*1048576));exit 17}
if($Mode -eq 'tree'){$p=Start-Process -FilePath "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -NoNewWindow -ArgumentList '-NoProfile -Command Start-Sleep -Seconds 60' -PassThru;$p.Id|Set-Content -LiteralPath (Join-Path $Dir 'grandchild.txt');Start-Sleep -Seconds 60}
exit 17
'@|Set-Content -LiteralPath $child -Encoding UTF8
Check 'Owned launcher exists' {. (Join-Path $Source 'DashboardWorker.ps1');Assert ([bool](Get-Command Start-DashboardProcess -ErrorAction SilentlyContinue)) 'Missing launcher'}
if(Test-Path -LiteralPath (Join-Path $Source 'DashboardWorker.ps1')){. (Join-Path $Source 'DashboardWorker.ps1')}
$native=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
Check 'Exit code and bounded flood survive without console' {
 $p=Start-DashboardProcess -FilePath $native -NoNewWindow -ArgumentList "-NoProfile -NonInteractive -File `"$child`" -Dir `"$fixture`" -Mode flood" -PassThru
 try{$watch=[Diagnostics.Stopwatch]::StartNew();while(-not $p.HasExited -and $watch.Elapsed.TotalSeconds -lt 15){Start-Sleep -Milliseconds 50};Assert $p.HasExited 'Flood blocked';Assert ($p.ExitCode -eq 17) 'Exit code lost';$p.Complete();Assert ($p.OutputTail.Length -le 8192 -and $p.OutputTail.Length -gt 0) 'Output not bounded';$id=Get-Content -LiteralPath (Join-Path $fixture 'identity.json') -Raw|ConvertFrom-Json;Assert ($id.Console -eq 0 -and $id.Session -eq (Get-Process -Id $PID).SessionId) 'Console/session changed'}finally{$p.Dispose()}
}
Check 'Output write failure still releases handles with idempotent disposal' {
 $p=Start-DashboardProcess -FilePath $native -NoNewWindow -ArgumentList "-NoProfile -NonInteractive -File `"$child`" -Dir `"$fixture`" -Mode flood" -RedirectStandardError $fixture -PassThru
 try{$watch=[Diagnostics.Stopwatch]::StartNew();while(-not $p.HasExited -and $watch.Elapsed.TotalSeconds -lt 15){Start-Sleep -Milliseconds 50};Assert $p.HasExited 'Child failed to exit';$failed=$false;try{$p.Complete()}catch{$failed=$true};Assert $failed 'Fixture did not reject directory output';try{$p.Dispose()}catch{};$p.Dispose();Assert ($p.HasExited -and $p.ExitCode -eq 17) 'Disposed process identity lost'}finally{try{$p.Dispose()}catch{}}
}
Check 'Dispose kills owned child and grandchild' {
 $p=Start-DashboardProcess -FilePath $native -NoNewWindow -ArgumentList "-NoProfile -NonInteractive -File `"$child`" -Dir `"$fixture`" -Mode tree" -PassThru
 try{$watch=[Diagnostics.Stopwatch]::StartNew();while(-not(Test-Path -LiteralPath (Join-Path $fixture 'grandchild.txt')) -and $watch.Elapsed.TotalSeconds -lt 12){Start-Sleep -Milliseconds 50};Assert (Test-Path -LiteralPath (Join-Path $fixture 'grandchild.txt')) 'No descendant evidence';$grand=[int](Get-Content -LiteralPath (Join-Path $fixture 'grandchild.txt'));$own=$p.Id;$p.Dispose();Start-Sleep -Milliseconds 250;Assert (-not(Get-Process -Id $own,$grand -ErrorAction SilentlyContinue)) 'Owned tree remains'}finally{$p.Dispose()}
}
$result=[pscustomobject]@{Tag=$Tag;Passed=@($results|Where-Object {-not $_.Passed}).Count -eq 0;Assertions=$results.ToArray()};$result|ConvertTo-Json -Depth 8|Set-Content -LiteralPath (Join-Path $OutputRoot ($Tag+'.json')) -Encoding UTF8;$result|Select-Object Tag,Passed,@{n='Count';e={$results.Count}}|ConvertTo-Json -Compress;if(-not $result.Passed){$results|Where-Object {-not $_.Passed}|ForEach-Object {Write-Output ($_.Name+': '+$_.Error)};exit 1}
