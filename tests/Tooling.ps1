param([ValidatePattern('^[a-z0-9-]{1,80}$')][string]$Tag=([guid]::NewGuid().ToString('N')))
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
. (Join-Path $root 'scripts\Project.ps1')
$out=Resolve-CGChild $root ('.artifacts/tests/'+$Tag)
New-CGExclusiveDirectory $out|Out-Null
$rows=New-Object Collections.Generic.List[object]
function Assert($Ok,$Message){if(-not $Ok){throw $Message}}
function Check($Name,[scriptblock]$Body){try{& $Body;$rows.Add([pscustomobject]@{Name=$Name;Passed=$true;Error=''})}catch{$rows.Add([pscustomobject]@{Name=$Name;Passed=$false;Error=$_.Exception.Message})}}
function Reject([scriptblock]$Body){Assert $script:validatorReady 'Valid input baseline unavailable';$rejected=$false;try{& $Body|Out-Null}catch{$rejected=$true};Assert $rejected 'Unsafe input accepted'}
$common=Join-Path $root 'scripts\Project.ps1'
if(Test-Path -LiteralPath $common){. $common}
$fixture=Join-Path $out 'project'
New-Item -ItemType Directory -Path $fixture|Out-Null
foreach($dir in @('src','config','scripts')){Copy-Item -LiteralPath (Join-Path $root $dir) -Destination $fixture -Recurse}
$mapPath=Join-Path $fixture 'config\source-map.json'
$originalMap=[IO.File]::ReadAllBytes($mapPath)
function Save-Map($Map){$Map|ConvertTo-Json -Depth 10|Set-Content -LiteralPath $mapPath -Encoding UTF8}
function Reset-Map{[IO.File]::WriteAllBytes($mapPath,$originalMap)}
$script:validatorReady=$false
Check 'Source map covers every source exactly once' {$m=Get-CGSourceMap -Root $fixture;Assert ($m.RuntimeFiles.Count -ge 1 -and @($m.RuntimeFiles|Where-Object Runtime -ceq 'Dashboard.xaml').Count -eq 1 -and $m.Host.Runtime -ceq 'ClaudeGuardWatchdogHost.exe') 'Incomplete coverage';$script:validatorReady=$true}
Check 'Source map count is derived when a mapped module is added' {
 $added=Join-Path $fixture 'src\ui\DerivedCountProbe.ps1'
 try{
  [IO.File]::WriteAllText($added,"function Get-DerivedCountProbe { 1 }",(New-Object Text.UTF8Encoding($true)))
  $m=Get-Content -LiteralPath $mapPath -Raw -Encoding UTF8|ConvertFrom-Json
  $m.RuntimeFiles += [pscustomobject]@{Source='src/ui/DerivedCountProbe.ps1';Runtime='DerivedCountProbe.ps1';Sha256=(Get-FileHash -LiteralPath $added -Algorithm SHA256).Hash;OriginalSha256=(Get-FileHash -LiteralPath $added -Algorithm SHA256).Hash;Origin='test-derived-count';Transform='new-module'}
  Save-Map $m
  $validated=Get-CGSourceMap -Root $fixture
  Assert (@($validated.RuntimeFiles).Count -eq @($m.RuntimeFiles).Count) 'Added module was not accepted from map'
 }finally{Reset-Map;if(Test-Path -LiteralPath $added){Remove-Item -LiteralPath $added -Force}}
}
Check 'Host budget requires the exact integer safety invariant' {foreach($value in @('44000',$true,44000.5,43999,44001)){try{$m=Get-Content -LiteralPath $mapPath -Raw -Encoding UTF8|ConvertFrom-Json;$m.Host.BudgetMs=$value;Save-Map $m;Reject {Get-CGSourceMap -Root $fixture}}finally{Reset-Map}}}
Check 'Missing source refuses build admission' {$p=Join-Path $fixture 'src\ui\Dashboard.xaml';try{[IO.File]::Move($p,$p+'.held');Reject {Get-CGSourceMap -Root $fixture}}finally{[IO.File]::Move($p+'.held',$p)}}
Check 'Case insensitive runtime collision rejected' {try{$m=Get-Content -LiteralPath $mapPath -Raw -Encoding UTF8|ConvertFrom-Json;$m.RuntimeFiles[1].Runtime=$m.RuntimeFiles[0].Runtime.ToUpperInvariant();Save-Map $m;Reject {Get-CGSourceMap -Root $fixture}}finally{Reset-Map}}
Check 'Source traversal rejected' {try{$m=Get-Content -LiteralPath $mapPath -Raw -Encoding UTF8|ConvertFrom-Json;$m.RuntimeFiles[0].Source='src/../../outside.ps1';Save-Map $m;Reject {Get-CGSourceMap -Root $fixture}}finally{Reset-Map}}
Check 'Changed source hash rejected' {$p=Join-Path $fixture 'src\ui\Dashboard.xaml';$bytes=[IO.File]::ReadAllBytes($p);try{[IO.File]::AppendAllText($p,' ');Reject {Get-CGSourceMap -Root $fixture}}finally{[IO.File]::WriteAllBytes($p,$bytes)}}
Check 'Unmapped source rejected' {$p=Join-Path $fixture 'src\ui\unexpected.ps1';try{[IO.File]::WriteAllText($p,'throw 1');Reject {Get-CGSourceMap -Root $fixture}}finally{if(Test-Path -LiteralPath $p){Remove-Item -LiteralPath $p}}}
Check 'Linked ancestor refused before write' {$target=Join-Path $out 'plain';New-Item -ItemType Directory -Path $target|Out-Null;$link=Join-Path $out 'linked';New-Item -ItemType Junction -Path $link -Target $target|Out-Null;Reject {Assert-CGPlainPath (Join-Path $link 'missing\payload.ps1')};Assert (-not(Test-Path -LiteralPath (Join-Path $target 'missing'))) 'Wrote through linked ancestor'}
$script:package=$null;$script:stage=$null
Check 'Real build preserves neighbor files and generates GUI host' {$script:package=& (Join-Path $root 'scripts\Build.ps1') -RuntimeRoot (Join-Path $out 'bound-runtime');$r=& (Join-Path $root 'scripts\Test-Package.ps1') -PackagePath $package.PackagePath;$map=Get-CGSourceMap -Root $fixture;Assert ($r.Passed -and $r.Files -eq (@($map.RuntimeFiles).Count+1) -and $r.HostGui) 'Package incomplete';$binding=Get-Content -LiteralPath (Join-Path $package.PackagePath 'build\Bindings.cs') -Raw;Assert ($binding.Contains((Join-Path $out 'bound-runtime')) -and $binding.Contains((Get-FileHash -LiteralPath (Join-Path $package.PackagePath 'runtime\Watch-ClaudeGuard.ps1')).Hash)) 'Host binding differs';Assert (-not(Test-Path -LiteralPath (Join-Path $out 'bound-runtime'))) 'Build executed or created runtime'}
Check 'Build refuses existing output id' {Assert ($null -ne $package) 'Build prerequisite';Reject {& (Join-Path $root 'scripts\Build.ps1') -PackageId $package.PackageId}}
Check 'Package tamper rejected' {Assert ($null -ne $package) 'Build prerequisite';$p=Join-Path $package.PackagePath 'runtime\Dashboard.xaml';$bytes=[IO.File]::ReadAllBytes($p);try{[IO.File]::AppendAllText($p,' ');Reject {& (Join-Path $root 'scripts\Test-Package.ps1') -PackagePath $package.PackagePath}}finally{[IO.File]::WriteAllBytes($p,$bytes)}}
Check 'Stage copies only validated payload' {Assert ($null -ne $package) 'Build prerequisite';$script:stage=& (Join-Path $root 'scripts\Stage.ps1') -PackagePath $package.PackagePath;$map=Get-CGSourceMap -Root $fixture;Assert (@(Get-ChildItem -LiteralPath $stage.StagePath -File).Count -eq (@($map.RuntimeFiles).Count+2)) 'Unexpected stage contents';Assert ($stage.ProductionActions -eq 0) 'Unexpected lifecycle action'}
Check 'Rollback refuses concurrent edit without moving other files' {Assert ($null -ne $stage) 'Stage prerequisite';$p=Join-Path $stage.StagePath 'Dashboard.xaml';$bytes=[IO.File]::ReadAllBytes($p);try{[IO.File]::AppendAllText($p,' ');Reject {& (Join-Path $root 'scripts\Rollback.ps1') -StageId $stage.StageId};Assert ((Test-Path -LiteralPath (Join-Path $stage.StagePath 'Watch-ClaudeGuard.ps1')) -and (Test-Path -LiteralPath $p)) 'Partial rollback after refusal'}finally{[IO.File]::WriteAllBytes($p,$bytes)}}
Check 'Rollback retires exact owned stage and keeps all evidence' {Assert ($null -ne $stage) 'Stage prerequisite';$r=& (Join-Path $root 'scripts\Rollback.ps1') -StageId $stage.StageId;Assert (-not(Test-Path -LiteralPath $stage.StagePath)) 'Stage still present';$map=Get-CGSourceMap -Root $fixture;Assert (@(Get-ChildItem -LiteralPath $r.RetiredPath -File).Count -eq (@($map.RuntimeFiles).Count+2)) 'Rollback lost payload';Assert ((Get-FileHash -LiteralPath (Join-Path $r.RetiredPath 'Watch-ClaudeGuard.ps1')).Hash -ceq (Get-FileHash -LiteralPath (Join-Path $package.PackagePath 'runtime\Watch-ClaudeGuard.ps1')).Hash) 'Rollback bytes differ'}
Check 'Stage id cannot target external directory' {Reject {& (Join-Path $root 'scripts\Rollback.ps1') -StageId '..\..\production'}}
$result=[pscustomobject]@{Passed=(@($rows|Where-Object {-not $_.Passed}).Count -eq 0);Assertions=$rows.ToArray();PackagePath=$(if($package){$package.PackagePath}else{''});ProductionActions=0;PublicRequests=0}
$result|ConvertTo-Json -Depth 8|Set-Content -LiteralPath (Join-Path $out 'result.json') -Encoding UTF8
$result|Select-Object Passed,@{n='Assertions';e={$rows.Count}},PackagePath|ConvertTo-Json -Compress
if(-not $result.Passed){$rows|Where-Object {-not $_.Passed}|ForEach-Object {Write-Output ($_.Name+': '+$_.Error)};exit 1}
