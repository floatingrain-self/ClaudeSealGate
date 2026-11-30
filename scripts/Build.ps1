param([ValidatePattern('^[a-f0-9]{32}$')][string]$PackageId=([guid]::NewGuid().ToString('N')),[string]$RuntimeRoot=(Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::UserProfile)) '.claude-switcher'),[string]$CodeRoot='',[string]$StateRoot='')
$ErrorActionPreference='Stop'
if($PackageId -cnotmatch '^[a-f0-9]{32}$'){throw 'PackageId must be 32 lowercase hex characters'}
. (Join-Path $PSScriptRoot 'Project.ps1')
$watch=[Diagnostics.Stopwatch]::StartNew();$map=Get-CGSourceMap
# 四根绑定：CodeRoot 承载脚本与宿主，StateRoot 承载回执与状态。
# 未显式传入时都等于 RuntimeRoot（旧安装语义，单根）；仅传 -CodeRoot 时 RuntimeRoot 同步跟随。
if($CodeRoot -and -not $PSBoundParameters.ContainsKey('RuntimeRoot')){$RuntimeRoot=$CodeRoot}
if($RuntimeRoot -cnotmatch '^[A-Za-z]:\\' -or $RuntimeRoot -match '[\r\n\x00]'){throw 'Local absolute runtime binding required'}
$RuntimeRoot=Assert-CGPlainPath $RuntimeRoot
if(-not $CodeRoot){$CodeRoot=$RuntimeRoot}
if(-not $StateRoot){$StateRoot=$RuntimeRoot}
if($CodeRoot -cnotmatch '^[A-Za-z]:\\' -or $CodeRoot -match '[\r\n\x00]' -or $StateRoot -cnotmatch '^[A-Za-z]:\\' -or $StateRoot -match '[\r\n\x00]'){throw 'Local absolute CodeRoot and StateRoot required'}
$CodeRoot=Assert-CGPlainPath $CodeRoot
$StateRoot=Assert-CGPlainPath $StateRoot
if([string]$RuntimeRoot -cne [string]$CodeRoot){throw 'RuntimeRoot must equal CodeRoot'}
$codeNorm=$CodeRoot.TrimEnd('\');$stateNorm=$StateRoot.TrimEnd('\')
if($codeNorm -ine $stateNorm -and ($codeNorm.StartsWith($stateNorm+'\',[StringComparison]::OrdinalIgnoreCase) -or $stateNorm.StartsWith($codeNorm+'\',[StringComparison]::OrdinalIgnoreCase))){throw 'Separated CodeRoot and StateRoot must not be nested'}
$compiler=Join-Path $env:SystemRoot 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
if(-not(Test-Path -LiteralPath $compiler -PathType Leaf)){throw '.NET Framework 64-bit compiler unavailable'}
Assert-CGPlainPath $compiler|Out-Null
$output=Resolve-CGChild $script:CGProjectRoot ('.artifacts/packages/'+$PackageId)
if(Test-Path -LiteralPath $output){throw 'Preserve existing package'}
$candidateCompilePath=Join-Path $output ('build\ClaudeGuardWatchdogHost_'+$PackageId+'.exe')
if($candidateCompilePath.Length -ge 260){throw 'Build path too long for the system compiler; use a shorter project location'}
New-CGExclusiveDirectory $output|Out-Null
$runtime=New-CGDirectory (Join-Path $output 'runtime');$build=New-CGDirectory (Join-Path $output 'build')
foreach($row in $map.RuntimeFiles){$source=Resolve-CGChild $script:CGProjectRoot $row.Source;$target=Resolve-CGChild $runtime $row.Runtime;Copy-Item -LiteralPath $source -Destination $target;if((Get-CGHash $target) -cne $row.Sha256){throw 'Source changed during build'}}
$watchHash=Get-CGHash (Join-Path $runtime 'Watch-ClaudeGuard.ps1')
$quotedRoot=$RuntimeRoot.Replace('"','""')
$quotedCode=$CodeRoot.Replace('"','""');$quotedState=$StateRoot.Replace('"','""')
$binding='internal static class Bindings { internal const string CodeRoot=@"'+$quotedCode+'"; internal const string StateRoot=@"'+$quotedState+'"; internal const string ScriptSha256="'+$watchHash+'"; internal const int BudgetMs='+$map.Host.BudgetMs+'; }'
$bindingPath=Join-Path $build 'Bindings.cs';[IO.File]::WriteAllText($bindingPath,$binding,(New-Object Text.UTF8Encoding $true))
$hostPath=Join-Path $runtime $map.Host.Runtime
$compiledPath=$candidateCompilePath
$hostSource=Resolve-CGChild $script:CGProjectRoot $map.Host.Source
& $compiler /nologo /target:winexe /platform:x64 /optimize+ /reference:System.Runtime.Serialization.dll ('/out:'+$compiledPath) $hostSource $bindingPath 2>&1|Out-File -LiteralPath (Join-Path $build 'compiler.log') -Encoding UTF8
if($LASTEXITCODE -ne 0 -or -not(Test-Path -LiteralPath $compiledPath) -or -not(Test-CGGuiHost $compiledPath)){throw 'Host compilation failed; inspect private compiler log'}
Copy-Item -LiteralPath $compiledPath -Destination $hostPath
# Validate source again; no guard scripts or compiled launcher are executed.
$null=Get-CGSourceMap
$files=@(Get-ChildItem -LiteralPath $runtime -File|Sort-Object Name|ForEach-Object {[pscustomobject]@{Name=$_.Name;Sha256=(Get-CGHash $_.FullName)}})
$self=Get-Process -Id $PID
$receipt=[pscustomobject]@{Schema=1;PackageId=$PackageId;Utc=[datetime]::UtcNow.ToString('o');RuntimeRoot=$RuntimeRoot;CodeRoot=$CodeRoot;StateRoot=$StateRoot;Files=$files;SourceMapSha256=(Get-CGHash (Join-Path $script:CGProjectRoot 'config\source-map.json'));HostSourceSha256=$map.Host.Sha256;BindingsSha256=(Get-CGHash $bindingPath);CompilerVersion=(Get-Item -LiteralPath $compiler).VersionInfo.FileVersion;ElapsedMs=[math]::Round($watch.Elapsed.TotalMilliseconds,1);ProcessCpuMs=[math]::Round($self.TotalProcessorTime.TotalMilliseconds,1);PeakWorkingSetBytes=$self.PeakWorkingSet64;ProductionActions=0;EntrypointsExecuted=0;PrivateConfigurationIncluded=$false;BinaryBitReproducible=$false}
Write-CGJson (Join-Path $output 'package.json') $receipt
$null=Get-CGPackage $output
[pscustomobject]@{PackageId=$PackageId;PackagePath=$output;CodeRoot=$CodeRoot;StateRoot=$StateRoot;Files=$files.Count;ElapsedMs=$receipt.ElapsedMs;ProductionActions=0}
