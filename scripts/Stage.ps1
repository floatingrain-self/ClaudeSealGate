param([Parameter(Mandatory=$true)][string]$PackagePath)
$ErrorActionPreference='Stop';. (Join-Path $PSScriptRoot 'Project.ps1')
$package=Get-CGPackage $PackagePath
$id=[guid]::NewGuid().ToString('N');$stage=Resolve-CGChild $script:CGProjectRoot ('.artifacts/staging/'+$id)
if(Test-Path -LiteralPath $stage){throw 'Stage already exists'}
New-CGExclusiveDirectory $stage|Out-Null
foreach($row in $package.Manifest.Files){$from=Resolve-CGChild $package.Runtime $row.Name;$to=Resolve-CGChild $stage $row.Name;Copy-Item -LiteralPath $from -Destination $to;if((Get-CGHash $to) -cne $row.Sha256){throw 'Stage copy changed'}}
$null=Get-CGPackage $PackagePath
$marker=[pscustomobject]@{Schema=1;StageId=$id;PackageId=$package.Manifest.PackageId;PackageManifestSha256=$package.ManifestHash;Files=$package.Manifest.Files;ProductionActions=0;EntrypointsExecuted=0}
Write-CGJson (Join-Path $stage '.claude-guard-stage.json') $marker
[pscustomobject]@{StageId=$id;StagePath=$stage;Files=@($package.Manifest.Files).Count;ProductionActions=0;EntrypointsExecuted=0}
