param([Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9]{32}$')][string]$StageId)
$ErrorActionPreference='Stop';. (Join-Path $PSScriptRoot 'Project.ps1')
$stage=Resolve-CGChild $script:CGProjectRoot ('.artifacts/staging/'+$StageId)
$retired=Resolve-CGChild $script:CGProjectRoot ('.artifacts/retired/'+$StageId)
if(-not(Test-Path -LiteralPath $stage -PathType Container) -or (Test-Path -LiteralPath $retired)){throw 'Stage missing or already retired'}
$marker=Read-CGJson (Resolve-CGChild $stage '.claude-guard-stage.json')
if($marker.Schema -ne 1 -or $marker.StageId -cne $StageId -or $marker.PackageId -cnotmatch '^[a-f0-9]{32}$'){throw 'Invalid stage identity'}
$package=Get-CGPackage (Resolve-CGChild $script:CGProjectRoot ('.artifacts/packages/'+$marker.PackageId))
Assert-CGStage $stage $package $StageId
New-CGDirectory ([IO.Path]::GetDirectoryName($retired))|Out-Null
# Both absolute paths have been checked inside this project's artifact roots.
# Same-volume directory rename retains payload and receipt, with no recursive delete.
[IO.Directory]::Move($stage,$retired)
try{Assert-CGStage $retired $package $StageId}catch{
 $restored=$false
 try{if(-not(Test-Path -LiteralPath $stage)){Assert-CGPlainPath $stage|Out-Null;[IO.Directory]::Move($retired,$stage);$restored=$true}}catch{}
 if($restored){throw ('Stage changed at rename; restored without overwrite: '+$stage)}
 throw ('Stage changed at rename; preserve both locations: '+$stage+' | '+$retired)
}
[pscustomobject]@{StageId=$StageId;RetiredPath=$retired;FilesPreserved=@($package.Manifest.Files).Count;ProductionActions=0;EntrypointsExecuted=0}
