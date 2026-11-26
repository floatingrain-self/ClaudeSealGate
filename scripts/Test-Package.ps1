param([Parameter(Mandatory=$true)][string]$PackagePath)
$ErrorActionPreference='Stop';. (Join-Path $PSScriptRoot 'Project.ps1')
$p=Get-CGPackage $PackagePath;$gui=Test-CGGuiHost (Join-Path $p.Runtime 'ClaudeGuardWatchdogHost.exe')
if(-not $gui){throw 'Host is not a Windows GUI executable'}
[pscustomobject]@{Passed=$true;Files=@($p.Manifest.Files).Count;HostGui=$gui;PackageId=$p.Manifest.PackageId;EntrypointsExecuted=0}
