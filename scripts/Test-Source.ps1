param()
$ErrorActionPreference='Stop';. (Join-Path $PSScriptRoot 'Project.ps1')
$null=Get-CGSourceMap
$files=@(Get-CGPublicFiles)
$parsed=0;$unicode=0
foreach($file in $files){
 Assert-CGPlainPath $file.FullName|Out-Null
 if($file.Extension -notin @('.ps1','.cs','.xaml','.json','.md','.example') -and $file.Name -notin @('.gitignore','.gitattributes','LICENSE','NOTICE')){throw ('Unexpected public file type: '+$file.Name)}
 if($file.Length -gt 2097152){throw 'Unexpected public file size'}
 $bytes=[IO.File]::ReadAllBytes($file.FullName);$text=[Text.Encoding]::UTF8.GetString($bytes)
 if($text -match '(?i)C:\\Users\\[a-z0-9_. -]+\\' -or $text -match 'S-1-5-21-\d+-\d+' -or $text -match '(?i)(sk-(proj-)?[a-z0-9_-]{24,}|vless://[a-z0-9]|vmess://[a-z0-9]|ss://[a-z0-9])'){throw ('Machine or credential pattern in public file: '+$file.Name)}
 if($file.Extension -eq '.ps1'){
  $tokens=$null;$errors=$null;$null=[Management.Automation.Language.Parser]::ParseFile($file.FullName,[ref]$tokens,[ref]$errors)
  if(@($errors).Count){throw ('PowerShell parse error: '+$file.Name+': '+$errors[0].Message)}
  if($text -match '[^\x00-\x7F]'){$unicode++;if($bytes.Length -lt 3 -or $bytes[0] -ne 239 -or $bytes[1] -ne 187 -or $bytes[2] -ne 191){throw ('PS5 Unicode script requires UTF8 BOM: '+$file.Name)}}
  $parsed++
 }
 if($file.Extension -eq '.json'){
  $jsonText=$text.TrimStart([char]65279)
  if([string]::IsNullOrWhiteSpace($jsonText)){throw ('Empty JSON file: '+$file.Name)}
  $parsedJson=$jsonText|ConvertFrom-Json
  if($null -eq $parsedJson){throw ('Empty or null JSON file: '+$file.Name)}
 }
 if($file.Extension -eq '.xaml'){$null=[xml]$text.TrimStart([char]65279)}
}
$gcPath=Resolve-CGChild $script:CGProjectRoot 'src/core/GuardContext.ps1'
$gcTokens=$null;$gcErrors=$null
$gcAst=[Management.Automation.Language.Parser]::ParseFile($gcPath,[ref]$gcTokens,[ref]$gcErrors)
$smAssign=@($gcAst.FindAll({param($n) $n -is [Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -ceq '$stateModules'},$true))
if($smAssign.Count -ne 1){throw 'GuardContext.ps1 must define a single $stateModules array'}
$gcModules=@($smAssign[0].Right.FindAll({param($n) $n -is [Management.Automation.Language.StringConstantExpressionAst]},$true)|ForEach-Object {$_.Value})
$sealDef=Read-CGJson (Resolve-CGChild $script:CGProjectRoot 'config/seal-manifest.json')
$manifestModules=@($sealDef.LegacyStateModules.Names)
if($gcModules.Count -ne $manifestModules.Count -or @(Compare-Object -CaseSensitive -ReferenceObject $manifestModules -DifferenceObject $gcModules).Count -gt 0){throw 'GuardContext.ps1 $stateModules diverges from config/seal-manifest.json LegacyStateModules.Names'}
[pscustomobject]@{Passed=$true;PublicFiles=$files.Count;PowerShellParsed=$parsed;UnicodeScriptsWithBom=$unicode;KnownPrivatePatterns=0;Scope='source tree only; ignored local artifacts excluded; not a full credential audit'}
