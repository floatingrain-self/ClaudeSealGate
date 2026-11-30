param([string]$OutputPath='')
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'Project.ps1')
$root=$script:CGProjectRoot
$map=Get-CGSourceMap
$definitions=@{}
$rows=New-Object Collections.Generic.List[object]
foreach($entry in @($map.RuntimeFiles|Where-Object Runtime -like '*.ps1')){
 $path=Resolve-CGChild $root $entry.Source
 $tokens=$null;$errors=$null
 $ast=[Management.Automation.Language.Parser]::ParseFile($path,[ref]$tokens,[ref]$errors)
 if(@($errors).Count){throw ('Parse failed: '+$entry.Runtime)}
 $functions=@($ast.FindAll({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst]},$true))
 foreach($fn in $functions){
  $name=$fn.Name
  if(-not $definitions.ContainsKey($name)){$definitions[$name]=New-Object Collections.Generic.List[object]}
  $definitions[$name].Add([pscustomobject]@{Module=$entry.Runtime;Line=$fn.Extent.StartLineNumber})
 }
}
foreach($entry in @($map.RuntimeFiles|Where-Object Runtime -like '*.ps1')){
 $path=Resolve-CGChild $root $entry.Source
 $tokens=$null;$errors=$null
 $ast=[Management.Automation.Language.Parser]::ParseFile($path,[ref]$tokens,[ref]$errors)
 $calls=@($ast.FindAll({param($n)$n -is [Management.Automation.Language.CommandAst]},$true))
 foreach($call in $calls){
  $name=$call.GetCommandName()
  if(-not $name -or -not $definitions.ContainsKey($name)){continue}
  foreach($target in @($definitions[$name].ToArray())){
   if($target.Module -ceq $entry.Runtime){continue}
   $rows.Add([pscustomobject]@{From=$entry.Runtime;To=$target.Module;Function=$name;Line=$call.Extent.StartLineNumber;DefinitionLine=$target.DefinitionLine})
  }
 }
 $loads=@($ast.FindAll({param($n)$n -is [Management.Automation.Language.StringConstantExpressionAst] -and $n.Value -like '*.ps1'},$true))
 foreach($load in $loads){
  if($load.Value -ceq $entry.Runtime){continue}
  if(@($map.RuntimeFiles.Runtime) -ccontains $load.Value){
   $rows.Add([pscustomobject]@{From=$entry.Runtime;To=$load.Value;Function='(module-name-reference)';Line=$load.Extent.StartLineNumber;DefinitionLine=0})
  }
 }
}
$unique=@($rows|Sort-Object From,To,Function,Line,DefinitionLine -Unique)
$result=[pscustomobject]@{Schema=1;CreatedUtc=[datetime]::UtcNow.ToString('o');Root=$root;Edges=$unique;CrossModuleEdges=$unique.Count}
if($OutputPath){
 $full=[IO.Path]::GetFullPath($OutputPath)
 $dir=[IO.Path]::GetDirectoryName($full);[void][IO.Directory]::CreateDirectory($dir)
 [IO.File]::WriteAllText($full,($result|ConvertTo-Json -Depth 6),(New-Object Text.UTF8Encoding($false)))
}
if($OutputPath){return}
$result
