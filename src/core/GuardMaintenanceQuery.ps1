# Maintenance intent and record validation. No continuity execution or task mutation.
# This module is independently sealed and does not require GuardContinuity.ps1.
function Get-ClaudeContinuityHash([byte[]]$Bytes){$sha=[Security.Cryptography.SHA256]::Create();try{([BitConverter]::ToString($sha.ComputeHash($Bytes))).Replace('-','')}finally{$sha.Dispose()}}
function Get-ClaudeContinuityTaskShape([string]$Xml){
 [xml]$doc=$Xml;$ns=New-Object Xml.XmlNamespaceManager($doc.NameTable);$ns.AddNamespace('t','http://schemas.microsoft.com/windows/2004/02/mit/task')
 foreach($n in @($doc.SelectNodes('/t:Task/t:Settings/t:Enabled',$ns))){[void]$n.ParentNode.RemoveChild($n)}
 Get-ClaudeContinuityHash ((New-Object Text.UTF8Encoding($false)).GetBytes($doc.DocumentElement.OuterXml))
}
function Format-ClaudeContinuityRoot([string]$Path){
 $full=[IO.Path]::GetFullPath($Path)
 if($full -cnotmatch '^[A-Za-z]:\\$'){$full=$full.TrimEnd('\')}
 $full
}
function Assert-ClaudeContinuitySafeAncestors([string]$Path,[string]$Label){
 $cursor=Format-ClaudeContinuityRoot $Path;$guard=0
 while($cursor -and $guard -lt 64){
  $guard++
  if(Test-Path -LiteralPath $cursor){$item=Get-Item -LiteralPath $cursor -Force -ErrorAction Stop;if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw ($Label+' traverses a reparse point: '+$cursor)}}
  $parent=[IO.Path]::GetDirectoryName($cursor);if(-not $parent -or $parent -ceq $cursor){break};$cursor=$parent
 }
}
function ConvertTo-ClaudeContinuityUtc($Value){
 if($Value -is [datetime]){
  if($Value.Kind -eq [DateTimeKind]::Unspecified){throw 'Ambiguous timestamp without timezone'}
  return $Value.ToUniversalTime()
 }
 if($Value -isnot [string] -or [string]::IsNullOrWhiteSpace([string]$Value)){throw 'Missing timestamp'}
 $dt=[datetime]::Parse([string]$Value,[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::RoundtripKind)
 if($dt.Kind -eq [DateTimeKind]::Unspecified){throw 'Ambiguous timestamp without timezone'}
 $dt.ToUniversalTime()
}
function Read-ClaudeContinuityJson([string]$Path){
 $item=Get-Item -LiteralPath $Path -ErrorAction Stop
 if($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $item.Length -gt 131072){throw 'Continuity record is linked or outside size bounds'}
 Read-SwitcherJson $Path
}
function Read-ClaudeGuardMaintenance {
    <#
    读维护记录。两种形式：
      -Base <path>       旧安装：记录在 Base
      -StateRoot <path>  新安装：记录在 StateRoot（记录内 Base 字段仍比对 StateRoot）
    #>
    [CmdletBinding(DefaultParameterSetName='Base')]
    param(
        [Parameter(ParameterSetName='Base',Position=0)][string]$Base,
        [Parameter(ParameterSetName='StateRoot',Mandatory=$true)][string]$StateRoot
    )
 $root = if ($PSCmdlet.ParameterSetName -eq 'StateRoot') { $StateRoot } else { $Base }
 $rootNorm=Format-ClaudeContinuityRoot $root
 Assert-ClaudeContinuitySafeAncestors $rootNorm 'Continuity StateRoot'
 $path=Join-Path $root 'guard-maintenance.json';if(-not(Test-Path -LiteralPath $path)){return [pscustomobject]@{Status='none';BeforeEnabled=$null}}
 $m=Read-ClaudeContinuityJson $path
 if($m.Schema -ne 1 -or $m.Base -ine $rootNorm -or $m.Id -cnotmatch '^[a-f0-9]{32}$' -or $m.Status -cnotin @('pause-requested','paused','resuming','closed') -or $m.BeforeEnabled -isnot [bool] -or $m.TaskShape -cnotmatch '^[A-F0-9]{64}$' -or $m.TaskXmlHash -cnotmatch '^[A-F0-9]{64}$' -or (Get-ClaudeContinuityHash ([Text.Encoding]::Unicode.GetBytes([string]$m.TaskXml))) -cne $m.TaskXmlHash -or (Get-ClaudeContinuityTaskShape $m.TaskXml) -cne $m.TaskShape){throw 'Maintenance record identity differs; explicit review required'}
 $m
}
