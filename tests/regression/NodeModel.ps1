param([Parameter(Mandatory=$true)][string]$Source,[Parameter(Mandatory=$true)][string]$OutputRoot,[string]$Tag='node',[string]$SnapshotPath='')
# Artifact-bound test entry: validate all paths before the first write.
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot '..\..\scripts\Project.ps1')
$OutputRoot=Initialize-CGRegressionOutput $OutputRoot $Tag $Source

$ErrorActionPreference='Stop';$root=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
. (Join-Path $root 'scripts\Project.ps1');. (Join-Path $Source 'DashboardNodes.ps1')
. (Join-Path $PSScriptRoot '..\Regression.ps1')
$rows=New-Object Collections.Generic.List[object]
function Reject([scriptblock]$Body){$bad=$false;try{& $Body|Out-Null}catch{$bad=$true};Assert $bad 'Unsafe operation accepted'}

$work=Join-Path $OutputRoot ('node-'+[guid]::NewGuid().ToString('N'));New-Item -ItemType Directory -Path $work|Out-Null

# A realistic Clash Verge generated config: LF endings, no BOM, pipe-separated node names,
# a two-member fixed group and a trailing top-level section after proxy-groups.
$vergeRoot=Join-Path $work 'verge';New-Item -ItemType Directory -Path $vergeRoot|Out-Null
New-Item -ItemType Directory -Path (Join-Path $vergeRoot 'profiles')|Out-Null
[IO.File]::WriteAllText((Join-Path $vergeRoot 'profiles\Script.js'),'function main(c){return c;}',(New-Object Text.UTF8Encoding($false)))
[IO.File]::WriteAllText((Join-Path $vergeRoot 'profiles.yaml'),"current: abc`n",(New-Object Text.UTF8Encoding($false)))
$vergeConfig=Join-Path $vergeRoot 'clash-verge.yaml'
$vergeText=@(
 'proxies:'
 '- name: 🇺🇸US-West-01 | 示例线路A'
 '  type: vless'
 '  server: a.example'
 '  port: 443'
 '- name: 🇯🇵JP-East-01 | 示例线路B'
 '  type: vless'
 '  server: b.example'
 '  port: 443'
 '- name: 🇸🇬SG-Node-01 | 示例线路C-hy2'
 '  type: hysteria2'
 '  server: c.example'
 '  port: 443'
 'proxy-groups:'
 '- name: Claude固定线路'
 '  type: select'
 '  proxies:'
 '  - 🇺🇸US-West-01 | 示例线路A'
 '  - 🇯🇵JP-East-01 | 示例线路B'
 '  empty-fallback: REJECT'
 '- name: 🚀节点选择'
 '  type: select'
 '  proxies:'
 '  - 🇯🇵JP-East-01 | 示例线路B'
 'rules:'
 '- MATCH,🐟漏网之鱼'
) -join "`n"
[IO.File]::WriteAllText($vergeConfig,$vergeText+"`n",(New-Object Text.UTF8Encoding($false)))

# A plain standalone config with no Clash Verge siblings: writes must still work here.
$plainDir=Join-Path $work 'plain';New-Item -ItemType Directory -Path $plainDir|Out-Null
$plainConfig=Join-Path $plainDir 'standalone.yaml'
$plainLines=@(
 'proxies:'
 '- name: nodeA'
 '  type: vless'
 '  server: a.example'
 '  port: 443'
 'proxy-groups:'
 '- name: Claude固定线路'
 '  type: select'
 '  proxies:'
 '  - nodeA'
 '  - nodeB'
)
[IO.File]::WriteAllText($plainConfig,($plainLines -join "`n")+"`n",(New-Object Text.UTF8Encoding($false)))

Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Parser reads pipe-separated node names and group members' {
 $inv=Read-DashboardClashConfig -Path $vergeConfig
 Assert (@($inv.Nodes).Count -eq 3) ('Node count '+@($inv.Nodes).Count)
 Assert (@($inv.Groups).Count -eq 2) ('Group count '+@($inv.Groups).Count)
 $g=@($inv.Groups|Where-Object {$_.Name -ceq 'Claude固定线路'})
 Assert ($g.Count -eq 1) 'Fixed group missing'
 Assert (@($g[0].Members).Count -eq 2) 'Member count differs'
 Assert ($g[0].Members[0] -ceq '🇺🇸US-West-01 | 示例线路A') 'Member name truncated at the pipe'
 $jp=@($inv.Nodes|Where-Object {$_.Name -ceq '🇯🇵JP-East-01 | 示例线路B'})
 Assert ($jp.Count -eq 1 -and $jp[0].Type -ceq 'vless') 'Node type not parsed'
}

Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Group fit reports the two-member group as not guard compatible' {
 $inv=Read-DashboardClashConfig -Path $vergeConfig
 $fit=Test-DashboardClashGroupFit -Inventory $inv -GroupName 'Claude固定线路' -NodeName '🇯🇵JP-East-01 | 示例线路B'
 Assert (-not $fit.GuardCompatible) 'Two-member group must not be guard compatible'
 Assert ($fit.MemberCount -eq 2) 'Member count differs'
 Assert ($fit.NodeInGroup) 'Configured node not reported inside the group'
}

Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Group fit rejects a non-vless fixed node' {
 $inv=Read-DashboardClashConfig -Path $vergeConfig
 $fit=Test-DashboardClashGroupFit -Inventory $inv -GroupName 'Claude固定线路' -NodeName '🇸🇬SG-Node-01 | 示例线路C-hy2'
 Assert (-not $fit.NodeTypeOk) 'Hysteria2 node accepted as the fixed node'
 Assert (-not $fit.GuardCompatible) 'Non-vless node reported guard compatible'
}

Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Node view keeps the full name for writes and a display name for the list' {
 $inv=Read-DashboardClashConfig -Path $vergeConfig
 $view=@(Get-DashboardNodeView -Inventory $inv -ConfiguredNode '🇯🇵JP-East-01 | 示例线路B' -ClaudeGroup 'Claude固定线路')
 Assert ($view.Count -eq 3) 'View row count differs'
 $jp=@($view|Where-Object {$_.FullName -ceq '🇯🇵JP-East-01 | 示例线路B'})
 Assert ($jp.Count -eq 1) 'Full name lost'
 Assert ($jp[0].IsConfigured) 'Configured node not marked'
 Assert ($jp[0].Country -ceq '日本') ('Country label differs: '+$jp[0].Country)
 $us=@($view|Where-Object {$_.FullName -ceq '🇺🇸US-West-01 | 示例线路A'})
 Assert ($us[0].InClaudeGroup) 'Group membership not detected'
}

# Every real-world node name must survive the YAML scalar guard. The pipe character is a
# legal mid-scalar character; only a leading indicator or a structural sequence is unsafe.
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Yaml scalar guard accepts pipe-separated and symbol-bearing names' {
 foreach($name in @(
  '🇺🇸US-West-01 | 示例线路A',
  '🇯🇵JP-East-01 | 示例线路B',
  '节点(测试)','a&b','x*y','50%off','a@b','a`b','日本 01','a|b'
 )){
  $r=Set-DashboardClashGroupMember -ConfigPath $plainConfig -GroupName 'Claude固定线路' -NodeName $name
  Assert ($null -ne $r) ('Rejected a legal node name: '+$name)
 }
}

Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Yaml scalar guard rejects leading indicators and structural sequences' {
 foreach($name in @(
  '| block','> folded','[flow]','{map}','#comment','*alias','&anchor','!tag','? key',': val','- item',
  'name: value','name # comment','a[b]c'
 )){
  Reject {Set-DashboardClashGroupMember -ConfigPath $plainConfig -GroupName 'Claude固定线路' -NodeName $name}
 }
}

Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Yaml scalar guard rejects line breaks and control characters' {
 Reject {Set-DashboardClashGroupMember -ConfigPath $plainConfig -GroupName 'Claude固定线路' -NodeName "a`nb"}
 Reject {Set-DashboardClashGroupMember -ConfigPath $plainConfig -GroupName 'Claude固定线路' -NodeName "a`tb"}
 Reject {Set-DashboardClashGroupMember -ConfigPath $plainConfig -GroupName 'Claude固定线路' -NodeName "a`0b"}
}

Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Generated Clash Verge config is refused as a write target' {
 Reject {Set-DashboardClashGroupMember -ConfigPath $vergeConfig -GroupName 'Claude固定线路' -NodeName 'nodeA' -Apply}
 Reject {Set-DashboardClashGroupMember -ConfigPath $vergeConfig -GroupName 'Claude固定线路' -NodeName 'nodeA'}
 $text=[IO.File]::ReadAllText($vergeConfig)
 Assert ($text -ceq $vergeText+"`n") 'Refused write still modified the generated config'
}

Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Standalone config write replaces only the target group members' {
 $before=[IO.File]::ReadAllText($plainConfig)
 $r=Set-DashboardClashGroupMember -ConfigPath $plainConfig -GroupName 'Claude固定线路' -NodeName 'nodeA' -Apply
 Assert ($r.Applied) 'Write not applied'
 Assert (@($r.RemovedMembers).Count -eq 2) 'Removed member count differs'
 $after=[IO.File]::ReadAllText($plainConfig)
 Assert ($after.Contains('- nodeA') -and -not $after.Contains('- nodeB')) 'Member list not replaced'
 $beforeLines=$before -split "`n";$afterLines=$after -split "`n"
 Assert ($afterLines.Count -eq ($beforeLines.Count-1)) 'Unexpected line count change'
 $diff=@(0..($afterLines.Count-1)|Where-Object {$beforeLines[$_] -cne $afterLines[$_]})
 Assert ($diff.Count -eq 1) ('More than one line changed: '+($diff -join ','))
}

Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Standalone write preserves the original line endings and BOM' {
 $lfDir=Join-Path $work 'lf';New-Item -ItemType Directory -Path $lfDir|Out-Null
 $lf=Join-Path $lfDir 'lf.yaml'
 [IO.File]::WriteAllText($lf,((@('proxies:','- name: nodeA','  type: vless','proxy-groups:','- name: Claude固定线路','  type: select','  proxies:','  - nodeA','  - nodeB') -join "`n")+"`n"),(New-Object Text.UTF8Encoding($false)))
 $null=Set-DashboardClashGroupMember -ConfigPath $lf -GroupName 'Claude固定线路' -NodeName 'nodeA' -Apply
 $bytes=[IO.File]::ReadAllBytes($lf);$text=[IO.File]::ReadAllText($lf)
 Assert (-not ($bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB)) 'BOM introduced on a BOM-less file'
 Assert (([regex]::Matches($text,"`r`n")).Count -eq 0) 'CRLF introduced on an LF file'

 $crlfDir=Join-Path $work 'crlf';New-Item -ItemType Directory -Path $crlfDir|Out-Null
 $crlf=Join-Path $crlfDir 'crlf.yaml'
 [IO.File]::WriteAllText($crlf,((@('proxies:','- name: nodeA','  type: vless','proxy-groups:','- name: Claude固定线路','  type: select','  proxies:','  - nodeA','  - nodeB') -join "`r`n")+"`r`n"),(New-Object Text.UTF8Encoding($true)))
 $null=Set-DashboardClashGroupMember -ConfigPath $crlf -GroupName 'Claude固定线路' -NodeName 'nodeA' -Apply
 $cbytes=[IO.File]::ReadAllBytes($crlf);$ctext=[IO.File]::ReadAllText($crlf)
 Assert ($cbytes[0] -eq 0xEF -and $cbytes[1] -eq 0xBB) 'BOM dropped from a BOM file'
 Assert (([regex]::Matches($ctext,"(?<!`r)`n")).Count -eq 0) 'Bare LF introduced on a CRLF file'
}

Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Missing group is refused without writing' {
 $noGroup=Join-Path $work 'nogroup.yaml'
 [IO.File]::WriteAllText($noGroup,((@('proxies:','- name: nodeA','  type: vless','proxy-groups:','- name: Other','  type: select','  proxies:','  - nodeA') -join "`n")+"`n"),(New-Object Text.UTF8Encoding($false)))
 $before=[IO.File]::ReadAllText($noGroup)
 Reject {Set-DashboardClashGroupMember -ConfigPath $noGroup -GroupName 'Claude固定线路' -NodeName 'nodeA' -Apply}
 Assert ([IO.File]::ReadAllText($noGroup) -ceq $before) 'Refused write modified the file'
}

Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Settings node write is idempotent and keeps unrelated keys' {
 $settingsPath=Join-Path $work 'guard-settings.json'
 $settings=[ordered]@{ClashNodeName='old';ProxyPort=17897;ClashGroupName='Claude固定线路';RequireClashTun=$true;ClashModuleHash=('A'*64)}
 Write-CGJson $settingsPath $settings
 $r1=Set-DashboardConfiguredNode -SettingsPath $settingsPath -NodeName 'new-node' -Apply
 Assert ($r1.Applied -and $r1.OldNode -ceq 'old') 'First write not applied'
 $bomBytes=[IO.File]::ReadAllBytes($settingsPath)
 Assert ($bomBytes.Length -ge 3 -and $bomBytes[0] -eq 0xEF -and $bomBytes[1] -eq 0xBB -and $bomBytes[2] -eq 0xBF) 'BOM dropped from BOM settings file'
 $r2=Set-DashboardConfiguredNode -SettingsPath $settingsPath -NodeName 'new-node' -Apply
 Assert (-not $r2.Applied) 'Second identical write was not a no-op'
 $back=Get-Content -LiteralPath $settingsPath -Raw -Encoding UTF8|ConvertFrom-Json
 Assert ($back.ClashNodeName -ceq 'new-node') 'Node name not stored'
 Assert ($back.ProxyPort -eq 17897 -and $back.RequireClashTun -eq $true) 'Unrelated settings changed'
 Assert ($back.ClashModuleHash -ceq ('A'*64)) 'Seal field changed'

 $noBomPath=Join-Path $work 'guard-settings-nobom.json'
 [IO.File]::WriteAllText($noBomPath, ($settings|ConvertTo-Json -Depth 12), (New-Object Text.UTF8Encoding($false)))
 $r3=Set-DashboardConfiguredNode -SettingsPath $noBomPath -NodeName 'new-node-2' -Apply
 Assert ($r3.Applied) 'BOM-less settings write not applied'
 $noBomBytes=[IO.File]::ReadAllBytes($noBomPath)
 Assert ($noBomBytes.Length -gt 0 -and -not ($noBomBytes.Length -ge 3 -and $noBomBytes[0] -eq 0xEF -and $noBomBytes[1] -eq 0xBB -and $noBomBytes[2] -eq 0xBF)) 'BOM unexpectedly added to BOM-less settings file'
 $back2=Get-Content -LiteralPath $noBomPath -Raw -Encoding UTF8|ConvertFrom-Json
 Assert ($back2.ClashNodeName -ceq 'new-node-2' -and $back2.ClashModuleHash -ceq ('A'*64)) 'BOM-less settings fields altered'
}

Complete-CGRegression -Tag $Tag -OutputRoot $OutputRoot -Rows $rows.ToArray() -Metadata ([ordered]@{ProductionActions=0;PublicRequests=0}) -Depth 8 -SummaryTag None -OmitReceiptTag
