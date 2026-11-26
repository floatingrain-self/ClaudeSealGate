param([Parameter(Mandatory=$true)][string]$Source,[Parameter(Mandatory=$true)][string]$OutputRoot,[string]$Tag='test',[string]$SnapshotPath='')
# Offline regression suite for Batch 2C Important fixes: IMP-18, IMP-19, IMP-20.
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot '..\..\scripts\Project.ps1')
$OutputRoot=Initialize-CGRegressionOutput $OutputRoot $Tag $Source
$native=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'

$results=New-Object Collections.Generic.List[object]
function Assert($Value,[string]$Text){if(-not $Value){throw $Text}}
function Check([string]$Name,[scriptblock]$Body){try{& $Body;$results.Add(@{Name=$Name;Passed=$true})}catch{$results.Add(@{Name=$Name;Passed=$false;Error=$_.Exception.Message})}}
function New-IsolatedDir([string]$Name){
    $d=Join-Path $OutputRoot ($Name+'-'+[guid]::NewGuid().ToString('N').Substring(0,8))
    New-Item -ItemType Directory -Path $d -Force|Out-Null
    $d
}

# --- IMP-18a: Pre-validation rejects non-vless / DIRECT / generated Clash Verge config cleanly ---
Check 'IMP-18a: SwitcherUI and DashboardNodes disable or reject Verge generated config, non-vless, and DIRECT' {
    . (Join-Path $Source 'DashboardNodes.ps1')
    $d=New-IsolatedDir 'i18a'
    $cfgPath=Join-Path $d 'standalone.yaml'
    $yaml=@(
        'proxies:'
        '- name: vless-a'
        '  type: vless'
        '  server: a.example'
        '  port: 443'
        '- name: hy-b'
        '  type: hysteria2'
        '  server: b.example'
        '  port: 443'
        'proxy-groups:'
        '- name: CG'
        '  type: select'
        '  proxies:'
        '  - vless-a'
        '  - hy-b'
        '  - DIRECT'
    ) -join "`n"
    [IO.File]::WriteAllText($cfgPath,$yaml+"`n",(New-Object Text.UTF8Encoding($false)))
    $orig=[IO.File]::ReadAllText($cfgPath)

    $hyRej=$false; try{$null=Set-DashboardClashGroupMember -ConfigPath $cfgPath -GroupName 'CG' -NodeName 'hy-b' -Apply}catch{$hyRej=$true}
    Assert $hyRej 'Accepted hysteria2 node on -Apply'
    $dirRej=$false; try{$null=Set-DashboardClashGroupMember -ConfigPath $cfgPath -GroupName 'CG' -NodeName 'DIRECT' -Apply}catch{$dirRej=$true}
    Assert $dirRej 'Accepted DIRECT on -Apply'
    $missRej=$false; try{$null=Set-DashboardClashGroupMember -ConfigPath $cfgPath -GroupName 'CG' -NodeName 'missing-node' -Apply}catch{$missRej=$true}
    Assert $missRej 'Accepted missing node on -Apply'
    Assert (@(Get-ChildItem -LiteralPath $d -Filter '*.bak').Count -eq 0) 'Backup created despite pre-validation failure'
    Assert ([IO.File]::ReadAllText($cfgPath) -ceq $orig) 'Config modified despite pre-validation failure'

    # Verge generated config detection + UI button disabling check in offscreen WPF harness
    $vg=New-IsolatedDir 'i18a-vg'
    New-Item -ItemType Directory -Path (Join-Path $vg 'profiles') -Force|Out-Null
    [IO.File]::WriteAllText((Join-Path $vg 'profiles\Script.js'),'function main(c){return c;}',(New-Object Text.UTF8Encoding($false)))
    [IO.File]::WriteAllText((Join-Path $vg 'profiles.yaml'),"current: 1`n",(New-Object Text.UTF8Encoding($false)))
    $vgCfg=Join-Path $vg 'clash-verge.yaml'
    [IO.File]::WriteAllText($vgCfg,$yaml+"`n",(New-Object Text.UTF8Encoding($false)))
    $gen=Test-DashboardClashGeneratedConfig -ConfigPath $vgCfg
    Assert $gen.IsGenerated 'Verge generated config not detected'

    $uiDir=New-IsolatedDir 'i18a-ui'
    Get-ChildItem -LiteralPath $Source -File|Copy-Item -Destination $uiDir
    . (Join-Path $Source 'SwitcherHealth.ps1')
    Write-SwitcherJson (Join-Path $uiDir 'guard-settings.json') ([pscustomobject]@{
        Schema=1; Mode='Clash'; ProxyPort=17897; ClashConfigPath=$cfgPath; ClashGroupName='CG'; ClashNodeName='vless-a'
    })
    $body=[IO.File]::ReadAllText((Join-Path $uiDir 'SwitcherUI.ps1'),[Text.Encoding]::UTF8)
    $body=$body.Replace('$win.Show();','$win.WindowStartupLocation="Manual";$win.ShowActivated=$false;$win.ShowInTaskbar=$false;$win.Left=-32000;$win.Top=-32000;$win.Show();')
    $driver=@'
    Update-NodePanel
    $hyRow=@($controls.NodeList.ItemsSource|Where-Object {$_.FullName -ceq 'hy-b'})[0]
    $script:NodePick=$hyRow; Update-NodePickState
    $hyEnabled=[bool]$controls.BtnNodeRequest.IsEnabled
    $hyLabel=[string]$controls.BtnNodeRequest.Content

    $sObj=Read-SwitcherJson (Resolve-DashboardPath $ctx 'guard-settings.json')
    $sObj.ClashConfigPath='VERGE_CFG_PLACEHOLDER'
    [IO.File]::WriteAllText((Resolve-DashboardPath $ctx 'guard-settings.json'),($sObj|ConvertTo-Json -Depth 10),(New-Object Text.UTF8Encoding($false)))
    Update-NodePanel
    $vRow=@($controls.NodeList.ItemsSource|Where-Object {$_.FullName -ceq 'vless-a'})[0]
    $vRow|Add-Member NoteProperty IsConfigured $false -Force
    $script:NodePick=$vRow; Update-NodePickState
    $vgEnabled=[bool]$controls.BtnNodeRequest.IsEnabled
    $vgLabel=[string]$controls.BtnNodeRequest.Content
    [pscustomobject]@{HyEnabled=$hyEnabled;HyLabel=$hyLabel;VgEnabled=$vgEnabled;VgLabel=$vgLabel}|ConvertTo-Json -Compress|Set-Content -LiteralPath (Join-Path $InstallBase 'imp18a.json') -Encoding UTF8
    $win.Close(); exit 0
'@
    $driver=$driver.Replace('VERGE_CFG_PLACEHOLDER',$vgCfg.Replace("'","''"))
    Assert ($body.Contains('$win.Close();exit 0')) 'UI anchor missing'
    $body=$body.Replace('$win.Close();exit 0',$driver)
    [IO.File]::WriteAllText((Join-Path $uiDir 'SwitcherUI.ps1'),$body,(New-Object Text.UTF8Encoding($true)))
    $savedEap=$ErrorActionPreference; $ErrorActionPreference='Continue'
    try{& $native -NoProfile -STA -File (Join-Path $uiDir 'SwitcherUI.ps1') -RenderOnly -InstallBase $uiDir -SnapshotPath $SnapshotPath -PreviewWidth 1000 -PreviewHeight 700 2>&1|Out-Null}finally{$ErrorActionPreference=$savedEap}
    $uiRes=Get-Content -LiteralPath (Join-Path $uiDir 'imp18a.json') -Raw -Encoding UTF8|ConvertFrom-Json
    Assert ((-not $uiRes.HyEnabled) -and ($uiRes.HyLabel -match 'vless') -and (-not $uiRes.VgEnabled) -and ($uiRes.VgLabel -match 'Script\.js')) ('UI did not disable invalid node/Verge writes: '+($uiRes|ConvertTo-Json -Compress))
}

# --- IMP-18b: Invoke-NodeChange rolls back both YAML config and guard-settings.json on post-check failure ---
Check 'IMP-18b: Invoke-NodeChange rolls back both config and settings when post-check fails' {
    $uiDir=New-IsolatedDir 'i18b-ui'
    Get-ChildItem -LiteralPath $Source -File|Copy-Item -Destination $uiDir
    $cfgPath=Join-Path $uiDir 'standalone.yaml'
    $yaml=@(
        'proxies:'
        '- name: node-old'
        '  type: vless'
        '  server: a.example'
        '  port: 443'
        '- name: node-new'
        '  type: vless'
        '  server: b.example'
        '  port: 443'
        'proxy-groups:'
        '- name: CG'
        '  type: select'
        '  proxies:'
        '  - node-old'
        '  - node-new'
    ) -join "`n"
    [IO.File]::WriteAllText($cfgPath,$yaml+"`n",(New-Object Text.UTF8Encoding($false)))
    $settingsPath=Join-Path $uiDir 'guard-settings.json'
    [IO.File]::WriteAllText($settingsPath,([pscustomobject]@{Schema=1;Mode='Clash';ProxyPort=17897;ClashConfigPath=$cfgPath;ClashGroupName='CG';ClashNodeName='node-old'}|ConvertTo-Json -Depth 8),(New-Object Text.UTF8Encoding($false)))
    $origCfg=[IO.File]::ReadAllText($cfgPath)
    $origSet=[IO.File]::ReadAllText($settingsPath)

    $body=[IO.File]::ReadAllText((Join-Path $uiDir 'SwitcherUI.ps1'),[Text.Encoding]::UTF8)
    $body=$body.Replace('$win.Show();','$win.WindowStartupLocation="Manual";$win.ShowActivated=$false;$win.ShowInTaskbar=$false;$win.Left=-32000;$win.Top=-32000;$win.Show();')
    $driver=@'
    Update-NodePanel
    $pickRow=@($controls.NodeList.ItemsSource|Where-Object {$_.FullName -ceq 'node-new'})[0]
    $script:NodePick=$pickRow
    Update-NodePickState
    Show-NodeRiskConfirm
    $controls.NodeRiskAck.IsChecked=$true
    $controls.BtnNodeConfirm.IsEnabled=$true
    function Test-DashboardClashGroupFit{param($Inventory,$GroupName,$NodeName='') [pscustomobject]@{GuardCompatible=$false;MemberCount=2;NodeType='vless';MemberViews=@()} }
    Invoke-NodeChange
    [pscustomobject]@{OutText=$controls.NodeChangeResult.Text}|ConvertTo-Json -Compress|Set-Content -LiteralPath (Join-Path $InstallBase 'imp18b.json') -Encoding UTF8
    $win.Close(); exit 0
'@
    Assert ($body.Contains('$win.Close();exit 0')) 'UI anchor missing'
    $body=$body.Replace('$win.Close();exit 0',$driver)
    [IO.File]::WriteAllText((Join-Path $uiDir 'SwitcherUI.ps1'),$body,(New-Object Text.UTF8Encoding($true)))
    $savedEap=$ErrorActionPreference; $ErrorActionPreference='Continue'
    try{& $native -NoProfile -STA -File (Join-Path $uiDir 'SwitcherUI.ps1') -RenderOnly -InstallBase $uiDir -SnapshotPath $SnapshotPath -PreviewWidth 1000 -PreviewHeight 700 2>&1|Out-Null}finally{$ErrorActionPreference=$savedEap}
    $rbRes=Get-Content -LiteralPath (Join-Path $uiDir 'imp18b.json') -Raw -Encoding UTF8|ConvertFrom-Json
    Assert ($rbRes.OutText -match '回滚') ('Missing rollback notice: '+$rbRes.OutText)
    Assert ([IO.File]::ReadAllText($cfgPath) -ceq $origCfg) 'Clash YAML config was not rolled back'
    Assert ([IO.File]::ReadAllText($settingsPath) -ceq $origSet) 'guard-settings.json was not rolled back'
}

# --- IMP-18c: Set-DashboardConfiguredNode preserves original BOM status ---
Check 'IMP-18c: Set-DashboardConfiguredNode preserves BOM-less and BOM-prefixed settings files' {
    . (Join-Path $Source 'DashboardNodes.ps1')
    $d=New-IsolatedDir 'i18c'
    $noBom=Join-Path $d 'nobom.json'
    [IO.File]::WriteAllText($noBom,([pscustomobject]@{ClashNodeName='a'}|ConvertTo-Json),(New-Object Text.UTF8Encoding($false)))
    $null=Set-DashboardConfiguredNode -SettingsPath $noBom -NodeName 'b' -Apply
    $nb=[IO.File]::ReadAllBytes($noBom)
    Assert (-not ($nb.Length -ge 3 -and $nb[0] -eq 0xEF -and $nb[1] -eq 0xBB -and $nb[2] -eq 0xBF)) 'Added BOM to BOM-less guard-settings.json'

    $withBom=Join-Path $d 'withbom.json'
    [IO.File]::WriteAllText($withBom,([pscustomobject]@{ClashNodeName='a'}|ConvertTo-Json),(New-Object Text.UTF8Encoding($true)))
    $null=Set-DashboardConfiguredNode -SettingsPath $withBom -NodeName 'b' -Apply
    $wb=[IO.File]::ReadAllBytes($withBom)
    Assert ($wb.Length -ge 3 -and $wb[0] -eq 0xEF -and $wb[1] -eq 0xBB -and $wb[2] -eq 0xBF) 'Dropped BOM from BOM-prefixed guard-settings.json'
}

# --- IMP-19a: Read-DashboardClashConfig handles indent/order/flow/ws-opts/quotes/comments ---
Check 'IMP-19a: Read-DashboardClashConfig parses 2-space, type-first, flow, nested opts, and comments cleanly' {
    . (Join-Path $Source 'DashboardNodes.ps1')
    $d=New-IsolatedDir 'i19a'
    $cfg=Join-Path $d 'complex.yaml'
    $yaml=@'
proxies:
  - type: vless # inline comment
    server: real.vless.example
    ws-opts:
      path: /ws
      headers:
        type: decoy-nested-type
        server: decoy.nested.example
    port: "443" # port comment
    name: 'JP ''01'' #notcomment'
  - { name: "US Flow, 02", type: vless, server: flow.example, port: 8443 }
proxy-groups:
  - type: select
    proxies: [ "US Flow, 02", 'JP ''01'' #notcomment' ]
    name: FlowGroup
  - type: select
    proxies:
      - 'JP ''01'' #notcomment'
# column 0 comment must not split members
      - "US Flow, 02"
    name: BlockGroup
'@
    [IO.File]::WriteAllText($cfg,$yaml,(New-Object Text.UTF8Encoding($false)))
    $inv=Read-DashboardClashConfig -Path $cfg
    Assert ($inv.Nodes.Count -eq 2) ('Expected 2 nodes, got '+$inv.Nodes.Count)
    $jp=@($inv.Nodes|Where-Object {$_.Name -ceq "JP '01' #notcomment"})
    Assert ($jp.Count -eq 1 -and $jp[0].Type -ceq 'vless' -and $jp[0].Server -ceq 'real.vless.example' -and $jp[0].Port -eq 443) ('Scalar/nested-opts mismatch: '+($inv.Nodes|ConvertTo-Json -Compress))
    $uf=@($inv.Nodes|Where-Object {$_.Name -ceq 'US Flow, 02'})
    Assert ($uf.Count -eq 1 -and $uf[0].Type -ceq 'vless' -and $uf[0].Port -eq 8443) 'Flow mapping proxy failed'

    Assert ($inv.Groups.Count -eq 2) ('Expected 2 groups, got '+$inv.Groups.Count)
    $fg=@($inv.Groups|Where-Object {$_.Name -ceq 'FlowGroup'})[0]
    Assert ($fg.Members.Count -eq 2 -and $fg.Members[0] -ceq 'US Flow, 02' -and $fg.Members[1] -ceq "JP '01' #notcomment") 'Flow sequence group failed'
    $bg=@($inv.Groups|Where-Object {$_.Name -ceq 'BlockGroup'})[0]
    Assert ($bg.Members.Count -eq 2 -and $bg.Members[1] -ceq 'US Flow, 02') 'Column-0 comment broke block member list or proxies-before-name failed'
}

# --- IMP-19b: Set-DashboardClashGroupMember handles indent/order/flow/column-0 comments & rejects trailing ':' ---
Check 'IMP-19b: Set-DashboardClashGroupMember handles 2-space/flow/col-0-comment and rejects trailing colon' {
    . (Join-Path $Source 'DashboardNodes.ps1')
    $d=New-IsolatedDir 'i19b'
    $cfg=Join-Path $d 'edit.yaml'
    $yaml=@'
proxies:
  - name: nodeVless
    type: vless
    server: s.example
    port: 443
proxy-groups:
  - type: select
    proxies:
      - oldOne
# column 0 comment inside members
      - oldTwo
    name: BlockG
  - name: FlowG
    type: select
    proxies: [oldOne, oldTwo]
'@
    [IO.File]::WriteAllText($cfg,$yaml,(New-Object Text.UTF8Encoding($false)))

    $colonRej=$false; try{$null=Set-DashboardClashGroupMember -ConfigPath $cfg -GroupName 'BlockG' -NodeName 'node:'}catch{$colonRej=$true}
    Assert $colonRej 'Trailing colon node name was accepted'

    $r1=Set-DashboardClashGroupMember -ConfigPath $cfg -GroupName 'BlockG' -NodeName 'nodeVless' -Apply
    Assert ($r1.Applied -and $r1.RemovedMembers.Count -eq 2 -and $r1.RemovedMembers[1] -ceq 'oldTwo') 'BlockG rewrite missed oldTwo across comment'
    $raw1=[IO.File]::ReadAllText($cfg)
    Assert (-not $raw1.Contains('oldTwo') -or $raw1.IndexOf('FlowG') -lt $raw1.IndexOf('oldTwo')) 'oldTwo lingered inside BlockG'

    $r2=Set-DashboardClashGroupMember -ConfigPath $cfg -GroupName 'FlowG' -NodeName 'nodeVless' -Apply
    Assert ($r2.Applied -and $r2.RemovedMembers.Count -eq 2) 'FlowG flow-sequence rewrite failed'
    $invAfter=Read-DashboardClashConfig -Path $cfg
    foreach($gn in @('BlockG','FlowG')){
        $g=@($invAfter.Groups|Where-Object {$_.Name -ceq $gn})[0]
        Assert ($g.Members.Count -eq 1 -and $g.Members[0] -ceq 'nodeVless') ($gn+' still has wrong members after edit: '+($g.Members -join ','))
    }
}

# --- IMP-20: Get-DashboardNodeView matches ClaudeGroup using raw group name before emoji stripping ---
Check 'IMP-20: Get-DashboardNodeView matches raw group name instead of display name' {
    . (Join-Path $Source 'DashboardNodes.ps1')
    $inv=[pscustomobject]@{
        Nodes=@([pscustomobject]@{Name='n1';Type='vless';Server='s';Port=443},[pscustomobject]@{Name='n2';Type='vless';Server='s';Port=443})
        Groups=@(
            [pscustomobject]@{Name='🚀Claude固定线路';Type='select';Members=@('n1')},
            [pscustomobject]@{Name='🚀节点选择';Type='select';Members=@('n2')}
        )
    }
    $v1=@(Get-DashboardNodeView -Inventory $inv -ConfiguredNode '' -ClaudeGroup '🚀Claude固定线路')
    Assert ((@($v1|Where-Object {$_.FullName -ceq 'n1'})[0]).InClaudeGroup -eq $true) 'Raw emoji group failed exact match'

    $v2=@(Get-DashboardNodeView -Inventory $inv -ConfiguredNode '' -ClaudeGroup '节点选择')
    $n2Row=@($v2|Where-Object {$_.FullName -ceq 'n2'})[0]
    Assert (-not $n2Row.InClaudeGroup -and $n2Row.StatusLabel -ceq '可选') ('Stripped display name falsely matched emoji group: '+$n2Row.StatusLabel)
}

$summary=[pscustomobject]@{Tag=$Tag;Passed=(@($results|Where-Object {-not $_.Passed}).Count -eq 0);Assertions=$results.ToArray()}
$summary|ConvertTo-Json -Depth 8|Set-Content -LiteralPath (Join-Path $OutputRoot ($Tag+'.json')) -Encoding UTF8
$summary|Select-Object Tag,Passed,@{n='Count';e={$results.Count}}|ConvertTo-Json -Compress
if(-not $summary.Passed){$results|Where-Object {-not $_.Passed}|ForEach-Object {Write-Output ($_.Name+': '+$_.Error)};exit 1}
