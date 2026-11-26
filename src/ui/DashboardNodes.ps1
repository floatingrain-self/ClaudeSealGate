# 代理节点扫描与切换：解析 Clash 配置、展示节点、按确认后更换固定组节点。
# 扫描只读；写入仅在显式 -Apply 时发生，且只动固定组的成员列表与 guard-settings 的节点名。
# 无顶层副作用；不设置 StrictMode，避免污染调用方。

# 国家/地区代码到中文标签。Clash 节点名以国旗 emoji 开头，Windows 无法渲染，
# 这里转成两字母代码 + 中文名，面板显示中文。
$script:DashboardCountryNames = @{
    'SG'='新加坡'; 'JP'='日本'; 'US'='美国'; 'HK'='香港'; 'TW'='台湾'; 'KR'='韩国'
    'GB'='英国'; 'DE'='德国'; 'FR'='法国'; 'NL'='荷兰'; 'CA'='加拿大'; 'AU'='澳大利亚'
    'IN'='印度'; 'RU'='俄罗斯'; 'TR'='土耳其'; 'BR'='巴西'; 'AR'='阿根廷'; 'MY'='马来西亚'
    'TH'='泰国'; 'VN'='越南'; 'PH'='菲律宾'; 'ID'='印尼'; 'AE'='阿联酋'; 'IL'='以色列'
    'CH'='瑞士'; 'SE'='瑞典'; 'FI'='芬兰'; 'NO'='挪威'; 'DK'='丹麦'; 'PL'='波兰'
    'IT'='意大利'; 'ES'='西班牙'; 'IE'='爱尔兰'; 'AT'='奥地利'; 'BE'='比利时'; 'CZ'='捷克'
    'RO'='罗马尼亚'; 'UA'='乌克兰'; 'ZA'='南非'; 'MX'='墨西哥'; 'CL'='智利'; 'NZ'='新西兰'
    'PT'='葡萄牙'; 'GR'='希腊'; 'HU'='匈牙利'; 'BG'='保加利亚'; 'LT'='立陶宛'; 'LV'='拉脱维亚'
    'EE'='爱沙尼亚'; 'SK'='斯洛伐克'; 'SI'='斯洛文尼亚'; 'HR'='克罗地亚'; 'RS'='塞尔维亚'
    'EG'='埃及'; 'SA'='沙特'; 'QA'='卡塔尔'; 'KW'='科威特'; 'PK'='巴基斯坦'; 'BD'='孟加拉'
    'LK'='斯里兰卡'; 'NP'='尼泊尔'; 'KH'='柬埔寨'; 'LA'='老挝'; 'MM'='缅甸'; 'MN'='蒙古'
    'KZ'='哈萨克斯坦'; 'UZ'='乌兹别克斯坦'
}

function ConvertFrom-DashboardNodeName {
    <#
    Windows 不支持国旗 emoji：区域指示符会被渲染成字母对（SG/JP/US）。
    这里把开头的国旗转成两字母代码，并给出中文地区名，面板显示中文。
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)][string]$Name)
    $code = ''
    $rest = $Name
    $chars = $Name.ToCharArray()
    if ($chars.Length -ge 4) {
        $hi1 = [int]$chars[0]; $lo1 = [int]$chars[1]
        $hi2 = [int]$chars[2]; $lo2 = [int]$chars[3]
        # 区域指示符 U+1F1E6..U+1F1FF 的代理对形式
        if ($hi1 -eq 0xD83C -and $lo1 -ge 0xDDE6 -and $lo1 -le 0xDDFF -and
            $hi2 -eq 0xD83C -and $lo2 -ge 0xDDE6 -and $lo2 -le 0xDDFF) {
            $c1 = [char]([int][char]'A' + ($lo1 - 0xDDE6))
            $c2 = [char]([int][char]'A' + ($lo2 - 0xDDE6))
            $code = ([string]$c1 + [string]$c2)
            $rest = $Name.Substring(4)
        }
    }
    if (-not $code) { $rest = $Name -replace '^[\uD800-\uDFFF]+', '' }
    $country = if ($code -and $script:DashboardCountryNames.ContainsKey($code)) { $script:DashboardCountryNames[$code] } else { '' }
    $display = $rest.Trim()
    # 节点名常已含地区（如 "新加坡01-..."），此时不再重复显示地区标签
    if ($country -and $display.StartsWith($country)) { $country = '' }
    [pscustomobject]@{ Code = $code; Country = $country; Display = $display }
}

function ConvertFrom-DashboardGroupName {
    <#
    Clash 组名常带 emoji 前缀（🚀/♻️/🐟 等），Windows 会渲染成方块。
    这里去掉开头的符号与变体选择符，保留可读文字。
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)][string]$Name)
    $clean = $Name -replace '^[\u2190-\u21FF\u2300-\u27BF\u2B00-\u2BFF\uD800-\uDFFF\uFE0F\u200D\s]+', ''
    if ([string]::IsNullOrWhiteSpace($clean)) { $clean = $Name }
    return $clean.Trim()
}

function Remove-DashboardYamlComment {
    param([AllowEmptyString()][string]$Text = '')
    $s = if ($null -eq $Text) { '' } else { $Text.Trim() }
    if (-not $s) { return '' }
    $inDq = $false; $inSq = $false; $escaped = $false
    for ($i = 0; $i -lt $s.Length; $i++) {
        $ch = $s[$i]
        if ($inDq) { if ($escaped) { $escaped = $false } elseif ($ch -eq '\') { $escaped = $true } elseif ($ch -eq '"') { $inDq = $false }; continue }
        if ($inSq) { if ($ch -eq "'") { if ($i + 1 -lt $s.Length -and $s[$i + 1] -eq "'") { $i++ } else { $inSq = $false } }; continue }
        if ($ch -eq '"') { $inDq = $true; continue }
        if ($ch -eq "'") { $inSq = $true; continue }
        if ($ch -eq '#' -and ($i -eq 0 -or [char]::IsWhiteSpace($s[$i - 1]))) {
            return $s.Substring(0, $i).Trim()
        }
    }
    return $s
}

function ConvertFrom-DashboardYamlScalar {
    param([AllowEmptyString()][string]$Text = '')
    $s = if ($null -eq $Text) { '' } else { $Text.Trim() }
    if (-not $s) { return '' }
    if ($s[0] -eq '"') {
        $i = 1; $escaped = $false; $end = -1
        while ($i -lt $s.Length) {
            $ch = $s[$i]
            if ($escaped) { $escaped = $false; $i++; continue }
            if ($ch -eq '\') { $escaped = $true; $i++; continue }
            if ($ch -eq '"') { $end = $i; break }
            $i++
        }
        if ($end -lt 1) { return $s }
        $tail = $s.Substring($end + 1).Trim()
        if (-not $tail -or $tail.StartsWith('#')) {
            $q = $s.Substring(0, $end + 1)
            try {
                $decoded = $q | ConvertFrom-Json -ErrorAction Stop
                if ($decoded -is [string]) { return $decoded }
            } catch {}
        }
    }
    if ($s[0] -eq "'") {
        $i = 1; $sb = New-Object Text.StringBuilder; $end = -1
        while ($i -lt $s.Length) {
            $ch = $s[$i]
            if ($ch -eq "'") {
                if ($i + 1 -lt $s.Length -and $s[$i + 1] -eq "'") {
                    [void]$sb.Append("'"); $i += 2; continue
                }
                $end = $i; break
            }
            [void]$sb.Append($ch); $i++
        }
        if ($end -ge 1) {
            $tail = $s.Substring($end + 1).Trim()
            if (-not $tail -or $tail.StartsWith('#')) { return $sb.ToString() }
        }
    }
    return (Remove-DashboardYamlComment $s)
}

function Split-DashboardYamlFlow {
    param([AllowEmptyString()][string]$Inner = '')
    $items = New-Object Collections.Generic.List[string]
    if ([string]::IsNullOrWhiteSpace($Inner)) { return $items.ToArray() }
    $depthSq = 0; $depthBrace = 0; $inDq = $false; $inSq = $false; $escaped = $false
    $start = 0
    for ($i = 0; $i -lt $Inner.Length; $i++) {
        $ch = $Inner[$i]
        if ($inDq) {
            if ($escaped) { $escaped = $false }
            elseif ($ch -eq '\') { $escaped = $true }
            elseif ($ch -eq '"') { $inDq = $false }
            continue
        }
        if ($inSq) {
            if ($ch -eq "'") {
                if ($i + 1 -lt $Inner.Length -and $Inner[$i + 1] -eq "'") { $i++ } else { $inSq = $false }
            }
            continue
        }
        if ($ch -eq '"') { $inDq = $true; continue }
        if ($ch -eq "'") { $inSq = $true; continue }
        if ($ch -eq '[') { $depthSq++; continue }
        if ($ch -eq ']') { if ($depthSq -gt 0) { $depthSq-- }; continue }
        if ($ch -eq '{') { $depthBrace++; continue }
        if ($ch -eq '}') { if ($depthBrace -gt 0) { $depthBrace-- }; continue }
        if ($ch -eq ',' -and $depthSq -eq 0 -and $depthBrace -eq 0) {
            $seg = $Inner.Substring($start, $i - $start).Trim()
            if ($seg) { $items.Add($seg) }
            $start = $i + 1
        }
    }
    if ($start -lt $Inner.Length) {
        $seg = $Inner.Substring($start).Trim()
        if ($seg) { $items.Add($seg) }
    }
    return $items.ToArray()
}

function ConvertFrom-DashboardYamlFlowSeq {
    param([AllowEmptyString()][string]$Inner = '')
    $out = New-Object Collections.Generic.List[string]
    foreach ($seg in @(Split-DashboardYamlFlow -Inner $Inner)) {
        $v = ConvertFrom-DashboardYamlScalar -Text $seg
        if ($v -cne '') { $out.Add($v) }
    }
    return $out.ToArray()
}

function ConvertFrom-DashboardYamlFlowMap {
    param([AllowEmptyString()][string]$Inner = '')
    $map = @{}
    foreach ($seg in @(Split-DashboardYamlFlow -Inner $Inner)) {
        $inDq = $false; $inSq = $false; $escaped = $false; $depth = 0; $colon = -1
        for ($i = 0; $i -lt $seg.Length; $i++) {
            $ch = $seg[$i]
            if ($inDq) { if ($escaped) { $escaped = $false } elseif ($ch -eq '\') { $escaped = $true } elseif ($ch -eq '"') { $inDq = $false }; continue }
            if ($inSq) { if ($ch -eq "'") { if ($i + 1 -lt $seg.Length -and $seg[$i + 1] -eq "'") { $i++ } else { $inSq = $false } }; continue }
            if ($ch -eq '"') { $inDq = $true; continue }
            if ($ch -eq "'") { $inSq = $true; continue }
            if ($ch -eq '[' -or $ch -eq '{') { $depth++; continue }
            if ($ch -eq ']' -or $ch -eq '}') { if ($depth -gt 0) { $depth-- }; continue }
            # 紧凑 JSON 里冒号后可以紧跟引号、数字、方括号或花括号（{"port":443}），
            # 只要求"冒号后是空白"会把整条 flow mapping 判成没有键，节点解析为空。
            # 这里接受：行尾、空白、引号、数字、正负号、方括号/花括号起始。
            if ($ch -eq ':' -and $depth -eq 0 -and (($i + 1 -eq $seg.Length) -or [char]::IsWhiteSpace($seg[$i + 1]) -or $seg[$i + 1] -eq '"' -or $seg[$i + 1] -eq "'" -or $seg[$i + 1] -eq '[' -or $seg[$i + 1] -eq '{' -or [char]::IsDigit($seg[$i + 1]) -or $seg[$i + 1] -eq '-' -or $seg[$i + 1] -eq '+')) { $colon = $i; break }
        }
        if ($colon -gt 0) {
            $k = ConvertFrom-DashboardYamlScalar -Text ($seg.Substring(0, $colon))
            $rawVal = $seg.Substring($colon + 1).Trim()
            if ($k) { $map[$k] = $rawVal }
        }
    }
    return $map
}

function Read-DashboardClashConfig {
    <#
    解析 Clash 配置的 proxies / proxy-groups 两段。
    支持 0/2/N 空格缩进、任意首键顺序、flow mapping/sequence、多级子键隔离与注释剥离；
    只做只读文本解析，不依赖 YAML 库。
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { throw ('Clash config not found: ' + $Path) }
    $lines = @(Get-Content -LiteralPath $Path -Encoding UTF8)
    if ($lines.Count -gt 0 -and $lines[0].Length -gt 0 -and $lines[0][0] -eq [char]0xFEFF) {
        $lines[0] = $lines[0].Substring(1)
    }
    $section = ''
    $nodes = New-Object Collections.Generic.List[object]
    $groups = New-Object Collections.Generic.List[object]
    $assignFlowNode = {
        param($Target, [hashtable]$Map)
        # flow mapping 里存的是原始片段（可能带引号），每个值都必须先过标量解析：
        # 直接 TryParse('"443"') 会失败并把端口静默留成 0。
        if ($Map.ContainsKey('name'))   { $Target.Name   = ConvertFrom-DashboardYamlScalar -Text $Map['name'] }
        if ($Map.ContainsKey('type'))   { $Target.Type   = ConvertFrom-DashboardYamlScalar -Text $Map['type'] }
        if ($Map.ContainsKey('server')) { $Target.Server = ConvertFrom-DashboardYamlScalar -Text $Map['server'] }
        if ($Map.ContainsKey('port'))   { $pv = 0; if ([int]::TryParse((ConvertFrom-DashboardYamlScalar -Text $Map['port']), [ref]$pv)) { $Target.Port = $pv } }
    }
    $assignFlowGroup = {
        param($Target, [hashtable]$Map)
        if ($Map.ContainsKey('name')) { $Target.Name = ConvertFrom-DashboardYamlScalar $Map['name'] }
        if ($Map.ContainsKey('type')) { $Target.Type = ConvertFrom-DashboardYamlScalar $Map['type'] }
        if ($Map.ContainsKey('proxies')) {
            $rv = [string]$Map['proxies']
            if ($rv -match '^\[(.*)\](?:\s*#.*)?$') {
                foreach ($m in @(ConvertFrom-DashboardYamlFlowSeq -Inner $Matches[1])) { $Target.Members.Add($m) }
            }
        }
    }
    foreach ($line in $lines) {
        if ($line -match '^\s*(#.*)?$') { continue }
        if ($line -match '^(?:---|\.\.\.)(?:\s*(?:#.*)?)?$') {
            $section = ''
            if ($curNode)  { $nodes.Add($curNode); $curNode = $null }
            if ($curGroup) { $groups.Add($curGroup); $curGroup = $null }
            $listIndent = -1; $propIndent = -1; $inMembers = $false; $memberDashIndent = -1
            continue
        }
        if ($line -match '^([a-zA-Z_][a-zA-Z0-9_-]*):(?:\s*(.*))?$') {
            $section = $Matches[1]
            if ($curNode)  { $nodes.Add($curNode); $curNode = $null }
            if ($curGroup) { $groups.Add($curGroup); $curGroup = $null }
            $listIndent = -1; $propIndent = -1; $inMembers = $false; $memberDashIndent = -1
            continue
        }
        if ($section -cne 'proxies' -and $section -cne 'proxy-groups') { continue }
        $indent = ($line -replace '^(\s*).*$', '$1').Length
        $trimmed = $line.Substring($indent)
        $isDash = $trimmed -match '^-(?:\s+(.*))?$'
        $dashBody = if ($isDash) { if ($Matches.Count -gt 1 -and $null -ne $Matches[1]) { $Matches[1] } else { '' } } else { '' }

        if ($section -ceq 'proxy-groups' -and $inMembers) {
            if (-not $isDash -and $indent -le $propIndent) {
                $inMembers = $false; $memberDashIndent = -1
            } elseif ($isDash) {
                $treatAsNewGroup = $false
                if ($indent -eq $listIndent) {
                    if ($propIndent -gt $listIndent -or $memberDashIndent -gt $listIndent -or $dashBody.TrimStart() -match '^(?:\{|#|$|[a-zA-Z0-9_-]+:(?:\s|$))') {
                        $treatAsNewGroup = $true
                    }
                } elseif ($indent -lt $listIndent) {
                    $treatAsNewGroup = $true
                }
                if (-not $treatAsNewGroup) {
                    if ($memberDashIndent -lt 0) { $memberDashIndent = $indent }
                    if ($indent -eq $memberDashIndent) {
                        $mem = ConvertFrom-DashboardYamlScalar -Text $dashBody
                        if ($mem -cne '') { $curGroup.Members.Add($mem) }
                    }
                    continue
                }
                $inMembers = $false; $memberDashIndent = -1
            } else {
                continue
            }
        }

        if ($isDash) {
            if ($listIndent -lt 0 -or $indent -eq $listIndent) {
                $listIndent = $indent; $propIndent = -1; $inMembers = $false; $memberDashIndent = -1
                $afterClean = Remove-DashboardYamlComment $dashBody
                if ($section -ceq 'proxies') {
                    if ($curNode) { $nodes.Add($curNode) }
                    $curNode = [pscustomobject]@{ Name = ''; Type = ''; Server = ''; Port = 0 }
                    if ($afterClean -match '^\{(.*)\}$') {
                        & $assignFlowNode $curNode (ConvertFrom-DashboardYamlFlowMap -Inner $Matches[1])
                        $propIndent = -2
                    } elseif ($dashBody -match '^([a-zA-Z_][a-zA-Z0-9_-]*):(?:\s*(.*))?$') {
                        $prefixLen = ($line -replace '^(\s*-\s+).*$', '$1').Length
                        $propIndent = $prefixLen
                        $fk = $Matches[1]; $fv = if ($Matches.Count -gt 2) { [string]$Matches[2] } else { '' }
                        switch -Exact ($fk) {
                            'name'   { $curNode.Name   = ConvertFrom-DashboardYamlScalar -Text $fv }
                            'type'   { $curNode.Type   = ConvertFrom-DashboardYamlScalar -Text $fv }
                            'server' { $curNode.Server = ConvertFrom-DashboardYamlScalar -Text $fv }
                            'port'   { $pv = 0; if ([int]::TryParse((ConvertFrom-DashboardYamlScalar -Text $fv), [ref]$pv)) { $curNode.Port = $pv } }
                        }
                    }
                } else {
                    if ($curGroup) { $groups.Add($curGroup) }
                    $curGroup = [pscustomobject]@{ Name = ''; Type = ''; Members = (New-Object Collections.Generic.List[string]) }
                    if ($afterClean -match '^\{(.*)\}$') {
                        & $assignFlowGroup $curGroup (ConvertFrom-DashboardYamlFlowMap -Inner $Matches[1])
                        $propIndent = -2
                    } elseif ($dashBody -match '^([a-zA-Z_][a-zA-Z0-9_-]*):(?:\s*(.*))?$') {
                        $prefixLen = ($line -replace '^(\s*-\s+).*$', '$1').Length
                        $propIndent = $prefixLen
                        $fk = $Matches[1]; $fv = if ($Matches.Count -gt 2) { [string]$Matches[2] } else { '' }
                        if ($fk -ceq 'name') { $curGroup.Name = ConvertFrom-DashboardYamlScalar -Text $fv }
                        elseif ($fk -ceq 'type') { $curGroup.Type = ConvertFrom-DashboardYamlScalar -Text $fv }
                        elseif ($fk -ceq 'proxies') {
                            $fc = Remove-DashboardYamlComment $fv
                            if ($fc -match '^\[(.*)\]$') {
                                foreach ($m in @(ConvertFrom-DashboardYamlFlowSeq -Inner $Matches[1])) { $curGroup.Members.Add($m) }
                            } elseif (-not $fc) {
                                $inMembers = $true
                            }
                        }
                    }
                }
            }
            continue
        }

        $activeObj = if ($section -ceq 'proxies') { $curNode } else { $curGroup }
        if ($activeObj -and $propIndent -ne -2 -and $indent -gt $listIndent) {
            if ($propIndent -lt 0) { $propIndent = $indent }
            if ($indent -eq $propIndent -and $trimmed -match '^([a-zA-Z_][a-zA-Z0-9_-]*):(?:\s*(.*))?$') {
                $pk = $Matches[1]; $pvRaw = if ($Matches.Count -gt 2) { [string]$Matches[2] } else { '' }
                if ($section -ceq 'proxies') {
                    switch -Exact ($pk) {
                        'name'   { $curNode.Name   = ConvertFrom-DashboardYamlScalar -Text $pvRaw }
                        'type'   { $curNode.Type   = ConvertFrom-DashboardYamlScalar -Text $pvRaw }
                        'server' { $curNode.Server = ConvertFrom-DashboardYamlScalar -Text $pvRaw }
                        'port'   { $pv = 0; if ([int]::TryParse((ConvertFrom-DashboardYamlScalar -Text $pvRaw), [ref]$pv)) { $curNode.Port = $pv } }
                    }
                } else {
                    if ($pk -ceq 'name') { $curGroup.Name = ConvertFrom-DashboardYamlScalar -Text $pvRaw }
                    elseif ($pk -ceq 'type') { $curGroup.Type = ConvertFrom-DashboardYamlScalar -Text $pvRaw }
                    elseif ($pk -ceq 'proxies') {
                        $pc = Remove-DashboardYamlComment $pvRaw
                        if ($pc -match '^\[(.*)\]$') {
                            foreach ($m in @(ConvertFrom-DashboardYamlFlowSeq -Inner $Matches[1])) { $curGroup.Members.Add($m) }
                        } elseif (-not $pc) {
                            $inMembers = $true
                        }
                    }
                }
            }
        }
    }
    if ($curNode)  { $nodes.Add($curNode) }
    if ($curGroup) { $groups.Add($curGroup) }
    [pscustomobject]@{ Nodes = $nodes.ToArray(); Groups = $groups.ToArray() }
}

function Get-DashboardNodeView {
    <#
    把节点清单转成面板行：中文地区名、所属组、状态标签。
    #>
    [CmdletBinding()]
    param($Inventory, [string]$ConfiguredNode = '', [string]$ClaudeGroup = '')
    $rows = New-Object Collections.Generic.List[object]
    foreach ($n in $Inventory.Nodes) {
        $rawGroupNames = @($Inventory.Groups | Where-Object { @($_.Members) -ccontains $n.Name } | ForEach-Object { [string]$_.Name })
        $inGroups = @($rawGroupNames | ForEach-Object { ConvertFrom-DashboardGroupName -Name $_ })
        $isConfigured = ($ConfiguredNode -and $n.Name -ceq $ConfiguredNode)
        $inClaude = [bool]($ClaudeGroup -and ($rawGroupNames -ccontains $ClaudeGroup))
        if ($isConfigured) { $label = '使用中'; $color = '#79A8F6' }
        elseif ($inClaude) { $label = '在固定组'; $color = '#E2A94B' }
        else { $label = '可选'; $color = '#8E96A4' }
        $parsed = ConvertFrom-DashboardNodeName -Name $n.Name
        $rows.Add([pscustomobject]@{
            Name = $parsed.Display
            Country = $parsed.Country
            Code = $parsed.Code
            CountryVisibility = $(if ($parsed.Country) { 'Visible' } else { 'Collapsed' })
            FullName = $n.Name
            Type = $n.Type
            Groups = ($inGroups -join ' / ')
            StatusLabel = $label
            Color = $color
            IsConfigured = [bool]$isConfigured
            InClaudeGroup = [bool]$inClaude
        })
    }
    $rows.ToArray()
}

function Test-DashboardClashGroupFit {
    <#
    对照守卫的准入条件检查固定组是否合规。
    守卫要求：组类型 Selector、成员恰好 1 个、该成员等于配置节点、节点存在。
    配置里类型写作 select，Clash API 返回 Selector，两者等价。
    #>
    [CmdletBinding()]
    param($Inventory, [Parameter(Mandatory=$true)][string]$GroupName, [string]$NodeName = '')
    $g = @($Inventory.Groups | Where-Object { $_.Name -ceq $GroupName }) | Select-Object -First 1
    $members = if ($g) { @($g.Members) } else { @() }
    $nodeObj = if ($NodeName) { @($Inventory.Nodes | Where-Object { $_.Name -ceq $NodeName }) | Select-Object -First 1 } else { $null }
    $nodeExists = [bool]$nodeObj
    # 守卫要求固定组节点必须是 Vless（ClashProxy.ps1 的 Test-ClaudeClashRuntimeGroup）。
    $nodeTypeOk = ($nodeObj -and $nodeObj.Type -ceq 'vless')
    $typeOk = ($g -and $g.Type -cin @('select','Selector'))
    [pscustomobject]@{
        GroupDisplay    = if ($g) { ConvertFrom-DashboardGroupName -Name $g.Name } else { $GroupName }
        GroupExists     = [bool]$g
        GroupType       = if ($g) { $g.Type } else { '' }
        MemberCount     = $members.Count
        Members         = $members
        SingleMember    = ($members.Count -eq 1)
        NodeExists      = $nodeExists
        NodeInGroup     = if ($NodeName) { $members -ccontains $NodeName } else { $false }
        NodeType        = if ($nodeObj) { $nodeObj.Type } else { '' }
        NodeTypeOk      = [bool]$nodeTypeOk
        GuardCompatible = ([bool]$g -and $typeOk -and $members.Count -eq 1 -and $NodeName -and ($members -ccontains $NodeName) -and $nodeExists -and $nodeTypeOk)
        MemberViews     = @($members | ForEach-Object {
            $mv = ConvertFrom-DashboardNodeName -Name $_
            [pscustomobject]@{ Code = $mv.Code; Country = $mv.Country; Display = $mv.Display; CountryVisibility = $(if ($mv.Country) { 'Visible' } else { 'Collapsed' }) }
        })
    }
}

function Get-DashboardNodeSummary {
    <#
    汇总面板顶部要显示的计数与状态文案。
    #>
    [CmdletBinding()]
    param($Inventory, $Fit, [string]$ConfiguredNode = '')
    $byType = @{}
    foreach ($n in $Inventory.Nodes) {
        $t = if ($n.Type) { $n.Type } else { 'unknown' }
        if (-not $byType.ContainsKey($t)) { $byType[$t] = 0 }
        $byType[$t]++
    }
    $typeText = (@($byType.GetEnumerator() | Sort-Object -Property Value -Descending | ForEach-Object { $_.Key + ' ' + $_.Value }) -join ' · ')
    $fitText = if ($Fit.GuardCompatible) { '固定组符合守卫要求（单节点）' }
        elseif (-not $Fit.GroupExists) { '固定组不存在，检查 Clash 配置' }
        elseif ($Fit.MemberCount -ne 1) { '固定组成员 ' + $Fit.MemberCount + ' 个，守卫要求恰好 1 个' }
        elseif (-not $Fit.NodeTypeOk) { '当前节点类型为 ' + $Fit.NodeType + '，守卫要求 vless' }
        else { '固定组配置与守卫要求不一致' }
    $fitColor = if ($Fit.GuardCompatible) { '#4CC38A' } else { '#E2A94B' }
    [pscustomobject]@{
        NodeCount = $Inventory.Nodes.Count
        GroupCount = $Inventory.Groups.Count
        TypeText = $typeText
        ConfiguredNode = $ConfiguredNode
        FitText = $fitText
        FitColor = $fitColor
        FitOk = [bool]$Fit.GuardCompatible
    }
}

function Test-DashboardClashGeneratedConfig {
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)][string]$ConfigPath)
    $vergeRoot = Split-Path -Parent $ConfigPath
    $vergeScript = Join-Path $vergeRoot 'profiles\Script.js'
    $vergeProfiles = Join-Path $vergeRoot 'profiles.yaml'
    $isGen = [bool]($vergeRoot -and (Test-Path -LiteralPath $vergeScript) -and (Test-Path -LiteralPath $vergeProfiles))
    [pscustomobject]@{ IsGenerated = $isGen; ScriptPath = $vergeScript; ProfilesPath = $vergeProfiles }
}

function Test-DashboardNodeSwitchCandidate {
    [CmdletBinding()]
    param($Inventory, [Parameter(Mandatory=$true)][string]$GroupName, [Parameter(Mandatory=$true)][string]$NodeName)
    if ([string]::IsNullOrWhiteSpace($NodeName) -or $NodeName -cin @('DIRECT','REJECT')) {
        return [pscustomobject]@{ Valid = $false; Reason = ('目标节点不允许为内置策略：' + $NodeName); Node = $null; Group = $null }
    }
    $g = @($Inventory.Groups | Where-Object { $_.Name -ceq $GroupName })
    if ($g.Count -ne 1) {
        return [pscustomobject]@{ Valid = $false; Reason = ('未在配置中找到唯一固定组：' + $GroupName); Node = $null; Group = $null }
    }
    if ($g[0].Type -cnotin @('select','Selector')) {
        return [pscustomobject]@{ Valid = $false; Reason = ('固定组类型必须为 select：' + $g[0].Type); Node = $null; Group = $g[0] }
    }
    $n = @($Inventory.Nodes | Where-Object { $_.Name -ceq $NodeName })
    if ($n.Count -ne 1) {
        return [pscustomobject]@{ Valid = $false; Reason = ('配置 proxies 段中不存在目标节点：' + $NodeName); Node = $null; Group = $g[0] }
    }
    if ($n[0].Type -cne 'vless') {
        return [pscustomobject]@{ Valid = $false; Reason = ('守卫仅允许 vless 节点（当前为 ' + $n[0].Type + '）：' + $NodeName); Node = $n[0]; Group = $g[0] }
    }
    [pscustomobject]@{ Valid = $true; Reason = ''; Node = $n[0]; Group = $g[0] }
}

function Test-DashboardNodesSafeFileTarget {
    param([string]$Path)
    $cursor = [IO.Path]::GetFullPath($Path).TrimEnd('\')
    $guard = 0
    while ($cursor -and $guard -lt 64) {
        $guard++
        if (Test-Path -LiteralPath $cursor) {
            $item = Get-Item -LiteralPath $cursor -Force -ErrorAction Stop
            if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw ('Refusing reparse point in node config path: ' + $cursor)
            }
        }
        $parent = [IO.Path]::GetDirectoryName($cursor)
        if (-not $parent -or $parent -ceq $cursor) { break }
        $cursor = $parent
    }
    if (Test-Path -LiteralPath $Path) {
        $ti = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
        if ($ti.PSIsContainer) { throw ('Refusing directory target: ' + $Path) }
    }
}

function Write-DashboardNodesAtomicText {
    param([string]$Path, [string]$Text, [bool]$HasBom)
    $utf8 = New-Object Text.UTF8Encoding($HasBom)
    $temp = $Path + '.' + $PID + '.' + [guid]::NewGuid().ToString('N') + '.tmp'
    try {
        $fs = [IO.File]::Open($temp, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
        try {
            $preamble = $utf8.GetPreamble()
            if ($preamble.Length -gt 0) { $fs.Write($preamble, 0, $preamble.Length) }
            $outBytes = $utf8.GetBytes($Text)
            $fs.Write($outBytes, 0, $outBytes.Length)
            $fs.Flush()
        } finally {
            $fs.Dispose()
        }
        if ([IO.File]::Exists($Path)) {
            [IO.File]::Replace($temp, $Path, [System.Management.Automation.Language.NullString]::Value)
        } else {
            [IO.File]::Move($temp, $Path)
        }
    } catch {
        if ([IO.File]::Exists($temp)) { try { Remove-Item -LiteralPath $temp -Force } catch {} }
        throw
    }
}

function Restore-DashboardNodesAtomicFromBackup {
    param(
        [Parameter(Mandatory=$true)][string]$BackupPath,
        [Parameter(Mandatory=$true)][string]$TargetPath
    )
    if (-not (Test-Path -LiteralPath $BackupPath -PathType Leaf)) { throw ('Backup file not found: ' + $BackupPath) }
    Test-DashboardNodesSafeFileTarget -Path $BackupPath
    Test-DashboardNodesSafeFileTarget -Path $TargetPath
    $bytes = [IO.File]::ReadAllBytes($BackupPath)
    $temp = $TargetPath + '.restore.' + $PID + '.' + [guid]::NewGuid().ToString('N') + '.tmp'
    try {
        $fs = [IO.File]::Open($temp, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
        try {
            if ($bytes.Length -gt 0) { $fs.Write($bytes, 0, $bytes.Length) }
            $fs.Flush()
        } finally {
            $fs.Dispose()
        }
        if ([IO.File]::Exists($TargetPath)) {
            [IO.File]::Replace($temp, $TargetPath, [System.Management.Automation.Language.NullString]::Value)
        } else {
            [IO.File]::Move($temp, $TargetPath)
        }
    } catch {
        if ([IO.File]::Exists($temp)) { try { Remove-Item -LiteralPath $temp -Force } catch {} }
        throw
    }
}

function Set-DashboardClashGroupMember {
    <#
    把固定组的成员列表改写为单个指定节点。默认 DRY-RUN，-Apply 才落盘。
    只改 proxy-groups 里目标组的 proxies 列表，其余字节保持不动。
    写前备份到同目录 <name>.nodechange-<utc>.bak。
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)][string]$ConfigPath,
        [Parameter(Mandatory=$true)][string]$GroupName,
        [Parameter(Mandatory=$true)][string]$NodeName,
        [switch]$RequireVless,
        [switch]$Apply
    )
    if (-not (Test-Path -LiteralPath $ConfigPath)) { throw ('Clash config not found: ' + $ConfigPath) }
    if ([string]::IsNullOrWhiteSpace($NodeName)) { throw 'Node name is required' }
    if ($NodeName -match '[\r\n]') { throw 'Node name contains a line break' }
    # YAML 标量安全。注意：| > & * ! % @ ` 只在标量【开头】才是指示符，
    # 出现在中间（如 "US-01 | 示例线路"）完全合法，不能拒绝。
    # 真正危险的是：开头指示符、": " 或末尾 ":"（变成映射）、" #"（变成注释）、flow 括号、控制字符。
    if ($NodeName -match "^[-?:,\[\]{}#&*!|>'""%@``]") {
        throw ('Node name starts with a YAML indicator: ' + $NodeName)
    }
    if ($NodeName -match ':\s' -or $NodeName -match ':$' -or $NodeName -match '\s#' -or $NodeName -match '[\[\]{}]') {
        throw ('Node name contains YAML-unsafe sequence: ' + $NodeName)
    }
    if ($NodeName -match '[\x00-\x1F\x7F]') { throw 'Node name contains control characters' }
    if ($NodeName -cin @('DIRECT','REJECT')) { throw ('Built-in policy cannot be used as proxy node: ' + $NodeName) }

    # 生成物保护：Clash Verge 的 clash-verge.yaml 是 profiles/Script.js 的产物，
    # 直接改它会在下次配置生成时被覆盖，且会让 Script.js 的组校验抛错。
    # 真正要改的是 Script.js 里的 approvedNode 常量（或 groups 模板）。
    $genInfo = Test-DashboardClashGeneratedConfig -ConfigPath $ConfigPath
    if ($genInfo.IsGenerated) {
        throw ('Clash config is a generated artifact: ' + $ConfigPath + ' is produced by ' + $genInfo.ScriptPath + '. Edit the Script.js approvedNode constant (or the groups template) instead, then re-apply the profile. Writing the generated file is reverted on the next profile update and breaks the Script.js group validation.')
    }

    if ($Apply -or $RequireVless) {
        $preInv = Read-DashboardClashConfig -Path $ConfigPath
        $preFit = Test-DashboardNodeSwitchCandidate -Inventory $preInv -GroupName $GroupName -NodeName $NodeName
        if (-not $preFit.Valid) { throw $preFit.Reason }
    }

    Test-DashboardNodesSafeFileTarget -Path $ConfigPath
    $originalBytes = [IO.File]::ReadAllBytes($ConfigPath)
    $hasBom = ($originalBytes.Length -ge 3 -and $originalBytes[0] -eq 0xEF -and $originalBytes[1] -eq 0xBB -and $originalBytes[2] -eq 0xBF)
    $originalText = [IO.File]::ReadAllText($ConfigPath, [Text.Encoding]::UTF8)
    $lines = @(Get-Content -LiteralPath $ConfigPath -Encoding UTF8)
    if ($lines.Count -gt 0 -and $lines[0].Length -gt 0 -and $lines[0][0] -eq [char]0xFEFF) {
        $lines[0] = $lines[0].Substring(1)
    }

    $section = ''; $parsedGroups = New-Object Collections.Generic.List[object]; $cur = $null
    $listIndent = -1; $propIndent = -1; $inMembers = $false; $memberDashIndent = -1
    for ($i = 0; $i -lt $lines.Count; $i++) {
        $line = $lines[$i]
        if ($line -match '^\s*(#.*)?$') { continue }
        if ($line -match '^(?:---|\.\.\.)(?:\s*(?:#.*)?)?$') {
            $section = ''
            if ($cur) { $parsedGroups.Add($cur); $cur = $null }
            $listIndent = -1; $propIndent = -1; $inMembers = $false; $memberDashIndent = -1
            continue
        }
        if ($line -match '^([a-zA-Z_][a-zA-Z0-9_-]*):(?:\s*(.*))?$') {
            $section = $Matches[1]
            if ($cur) { $parsedGroups.Add($cur); $cur = $null }
            $listIndent = -1; $propIndent = -1; $inMembers = $false; $memberDashIndent = -1
            continue
        }
        if ($section -cne 'proxy-groups') { continue }
        $indent = ($line -replace '^(\s*).*$', '$1').Length
        $trimmed = $line.Substring($indent)
        $isDash = $trimmed -match '^-(?:\s+(.*))?$'
        $dashBody = if ($isDash) { if ($Matches.Count -gt 1 -and $null -ne $Matches[1]) { $Matches[1] } else { '' } } else { '' }

        if ($inMembers) {
            if (-not $isDash -and $indent -le $propIndent) {
                $inMembers = $false; $memberDashIndent = -1
            } elseif ($isDash) {
                $treatAsNew = $false
                if ($indent -eq $listIndent) {
                    if ($propIndent -gt $listIndent -or $memberDashIndent -gt $listIndent -or $dashBody.TrimStart() -match '^(?:\{|#|$|[a-zA-Z0-9_-]+:(?:\s|$))') {
                        $treatAsNew = $true
                    }
                } elseif ($indent -lt $listIndent) {
                    $treatAsNew = $true
                }
                if (-not $treatAsNew) {
                    if ($memberDashIndent -lt 0) { $memberDashIndent = $indent }
                    if ($indent -eq $memberDashIndent) { $cur.MemberLines.Add($i) }
                    continue
                }
                $inMembers = $false; $memberDashIndent = -1
            } else {
                continue
            }
        }

        if ($isDash) {
            if ($listIndent -lt 0 -or $indent -eq $listIndent) {
                $listIndent = $indent; $propIndent = -1; $inMembers = $false; $memberDashIndent = -1
                if ($cur) { $parsedGroups.Add($cur) }
                $cur = [pscustomobject]@{
                    Name = ''; ListIndent = $listIndent; PropIndent = -1
                    ProxiesLine = -1; ProxiesFlow = $false; FlowInner = ''
                    MemberLines = (New-Object Collections.Generic.List[int])
                }
                $afterClean = Remove-DashboardYamlComment $dashBody
                if ($afterClean -match '^\{(.*)\}$') {
                    $fm = ConvertFrom-DashboardYamlFlowMap -Inner $Matches[1]
                    if ($fm.ContainsKey('name')) { $cur.Name = ConvertFrom-DashboardYamlScalar $fm['name'] }
                    $cur.PropIndent = -2; $propIndent = -2
                } elseif ($dashBody -match '^([a-zA-Z_][a-zA-Z0-9_-]*):(?:\s*(.*))?$') {
                    $prefixLen = ($line -replace '^(\s*-\s+).*$', '$1').Length
                    $propIndent = $prefixLen; $cur.PropIndent = $propIndent
                    $fk = $Matches[1]; $fv = if ($Matches.Count -gt 2) { [string]$Matches[2] } else { '' }
                    if ($fk -ceq 'name') { $cur.Name = ConvertFrom-DashboardYamlScalar -Text $fv }
                    elseif ($fk -ceq 'proxies') {
                        $cur.ProxiesLine = $i
                        $fc = Remove-DashboardYamlComment $fv
                        if ($fc -match '^\[(.*)\]$') { $cur.ProxiesFlow = $true; $cur.FlowInner = $Matches[1] }
                        elseif (-not $fc) { $inMembers = $true }
                    }
                }
            }
            continue
        }

        if ($cur -and $propIndent -ne -2 -and $indent -gt $listIndent) {
            if ($propIndent -lt 0) { $propIndent = $indent; $cur.PropIndent = $indent }
            if ($indent -eq $propIndent -and $trimmed -match '^([a-zA-Z_][a-zA-Z0-9_-]*):(?:\s*(.*))?$') {
                $pk = $Matches[1]; $pvRaw = if ($Matches.Count -gt 2) { [string]$Matches[2] } else { '' }
                if ($pk -ceq 'name') { $cur.Name = ConvertFrom-DashboardYamlScalar -Text $pvRaw }
                elseif ($pk -ceq 'proxies') {
                    $cur.ProxiesLine = $i
                    $pc = Remove-DashboardYamlComment $pvRaw
                    if ($pc -match '^\[(.*)\]$') { $cur.ProxiesFlow = $true; $cur.FlowInner = $Matches[1] }
                    elseif (-not $pc) { $inMembers = $true }
                }
            }
        }
    }
    if ($cur) { $parsedGroups.Add($cur) }

    $targets = @($parsedGroups.ToArray() | Where-Object { $_.Name -ceq $GroupName })
    if ($targets.Count -eq 0) { throw ('Group not found in config: ' + $GroupName) }
    if ($targets.Count -gt 1) { throw ('Ambiguous group in config: ' + $GroupName) }
    $tg = $targets[0]
    if ($tg.ProxiesLine -lt 0) { throw ('Group has no proxies list: ' + $GroupName) }

    $updated = $null; $removedMembers = @()
    if ($tg.ProxiesFlow) {
        $removedMembers = @(ConvertFrom-DashboardYamlFlowSeq -Inner $tg.FlowInner)
        if ($removedMembers.Count -eq 0) { throw ('Group has no members: ' + $GroupName) }
        $origProxiesLine = $lines[$tg.ProxiesLine]
        $before = if ($tg.ProxiesLine -gt 0) { @($lines[0..($tg.ProxiesLine - 1)]) } else { @() }
        $after  = if ($tg.ProxiesLine + 1 -lt $lines.Count) { @($lines[($tg.ProxiesLine + 1)..($lines.Count - 1)]) } else { @() }
        if ($origProxiesLine -match '^(\s*-\s+)proxies:') {
            $leadPrefix = $Matches[1]
            $memIndentStr = ' ' * ([Math]::Max($leadPrefix.Length, $tg.PropIndent))
            $updated = @($before) + @(($leadPrefix + 'proxies:'), ($memIndentStr + '- ' + $NodeName)) + @($after)
        } else {
            $pIndent = ($origProxiesLine -replace '^(\s*).*$', '$1')
            $updated = @($before) + @(($pIndent + 'proxies:'), ($pIndent + '- ' + $NodeName)) + @($after)
        }
    } else {
        if ($tg.MemberLines.Count -eq 0) { throw ('Group has no members: ' + $GroupName) }
        $memberStart = $tg.MemberLines[0]; $memberEnd = $tg.MemberLines[$tg.MemberLines.Count - 1]
        $removedMembers = @($tg.MemberLines | ForEach-Object { ConvertFrom-DashboardYamlScalar -Text ($lines[$_] -replace '^\s*-\s*', '') })
        $indentStr = ($lines[$memberStart] -replace '^(\s*).*$', '$1')
        $newMemberLine = $indentStr + '- ' + $NodeName
        $before = @($lines[0..($memberStart - 1)])
        $after  = if ($memberEnd + 1 -lt $lines.Count) { @($lines[($memberEnd + 1)..($lines.Count - 1)]) } else { @() }
        $updated = @($before) + @($newMemberLine) + @($after)
    }

    $result = [pscustomobject]@{
        Applied = $false
        ConfigPath = $ConfigPath
        GroupName = $GroupName
        NodeName = $NodeName
        RemovedMembers = $removedMembers
        Backup = ''
    }
    if (-not $Apply) { return $result }

    $stamp = [datetime]::UtcNow.ToString('yyyyMMddTHHmmssfffZ')
    $backup = $ConfigPath + '.nodechange-' + $stamp + '.bak'
    Copy-Item -LiteralPath $ConfigPath -Destination $backup -Force
    $usesCrlf = $originalText.Contains("`r`n")
    $eol = if ($usesCrlf) { "`r`n" } else { "`n" }
    $body = ($updated -join $eol)
    if ($originalText.EndsWith("`n")) { $body += $eol }
    Write-DashboardNodesAtomicText -Path $ConfigPath -Text $body -HasBom $hasBom
    $result.Applied = $true
    $result.Backup = $backup
    return $result
}

function Set-DashboardConfiguredNode {
    <#
    更新 guard-settings.json 的 ClashNodeName。默认 DRY-RUN，-Apply 才落盘。
    保持原文件 BOM 与格式；写前备份。
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)][string]$SettingsPath,
        [Parameter(Mandatory=$true)][string]$NodeName,
        [switch]$Apply
    )
    if (-not (Test-Path -LiteralPath $SettingsPath)) { throw ('Settings not found: ' + $SettingsPath) }
    Test-DashboardNodesSafeFileTarget -Path $SettingsPath
    $origBytes = [IO.File]::ReadAllBytes($SettingsPath)
    $hasBom = ($origBytes.Length -ge 3 -and $origBytes[0] -eq 0xEF -and $origBytes[1] -eq 0xBB -and $origBytes[2] -eq 0xBF)
    $settingsText = ([Text.Encoding]::UTF8.GetString($origBytes)).TrimStart([char]0xFEFF)
    $settings = $settingsText | ConvertFrom-Json
    $old = if ($settings.PSObject.Properties['ClashNodeName']) { [string]$settings.ClashNodeName } else { '' }
    $result = [pscustomobject]@{ Applied = $false; SettingsPath = $SettingsPath; OldNode = $old; NewNode = $NodeName; Backup = '' }
    if ($old -ceq $NodeName) { return $result }
    if (-not $Apply) { return $result }

    $stamp = [datetime]::UtcNow.ToString('yyyyMMddTHHmmssfffZ')
    $backup = $SettingsPath + '.nodechange-' + $stamp + '.bak'
    Copy-Item -LiteralPath $SettingsPath -Destination $backup -Force
    $settings | Add-Member -NotePropertyName ClashNodeName -NotePropertyValue $NodeName -Force
    $json = $settings | ConvertTo-Json -Depth 20
    Write-DashboardNodesAtomicText -Path $SettingsPath -Text $json -HasBom $hasBom
    $result.Applied = $true
    $result.Backup = $backup
    return $result
}
