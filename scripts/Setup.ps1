<#
.SYNOPSIS
  ClaudeGuard 首次装配：扫描本机依赖，有则装配，无则显示空缺。

.DESCRIPTION
  设计前提（方案 A）：不追求"绿色软件"，而是"自动安装包"。
  宿主 exe 的 CodeRoot/StateRoot 是编译期常量，所以每台机器必须各自构建一次。
  本脚本把这件事自动化：扫描 → 报告 → 生成清单 → 构建 → 安装 → 注册任务。

  默认 DRY-RUN：只扫描并打印报告，不写任何文件、不建任务。
  必须显式 -Execute 才真正装配。

  扫描项与缺失处理：
    必需  Claude Desktop (Appx)   缺失则拒绝装配
    必需  Firefox                 缺失则拒绝装配
    必需  Clash Verge 核心        缺失则拒绝装配
    必需  Claude CLI              缺失则拒绝装配（准入要求 CLI 角色）
    可选  Clash 服务模式          缺失则退化为 Rule 模式
    必需  Clash 配置              缺失则拒绝装配（代理模式需要）

  不修改：DNS、TUN、系统代理、Claude 自身配置（-Execute 会在 Step 6b 为本安装派生组创建出站阻断防火墙规则）。
  不下载：任何第三方组件。缺什么就报告什么。

.PARAMETER InstallRoot
  安装根。四根默认从它派生：<root>\code / trust / state / user

.PARAMETER Execute
  真正执行装配。省略时只扫描报告。

.PARAMETER SkipTask
  跳过计划任务注册。

.PARAMETER Force
  覆盖已存在的 trust 清单（会重新生成批准集）。

.EXAMPLE
  .\Setup.ps1 -InstallRoot D:\ClaudeGuard

.EXAMPLE
  .\Setup.ps1 -InstallRoot D:\ClaudeGuard -Execute
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$InstallRoot,
    [switch]$Execute,
    [switch]$SkipTask,
    [switch]$Force,
    # 计划任务名。默认与生产一致；实测时传独立名字，避免覆盖生产任务。
    [string]$TaskName = 'ClaudeBodyguard'
)

$ErrorActionPreference = 'Stop'
$script:ProjectRoot = Split-Path $PSScriptRoot -Parent

# ---------------------------------------------------------------- 输出

function Write-Head([string]$t) { Write-Host ''; Write-Host "=== $t ===" -ForegroundColor Cyan }
function Write-Ok([string]$t)   { Write-Host "  [OK]    $t" -ForegroundColor Green }
function Write-Miss([string]$t) { Write-Host "  [MISS]  $t" -ForegroundColor Yellow }
function Write-Fail([string]$t) { Write-Host "  [FAIL]  $t" -ForegroundColor Red }
function Write-Info([string]$t) { Write-Host "  $t" }

# 原子写：先写同目录临时文件，再替换。
# 直接 WriteAllText 会在中途失败时留下半截清单，且并发写会互相覆盖。
function Write-JsonAtomic([string]$Path, $Object) {
    $dir = [IO.Path]::GetDirectoryName($Path)
    if (-not (Test-Path -LiteralPath $dir -PathType Container)) {
        [void][IO.Directory]::CreateDirectory($dir)
    }
    $tmp = Join-Path $dir ('.setup-' + $PID + '-' + [guid]::NewGuid().ToString('N') + '.tmp')
    try {
        $json = $Object | ConvertTo-Json -Depth 24
        if (-not $json.EndsWith("`r`n")) { $json += "`r`n" }
        $bytes = (New-Object Text.UTF8Encoding($false)).GetBytes($json)
        $fs = [IO.File]::Open($tmp, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
        try {
            $fs.Write($bytes, 0, $bytes.Length)
            $fs.Flush($true)
        } finally {
            $fs.Dispose()
        }
        if (Test-Path -LiteralPath $Path -PathType Leaf) {
            [IO.File]::Replace($tmp, $Path, [System.Management.Automation.Language.NullString]::Value)
        } else {
            [IO.File]::Move($tmp, $Path)
        }
    } finally {
        if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
    }
}

# ---------------------------------------------------------------- 扫描

$script:Found = [ordered]@{}
$script:Missing = [ordered]@{}

function Test-Dependency {
    param(
        [string]$Name,
        [bool]$Required,
        [scriptblock]$Probe
    )
    try {
        $r = & $Probe
        if ($r -and $r.Present) {
            $script:Found[$Name] = $r
            Write-Ok ("{0,-22} {1}" -f $Name, $r.Detail)
            return $r
        }
        throw ($r.Reason)
    } catch {
        $script:Missing[$Name] = [pscustomobject]@{
            Required = $Required
            Reason   = $_.Exception.Message
        }
        if ($Required) { Write-Fail ("{0,-22} {1}" -f $Name, $_.Exception.Message) }
        else           { Write-Miss ("{0,-22} {1}" -f $Name, $_.Exception.Message) }
        return $null
    }
}

Write-Head '1. 扫描本机依赖'

# --- Claude Desktop (Appx) ---
$claude = Test-Dependency -Name 'Claude Desktop' -Required $true -Probe {
    $pkgs = @(Get-AppxPackage -Name Claude -ErrorAction Stop)
    if ($pkgs.Count -eq 0) { throw '未安装 Claude Desktop' }
    if ($pkgs.Count -gt 1) { throw ("发现 $($pkgs.Count) 个 Claude 包，无法确定目标") }
    $p = $pkgs[0]
    if ($p.PackageFamilyName -cne 'Claude_pzs8sxrjxfjjc') { throw ('PackageFamily 不符: ' + $p.PackageFamilyName) }
    if ([int]$p.Status -ne 0) { throw ('包状态异常: ' + $p.Status) }
    [pscustomobject]@{
        Present = $true
        Detail  = ("{0} v{1} [{2}]" -f $p.PackageFamilyName, $p.Version, $p.SignatureKind)
        Package = $p
    }
}

# --- Firefox ---
$firefox = Test-Dependency -Name 'Firefox' -Required $true -Probe {
    # 优先读注册表：它记录真实安装目录，能覆盖自定义路径和 x86 版本。
    $candidates = @()
    foreach ($regRoot in @('HKLM:\SOFTWARE\Mozilla\Mozilla Firefox','HKLM:\SOFTWARE\WOW6432Node\Mozilla\Mozilla Firefox')) {
        if (-not (Test-Path $regRoot)) { continue }
        foreach ($verKey in @(Get-ChildItem $regRoot -ErrorAction SilentlyContinue)) {
            $main = Join-Path $verKey.PSPath 'Main'
            if (-not (Test-Path $main)) { continue }
            $exePath = (Get-ItemProperty -LiteralPath $main -Name 'PathToExe' -ErrorAction SilentlyContinue).PathToExe
            if ($exePath) { $candidates += $exePath }
        }
    }
    # 注册表缺失时退回标准安装位置。
    $candidates += @(
        (Join-Path $env:ProgramFiles 'Mozilla Firefox\firefox.exe'),
        (Join-Path ${env:ProgramFiles(x86)} 'Mozilla Firefox\firefox.exe')
    )
    $exe = @($candidates | Where-Object { $_ -and (Test-Path -LiteralPath $_ -PathType Leaf) } | Select-Object -First 1)
    if ($exe.Count -eq 0) { throw '未找到 firefox.exe（已查注册表与标准安装位置）' }
    $exe = $exe[0]
    $root = Split-Path $exe -Parent
    $v = (Get-Item -LiteralPath $exe).VersionInfo.ProductVersion
    [pscustomobject]@{ Present = $true; Detail = ("v{0} @ {1}" -f $v, $root); Root = $root; Exe = $exe }
}

# --- Claude CLI (npm) ---
# CLI 是准入的硬性依赖：GuardAdmission 要求 Desktop/CLI/Firefox 三种角色各至少一个，
# GuardEnrollment 还要求 CliEntryPath 对应唯一一个 CLI 程序。缺失时装配成功但守卫必然拒绝启动，
# 所以这里标为必需，让问题在装配阶段暴露。
$cli = Test-Dependency -Name 'Claude CLI' -Required $true -Probe {
    # 先问 PATH：它覆盖 npm / pnpm / yarn 的全局安装，以及用户自定义的 bin 目录。
    $candidates = @()
    $cmd = Get-Command claude -ErrorAction SilentlyContinue | Where-Object { $_.Source -like '*.exe' } | Select-Object -First 1
    if ($cmd) { $candidates += $cmd.Source }
    # PATH 里可能只有 .cmd/.ps1 包装器，真实 exe 在 node_modules 下。
    foreach ($npmRoot in @(
        (Join-Path $env:APPDATA 'npm\node_modules\@anthropic-ai\claude-code\bin'),
        (Join-Path $env:APPDATA 'npm\node_modules\@anthropic-ai\claude-code\node_modules\@anthropic-ai\claude-code-win32-x64'),
        (Join-Path $env:LOCALAPPDATA 'pnpm\global\5\node_modules\@anthropic-ai\claude-code\bin'),
        (Join-Path $env:LOCALAPPDATA 'pnpm\node_modules\@anthropic-ai\claude-code\bin')
    )) {
        $candidates += (Join-Path $npmRoot 'claude.exe')
    }
    $roots = @($candidates | Where-Object { $_ -and (Test-Path -LiteralPath $_ -PathType Leaf) } | ForEach-Object { Split-Path $_ -Parent } | Sort-Object -Unique)
    if ($roots.Count -eq 0) { throw '未找到 claude.exe（已查 PATH 与 npm/pnpm 全局目录）' }
    [pscustomobject]@{ Present = $true; Detail = ("{0} 个根" -f $roots.Count); Roots = $roots }
}

# --- Clash Verge 核心 ---
$clashCore = Test-Dependency -Name 'Clash 核心' -Required $true -Probe {
    # 依次尝试标准安装位置；Clash Verge 允许自定义安装目录，这里覆盖常见几种。
    $candidates = @(
        (Join-Path $env:ProgramFiles 'Clash Verge\verge-mihomo.exe'),
        (Join-Path ${env:ProgramFiles(x86)} 'Clash Verge\verge-mihomo.exe'),
        (Join-Path $env:LOCALAPPDATA 'Programs\Clash Verge\verge-mihomo.exe')
    )
    $hit = @($candidates | Where-Object { $_ -and (Test-Path -LiteralPath $_ -PathType Leaf) } | Select-Object -First 1)
    if ($hit.Count -eq 0) { throw '未找到 verge-mihomo.exe（已查 Program Files、x86、LocalAppData）' }
    [pscustomobject]@{ Present = $true; Detail = $hit[0]; Path = $hit[0] }
}

# --- Clash 服务模式（可选）---
$clashSvc = Test-Dependency -Name 'Clash 服务模式' -Required $false -Probe {
    $p = 'C:\ProgramData\clash-verge-service\bin\clash-verge-service.exe'
    try {
        if (-not (Test-Path -LiteralPath $p -PathType Leaf)) { throw '未安装服务模式' }
        $svc = Get-Service -Name 'clash_verge_service' -ErrorAction Stop
        [pscustomobject]@{ Present = $true; Detail = ("{0} / {1}" -f $svc.Status, $p); Path = $p }
    } catch {
        if ($_.Exception.Message -match 'Access is denied|拒绝访问') { throw '服务路径无读取权限（需管理员）' }
        throw
    }
}

# --- Clash 配置 ---
$clashCfg = Test-Dependency -Name 'Clash 配置' -Required $true -Probe {
    $dir = Join-Path $env:APPDATA 'io.github.clash-verge-rev.clash-verge-rev'
    $yaml = Join-Path $dir 'clash-verge.yaml'
    if (-not (Test-Path -LiteralPath $yaml -PathType Leaf)) { throw '未找到 clash-verge.yaml' }
    [pscustomobject]@{ Present = $true; Detail = $yaml; Dir = $dir; Yaml = $yaml }
}

# 从 Clash Verge 的 profiles.yaml 推导组的当前选中节点。
# clash-verge.yaml 只有组成员列表，没有运行时选择；profiles.yaml 的
# selected 段记录了每个组的 now 值，这才是实际生效的节点。
function Remove-SetupYamlComment([string]$Text) {
    if ($null -eq $Text) { return '' }
    $s = $Text.Trim()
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

function Split-SetupYamlFlowList([string]$Inner) {
    $items = New-Object Collections.Generic.List[string]
    if ([string]::IsNullOrWhiteSpace($Inner)) { return $items.ToArray() }
    $inDq = $false; $inSq = $false; $escaped = $false; $depthSq = 0; $depthBrace = 0; $start = 0
    for ($i = 0; $i -lt $Inner.Length; $i++) {
        $ch = $Inner[$i]
        if ($inDq) { if ($escaped) { $escaped = $false } elseif ($ch -eq '\') { $escaped = $true } elseif ($ch -eq '"') { $inDq = $false }; continue }
        if ($inSq) { if ($ch -eq "'") { if ($i + 1 -lt $Inner.Length -and $Inner[$i + 1] -eq "'") { $i++ } else { $inSq = $false } }; continue }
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

function Unquote-SetupYamlScalar([string]$Value) {
    if ($null -eq $Value) { return '' }
    $v = $Value.Trim()
    if (-not $v) { return '' }
    if ($v[0] -eq "'") {
        $i = 1; $sb = New-Object Text.StringBuilder; $end = -1
        while ($i -lt $v.Length) {
            $ch = $v[$i]
            if ($ch -eq "'") {
                if ($i + 1 -lt $v.Length -and $v[$i + 1] -eq "'") {
                    [void]$sb.Append("'"); $i += 2; continue
                }
                $end = $i; break
            }
            [void]$sb.Append($ch); $i++
        }
        if ($end -ge 1) {
            $tail = $v.Substring($end + 1).Trim()
            if (-not $tail -or $tail.StartsWith('#')) { return $sb.ToString() }
        }
    }
    if ($v[0] -eq '"') {
        $i = 1; $escaped = $false; $end = -1
        while ($i -lt $v.Length) {
            $ch = $v[$i]
            if ($escaped) { $escaped = $false; $i++; continue }
            if ($ch -eq '\') { $escaped = $true; $i++; continue }
            if ($ch -eq '"') { $end = $i; break }
            $i++
        }
        if ($end -ge 1) {
            $tail = $v.Substring($end + 1).Trim()
            if (-not $tail -or $tail.StartsWith('#')) {
                $q = $v.Substring(0, $end + 1)
                try {
                    $decoded = $q | ConvertFrom-Json -ErrorAction Stop
                    if ($decoded -is [string]) { return $decoded }
                } catch {}
                return $v.Substring(1, $end - 1)
            }
        }
    }
    return (Remove-SetupYamlComment $v)
}

function Get-ClashSelectedNode([string]$ProfileDir, [string]$GroupName) {
    $profiles = Join-Path $ProfileDir 'profiles.yaml'
    if (-not (Test-Path -LiteralPath $profiles -PathType Leaf)) { return $null }
    $lines = Get-Content -LiteralPath $profiles -Encoding UTF8
    $current = ''
    $inItems = $false
    $itemIndent = -1
    $inSelected = $false
    $selIndent = -1
    $curItem = $null
    $items = New-Object Collections.Generic.List[object]
    $curSelName = $null
    $curSelNow = $null

    foreach ($l in $lines) {
        if ($l -match '^\s*(#.*)?$') { continue }
        if ($inItems -and $l -match '^[A-Za-z_][A-Za-z0-9_-]*:') {
            if ($null -ne $curItem) { $items.Add($curItem); $curItem = $null }
            $inItems = $false; $inSelected = $false; $curSelName = $null; $curSelNow = $null
        }
        if (-not $inItems -and $l -match '^current:\s*(.+)$') {
            $current = Unquote-SetupYamlScalar $Matches[1]
            continue
        }
        if ($l -match '^items:\s*$') {
            $inItems = $true; continue
        }
        if (-not $inItems) { continue }

        if ($l -match '^(\s*)-\s+(.*)$') {
            $ind = $Matches[1].Length
            $rest = $Matches[2]
            if ($itemIndent -lt 0 -or $ind -le $itemIndent) {
                if ($null -ne $curItem) { $items.Add($curItem) }
                $itemIndent = $ind
                $inSelected = $false; $selIndent = -1; $curSelName = $null; $curSelNow = $null
                $curItem = @{ Uid = ''; File = ''; Selected = (New-Object 'System.Collections.Generic.Dictionary[string,string]' ([StringComparer]::Ordinal)) }
                if ($rest -match '^uid:\s*(.+)$') { $curItem.Uid = Unquote-SetupYamlScalar $Matches[1] }
                elseif ($rest -match '^file:\s*(.+)$') { $curItem.File = Unquote-SetupYamlScalar $Matches[1] }
                continue
            }
            if ($inSelected -and $null -ne $curItem) {
                # 新的 selected 列表项开始，清零上一项暂存，避免跨项串值或漏掉 now-before-name。
                $curSelName = $null; $curSelNow = $null
                if ($rest -match '^name:\s*(.+)$') { $curSelName = Unquote-SetupYamlScalar $Matches[1] }
                elseif ($rest -match '^now:\s*(.+)$') { $curSelNow = Unquote-SetupYamlScalar $Matches[1] }
                if ($null -ne $curSelName -and $null -ne $curSelNow) {
                    $curItem.Selected[$curSelName] = $curSelNow
                    $curSelName = $null; $curSelNow = $null
                }
                continue
            }
            continue
        }
        if ($null -eq $curItem) { continue }
        $lineInd = ($l -replace '^(\s*).*$', '$1').Length
        if ($inSelected -and $lineInd -le $selIndent) {
            $inSelected = $false; $curSelName = $null; $curSelNow = $null
        }
        if ($l -match '^(\s+)selected:\s*$') {
            $inSelected = $true
            $selIndent = $Matches[1].Length
            $curSelName = $null; $curSelNow = $null
            continue
        }
        if ($inSelected) {
            if ($l -match '^\s+name:\s*(.+)$') { $curSelName = Unquote-SetupYamlScalar $Matches[1] }
            elseif ($l -match '^\s+now:\s*(.+)$') { $curSelNow = Unquote-SetupYamlScalar $Matches[1] }
            if ($null -ne $curSelName -and $null -ne $curSelNow) {
                $curItem.Selected[$curSelName] = $curSelNow
                $curSelName = $null; $curSelNow = $null
            }
            continue
        } else {
            if ($l -match '^\s+uid:\s*(.+)$') { $curItem.Uid = Unquote-SetupYamlScalar $Matches[1] }
            elseif ($l -match '^\s+file:\s*(.+)$') { $curItem.File = Unquote-SetupYamlScalar $Matches[1] }
        }
    }
    if ($null -ne $curItem) { $items.Add($curItem) }

    if ($current) {
        foreach ($it in $items) {
            $baseFile = if ($it.File) { [IO.Path]::GetFileNameWithoutExtension($it.File) } else { '' }
            if ($it.Uid -ceq $current -or $it.File -ceq $current -or $baseFile -ceq $current) {
                if ($it.Selected.ContainsKey($GroupName)) { return $it.Selected[$GroupName] }
                return $null
            }
        }
        return $null
    }
    foreach ($it in $items) {
        if ($it.Selected.ContainsKey($GroupName)) { return $it.Selected[$GroupName] }
    }
    return $null
}

# 从 clash-verge.yaml 读组的成员列表，用于校验推导出的节点确实属于该组。
function Get-ClashGroupMembers([string]$YamlPath, [string]$GroupName) {
    if (-not (Test-Path -LiteralPath $YamlPath -PathType Leaf)) { return @() }
    $lines = Get-Content -LiteralPath $YamlPath -Encoding UTF8
    $inGroups = $false
    $capture = $false
    $inProxies = $false
    $itemIndent = -1
    $propIndent = -1
    $members = @()
    foreach ($l in $lines) {
        if ($l -match '^\s*(#.*)?$') { continue }
        if ($l -match '^proxy-groups:\s*$') { $inGroups = $true; continue }
        if (-not $inGroups) { continue }
        if ($l -match '^[a-zA-Z_][a-zA-Z0-9_-]*:') { break }
        if ($l -match '^(\s*)-\s+name:\s*(.+)$') {
            $ind = $Matches[1].Length
            if ($capture -and $ind -le $itemIndent) { break }
            if ($itemIndent -lt 0 -or $ind -le $itemIndent) {
                $itemIndent = $ind
                $propIndent = -1
                $inProxies = $false
                if ((Unquote-SetupYamlScalar $Matches[2]) -ceq $GroupName) { $capture = $true }
                continue
            }
        }
        if (-not $capture) { continue }
        $lineInd = ($l -replace '^(\s*).*$', '$1').Length
        if ($lineInd -le $itemIndent) { break }
        if ($l -match '^(\s+)([a-zA-Z_][a-zA-Z0-9_-]*):\s*(.*)$') {
            $pInd = $Matches[1].Length
            if ($propIndent -lt 0 -or $pInd -le $propIndent) {
                $propIndent = $pInd
                $k = $Matches[2]; $rawV = Remove-SetupYamlComment $Matches[3]
                if ($k -ceq 'proxies') {
                    if ($rawV -match '^\[(.*)\]$') {
                        foreach ($item in @(Split-SetupYamlFlowList $Matches[1])) {
                            $m = Unquote-SetupYamlScalar $item
                            if ($m) { $members += $m }
                        }
                        $inProxies = $false
                    } elseif (-not $rawV) {
                        $inProxies = $true
                    } else {
                        $inProxies = $false
                    }
                } else {
                    $inProxies = $false
                }
                continue
            }
        }
        if ($inProxies -and $l -match '^\s+-\s+(.+)$') {
            $m = Unquote-SetupYamlScalar $Matches[1]
            if ($m) { $members += $m }
        }
    }
    return $members
}

# 剥离 JS 源码中的单行（//）与块级（/* ... */）注释，保留字符串、模板字面量与正则字面量。
# 正确处理模板插值 ${ ... } 内的嵌套表达式/注释，以及 if/while/for/with 条件括号后的正则字面量，
# 防止结构标记仅出现在注释中或借词法失步绕过校验。
function Remove-SetupJsComments([string]$Text) {
    if ([string]::IsNullOrEmpty($Text)) { return '' }
    $sb = New-Object Text.StringBuilder $Text.Length
    $len = $Text.Length
    $i = 0
    $state = 'normal'
    $inRegexClass = $false
    $prevToken = ''
    $tplBraceStack = New-Object 'Collections.Generic.Stack[int]'
    $parenCondStack = New-Object 'Collections.Generic.Stack[bool]'
    $regexPrefixKeywords = @('return','case','throw','typeof','void','delete','in','instanceof','new','else','do','yield','await','of')
    $regexCondKeywords = @('if','while','for','with')
    $regexPrefixPunct = '([{,;:=!?&|^~+-*%<>'
    while ($i -lt $len) {
        $ch = $Text[$i]
        switch ($state) {
            'normal' {
                if ($ch -eq '/' -and ($i + 1) -lt $len) {
                    $nxt = $Text[$i + 1]
                    if ($nxt -eq '/') {
                        $state = 'line-comment'
                        $i += 2
                        continue
                    }
                    if ($nxt -eq '*') {
                        $state = 'block-comment'
                        [void]$sb.Append(' ')
                        $i += 2
                        continue
                    }
                    $canBeRegex = ([string]::IsNullOrEmpty($prevToken) -or
                        ($prevToken -ceq 'cond)') -or
                        ($prevToken.Length -eq 1 -and $regexPrefixPunct.IndexOf($prevToken[0]) -ge 0) -or
                        ($prevToken -cin $regexPrefixKeywords))
                    if ($canBeRegex) {
                        $state = 'regex'
                        $inRegexClass = $false
                        [void]$sb.Append($ch)
                        $i++
                        continue
                    }
                }
                if ($ch -eq '"') {
                    $state = 'dq'
                    [void]$sb.Append($ch)
                    $prevToken = '"'
                    $i++
                    continue
                }
                if ($ch -eq "'") {
                    $state = 'sq'
                    [void]$sb.Append($ch)
                    $prevToken = "'"
                    $i++
                    continue
                }
                if ($ch -eq '`') {
                    $state = 'tpl'
                    [void]$sb.Append($ch)
                    $prevToken = '`'
                    $i++
                    continue
                }
                if ($ch -eq '{') {
                    if ($tplBraceStack.Count -gt 0) { $tplBraceStack.Push($tplBraceStack.Pop() + 1) }
                    [void]$sb.Append($ch)
                    $prevToken = '{'
                    $i++
                    continue
                }
                if ($ch -eq '}') {
                    [void]$sb.Append($ch)
                    if ($tplBraceStack.Count -gt 0) {
                        $depth = $tplBraceStack.Pop()
                        if ($depth -eq 0) {
                            $state = 'tpl'
                            $prevToken = '`'
                            $i++
                            continue
                        }
                        $tplBraceStack.Push($depth - 1)
                    }
                    $prevToken = '}'
                    $i++
                    continue
                }
                if ($ch -eq '(') {
                    $parenCondStack.Push($prevToken -cin $regexCondKeywords)
                    [void]$sb.Append($ch)
                    $prevToken = '('
                    $i++
                    continue
                }
                if ($ch -eq ')') {
                    $isCond = if ($parenCondStack.Count -gt 0) { $parenCondStack.Pop() } else { $false }
                    [void]$sb.Append($ch)
                    $prevToken = if ($isCond) { 'cond)' } else { ')' }
                    $i++
                    continue
                }
                [void]$sb.Append($ch)
                if ([char]::IsLetter($ch) -or $ch -eq '_' -or $ch -eq '$') {
                    $wStart = $i
                    $i++
                    while ($i -lt $len -and ([char]::IsLetterOrDigit($Text[$i]) -or $Text[$i] -eq '_' -or $Text[$i] -eq '$')) {
                        [void]$sb.Append($Text[$i])
                        $i++
                    }
                    $prevToken = $Text.Substring($wStart, $i - $wStart)
                    continue
                }
                if ([char]::IsDigit($ch)) {
                    $i++
                    while ($i -lt $len -and ([char]::IsLetterOrDigit($Text[$i]) -or $Text[$i] -eq '.')) {
                        [void]$sb.Append($Text[$i])
                        $i++
                    }
                    $prevToken = '0'
                    continue
                }
                if (-not [char]::IsWhiteSpace($ch)) {
                    if (($ch -eq '+' -or $ch -eq '-') -and ($i + 1) -lt $len -and $Text[$i + 1] -eq $ch) {
                        [void]$sb.Append($Text[$i + 1])
                        $prevToken = [string]$ch + [string]$ch
                        $i += 2
                        continue
                    }
                    $prevToken = [string]$ch
                }
                $i++
            }
            'line-comment' {
                if ($ch -eq "`r" -or $ch -eq "`n") {
                    [void]$sb.Append($ch)
                    $state = 'normal'
                }
                $i++
            }
            'block-comment' {
                if ($ch -eq '*' -and ($i + 1) -lt $len -and $Text[$i + 1] -eq '/') {
                    $state = 'normal'
                    $i += 2
                } else {
                    if ($ch -eq "`n") { [void]$sb.Append("`n") }
                    $i++
                }
            }
            'dq' {
                [void]$sb.Append($ch)
                if ($ch -eq '\' -and ($i + 1) -lt $len) {
                    [void]$sb.Append($Text[$i + 1])
                    $i += 2
                    continue
                }
                if ($ch -eq '"') { $state = 'normal' }
                $i++
            }
            'sq' {
                [void]$sb.Append($ch)
                if ($ch -eq '\' -and ($i + 1) -lt $len) {
                    [void]$sb.Append($Text[$i + 1])
                    $i += 2
                    continue
                }
                if ($ch -eq "'") { $state = 'normal' }
                $i++
            }
            'tpl' {
                if ($ch -eq '\' -and ($i + 1) -lt $len) {
                    [void]$sb.Append($ch)
                    [void]$sb.Append($Text[$i + 1])
                    $i += 2
                    continue
                }
                if ($ch -eq '$' -and ($i + 1) -lt $len -and $Text[$i + 1] -eq '{') {
                    [void]$sb.Append('${')
                    $tplBraceStack.Push(0)
                    $state = 'normal'
                    $prevToken = '{'
                    $i += 2
                    continue
                }
                [void]$sb.Append($ch)
                if ($ch -eq '`') { $state = 'normal'; $prevToken = '`' }
                $i++
            }
            'regex' {
                [void]$sb.Append($ch)
                if ($ch -eq '\' -and ($i + 1) -lt $len) {
                    [void]$sb.Append($Text[$i + 1])
                    $i += 2
                    continue
                }
                if ($ch -eq '[') { $inRegexClass = $true }
                elseif ($ch -eq ']') { $inRegexClass = $false }
                elseif (($ch -eq '/' -and -not $inRegexClass) -or $ch -eq "`r" -or $ch -eq "`n") {
                    $state = 'normal'
                    $prevToken = '/'
                }
                $i++
            }
        }
    }
    return $sb.ToString()
}

# 从 clash-verge.yaml 读运行模式（rule / global）；重复或未知值失效关闭回退为 rule。
function Get-ClashMode([string]$YamlPath) {
    if (-not (Test-Path -LiteralPath $YamlPath -PathType Leaf)) { return 'rule' }
    $modes = New-Object Collections.Generic.List[string]
    foreach ($l in @(Get-Content -LiteralPath $YamlPath -Encoding UTF8)) {
        if ($l -cmatch '^mode:\s*(.+)$') {
            $modes.Add((Unquote-SetupYamlScalar $Matches[1]))
        }
    }
    if ($modes.Count -eq 1 -and $modes[0] -ceq 'global') { return 'global' }
    return 'rule'
}

# 校验 Clash 受管脚本的结构。
# ClashProxy.ps1 只比对哈希，不检查内容；结构错误要等 Clash 应用配置时才暴露。
# 这里在装配阶段剥离注释后确认脚本确实包含守卫依赖的组、监听器、端口与模式要求。
function Test-ClashManagedScript(
    [string]$Path,
    [string]$GroupName,
    [string]$ListenerName,
    [int]$Port,
    [ValidateSet('rule','global')][string]$Mode = 'rule'
) {
    $result = [ordered]@{
        Valid    = $false
        Code     = ''
        Sha256   = ''
        Missing  = @()
    }
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        $result.Code = 'script-missing'
        return [pscustomobject]$result
    }
    $text = Get-Content -LiteralPath $Path -Raw -Encoding UTF8
    if ([string]::IsNullOrWhiteSpace($text)) {
        $result.Code = 'script-empty'
        return [pscustomobject]$result
    }
    $code = Remove-SetupJsComments $text
    $missing = @()
    if ($code -cnotmatch '\bfunction\s+main\s*\(\s*config\s*,\s*profileName\s*\)') {
        $missing += 'function main(config, profileName)（入口函数）'
    }
    if ($code.IndexOf($GroupName, [StringComparison]::Ordinal) -lt 0) {
        $missing += ('{0}（代理组名）' -f $GroupName)
    }
    if ($code.IndexOf($ListenerName, [StringComparison]::Ordinal) -lt 0) {
        $missing += ('{0}（监听器名）' -f $ListenerName)
    }
    if ($code -cnotmatch ('(?<![0-9])' + [regex]::Escape([string]$Port) + '(?![0-9])')) {
        $missing += ('{0}（监听端口）' -f [string]$Port)
    }
    if ($code -cnotmatch '([''"`])empty-fallback\1\s*(?:\]\s*=|:)\s*([''"`])REJECT\2') {
        $missing += 'empty-fallback: REJECT（空组回退）'
    }
    if ($Mode -ceq 'rule') {
        if ($code -cnotmatch '([''"`])find-process-mode\1\s*(?:\]\s*=|:)\s*([''"`])strict\2') {
            $missing += 'find-process-mode=strict（进程严格发现模式，rule 模式必需）'
        }
        if ($code.IndexOf('PROCESS-NAME,claude.exe,', [StringComparison]::Ordinal) -lt 0) {
            $missing += 'PROCESS-NAME,claude.exe,（Claude 进程置顶规则，rule 模式必需）'
        }
    }
    if ($missing.Count -gt 0) {
        $result.Code = 'script-structure-incomplete'
        $result.Missing = $missing
        return [pscustomobject]$result
    }
    $result.Valid = $true
    $result.Code = 'ok'
    $result.Sha256 = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash
    return [pscustomobject]$result
}

# 从 Clash 受管脚本读取守卫依赖的三个常量。
# 这三个值由 Script.js 定义，Setup 不能自己写死一份：用户改了脚本，
# 写死的值就会和实际生效的配置不符，代理检查会一直失败。
function Get-ClashScriptConstant([string]$Path, [string]$Name, [switch]$AsInteger) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $null }
    $text = Remove-SetupJsComments (Get-Content -LiteralPath $Path -Raw -Encoding UTF8)
    if ($AsInteger) {
        $m = [regex]::Match($text, ('\bconst\s+' + [regex]::Escape($Name) + '\s*=\s*(\d+)\b'))
        if ($m.Success) { return [int]$m.Groups[1].Value }
        return $null
    }
    $m = [regex]::Match($text, ('\bconst\s+' + [regex]::Escape($Name) + '\s*=\s*(["''])([^"'']+)\1'))
    if ($m.Success) { return $m.Groups[2].Value }
    return $null
}

# 严格解析 Windows CryptoAPI X.500 Subject DN（CERT_X500_NAME_STR）：
# 仅双引号可包裹含逗号的 RDN 值，引号内仅 "" 表示转义引号；拒绝未闭合引号、
# 多值 RDN（+ / ;）、未加引号的等号/首尾空白、大小写异常的 cn 属性与重复 CN，防止前缀或引号注入冒充发布者。
function Get-SetupSubjectCommonName {
    param([AllowEmptyString()][string]$Subject = '')
    if ([string]::IsNullOrWhiteSpace($Subject) -or $Subject -match '[\r\n\x00]') { return $null }
    $segments = New-Object Collections.Generic.List[string]
    $inQuotes = $false
    $start = 0
    for ($i = 0; $i -lt $Subject.Length; $i++) {
        $ch = $Subject[$i]
        if ($inQuotes) {
            if ($ch -eq '"') {
                if (($i + 1) -lt $Subject.Length -and $Subject[$i + 1] -eq '"') {
                    $i++
                } else {
                    $inQuotes = $false
                }
            }
            continue
        }
        if ($ch -eq '"') {
            $inQuotes = $true
            continue
        }
        if ($ch -eq '+' -or $ch -eq ';') { return $null }
        if ($ch -eq ',') {
            $segments.Add($Subject.Substring($start, $i - $start))
            $start = $i + 1
        }
    }
    if ($inQuotes) { return $null }
    $segments.Add($Subject.Substring($start))

    $cnValues = New-Object Collections.Generic.List[string]
    for ($si = 0; $si -lt $segments.Count; $si++) {
        $rawSeg = $segments[$si]
        $seg = if ($si -gt 0) { $rawSeg.TrimStart(' ') } else { $rawSeg }
        if ([string]::IsNullOrEmpty($seg)) { return $null }
        if ($seg -cnotmatch '^([A-Za-z][A-Za-z0-9-]*|(?:OID\.)?\d+(?:\.\d+)+)=(.+)$') { return $null }
        $attr = $Matches[1]
        $rawVal = $Matches[2]
        if ([string]::IsNullOrEmpty($rawVal)) { return $null }
        $val = ''
        if ($rawVal[0] -eq '"') {
            $sb = New-Object Text.StringBuilder
            $closed = $false
            for ($j = 1; $j -lt $rawVal.Length; $j++) {
                $c = $rawVal[$j]
                if ($c -eq '"') {
                    if (($j + 1) -lt $rawVal.Length -and $rawVal[$j + 1] -eq '"') {
                        [void]$sb.Append('"')
                        $j++
                    } elseif ($j -eq ($rawVal.Length - 1)) {
                        $closed = $true
                    } else {
                        return $null
                    }
                } else {
                    [void]$sb.Append($c)
                }
            }
            if (-not $closed) { return $null }
            $val = $sb.ToString()
        } else {
            if ($rawVal.IndexOf('"') -ge 0 -or $rawVal.IndexOf('=') -ge 0) { return $null }
            if ($rawVal -match '^\s|\s$') { return $null }
            $val = $rawVal
        }
        if ($attr -ieq 'CN' -or $attr -ieq 'OID.2.5.4.3' -or $attr -ceq '2.5.4.3') {
            if ($attr -cne 'CN') { return $null }
            $cnValues.Add($val)
        }
    }
    if ($cnValues.Count -ne 1) { return $null }
    return $cnValues[0]
}

function Get-SetupVerifiedPublisher {
    param(
        [Parameter(Mandatory=$true)][string]$ExePath,
        [Parameter(Mandatory=$true)][ValidateSet('Firefox','ClaudeCLI')][string]$Role,
        [Parameter(Mandatory=$true)][string]$Label,
        [string]$ExactFallback = ''
    )
    $sig = Get-AuthenticodeSignature -LiteralPath $ExePath -ErrorAction Stop
    $subj = if ($sig -and $sig.SignerCertificate) { [string]$sig.SignerCertificate.Subject } else { '' }
    $cn = Get-SetupSubjectCommonName -Subject $subj
    $allowedCns = switch ($Role) {
        'Firefox'   { @('Mozilla Corporation') }
        'ClaudeCLI' { @('Anthropic, PBC', 'Anthropic PBC', 'Anthropic') }
    }
    $cnOk = ($null -ne $cn -and ($cn -cin $allowedCns)) -or (-not [string]::IsNullOrWhiteSpace($ExactFallback) -and $subj -ceq $ExactFallback)
    if (-not $sig -or [string]$sig.Status -cne 'Valid' -or [string]::IsNullOrWhiteSpace($subj) -or -not $cnOk) {
        $stText = if ($sig) { [string]$sig.Status } else { 'Missing' }
        throw ("{0} 签名未通过校验（Status={1}, Subject={2}）" -f $Label, $stText, $subj)
    }
    return $subj
}

# 从 clash-verge.yaml 的 tun 段读设备名。
# TUN 设备名由 Clash 内核配置决定，不是 Script.js 常量，也不是固定值。
function Get-ClashTunDevice([string]$YamlPath) {
    if (-not (Test-Path -LiteralPath $YamlPath -PathType Leaf)) { return $null }
    $lines = Get-Content -LiteralPath $YamlPath -Encoding UTF8
    $inTun = $false
    foreach ($l in $lines) {
        if ($l -match '^tun:\s*$') { $inTun = $true; continue }
        if (-not $inTun) { continue }
        if ($l -match '^[a-zA-Z]') { break }
        if ($l -match '^\s+device:\s*(\S+)\s*$') { return $Matches[1].Trim('"',"'") }
    }
    return $null
}

# --- 编译器（构建宿主必需）---
$csc = Test-Dependency -Name '.NET 编译器' -Required $true -Probe {
    $p = Join-Path $env:SystemRoot 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
    if (-not (Test-Path -LiteralPath $p -PathType Leaf)) { throw '未找到 64 位 csc.exe' }
    [pscustomobject]@{ Present = $true; Detail = $p; Path = $p }
}

# ---------------------------------------------------------------- 报告

Write-Head '2. 扫描结果'

$requiredMissing = @($script:Missing.Keys | Where-Object { $script:Missing[$_].Required })
$optionalMissing = @($script:Missing.Keys | Where-Object { -not $script:Missing[$_].Required })

Write-Info ("已找到: {0} 项" -f $script:Found.Count)
Write-Info ("必需缺失: {0} 项" -f $requiredMissing.Count)
Write-Info ("可选缺失: {0} 项" -f $optionalMissing.Count)

if ($requiredMissing.Count -gt 0) {
    Write-Host ''
    Write-Host '装配无法继续。请先补齐以下必需组件：' -ForegroundColor Red
    foreach ($k in $requiredMissing) {
        Write-Host ("  - {0}: {1}" -f $k, $script:Missing[$k].Reason) -ForegroundColor Red
    }
    Write-Host ''
    Write-Host '本脚本不下载任何第三方组件。' -ForegroundColor DarkGray
    return [pscustomobject]@{
        Ready = $false
        Reason = 'required-missing'
        Missing = $requiredMissing
        Found = @($script:Found.Keys)
    }
}

if ($optionalMissing.Count -gt 0) {
    Write-Host ''
    Write-Host '以下可选组件缺失，装配会以降级模式继续：' -ForegroundColor Yellow
    foreach ($k in $optionalMissing) {
        Write-Host ("  - {0}: {1}" -f $k, $script:Missing[$k].Reason) -ForegroundColor Yellow
    }
}

# ---------------------------------------------------------------- 路径规划

Write-Head '3. 路径规划'

# 先校验原始输入是绝对路径，再规范化。
# 顺序不能反：GetFullPath 会把相对路径解析成 $PWD 下的绝对路径，从而绕过检查。
if ([string]::IsNullOrWhiteSpace($InstallRoot)) { throw 'InstallRoot 不能为空' }
if ($InstallRoot -match '[\r\n\x00]') { throw 'InstallRoot 含控制字符' }
if (-not [IO.Path]::IsPathRooted($InstallRoot)) { throw 'InstallRoot 必须是绝对路径（相对路径会随当前目录漂移）' }
if ($InstallRoot -match '^[\\/]{2}') { throw 'InstallRoot 不能是 UNC 路径' }
if ($InstallRoot -match ':.*:') { throw 'InstallRoot 不能含备用数据流' }
$root = [IO.Path]::GetFullPath($InstallRoot).TrimEnd('\')
if ($root -cnotmatch '^[A-Za-z]:\\') { throw 'InstallRoot 必须是本地绝对路径' }
# 逐级拒绝重解析点：否则四根会全部落在链接目标下。
$cursor = $root
$guard = 0
while ($cursor -and $guard -lt 64) {
    $guard++
    if (Test-Path -LiteralPath $cursor) {
        $item = Get-Item -LiteralPath $cursor -Force
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw ('InstallRoot 穿越重解析点: ' + $cursor)
        }
    }
    $parent = [IO.Path]::GetDirectoryName($cursor)
    if (-not $parent -or $parent -ceq $cursor) { break }
    $cursor = $parent
}

$roots = [ordered]@{
    CodeRoot     = Join-Path $root 'code'
    TrustRoot    = Join-Path $root 'trust'
    StateRoot    = Join-Path $root 'state'
    UserDataRoot = Join-Path $root 'user'
}
foreach ($k in $roots.Keys) {
    Write-Info ("{0,-14} {1}" -f $k, $roots[$k])
    if (Test-Path -LiteralPath $roots[$k]) {
        $subItem = Get-Item -LiteralPath $roots[$k] -Force
        if (-not $subItem.PSIsContainer -or (($subItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0)) {
            throw ('安装子目录穿越重解析点或非目录: ' + $roots[$k])
        }
    }
}

# 路径长度预检：csc 传统上限 260，构建中间路径约 110 字符（检查实际编译根 ProjectRoot 与安装目标 CodeRoot）。
$worstBuild = Join-Path $script:ProjectRoot '.artifacts\packages\00000000000000000000000000000000\build\ClaudeGuardWatchdogHost_00000000000000000000000000000000.exe'
$worstInstall = Join-Path $roots.CodeRoot 'ClaudeGuardWatchdogHost.exe'
Write-Info ''
Write-Info ("构建最坏路径长度: 构建={0} / 260, 运行={1} / 240" -f $worstBuild.Length, $worstInstall.Length)
if ($worstBuild.Length -ge 260 -or $worstInstall.Length -gt 240) {
    Write-Fail '项目或安装路径过深，构建或运行会受系统路径长度限制。请改用更短的路径。'
    return [pscustomobject]@{ Ready = $false; Reason = 'path-too-long'; Length = [math]::Max($worstBuild.Length, $worstInstall.Length) }
}
Write-Ok '路径长度可用'

if (-not $Execute) {
    Write-Host ''
    Write-Host '=== 扫描完成，未做任何改动 ===' -ForegroundColor Cyan
    Write-Host '确认后加 -Execute 执行装配。'
    return [pscustomobject]@{
        Ready   = $true
        Reason  = 'dry-run'
        Found   = @($script:Found.Keys)
        Missing = $optionalMissing
        Roots   = $roots
    }
}

# ---------------------------------------------------------------- 装配

# 任务名必须符合 GuardContinuity 的接受范围：ClaudeBodyguard，或带 32 位 hex 后缀的
# ClaudeGuardFixture-*。在创建任何目录或写清单前先检验，失败时不落盘任何内容。
# 必须用 -cmatch 而不是 -notmatch：运行时 SwitcherHealth/GuardEnrollment 用的是
# -cmatch（区分大小写）。这里放行大写 hex 或小写任务名，运行时就会静默回退到
# 默认任务名 ClaudeBodyguard，把操作打到生产任务上。
if ($TaskName -cnotmatch '^(ClaudeBodyguard|ClaudeGuardFixture-[a-f0-9]{32})$') {
    Write-Fail ('任务名不符合 GuardContinuity 的接受范围: ' + $TaskName)
    Write-Fail '允许: ClaudeBodyguard，或 ClaudeGuardFixture-<32位小写hex>'
    return [pscustomobject]@{ Ready=$false; Reason='task-name-rejected' }
}
Write-Head '4. 生成 trust 清单'

# 先提取并校验 Script.js 常量，确认无误后再触碰 trust 目录与清单文件。
$managedScriptPath = Join-Path $clashCfg.Dir 'profiles\Script.js'
$scriptGroupName    = Get-ClashScriptConstant -Path $managedScriptPath -Name 'groupName'
$scriptListenerName = Get-ClashScriptConstant -Path $managedScriptPath -Name 'listenerName'
$scriptListenerPort = Get-ClashScriptConstant -Path $managedScriptPath -Name 'listenerPort' -AsInteger
if (-not $scriptGroupName -or -not $scriptListenerName -or -not $scriptListenerPort) {
    throw ('受管脚本缺少守卫依赖的常量（groupName / listenerName / listenerPort）: ' + $managedScriptPath)
}
Write-Ok ('脚本常量: 组=' + $scriptGroupName + ' 监听=' + $scriptListenerName + ' 端口=' + $scriptListenerPort)

$setupManifestNames = @('admission-policy.json','protected-claude.json','protected-firefox.json','guard-settings.json','protection-admission.json','guard-continuity-policy.json')
if (-not $Force) {
    $existingTrust = @($setupManifestNames | Where-Object { Test-Path -LiteralPath (Join-Path $roots.TrustRoot $_) })
    if ($existingTrust.Count -gt 0) {
        Write-Fail ('trust 清单已存在（需显式 -Force 才允许覆写）: ' + ($existingTrust -join ', '))
        return [pscustomobject]@{ Ready = $false; Reason = 'trust-manifests-exist'; Existing = $existingTrust }
    }
}

$setupNewDirs = New-Object Collections.Generic.List[string]
foreach ($k in $roots.Keys) {
    if (-not (Test-Path -LiteralPath $roots[$k])) { $setupNewDirs.Add($roots[$k]) }
}
$setupPriorManifests = [ordered]@{}
foreach ($mn in $setupManifestNames) {
    $mp = Join-Path $roots.TrustRoot $mn
    $setupPriorManifests[$mp] = if (Test-Path -LiteralPath $mp -PathType Leaf) { [IO.File]::ReadAllBytes($mp) } else { $null }
}
$setupBindingPath = Join-Path $roots.StateRoot 'install-binding.json'
$setupPriorBinding = if (Test-Path -LiteralPath $setupBindingPath -PathType Leaf) { [IO.File]::ReadAllBytes($setupBindingPath) } else { $null }
$setupPriorCode = [ordered]@{}
if (Test-Path -LiteralPath $roots.CodeRoot -PathType Container) {
    foreach ($cf in @(Get-ChildItem -LiteralPath $roots.CodeRoot -File -Force -ErrorAction SilentlyContinue)) {
        if (($cf.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0) {
            $setupPriorCode[$cf.FullName] = [IO.File]::ReadAllBytes($cf.FullName)
        }
    }
}
$setupTaskName = $TaskName
$setupTaskTouched = $false
$setupTaskExisted = $false
$setupPriorTaskXml = $null
function Invoke-SetupRollback {
    if ($setupTaskTouched) {
        try {
            if ($setupTaskExisted) {
                if ($setupPriorTaskXml) {
                    Register-ScheduledTask -TaskName $setupTaskName -TaskPath '\' -Xml $setupPriorTaskXml -Force | Out-Null
                }
            } else {
                Unregister-ScheduledTask -TaskName $setupTaskName -TaskPath '\' -Confirm:$false -ErrorAction SilentlyContinue
            }
        } catch {}
    }
    foreach ($kv in $setupPriorManifests.GetEnumerator()) {
        try {
            if ($null -ne $kv.Value) {
                [IO.File]::WriteAllBytes($kv.Key, $kv.Value)
            } elseif (Test-Path -LiteralPath $kv.Key -PathType Leaf) {
                Remove-Item -LiteralPath $kv.Key -Force -ErrorAction SilentlyContinue
            }
        } catch {}
    }
    try {
        if ($null -ne $setupPriorBinding) {
            [IO.File]::WriteAllBytes($setupBindingPath, $setupPriorBinding)
        } elseif (Test-Path -LiteralPath $setupBindingPath -PathType Leaf) {
            Remove-Item -LiteralPath $setupBindingPath -Force -ErrorAction SilentlyContinue
        }
    } catch {}
    if (Test-Path -LiteralPath $roots.CodeRoot -PathType Container) {
        foreach ($cf in @(Get-ChildItem -LiteralPath $roots.CodeRoot -File -Force -ErrorAction SilentlyContinue)) {
            try {
                if ($setupPriorCode.Contains($cf.FullName)) {
                    [IO.File]::WriteAllBytes($cf.FullName, $setupPriorCode[$cf.FullName])
                } else {
                    Remove-Item -LiteralPath $cf.FullName -Force -ErrorAction SilentlyContinue
                }
            } catch {}
        }
        foreach ($pk in $setupPriorCode.Keys) {
            if (-not (Test-Path -LiteralPath $pk -PathType Leaf)) {
                try { [IO.File]::WriteAllBytes($pk, $setupPriorCode[$pk]) } catch {}
            }
        }
    }
    for ($di = $setupNewDirs.Count - 1; $di -ge 0; $di--) {
        $nd = $setupNewDirs[$di]
        try {
            if ((Test-Path -LiteralPath $nd -PathType Container) -and (@(Get-ChildItem -LiteralPath $nd -Force -ErrorAction SilentlyContinue).Count -eq 0)) {
                Remove-Item -LiteralPath $nd -Force -ErrorAction SilentlyContinue
            }
        } catch {}
    }
}

try {
foreach ($k in $roots.Keys) {
    if (-not (Test-Path -LiteralPath $roots[$k])) {
        [void][IO.Directory]::CreateDirectory($roots[$k])
    }
}

# 载入生产模块（只读，不执行保护动作）
. (Join-Path $script:ProjectRoot 'src\core\GuardAdmission.ps1')
. (Join-Path $script:ProjectRoot 'src\updates\GuardEnrollment.ps1')
. (Join-Path $script:ProjectRoot 'src\core\SwitcherHealth.ps1')

$policyPath = Join-Path $roots.TrustRoot 'admission-policy.json'
if ((Test-Path -LiteralPath $policyPath) -and -not $Force) {
    Write-Info 'admission-policy.json 已存在，沿用（-Force 可重建）'
} else {
    # -Force 重建 policy 时，旧的 protection-admission.json 里 PolicyHash 与
    # Programs 都会过期。先删掉它，让后续流程完整重建，避免中间窗口期清单不一致。
    $staleGate = Join-Path $roots.TrustRoot 'protection-admission.json'
    if (Test-Path -LiteralPath $staleGate) {
        Remove-Item -LiteralPath $staleGate -Force
        Write-Info '已删除过期的 protection-admission.json（将重建）'
    }
    $cliRoots = if ($cli) { @($cli.Roots) } else { @() }
    $fxPublisher = Get-SetupVerifiedPublisher -ExePath $firefox.Exe -Role 'Firefox' -Label 'Firefox'
    $cliPublishers = @([string]$claude.Package.Publisher)
    foreach ($cr in $cliRoots) {
        $cliExe = Join-Path $cr 'claude.exe'
        if (-not (Test-Path -LiteralPath $cliExe -PathType Leaf)) {
            $foundCli = @(Get-ChildItem -LiteralPath $cr -Recurse -Filter 'claude.exe' -File -ErrorAction SilentlyContinue | Select-Object -First 1)
            if ($foundCli.Count -gt 0) { $cliExe = $foundCli[0].FullName }
        }
        if (Test-Path -LiteralPath $cliExe -PathType Leaf) {
            $cliPublishers += @(Get-SetupVerifiedPublisher -ExePath $cliExe -Role 'ClaudeCLI' -Label 'Claude CLI' -ExactFallback ([string]$claude.Package.Publisher))
        }
    }
    $cliPublishers = @($cliPublishers | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Select-Object -Unique)
    $policy = [ordered]@{
        Schema               = 1
        MaxPrograms          = 128
        PackageFamily        = 'Claude_pzs8sxrjxfjjc'
        PackagePublisher     = [string]$claude.Package.Publisher
        PackageSignatureKind = [int]$claude.Package.SignatureKind
        PackageParent        = Split-Path $claude.Package.InstallLocation -Parent
        FirefoxRoot          = $firefox.Root
        CliRoots             = $cliRoots
        Publishers           = [ordered]@{
            Desktop = @([string]$claude.Package.Publisher)
            CLI     = $cliPublishers
            Firefox = @($fxPublisher)
        }
        InstallationRoots    = @(
            [ordered]@{ Path = $firefox.Root; FinalPath = (Get-ClaudeAdmissionFinalPath $firefox.Root) }
        ) + @($cliRoots | ForEach-Object { [ordered]@{ Path = $_; FinalPath = (Get-ClaudeAdmissionFinalPath $_) } })
    }
    Write-JsonAtomic $policyPath $policy
    Write-Ok "admission-policy.json ($($cliRoots.Count) 个 CLI 根)"
}

# 扫描实际程序并生成批准集
Write-Info '扫描受保护程序...'
$policyObj = Get-Content -LiteralPath $policyPath -Raw -Encoding UTF8 | ConvertFrom-Json
$package   = Get-ClaudeAdmissionPackage $policyObj
$observed  = @(Get-ClaudeAdmissionObservedPrograms $policyObj $package)
Write-Ok ("发现 {0} 个可执行文件" -f $observed.Count)

$rows = @()
foreach ($f in $observed) {
    $rows += @(Get-ClaudeUpgradeFileIdentity $f $policyObj)
}
Write-Ok ("签名与哈希校验通过 {0} 个" -f $rows.Count)

$generation = [guid]::NewGuid().ToString('N')

# 防火墙组名从 InstallId 派生，让一台机器能装多个实例。
# InstallId 派生只需 CodeRoot + StateRoot + OwnerSid（见 InstallBinding.ps1:71），
# 这三样现在都已确定，不必等安装事务返回。格式与 InstallBinding 完全一致。
$guardSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$idSeed = 'install|' + $roots.CodeRoot.ToLowerInvariant() + '|' + $roots.StateRoot.ToLowerInvariant() + '|' + $guardSid
$idSha = [Security.Cryptography.SHA256]::Create()
try { $derivedInstallId = ([BitConverter]::ToString($idSha.ComputeHash([Text.Encoding]::UTF8.GetBytes($idSeed)))).Replace('-','').ToLowerInvariant().Substring(0,32) } finally { $idSha.Dispose() }
$claudeGroup = 'ClaudeNoDirect-' + $derivedInstallId.Substring(0,8)
Write-Ok ('防火墙组名: ' + $claudeGroup)
$claudePrograms = @($rows | Where-Object { $_.Role -in @('Desktop','CLI') } | ForEach-Object -Begin { $i = 0 } -Process {
    $i++
    [ordered]@{
        Role     = $_.Role
        Path     = $_.Path
        Hash     = $_.Hash
        RuleName = ('CVGS-' + $generation.Substring(0,8) + '-' + $i.ToString('000'))
    }
})
$firefoxRows = @($rows | Where-Object { $_.Role -eq 'Firefox' })
$cliEntryRows = @($claudePrograms | Where-Object { $_.Role -eq 'CLI' -and (Split-Path $_.Path -Leaf) -ieq 'claude.exe' } | Sort-Object Path)
$cliEntryPath = if ($cliEntryRows.Count -gt 0) { [string]$cliEntryRows[0].Path } else { '' }

$manifest = [ordered]@{
    Schema               = 1
    Status               = 'configured'
    # 防火墙组名由 InstallId 派生（ClaudeNoDirect-<8位十六进制>），与 ClaudeEntry.ps1 校验规则一致。
    Group                = $claudeGroup
    PackageFamily        = $policyObj.PackageFamily
    PackageRoot          = $package.InstallLocation
    PackageVersion       = $package.Version
    ProxyUrl             = ('http://127.0.0.1:' + $scriptListenerPort)
    CliEntryPath         = $cliEntryPath
    Programs             = $claudePrograms
    ModuleHashes         = [ordered]@{}
    InstallBase          = $roots.TrustRoot
    PreparedUtc          = [datetime]::UtcNow.ToString('o')
    CoworkVM             = 'unverified'
    ExternalCliTools     = 'unverified'
    TestResult           = 'setup-generated-runtime-unverified'
    Sources              = @()
    ConfiguredUtc        = [datetime]::UtcNow.ToString('o')
    L3Accepted           = $false
    CoworkVMVerified     = $false
    AdmissionGeneration  = $generation
}

# Sources 与 ModuleHashes 从实际 CodeRoot 计算（此时还没装，用包内 runtime）
Write-Info '等待安装后回填模块封印...'

$manifestPath = Join-Path $roots.TrustRoot 'protected-claude.json'
Write-JsonAtomic $manifestPath $manifest
Write-Ok 'protected-claude.json'

# Firefox 清单
$matchedFirefox = @($firefoxRows | Where-Object { $_.Path -ieq $firefox.Exe })
if ($matchedFirefox.Count -ne 1) { throw ('Firefox 主程序哈希未唯一匹配: ' + $firefox.Exe) }
$fxPolicyPath = Join-Path (Split-Path $firefox.Exe -Parent) 'distribution\policies.json'
$fxPolicyHash = if (Test-Path -LiteralPath $fxPolicyPath -PathType Leaf) { (Get-FileHash -LiteralPath $fxPolicyPath -Algorithm SHA256).Hash } else { '' }
$firefoxManifest = [ordered]@{
    Schema                 = 1
    Status                 = 'configured'
    Group                  = ('Firefox-' + $generation.Substring(0,8))
    FirefoxVersion         = (Get-Item -LiteralPath $firefox.Exe).VersionInfo.ProductVersion
    FirefoxSource          = $firefox.Exe
    FirefoxHash            = [string]$matchedFirefox[0].Hash
    PolicyPath             = $fxPolicyPath
    PolicyHash             = $fxPolicyHash
    ProxyPort              = $scriptListenerPort
    ProxyModuleHash        = ''
    TimeUtc                = [datetime]::UtcNow.ToString('o')
    Rules                  = @($firefoxRows | ForEach-Object -Begin { $i = 0 } -Process {
        $i++
        [ordered]@{ Name = ('CVGF-' + $generation.Substring(0,8) + '-' + $i.ToString('000')); Role = 'Browser'; Program = $_.Path; Service = 'Any'; InterfaceType = 'Any'; RemoteAddress = @(Get-ClaudeUpgradeRemoteRange) }
    })
    ProgramHashes          = @($firefoxRows | ForEach-Object { [ordered]@{ Path = $_.Path; Hash = $_.Hash } })
    CurrentRuntimeVerified = $false
    AdmissionGeneration    = $generation
}
$firefoxPath = Join-Path $roots.TrustRoot 'protected-firefox.json'
Write-JsonAtomic $firefoxPath $firefoxManifest
Write-Ok 'protected-firefox.json'

# guard-settings.json

# 校验 Clash 受管脚本：结构完整才用它的实际哈希，否则留空并报告。
# 不自动生成脚本：那会改写用户的 Clash 配置，属于破坏性操作。


# 推导组的当前选中节点：优先用 profiles.yaml 的 selected 记录，
# 并用 clash-verge.yaml 的组成员列表校验它确实属于该组。
$guardGroup = $scriptGroupName
$derivedNode = Get-ClashSelectedNode -ProfileDir $clashCfg.Dir -GroupName $guardGroup
if ($derivedNode) {
    $members = @(Get-ClashGroupMembers -YamlPath $clashCfg.Yaml -GroupName $guardGroup)
    if ($members.Count -gt 0 -and $derivedNode -cnotin $members) {
        Write-Miss ('推导出的节点不在组内，已丢弃: ' + $derivedNode)
        $derivedNode = ''
    } else {
        Write-Ok ('推导出选中节点: ' + $derivedNode)
    }
} else {
    Write-Miss '未能从 profiles.yaml 推导选中节点'
    $derivedNode = ''
}


$clashMode = Get-ClashMode -YamlPath $clashCfg.Yaml
$effectiveClashMode = if ($clashMode -ceq 'global' -and [bool]$clashSvc) { 'global' } else { 'rule' }
$managedScript = Test-ClashManagedScript -Path $managedScriptPath -GroupName $scriptGroupName -ListenerName $scriptListenerName -Port $scriptListenerPort -Mode $effectiveClashMode
if ($managedScript.Valid) {
    Write-Ok ('受管脚本结构完整: ' + $managedScript.Sha256.Substring(0,16) + '...')
} elseif ($managedScript.Code -eq 'script-missing') {
    Write-Miss ('受管脚本不存在: ' + $managedScriptPath)
} elseif ($managedScript.Code -eq 'script-structure-incomplete') {
    Write-Miss '受管脚本结构不完整，缺少:'
    foreach ($m in $managedScript.Missing) { Write-Miss ('  - ' + $m) }
} else {
    Write-Miss ('受管脚本校验失败: ' + $managedScript.Code)
}

# Clash 服务模式需要内核哈希；它就是 ClashCorePath 的 SHA256，可直接算。
# 服务模式未安装时留空，由 pending 报告提示。
$clashCoreSha256 = ''
if ($clashCore -and $clashCore.Path -and (Test-Path -LiteralPath $clashCore.Path -PathType Leaf)) {
    $clashCoreSha256 = (Get-FileHash -LiteralPath $clashCore.Path -Algorithm SHA256).Hash
    Write-Ok ('Clash 内核哈希: ' + $clashCoreSha256.Substring(0,16) + '...')
}

# TUN 设备名从 clash-verge.yaml 的 tun.device 读；缺失时退回 Mihomo。
$tunDevice = Get-ClashTunDevice -YamlPath $clashCfg.Yaml
if (-not $tunDevice) {
    $tunDevice = 'Mihomo'
    Write-Miss '未能从 clash-verge.yaml 读出 tun.device，退回默认值 Mihomo'
} else {
    Write-Ok ('TUN 设备名: ' + $tunDevice)
}

$settings = [ordered]@{
    V2rayRoot              = ''
    TunName                = $tunDevice
    TargetProcesses        = @('Claude','firefox')
    Mode                   = 'Clash'
    ProxyPort              = $scriptListenerPort
    ClashCorePath          = $clashCore.Path
    ClashConfigPath        = $clashCfg.Yaml
    ClashManagedScriptPath = Join-Path $clashCfg.Dir 'profiles\Script.js'
    ClashManagedScriptSha256 = $managedScript.Sha256
    ClashListenerName      = $scriptListenerName
    ClashGroupName         = $scriptGroupName

    ClashNodeName          = $derivedNode
    ClashServiceMode       = [bool]$clashSvc
    ClashProfilePath       = $clashCfg.Dir
    ClashServiceCoreSha256 = $clashCoreSha256
    ClashModuleHash        = ''
    RouteRepairHash        = ''
    RequireClashTun        = $true
    ClashServiceModuleHash = ''
    BoundaryModuleHash     = ''
    RouteRecoveryModuleHash= ''
    AdmissionModuleHash    = ''
    EnrollmentModuleHash   = ''
    AdmissionPolicyHash    = (Get-FileHash -LiteralPath $policyPath -Algorithm SHA256).Hash
    SwitcherHealthModuleHash = ''
    ContinuityModuleHash   = ''
    ContinuityPolicyHash   = ''
    GuardContextModuleHash = ''
    GuardRuntimeModuleHash = ''
    InstallBindingModuleHash = ''
    FirefoxProxyModuleHash = ''
    ClaudeEntryModuleHash  = ''
}
$settingsPath = Join-Path $roots.TrustRoot 'guard-settings.json'
Write-JsonAtomic $settingsPath $settings
Write-Ok 'guard-settings.json'

# 准入门（先占位，安装后回填）
$count = @($claudePrograms).Count + @($firefoxManifest.Rules).Count
$gate = [ordered]@{
    Schema           = 1
    Status           = 'active'
    Generation       = $generation
    ExpectedCount    = $count
    ClaudeHash       = (Get-FileHash -LiteralPath $manifestPath -Algorithm SHA256).Hash
    FirefoxHash      = (Get-FileHash -LiteralPath $firefoxPath -Algorithm SHA256).Hash
    PolicyHash       = (Get-FileHash -LiteralPath $policyPath -Algorithm SHA256).Hash
    Programs         = @($rows | ForEach-Object { [ordered]@{
        Role = $_.Role; Path = $_.Path; FinalPath = $_.FinalPath; Hash = $_.Hash
        SignatureStatus = $_.SignatureStatus; Signer = $_.Signer; Certificate = $_.Certificate
    } })
    ApprovedUtc      = [datetime]::UtcNow.ToString('o')
    BypassFirstPacket= 'unverified'
}
$gatePath = Join-Path $roots.TrustRoot 'protection-admission.json'
Write-JsonAtomic $gatePath $gate
Write-Ok ("protection-admission.json ({0} 项批准)" -f $count)

# ---------------------------------------------------------------- 构建

Write-Head '5. 构建发布包'

$buildScript = Join-Path $script:ProjectRoot 'scripts\Build.ps1'
$built = & $buildScript -RuntimeRoot $roots.CodeRoot -CodeRoot $roots.CodeRoot -StateRoot $roots.StateRoot
# Build.ps1 返回 Files 为计数（Int32），不含 Manifest；清单从包内 package.json 读。
$builtManifest = Get-Content -LiteralPath (Join-Path $built.PackagePath 'package.json') -Raw -Encoding UTF8 | ConvertFrom-Json
Write-Ok ("包: {0}" -f $built.PackageId)
Write-Ok ("运行文件: {0}" -f @($builtManifest.Files).Count)

# ---------------------------------------------------------------- 安装

Write-Head '6. 安装'

$installScript = Join-Path $script:ProjectRoot 'scripts\Install.ps1'
$installed = & $installScript `
    -PackagePath $built.PackagePath `
    -CodeRoot $roots.CodeRoot `
    -TrustRoot $roots.TrustRoot `
    -StateRoot $roots.StateRoot `
    -UserDataRoot $roots.UserDataRoot `
    -ReleaseId ('setup-' + $generation.Substring(0,8)) `
    -Execute

if (-not $installed.Installed) {
    Invoke-SetupRollback
    Write-Fail ("安装失败: {0} {1}" -f $installed.Code, $installed.Reason)
    return [pscustomobject]@{ Ready=$true; Installed=$false; Reason=$installed.Code }
}
Write-Ok ("InstallId: {0}" -f $installed.InstallId)


# ---------------------------------------------------------------- 防火墙规则

Write-Head '6b. 创建边界防火墙规则'

# Setup 生成清单后必须同时创建对应的防火墙规则：守卫的边界校验要求清单里
# 每个程序都有一条生效的 Block 出站规则，缺一条 IntegrityVerified 就是 false，
# 守卫会一直不健康。规则由 GuardEnrollment 的 Ensure-ClaudeUpgradeRules 负责，
# 这里直接复用，保证与升级路径创建出的规则完全一致。
. (Join-Path $roots.CodeRoot 'GuardAdmission.ps1')
. (Join-Path $roots.CodeRoot 'GuardEnrollment.ps1')
. (Join-Path $roots.CodeRoot 'GuardBoundary.ps1')
. (Join-Path $roots.CodeRoot 'SwitcherHealth.ps1')
. (Join-Path $roots.CodeRoot 'ClaudeEntry.ps1')

$claudeManifest = Get-Content -LiteralPath $manifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
$firefoxManifest = Get-Content -LiteralPath $firefoxPath -Raw -Encoding UTF8 | ConvertFrom-Json

# 检查同组名下是否已有非本清单规则；若存在意外规则残留，边界规则计数会
# 超过期望值，守卫的边界校验就会失败。这里先查清楚，给出可操作的提示。
$expectedRuleNames = @(Get-ClaudeAdmissionPrograms $claudeManifest $firefoxManifest | ForEach-Object RuleName)
$existingInGroup = @(Get-NetFirewallRule -PolicyStore PersistentStore -Group $claudeManifest.Group -ErrorAction SilentlyContinue)
$foreignRules = @($existingInGroup | Where-Object { $_.Name -notin $expectedRuleNames })
if ($foreignRules.Count -gt 0) {
    Write-Miss ("同组内已有 {0} 条非本清单的残留规则（组: {1}）" -f $foreignRules.Count, $claudeManifest.Group)
    Write-Miss ("  例如: " + (($foreignRules | Select-Object -First 3 | ForEach-Object Name) -join ', '))
    Write-Miss "  请先清理同组名下的残留规则，或使用互异的安装根隔离新实例。"
    Write-Miss "  否则边界规则数会超过期望值，守卫将保持不健康。"
}

try {
    Ensure-ClaudeUpgradeRules $claudeManifest $firefoxManifest
    $ruleStatus = Get-ClaudeBoundaryRuleStatus $claudeManifest $firefoxManifest
    if (-not $ruleStatus.Healthy) { throw $ruleStatus.Reason }
    Write-Ok ("边界规则: {0} 条，全部生效" -f $ruleStatus.Count)
} catch {
    Write-Miss ('边界规则创建失败: ' + $_.Exception.Message)
    Write-Miss '守卫会因边界未验证而保持不健康；需以管理员身份重跑本步骤。'
}
# ---------------------------------------------------------------- 回填封印

Write-Head '7. 回填模块封印'

# 回填 guard-settings 的模块封印与 protected-claude 的 Sources/ModuleHashes。
# 这是封印级联的三层中的前两层；第三层（准入门）在下面单独处理。
# 封印清单从 config/seal-manifest.json 读，与 Reseal.ps1 共用同一份。
$sealManifestPath = Join-Path $script:ProjectRoot 'config\seal-manifest.json'
if (-not (Test-Path -LiteralPath $sealManifestPath -PathType Leaf)) { throw ('封印清单缺失: ' + $sealManifestPath) }
$sealManifest = Get-Content -LiteralPath $sealManifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
$layer1 = [ordered]@{}
foreach ($prop in $sealManifest.Layer1.Fields.PSObject.Properties) { $layer1[$prop.Name] = [string]$prop.Value }
$sealSources = @($sealManifest.Layer2.Sources)
$sealModuleHashes = @($sealManifest.Layer2.ModuleHashes)
if ($layer1.Count -eq 0 -or $sealSources.Count -eq 0 -or $sealModuleHashes.Count -eq 0) { throw '封印清单内容不完整' }
$settingsObj = Get-Content -LiteralPath $settingsPath -Raw -Encoding UTF8 | ConvertFrom-Json
foreach ($field in $layer1.Keys) {
    $file = Join-Path $roots.CodeRoot $layer1[$field]
    if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { throw ("缺文件: " + $layer1[$field]) }
    $settingsObj | Add-Member -NotePropertyName $field -NotePropertyValue (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash -Force
}
Write-JsonAtomic $settingsPath $settingsObj
Write-Ok ("第 1 层模块封印: {0} 项" -f $layer1.Count)

$manifestObj = Get-Content -LiteralPath $manifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
$sources = @()
foreach ($name in $sealSources) {
    $file = Join-Path $roots.CodeRoot $name
    if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { throw ("Sources 缺文件: " + $name) }
    $sources += [ordered]@{ Name = $name; Hash = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash }
}
$manifestObj | Add-Member -NotePropertyName Sources -NotePropertyValue $sources -Force
$moduleHashes = [ordered]@{}
foreach ($name in $sealModuleHashes) {
    $file = Join-Path $roots.CodeRoot $name
    if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { throw ("ModuleHashes 缺文件: " + $name) }
    $moduleHashes[$name] = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash
}
$manifestObj | Add-Member -NotePropertyName ModuleHashes -NotePropertyValue $moduleHashes -Force
Write-JsonAtomic $manifestPath $manifestObj
Write-Ok ("第 2 层 Sources: {0} 项 / ModuleHashes: {1} 项" -f $sources.Count, $moduleHashes.Count)

$firefoxObj = Get-Content -LiteralPath $firefoxPath -Raw -Encoding UTF8 | ConvertFrom-Json
$fxProxyFile = Join-Path $roots.CodeRoot 'FirefoxProxy.ps1'
if (-not (Test-Path -LiteralPath $fxProxyFile -PathType Leaf)) { throw '缺文件: FirefoxProxy.ps1' }
$firefoxObj | Add-Member -NotePropertyName ProxyModuleHash -NotePropertyValue (Get-FileHash -LiteralPath $fxProxyFile -Algorithm SHA256).Hash -Force
Write-JsonAtomic $firefoxPath $firefoxObj
Write-Ok 'protected-firefox.json ProxyModuleHash 已回填'

# 第 3 层：准入门摘要必须用回填后的清单字节重算。
$gateObj = Get-Content -LiteralPath $gatePath -Raw -Encoding UTF8 | ConvertFrom-Json
$gateObj | Add-Member -NotePropertyName ClaudeHash  -NotePropertyValue (Get-FileHash -LiteralPath $manifestPath -Algorithm SHA256).Hash -Force
$gateObj | Add-Member -NotePropertyName FirefoxHash -NotePropertyValue (Get-FileHash -LiteralPath $firefoxPath -Algorithm SHA256).Hash -Force
Write-JsonAtomic $gatePath $gateObj
Write-Ok '第 3 层准入门摘要已更新'

# ---------------------------------------------------------------- 连续性策略


# ---------------------------------------------------------------- 任务

Write-Head '8. 计划任务'

if ($SkipTask) {
    Write-Info '已按 -SkipTask 跳过'
} else {
    $taskName = $TaskName
    $psExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $entry = Join-Path $roots.CodeRoot 'claude-bodyguard.ps1'

    $action = New-ScheduledTaskAction -Execute $psExe `
        -Argument ('-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File "{0}" -CodeRoot "{1}" -TrustRoot "{2}" -StateRoot "{3}" -UserDataRoot "{4}"' -f $entry, $roots.CodeRoot, $roots.TrustRoot, $roots.StateRoot, $roots.UserDataRoot) `
        -WorkingDirectory $roots.CodeRoot
    $trigger = New-ScheduledTaskTrigger -AtLogOn
    $principal = New-ScheduledTaskPrincipal -UserId ([Security.Principal.WindowsIdentity]::GetCurrent().Name) -LogonType Interactive -RunLevel Limited
    $settingsObj = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -ExecutionTimeLimit ([TimeSpan]::Zero)

    try {
        $existing = Get-ScheduledTask -TaskName $taskName -TaskPath '\' -ErrorAction SilentlyContinue
        if ($existing) {
            $setupTaskExisted = $true
            try { $setupPriorTaskXml = Export-ScheduledTask -TaskName $taskName -TaskPath '\' -ErrorAction Stop } catch {}
            Write-Info ("任务已存在（{0}），更新定义" -f $existing.State)
            Register-ScheduledTask -TaskName $taskName -TaskPath '\' -Action $action -Trigger $trigger -Principal $principal -Settings $settingsObj -Force | Out-Null
        } else {
            Register-ScheduledTask -TaskName $taskName -TaskPath '\' -Action $action -Trigger $trigger -Principal $principal -Settings $settingsObj | Out-Null
        }
        $setupTaskTouched = $true
        Write-Ok ("任务已注册: {0}" -f $taskName)
    } catch {
        Write-Miss ('计划任务注册失败（可能缺少权限）: ' + $_.Exception.Message)
        Write-Miss '将继续生成占位连续性策略，后续请以适当权限重新注册任务。'
    }
}

# GuardContinuity 要求 guard-continuity-policy.json 存在且封印匹配。
# 它记录看护任务的命令行形状；TaskShape 是任务 XML 的摘要。
$taskName = $TaskName
$psExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$entry = Join-Path $roots.CodeRoot 'claude-bodyguard.ps1'
$guardArgs = @(
    '-NoProfile','-NonInteractive','-WindowStyle','Hidden','-ExecutionPolicy','Bypass','-File',$entry,
    '-CodeRoot',$roots.CodeRoot,'-TrustRoot',$roots.TrustRoot,'-StateRoot',$roots.StateRoot,'-UserDataRoot',$roots.UserDataRoot
)

# 任务 XML 形状摘要：用与 GuardEnrollment 相同的规范化方式。
$taskShape = ''
if ($SkipTask) {
    $taskShape = ('0' * 64)
    Write-Miss '已按 -SkipTask 跳过任务注册，TaskShape 使用占位值；注册任务后需重新生成此策略'
} else {
    try {
        $task = Get-ScheduledTask -TaskName $taskName -ErrorAction Stop
        $xml = Export-ScheduledTask -TaskName $taskName -ErrorAction Stop
        [xml]$doc = $xml
        $ns = New-Object Xml.XmlNamespaceManager($doc.NameTable)
        $ns.AddNamespace('t','http://schemas.microsoft.com/windows/2004/02/mit/task')
        foreach ($node in @($doc.SelectNodes('/t:Task/t:Settings/t:Enabled',$ns))) { [void]$node.ParentNode.RemoveChild($node) }
        $sha = [Security.Cryptography.SHA256]::Create()
        try {
            $taskShape = ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($doc.DocumentElement.OuterXml)))).Replace('-','')
        } finally { $sha.Dispose() }
    } catch {
        # 任务尚未注册时用占位摘要；注册后需重跑本步骤或手工更新。
        $taskShape = ('0' * 64)
        Write-Miss '任务尚未注册，TaskShape 使用占位值；注册任务后需重新生成此策略'
    }
}

$continuityPolicy = [ordered]@{
    Schema              = 1
    Base                = $roots.TrustRoot
    TaskName            = $taskName
    TaskShape           = $taskShape
    PowerShellPath      = $psExe
    GuardArguments      = $guardArgs
    StaleSeconds        = 30
    StartupGraceSeconds = 60
    ConfirmSeconds      = 3
    StopSeconds         = 5
    WindowSeconds       = 1800
    MinAttemptSeconds   = 120
    MaxAttempts         = 3
}
$continuityPath = Join-Path $roots.TrustRoot 'guard-continuity-policy.json'
Write-JsonAtomic $continuityPath $continuityPolicy
Write-Ok 'guard-continuity-policy.json'

# 回填 ContinuityPolicyHash
$settingsObj = Get-Content -LiteralPath $settingsPath -Raw -Encoding UTF8 | ConvertFrom-Json
$settingsObj | Add-Member -NotePropertyName ContinuityPolicyHash -NotePropertyValue (Get-FileHash -LiteralPath $continuityPath -Algorithm SHA256).Hash -Force
Write-JsonAtomic $settingsPath $settingsObj
Write-Ok 'ContinuityPolicyHash 已回填'
} catch {
    Invoke-SetupRollback
    throw
}

# ---------------------------------------------------------------- 完成

Write-Head '装配完成'

Write-Info ("InstallRoot : {0}" -f $root)
Write-Info ("CodeRoot    : {0}" -f $roots.CodeRoot)
Write-Info ("TrustRoot   : {0}" -f $roots.TrustRoot)
Write-Info ("StateRoot   : {0}" -f $roots.StateRoot)
Write-Info ("UserDataRoot: {0}" -f $roots.UserDataRoot)
Write-Info ''
Write-Info '未修改：DNS、TUN、系统代理、Claude 自身配置（边界防火墙规则已在 Step 6b 核验/创建）。'
Write-Info '未验证：真实网络验收、重启后行为、L3。'

# 代理配置有若干字段必须由用户按本机实际情况填写；留空会让代理检查永远失败。
# 这里显式列出，避免装完以为可用。
$pending = [ordered]@{}
$settingsFinal = Get-Content -LiteralPath $settingsPath -Raw -Encoding UTF8 | ConvertFrom-Json
if ([string]::IsNullOrWhiteSpace([string]$settingsFinal.ClashNodeName)) { $pending['ClashNodeName'] = '代理节点名（Clash 配置里的 proxies 键）' }
if ([string]$settingsFinal.ClashManagedScriptSha256 -notmatch '^[A-Fa-f0-9]{64}$') { $pending['ClashManagedScriptSha256'] = '受管扩展脚本的 SHA256' }
if ($settingsFinal.ClashServiceMode -eq $true -and [string]$settingsFinal.ClashServiceCoreSha256 -notmatch '^[A-Fa-f0-9]{64}$') { $pending['ClashServiceCoreSha256'] = '服务模式已启用但内核哈希缺失；需确认 ClashCorePath 指向真实内核' }
if ([string]::IsNullOrWhiteSpace([string]$settingsFinal.ClashGroupName)) { $pending['ClashGroupName'] = '代理组名' }
if ($settingsFinal.ClashServiceMode -eq $false -and $settingsFinal.RequireClashTun -eq $true) { $pending['RequireClashTun'] = 'TUN 强制要求已开启，但 Clash 服务模式未安装，TUN 状态无法验证。两种处理：安装 Clash Verge 服务模式（保留 TUN 保护），或把 RequireClashTun 改为 false（放弃 TUN 保护，不推荐）' }

if ($pending.Count -gt 0) {
    Write-Host ''
    Write-Host '以下配置必须手工补全，否则代理检查会一直失败：' -ForegroundColor Yellow
    foreach ($k in $pending.Keys) {
        Write-Host ('  - {0}: {1}' -f $k, $pending[$k]) -ForegroundColor Yellow
    }
    Write-Host ('  文件: {0}' -f $settingsPath) -ForegroundColor DarkGray
    Write-Host '  补全后需重跑 Reseal.ps1 更新封印。' -ForegroundColor DarkGray
} else {
    Write-Info '代理配置字段已齐备。'
}

return [pscustomobject]@{
    Ready     = $true
    Installed = $true
    InstallId = $installed.InstallId
    Roots     = $roots
    Found     = @($script:Found.Keys)
    Missing   = $optionalMissing
}
