# UI 层固定用途路径解析（自包含版）。
# 不依赖 GuardContext / GuardRuntime：UI 层需要独立于核心解耦进度部署。
# 只做"按用途选根 + 路径规范化 + containment 校验"。
# 无顶层副作用；不设置 StrictMode，避免污染调用方。

# UI 脚本访问的固定成员到用途的映射。
$script:DashboardPathKind = @{
    'SwitcherHealth.ps1'          = 'Code'
    'FirefoxProxy.ps1'            = 'Code'
    'claude-switch.ps1'           = 'Code'
    'GuardContinuity.ps1'         = 'Code'
    'Verify-ClaudeClashRoute.ps1' = 'Code'
    'DashboardPaths.ps1'          = 'Code'
    'GuardContext.ps1'            = 'Code'
    'GuardRuntime.ps1'            = 'Code'
    'InstallBinding.ps1'          = 'Code'
    'guard-settings.json'         = 'Trust'
    'protected-firefox.json'      = 'Trust'
    'protected-claude.json'       = 'Trust'
    'current.txt'                 = 'State'
    'lastip.txt'                  = 'State'
    'last-check.txt'              = 'State'
    'dashboard-theme.txt'         = 'State'
    'dashboard-last-full.json'    = 'State'
    'dashboard-history.json'      = 'State'
    'dashboard-ui-status.json'    = 'State'
    'bodyguard.log'               = 'State'
    'accounts'                    = 'User'
}

function Test-DashboardPlainPath {
    <#
    校验并规范化本地绝对路径。拒绝相对路径、UNC、ADS、控制字符与非常规形式。
    与 GuardContext 的 Test-CGPlainAbsolutePath 语义一致，但本模块自带一份，
    使 UI 层可以独立部署到未解耦的旧安装。
    #>
    param([string]$Path, [string]$Label)
    if ([string]::IsNullOrWhiteSpace($Path)) { throw ($Label + ' is empty') }
    if ($Path -match '[\r\n\x00]') { throw ($Label + ' contains control characters') }
    if (-not [IO.Path]::IsPathRooted($Path)) { throw ($Label + ' is not absolute') }
    if ($Path -match '^[\\/]{2}') { throw ($Label + ' is a UNC path') }
    if ($Path -cnotmatch '^[A-Za-z]:\\') { throw ($Label + ' is not a local drive path') }
    if ($Path -match '(^|[\\/])\.\.?([\\/]|$)') { throw ($Label + ' contains a relative segment') }
    if ($Path -match ':.*:') { throw ($Label + ' contains an alternate data stream') }
    $full = [IO.Path]::GetFullPath($Path)
    $canon = if ($full -cmatch '^[A-Za-z]:\\$') { $full } else { $full.TrimEnd('\') }
    $inNorm = if ($Path -cmatch '^[A-Za-z]:\\+$') { $Path.Substring(0,3) } else { $Path.TrimEnd('\') }
    if ($canon -cne $inNorm -and $full -cne $Path) {
        throw ($Label + ' is not in canonical form')
    }
    return $canon
}

function Test-DashboardContainedBy {
    <# 子路径必须仍在父目录内；不用裸前缀比较（C:\a 不能匹配 C:\ab），同时兼容盘符根（C:\）。 #>
    param([string]$Child, [string]$Parent)
    $cNorm = if ($Child -cmatch '^[A-Za-z]:\\$') { $Child } else { $Child.TrimEnd('\') }
    $pNorm = if ($Parent -cmatch '^[A-Za-z]:\\$') { $Parent } else { $Parent.TrimEnd('\') }
    if ($cNorm -ieq $pNorm) { return $true }
    $prefix = if ($pNorm.EndsWith('\')) { $pNorm } else { $pNorm + '\' }
    return $cNorm.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)
}

function Test-DashboardNoReparsePoint {
    param([string]$Path, [string]$Label)
    $cursor = $Path
    $guard = 0
    while ($cursor -and $guard -lt 64) {
        $guard++
        if (Test-Path -LiteralPath $cursor) {
            $item = Get-Item -LiteralPath $cursor -Force -ErrorAction Stop
            if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw ($Label + ' traverses a reparse point: ' + $cursor)
            }
        }
        $parent = [IO.Path]::GetDirectoryName($cursor)
        if (-not $parent -or $parent -ceq $cursor) { break }
        $cursor = $parent
    }
}

function New-DashboardPaths {
    <#
    构造 UI 用的四根集合。
    - 传 InstallBase：legacy 单根，四根都等于它（旧安装行为不变）。
    - 传四根：解耦安装，按用途分开。
    - 都不传：用脚本自身目录作为 legacy 单根（模块加载/测试模式）。
    #>
    [CmdletBinding()]
    param(
        [string]$InstallBase = '',
        [string]$CodeRoot = '',
        [string]$TrustRoot = '',
        [string]$StateRoot = '',
        [string]$UserDataRoot = ''
    )
    $hasAnyExplicit = [bool]($CodeRoot -or $TrustRoot -or $StateRoot -or $UserDataRoot)
    if ($hasAnyExplicit) {
        if (-not ($CodeRoot -and $TrustRoot -and $StateRoot -and $UserDataRoot)) {
            throw 'Explicit dashboard context requires all four roots'
        }
        $code  = Test-DashboardPlainPath -Path $CodeRoot     -Label 'CodeRoot'
        $trust = Test-DashboardPlainPath -Path $TrustRoot    -Label 'TrustRoot'
        $state = Test-DashboardPlainPath -Path $StateRoot    -Label 'StateRoot'
        $user  = Test-DashboardPlainPath -Path $UserDataRoot -Label 'UserDataRoot'
        $labels = @('CodeRoot', 'TrustRoot', 'StateRoot', 'UserDataRoot')
        $roots = @($code, $trust, $state, $user)
        for ($i = 0; $i -lt $roots.Count; $i++) {
            Test-DashboardNoReparsePoint -Path $roots[$i] -Label $labels[$i]
        }
        for ($i = 0; $i -lt $roots.Count; $i++) {
            for ($j = $i + 1; $j -lt $roots.Count; $j++) {
                if ($roots[$i] -ieq $roots[$j]) {
                    throw 'Explicit dashboard roots must be four distinct paths'
                }
                if ((Test-DashboardContainedBy -Child $roots[$i] -Parent $roots[$j]) -or
                    (Test-DashboardContainedBy -Child $roots[$j] -Parent $roots[$i])) {
                    throw 'Explicit dashboard roots must not overlap or nest'
                }
            }
        }
    } elseif ($InstallBase) {
        $single = Test-DashboardPlainPath -Path $InstallBase -Label 'InstallBase'
        Test-DashboardNoReparsePoint -Path $single -Label 'InstallBase'
        $code = $trust = $state = $user = $single
    } else {
        $single = Test-DashboardPlainPath -Path $PSScriptRoot -Label 'InstallBase'
        Test-DashboardNoReparsePoint -Path $single -Label 'InstallBase'
        $code = $trust = $state = $user = $single
    }
    $mode = if ($code -ieq $trust -and $trust -ieq $state -and $state -ieq $user) { 'legacy' } else { 'separated' }
    $d = New-Object 'System.Collections.Generic.Dictionary[string,object]' ([StringComparer]::Ordinal)
    $d['CodeRoot']=$code; $d['TrustRoot']=$trust; $d['StateRoot']=$state; $d['UserDataRoot']=$user; $d['Mode']=$mode
    return [System.Collections.ObjectModel.ReadOnlyDictionary[string,object]]::new($d)
}

function Resolve-DashboardPath {
    <#
    按固定用途把 UI 成员名解析到对应根下的路径。
    未知成员名直接拒绝；解析结果必须仍在根内（纵深防御）。
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)]$Paths, [Parameter(Mandatory=$true)][string]$Name)
    $kind = $script:DashboardPathKind[$Name]
    if (-not $kind) { throw ('Unknown dashboard member: ' + $Name) }
    $rootField = switch ($kind) { 'Code'{'CodeRoot'} 'Trust'{'TrustRoot'} 'State'{'StateRoot'} 'User'{'UserDataRoot'} }
    $root = [string]$Paths[$rootField]
    $full = Join-Path $root $Name
    if (-not (Test-DashboardContainedBy -Child $full -Parent $root)) { throw 'Resolved path escaped its root' }
    return $full
}

function Get-DashboardRoot {
    <# 取某个用途的根本身，供 UI 构造子目录（dashboard-cache/dashboard-runs）使用。 #>
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)]$Paths, [Parameter(Mandatory=$true)][ValidateSet('Code','Trust','State','User')][string]$Kind)
    $field = switch ($Kind) { 'Code'{'CodeRoot'} 'Trust'{'TrustRoot'} 'State'{'StateRoot'} 'User'{'UserDataRoot'} }
    return [string]$Paths[$field]
}

function ConvertTo-DashboardCommandLineArg {
    <# 按 Windows CommandLineToArgvW 规则引用单个命令行参数，正确转义引号及尾随反斜杠（如盘符根 F:\）。 #>
    param([AllowEmptyString()][string]$Value = '')
    if ($null -eq $Value) { $Value = '' }
    return '"' + (($Value -replace '(\\*)"', '$1$1\"') -replace '(\\+)$', '$1$1') + '"'
}

function Get-DashboardRootArgs {
    <# 仅在 separated 模式下拼接显式四根参数；legacy 模式返回空串，避免传出四个相同路径。 #>
    param([Parameter(Mandatory=$true)]$Paths)
    if ($Paths['Mode'] -cne 'separated') { return '' }
    return ' -CodeRoot ' + (ConvertTo-DashboardCommandLineArg $Paths['CodeRoot']) + ' -TrustRoot ' + (ConvertTo-DashboardCommandLineArg $Paths['TrustRoot']) + ' -StateRoot ' + (ConvertTo-DashboardCommandLineArg $Paths['StateRoot']) + ' -UserDataRoot ' + (ConvertTo-DashboardCommandLineArg $Paths['UserDataRoot'])
}

function New-DashboardGuardContext {
    <# separated 模式下校验密封并构造完整 GuardContext 传给 -Context 接口；legacy 模式返回 $null。
       调用方须已在脚本作用域先验封并 dot-source GuardContext.ps1 / GuardRuntime.ps1 / InstallBinding.ps1。 #>
    param(
        [Parameter(Mandatory=$true)]$Paths,
        [switch]$RequireSeals
    )
    if ($Paths['Mode'] -cne 'separated') { return $null }
    if (-not (Get-Command New-ClaudeGuardBootstrapContext -CommandType Function -ErrorAction SilentlyContinue) -or
        -not (Get-Command Assert-CGContext -CommandType Function -ErrorAction SilentlyContinue)) {
        throw 'GuardContext modules must be verified and dot-sourced at script scope before calling New-DashboardGuardContext'
    }
    $settingsPath = Resolve-DashboardPath $Paths 'guard-settings.json'
    $settingsExist = Test-Path -LiteralPath $settingsPath -PathType Leaf
    if ($RequireSeals -and -not $settingsExist) {
        throw ('Guard settings missing for separated context: ' + $settingsPath)
    }
    if ($RequireSeals -or $settingsExist) {
        $settings = [IO.File]::ReadAllText($settingsPath, [Text.Encoding]::UTF8).TrimStart([char]0xFEFF) | ConvertFrom-Json
        foreach ($pair in @(
            @('GuardContext.ps1', 'GuardContextModuleHash'),
            @('GuardRuntime.ps1', 'GuardRuntimeModuleHash'),
            @('InstallBinding.ps1', 'InstallBindingModuleHash')
        )) {
            $prop = $settings.PSObject.Properties[$pair[1]]
            $expected = if ($prop) { [string]$prop.Value } else { '' }
            if ($expected -cnotmatch '^[A-F0-9]{64}$') {
                throw ('Missing context module seal: ' + $pair[0])
            }
            $modPath = Resolve-DashboardPath $Paths $pair[0]
            if (-not (Get-Command Open-ClaudeSealedModuleStream -CommandType Function -ErrorAction SilentlyContinue)) {
                throw 'GuardModuleLoader must be verified and dot-sourced before checking context seals'
            }
            $stream = $null
            try {
                $stream = Open-ClaudeSealedModuleStream $modPath $expected -CaseSensitiveHash
            } catch {
                throw ('Context module seal differs: ' + $pair[0])
            } finally {
                if ($stream) { $stream.Dispose() }
            }
        }
    }
    $boot = New-ClaudeGuardBootstrapContext `
        -CodeRoot ([string]$Paths['CodeRoot']) `
        -TrustRoot ([string]$Paths['TrustRoot']) `
        -StateRoot ([string]$Paths['StateRoot']) `
        -UserDataRoot ([string]$Paths['UserDataRoot'])
    return $boot.Context
}
