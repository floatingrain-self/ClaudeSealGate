# Read-only dependency and deployment observations. This module never writes or accesses the network.
. (Join-Path $PSScriptRoot 'Setup.Contracts.ps1')

function Invoke-CGSetupProbe {
    param(
        [string]$Id,
        [string]$Name,
        [bool]$Required,
        [string]$Resolution = 'manual',
        [string]$SourceId = '',
        [bool]$RequiresAdmin = $false,
        [string]$SecurityImpact = 'none',
        [scriptblock]$Probe
    )
    try {
        $observed = & $Probe
        if ($null -eq $observed) { throw 'Probe returned no evidence' }
        New-CGSetupDependency -Id $Id -Name $Name -Required $Required -Status 'present' -Code 'present' -Reason '' -Observed $observed -Resolution $Resolution -SourceId $SourceId -RequiresAdmin $RequiresAdmin -SecurityImpact $SecurityImpact
    } catch {
        $failure = $_.Exception.GetBaseException()
        $code = Get-CGSetupFailureCode $failure.Message
        $status = if ($code -ceq 'permission-denied') { 'permission-denied' } elseif ($code -ceq 'ambiguous') { 'ambiguous' } elseif ($code -ceq 'missing') { 'missing' } else { 'unverified' }
        New-CGSetupDependency -Id $Id -Name $Name -Required $Required -Status $status -Code $code -Reason $failure.Message -Resolution $Resolution -SourceId $SourceId -RequiresAdmin $RequiresAdmin -SecurityImpact $SecurityImpact
    }
}

function Get-CGSetupDependencies {
    $desktop = Invoke-CGSetupProbe -Id 'claude-desktop' -Name 'Claude Desktop' -Required $true -Resolution 'official-package' -SourceId 'claude-desktop-official' -RequiresAdmin $true -SecurityImpact 'appx-package' -Probe {
        $packages = @(Get-AppxPackage -Name Claude -ErrorAction Stop)
        if ($packages.Count -eq 0) { throw '未安装 Claude Desktop' }
        if ($packages.Count -gt 1) { throw '发现多个 Claude 包，无法确定唯一目标' }
        $package = $packages[0]
        if ($package.PackageFamilyName -cne 'Claude_pzs8sxrjxfjjc') { throw 'Claude 包族不在支持范围' }
        if ($package.Status -ne 0) { throw 'Claude 包状态未就绪' }
        if ($package.SignatureKind -notin @('Developer','Store')) { throw 'Claude 包签名类型不受支持' }
        if ([string]::IsNullOrWhiteSpace([string]$package.InstallLocation) -or -not (Test-Path -LiteralPath $package.InstallLocation -PathType Container)) { throw 'Claude 安装目录不可读' }
        [pscustomobject]@{ PackageFamilyName = $package.PackageFamilyName; Version = [string]$package.Version; Publisher = [string]$package.Publisher; SignatureKind = [string]$package.SignatureKind; InstallLocation = [string]$package.InstallLocation }
    }
    $firefox = Invoke-CGSetupProbe -Id 'firefox' -Name 'Firefox' -Required $true -Resolution 'official-installer' -SourceId 'firefox-release-win64' -RequiresAdmin $true -SecurityImpact 'executable-installer' -Probe {
        $candidates = @()
        foreach ($regRoot in @('HKLM:\SOFTWARE\Mozilla\Mozilla Firefox','HKLM:\SOFTWARE\WOW6432Node\Mozilla\Mozilla Firefox')) {
            if (-not (Test-Path $regRoot)) { continue }
            foreach ($versionKey in @(Get-ChildItem $regRoot -ErrorAction SilentlyContinue)) {
                $main = Join-Path $versionKey.PSPath 'Main'
                if (Test-Path $main) {
                    $path = (Get-ItemProperty -LiteralPath $main -Name 'PathToExe' -ErrorAction SilentlyContinue).PathToExe
                    if ($path) { $candidates += $path }
                }
            }
        }
        $candidates += @((Join-Path $env:ProgramFiles 'Mozilla Firefox\firefox.exe'),(Join-Path ${env:ProgramFiles(x86)} 'Mozilla Firefox\firefox.exe'))
        $hits = @($candidates | Where-Object { $_ -and (Test-Path -LiteralPath $_ -PathType Leaf) } | Sort-Object -Unique)
        if ($hits.Count -eq 0) { throw '未找到 firefox.exe（已查注册表与标准安装位置）' }
        if ($hits.Count -gt 1) { throw '发现多个 Firefox 安装位置，请先明确批准范围' }
        $item = Get-Item -LiteralPath $hits[0] -ErrorAction Stop
        [pscustomobject]@{ Path = $item.FullName; Root = $item.DirectoryName; Version = $item.VersionInfo.ProductVersion }
    }
    $cli = Invoke-CGSetupProbe -Id 'claude-cli' -Name 'Claude CLI' -Required $true -Resolution 'official-installer' -SourceId 'claude-cli-native' -SecurityImpact 'executable-installer' -Probe {
        $candidates = @()
        $command = Get-Command -Name claude -ErrorAction SilentlyContinue
        if ($command -and $command.Source -like '*.exe') { $candidates += $command.Source }
        foreach ($root in @(
            (Join-Path $env:APPDATA 'npm\node_modules\@anthropic-ai\claude-code\bin'),
            (Join-Path $env:APPDATA 'npm\node_modules\@anthropic-ai\claude-code\node_modules\@anthropic-ai\claude-code-win32-x64'),
            (Join-Path $env:LOCALAPPDATA 'pnpm\global\5\node_modules\@anthropic-ai\claude-code\bin'),
            (Join-Path $env:LOCALAPPDATA 'pnpm\node_modules\@anthropic-ai\claude-code\bin'),
            (Join-Path $env:USERPROFILE '.local\bin')
        )) { $candidates += (Join-Path $root 'claude.exe') }
        $roots = @($candidates | Where-Object { $_ -and (Test-Path -LiteralPath $_ -PathType Leaf) } | ForEach-Object { Split-Path $_ -Parent } | Sort-Object -Unique)
        if ($roots.Count -eq 0) { throw '未找到原生 claude.exe（已查 PATH、原生安装与 npm/pnpm 目录）' }
        [pscustomobject]@{ Roots = $roots }
    }
    $core = Invoke-CGSetupProbe -Id 'clash-core' -Name 'Clash 核心' -Required $true -Resolution 'official-installer' -SourceId 'clash-verge-release-win64' -RequiresAdmin $true -SecurityImpact 'proxy-core-and-service' -Probe {
        $candidates = @((Join-Path $env:ProgramFiles 'Clash Verge\verge-mihomo.exe'),(Join-Path ${env:ProgramFiles(x86)} 'Clash Verge\verge-mihomo.exe'),(Join-Path $env:LOCALAPPDATA 'Programs\Clash Verge\verge-mihomo.exe'))
        $hits = @($candidates | Where-Object { $_ -and (Test-Path -LiteralPath $_ -PathType Leaf) } | Select-Object -First 1)
        if ($hits.Count -eq 0) { throw '未找到 verge-mihomo.exe（已查 Program Files、x86、LocalAppData）' }
        [pscustomobject]@{ Path = $hits[0] }
    }
    $service = Invoke-CGSetupProbe -Id 'clash-service' -Name 'Clash 服务模式' -Required $false -Resolution 'manual' -RequiresAdmin $true -SecurityImpact 'windows-service-and-tun' -Probe {
        $path = 'C:\ProgramData\clash-verge-service\bin\clash-verge-service.exe'
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw '未安装服务模式' }
        $svc = Get-Service -Name 'clash_verge_service' -ErrorAction Stop
        [pscustomobject]@{ Path = $path; Status = [string]$svc.Status }
    }
    $config = Invoke-CGSetupProbe -Id 'clash-config' -Name 'Clash 配置' -Required $true -Resolution 'manual' -SecurityImpact 'private-proxy-input' -Probe {
        $dir = Join-Path $env:APPDATA 'io.github.clash-verge-rev.clash-verge-rev'
        $yaml = Join-Path $dir 'clash-verge.yaml'
        if (-not (Test-Path -LiteralPath $yaml -PathType Leaf)) { throw '未找到 clash-verge.yaml；请由用户准备私有配置' }
        [pscustomobject]@{ Directory = $dir; Yaml = $yaml; ManagedScript = (Join-Path $dir 'profiles\Script.js') }
    }
    $compiler = Invoke-CGSetupProbe -Id 'dotnet-compiler' -Name '.NET 编译器' -Required $true -Resolution 'manual' -RequiresAdmin $true -SecurityImpact 'windows-component' -Probe {
        $path = Join-Path $env:SystemRoot 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw '未找到 64 位 csc.exe；请修复 Windows .NET Framework 4.8/4.8.1' }
        [pscustomobject]@{ Path = $path; Version = (Get-Item -LiteralPath $path).VersionInfo.FileVersion }
    }
    $platform = Invoke-CGSetupProbe -Id 'platform' -Name 'Windows / PowerShell' -Required $true -Resolution 'manual' -RequiresAdmin $true -SecurityImpact 'operating-system' -Probe {
        if ($PSVersionTable.PSEdition -cne 'Desktop' -or $PSVersionTable.PSVersion.Major -ne 5 -or $PSVersionTable.PSVersion.Minor -ne 1) { throw '必须使用 64 位 Windows PowerShell 5.1' }
        if (-not [Environment]::Is64BitProcess) { throw '必须使用 64 位 Windows PowerShell 5.1' }
        $os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
        if ([version]$os.Version -lt [version]'10.0.22000') { throw '项目仅支持 Windows 11 64 位' }
        [pscustomobject]@{ Caption = $os.Caption; Version = $os.Version; PowerShell = $PSVersionTable.PSVersion.ToString(); Is64Bit = [Environment]::Is64BitProcess }
    }
    @($platform,$desktop,$firefox,$cli,$core,$service,$config,$compiler)
}

function Get-CGSetupConfiguration([string]$InstallRoot, $Dependencies, [string]$TaskName = 'ClaudeBodyguard', [bool]$SkipTask = $false) {
    $rows = New-Object Collections.Generic.List[object]
    function Add-Config([string]$Id, [string]$Status, [string]$Code, [string]$Reason, [string]$Resolution = 'manual') {
        $rows.Add([pscustomobject]@{ Id = $Id; Status = $Status; Code = $Code; Reason = $Reason; Resolution = $Resolution })
    }
    if ($TaskName -cnotmatch '^(ClaudeBodyguard|ClaudeGuardFixture-[a-f0-9]{32})$') { Add-Config 'task-name' 'unsupported' 'task-name-rejected' '任务名不在允许范围' }
    $roots = Get-CGSetupRoots $InstallRoot
    $names = @('admission-policy.json','protected-claude.json','protected-firefox.json','guard-settings.json','protection-admission.json','guard-continuity-policy.json')
    $existing = @($names | Where-Object { Test-Path -LiteralPath (Join-Path $roots.TrustRoot $_) })
    $binding = Join-Path $roots.StateRoot 'install-binding.json'
    if ($existing.Count -gt 0 -and -not (Test-Path -LiteralPath $binding -PathType Leaf)) { Add-Config 'installation-state' 'unverified' 'trust-without-binding' '已有 trust 但缺少有效安装绑定；请审阅恢复，不能用 Force 覆盖' }
    if (Test-Path -LiteralPath $binding -PathType Leaf) {
        try {
            . (Join-Path $PSScriptRoot '..\src\core\InstallBinding.ps1')
            $verified = Read-CGInstallBinding -StateRoot $roots.StateRoot
            if (-not $verified.Valid) { Add-Config 'installation-state' 'unverified' 'binding-invalid' ('安装绑定无效：' + $verified.Code) }
            elseif ([string]$verified.Binding.CodeRoot -ine $roots.CodeRoot -or [string]$verified.Binding.TrustRoot -ine $roots.TrustRoot -or [string]$verified.Binding.UserDataRoot -ine $roots.UserDataRoot) { Add-Config 'installation-state' 'unverified' 'binding-owner-mismatch' '安装绑定与四根不一致' }
        } catch { Add-Config 'installation-state' 'unverified' 'binding-invalid' $_.Exception.Message }
    }
    if ((Test-Path -LiteralPath $roots.CodeRoot -PathType Container) -and @(Get-ChildItem -LiteralPath $roots.CodeRoot -File -Force -ErrorAction Stop).Count -gt 0 -and -not (Test-Path -LiteralPath $binding -PathType Leaf)) { Add-Config 'installation-state' 'unverified' 'code-without-binding' '已有代码但缺少安装绑定；请审阅恢复' }
    $worst = Join-Path $roots.CodeRoot 'ClaudeGuardWatchdogHost.exe'
    if ($worst.Length -gt 240) { Add-Config 'install-path' 'unsupported' 'path-too-long' '安装路径过深，请使用短路径' }
    $config = @($Dependencies | Where-Object Id -ceq 'clash-config')
    if ($config.Count -eq 1 -and $config[0].Status -ceq 'present') {
        $observed = $config[0].Observed
        if (-not (Test-Path -LiteralPath $observed.ManagedScript -PathType Leaf)) { Add-Config 'managed-script' 'manual-required' 'managed-script-missing' '用户私有 profiles/Script.js 尚未准备；不会自动下载或生成批准配置' }
        else {
            $text = [IO.File]::ReadAllText($observed.ManagedScript, [Text.Encoding]::UTF8)
            foreach ($constant in @('groupName','listenerName','listenerPort')) {
                if ($text -cnotmatch ('(?m)\b(const|let|var)\s+' + $constant + '\s*=')) { Add-Config 'managed-script' 'manual-required' 'managed-script-incomplete' ('受管脚本缺少常量：' + $constant) }
            }
        }
        $desktopPolicy = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Policies\Claude' -ErrorAction SilentlyContinue
        if (-not $desktopPolicy -or -not $desktopPolicy.egressProxyUrl -or $desktopPolicy.egressProxyPacUrl) { Add-Config 'desktop-policy' 'manual-required' 'desktop-policy-missing' 'Desktop 固定回环代理策略需管理员明确配置' }
        $firefox = @($Dependencies | Where-Object Id -ceq 'firefox')
        if ($firefox.Count -eq 1 -and $firefox[0].Status -ceq 'present') {
            $policy = Join-Path $firefox[0].Observed.Root 'distribution\policies.json'
            if (-not (Test-Path -LiteralPath $policy -PathType Leaf)) { Add-Config 'firefox-policy' 'manual-required' 'firefox-policy-missing' 'Firefox distribution/policies.json 需明确配置' }
        }
        $service = @($Dependencies | Where-Object Id -ceq 'clash-service')
        if ($service.Count -eq 1 -and $service[0].Status -cne 'present') { Add-Config 'clash-tun' 'manual-required' 'tun-choice-required' '服务模式/TUN 需明确选择；不得静默关闭保护' }
    }
    $rows.ToArray()
}

function Get-CGSetupReport {
    param([string]$InstallRoot = '', [string]$TaskName = 'ClaudeBodyguard', [bool]$SkipTask = $false)
    $dependencies = @(Get-CGSetupDependencies)
    $summary = Get-CGSetupDependencySummary $dependencies
    $configuration = if ($InstallRoot) { @(Get-CGSetupConfiguration -InstallRoot $InstallRoot -Dependencies $dependencies -TaskName $TaskName -SkipTask $SkipTask) } else { @() }
    $result = New-CGSetupResult -Phase Detect -Succeeded $summary.Ready -Code $(if ($summary.Ready) { 'detected' } else { 'required-missing' }) -ExitCode $(if ($summary.Ready) { 0 } else { 21 })
    $result.Dependencies = $dependencies
    $result.DependenciesReady = $summary.Ready
    $result.ConfigurationReady = (@($configuration | Where-Object Status -cne 'present').Count -eq 0)
    $result.Found = $summary.Found
    $result.Missing = $summary.Missing
    $result.Pending = @($configuration)
    if ($InstallRoot) { $result.Roots = Get-CGSetupRoots $InstallRoot }
    [pscustomobject]$result
}
