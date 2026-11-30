<#
.SYNOPSIS
  安装事务：把已验证的发布包装到机器上，生成安装绑定，可回退。

.DESCRIPTION
  默认 -WhatIf 行为：只做预检并打印计划，不写任何文件、不启停任务。

  必须显式 -Execute 才真正安装。执行前会再次校验包与绑定。

  安装步骤：
    1. 校验包（Get-CGPackage：文件摘要 + 宿主内嵌绑定）
    2. 校验四根（两两不同、本地绝对路径、非重解析点）
    3. 备份现有安装（如果存在）
    4. 复制包内容到 CodeRoot
    5. 生成并写安装绑定到 StateRoot
    6. 校验安装后状态

  不修改：计划任务、快捷方式、代理、TUN、DNS、防火墙。
  这些由调用方在验收后单独处理。
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$PackagePath,
    [Parameter(Mandatory=$true)][string]$CodeRoot,
    [Parameter(Mandatory=$true)][string]$TrustRoot,
    [Parameter(Mandatory=$true)][string]$StateRoot,
    [Parameter(Mandatory=$true)][string]$UserDataRoot,
    [string]$ReleaseId = 'local-install',
    [switch]$Execute
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Project.ps1')
. (Join-Path $PSScriptRoot '..\src\core\GuardContext.ps1')
. (Join-Path $PSScriptRoot '..\src\core\InstallBinding.ps1')

function Write-Step([string]$Text) { Write-Host ('  ' + $Text) }
function Fail([string]$Code, [string]$Reason) {
    Write-Host ('REFUSED [' + $Code + '] ' + $Reason) -ForegroundColor Red
    return [pscustomobject]@{ Installed=$false; Succeeded=$false; Code=$Code; Reason=$Reason; NeedsRecovery=($Code -in @('install-failed','binding-failed','verify-failed')); RollbackStatus=$(if ($Reason -match 'Rollback warnings') { 'rollback-failed' } else { 'rolled-back' }); ProductionActions=0 }
}

Write-Host '=== ClaudeGuard 安装事务 ===' -ForegroundColor Cyan
Write-Host ('模式: ' + $(if($Execute){'EXECUTE（会真正写入）'}else{'预检（只读）'}))
Write-Host ''

# --- 1. 校验包 ---
Write-Host '--- 1. 校验发布包 ---'
$package = $null
try {
    $package = Get-CGPackage $PackagePath
    Write-Step ('包有效: ' + $package.Manifest.PackageId + ' / ' + @($package.Manifest.Files).Count + ' 文件')
} catch {
    return Fail 'package-invalid' $_.Exception.Message
}

# --- 2. 校验四根 ---
Write-Host ''
Write-Host '--- 2. 校验四根 ---'
try {
    $roots = @(
        @{ Path=$CodeRoot;     Name='CodeRoot' },
        @{ Path=$TrustRoot;    Name='TrustRoot' },
        @{ Path=$StateRoot;    Name='StateRoot' },
        @{ Path=$UserDataRoot; Name='UserDataRoot' }
    )
    $normalized = @{}
    foreach ($r in $roots) {
        if ([string]::IsNullOrWhiteSpace($r.Path)) { throw ($r.Name + ' is empty') }
        if ($r.Path -match '[\r\n\x00]') { throw ($r.Name + ' contains control characters') }
        if (-not [IO.Path]::IsPathRooted($r.Path) -or $r.Path -match '^[\\/]{2}' -or $r.Path -cnotmatch '^[A-Za-z]:\\') {
            throw ($r.Name + ' must be a local absolute path')
        }
        if ($r.Path -match '(^|[\\/])\.\.?([\\/]|$)' -or $r.Path -match ':.*:') {
            throw ($r.Name + ' contains relative segments or ADS')
        }
        $full = [IO.Path]::GetFullPath($r.Path)
        if ($full -cnotmatch '^[A-Za-z]:\\$') { $full = $full.TrimEnd('\') }
        # 逐级拒绝重解析点
        $cursor = $full
        $guard = 0
        while ($cursor -and $guard -lt 64) {
            $guard++
            if (Test-Path -LiteralPath $cursor) {
                $item = Get-Item -LiteralPath $cursor -Force
                if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                    throw ($r.Name + ' traverses a reparse point: ' + $cursor)
                }
            }
            $parent = [IO.Path]::GetDirectoryName($cursor)
            if (-not $parent -or $parent -ceq $cursor) { break }
            $cursor = $parent
        }
        $normalized[$r.Name] = $full
        Write-Step ($r.Name + ' = ' + $full)
    }
    # 两两不同且互不包含（盘符根 C:\ 自带尾随反斜杠，不能再拼 '\'）
    $names = @('CodeRoot','TrustRoot','StateRoot','UserDataRoot')
    for ($i = 0; $i -lt 4; $i++) {
        $a = $normalized[$names[$i]]
        $aPre = if ($a.EndsWith('\')) { $a } else { $a + '\' }
        for ($j = $i + 1; $j -lt 4; $j++) {
            $b = $normalized[$names[$j]]
            $bPre = if ($b.EndsWith('\')) { $b } else { $b + '\' }
            if ($a -ieq $b -or $a.StartsWith($bPre, [StringComparison]::OrdinalIgnoreCase) -or $b.StartsWith($aPre, [StringComparison]::OrdinalIgnoreCase)) {
                throw ($names[$i] + ' and ' + $names[$j] + ' must be distinct and non-nested')
            }
        }
    }
    Write-Step '四根互异且无包含嵌套'
} catch {
    return Fail 'roots-invalid' $_.Exception.Message
}

if ($ReleaseId -cnotmatch '^[A-Za-z0-9._-]{1,64}$') {
    return Fail 'release-invalid' 'ReleaseId must be 1-64 safe characters'
}

# --- 2b. 校验包内嵌入绑定与目标根一致 ---
try {
    $pkgCode  = [IO.Path]::GetFullPath([string]$package.Manifest.CodeRoot)
    if ($pkgCode -cnotmatch '^[A-Za-z]:\\$') { $pkgCode = $pkgCode.TrimEnd('\') }
    $pkgState = [IO.Path]::GetFullPath([string]$package.Manifest.StateRoot)
    if ($pkgState -cnotmatch '^[A-Za-z]:\\$') { $pkgState = $pkgState.TrimEnd('\') }
    if ($pkgCode -ine $normalized['CodeRoot'] -or $pkgState -ine $normalized['StateRoot']) {
        throw ('Package roots mismatch: package=(' + $pkgCode + ', ' + $pkgState + ') target=(' + $normalized['CodeRoot'] + ', ' + $normalized['StateRoot'] + ')')
    }
    Write-Step '发布包内嵌 CodeRoot/StateRoot 与目标根一致'
} catch {
    return Fail 'package-root-mismatch' $_.Exception.Message
}

# --- 3. 检查现有安装 ---
Write-Host ''
Write-Host '--- 3. 检查现有安装 ---'
$existing = Read-CGInstallBinding -StateRoot $normalized['StateRoot']
if ($existing.Valid) {
    Write-Step ('现有安装: ' + $existing.Binding.InstallId + ' / ' + $existing.Binding.ReleaseId)
    $backupNeeded = $true
} elseif ($existing.Code -ceq 'binding-missing') {
    Write-Step '无现有安装（首次安装）'
    $backupNeeded = $false
} else {
    return Fail 'existing-unverified' ('Existing binding is invalid: ' + $existing.Code + ' ' + $existing.Reason)
}

# 检查四根路径（不得是普通文件或重解析点）以及 CodeRoot 成员槽位
try {
    $codeHasFiles = (Test-Path -LiteralPath $normalized['CodeRoot'] -PathType Container) -and @(Get-ChildItem -LiteralPath $normalized['CodeRoot'] -File -Force -ErrorAction Stop).Count -gt 0
    if (-not $existing.Valid -and $codeHasFiles -and -not $Execute) { throw 'CodeRoot contains files without a valid install binding; review recovery instead of overwriting' }
    $trustNames = @('guard-settings.json','protected-claude.json','protected-firefox.json','protection-admission.json','admission-policy.json','guard-continuity-policy.json')
    $trustHasFiles = @($trustNames | Where-Object { Test-Path -LiteralPath (Join-Path $normalized['TrustRoot'] $_) }).Count -gt 0
    if (-not $existing.Valid -and $trustHasFiles -and -not $Execute) { throw 'TrustRoot contains manifests without a valid install binding; review recovery instead of overwriting' }
    foreach ($rk in @('CodeRoot','TrustRoot','StateRoot','UserDataRoot')) {
        if (Test-Path -LiteralPath $normalized[$rk]) {
            $ri = Get-Item -LiteralPath $normalized[$rk] -Force -ErrorAction Stop
            if (-not $ri.PSIsContainer -or ($ri.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw ($rk + ' is not a plain directory: ' + $normalized[$rk])
            }
        }
    }
    if (Test-Path -LiteralPath $normalized['CodeRoot']) {
        foreach ($row in $package.Manifest.Files) {
            $targetFile = Join-Path $normalized['CodeRoot'] $row.Name
            if (Test-Path -LiteralPath $targetFile) {
                $ti = Get-Item -LiteralPath $targetFile -Force -ErrorAction Stop
                if ($ti.PSIsContainer) { throw ('Target runtime slot is a directory: ' + $row.Name) }
                Assert-CGMemberNotLinked -Path $targetFile -Label $row.Name
            }
        }
    }
} catch {
    return Fail 'target-unsafe' $_.Exception.Message
}

# --- 4. 预检通过 ---
if (-not $Execute) {
    Write-Host ''
    Write-Host '=== 预检通过。未做任何改动。 ===' -ForegroundColor Cyan
    Write-Host ('将安装 ' + $package.Manifest.PackageId + ' 到 ' + $normalized['CodeRoot'])
    Write-Host ('将写绑定到 ' + $normalized['StateRoot'] + '\install-binding.json')
    if ($backupNeeded) { Write-Host '将先备份现有安装' }
    Write-Host '确认后加 -Execute 重新运行。'
    return [pscustomobject]@{ Installed=$false; Code='preflight-ok'; Reason=''; ProductionActions=0 }
}

# --- 5. 备份现有安装 ---
$backupPath = $null
$codeHasOrphanFiles = (Test-Path -LiteralPath $normalized['CodeRoot'] -PathType Container) -and @(Get-ChildItem -LiteralPath $normalized['CodeRoot'] -File -Force -ErrorAction Stop).Count -gt 0
$trustHasOrphanFiles = @('guard-settings.json','protected-claude.json','protected-firefox.json','protection-admission.json','admission-policy.json','guard-continuity-policy.json' | Where-Object { Test-Path -LiteralPath (Join-Path $normalized['TrustRoot'] $_) }).Count -gt 0
if ($codeHasOrphanFiles -or $trustHasOrphanFiles) { $backupNeeded = $true }
if ($backupNeeded) {
    Write-Host ''
    Write-Host '--- 4. 备份现有安装 ---'
    $stamp = [datetime]::UtcNow.ToString('yyyyMMdd-HHmmssfff') + '-' + [guid]::NewGuid().ToString('N').Substring(0,8)
    $backupPath = Join-Path $normalized['StateRoot'] ('backup-' + $stamp)
    [void][IO.Directory]::CreateDirectory($backupPath)
    # 安装绑定在 StateRoot；受保护清单在 TrustRoot；运行代码在 CodeRoot。
    $bindingName = 'install-binding.json'
    $src = Join-Path $normalized['StateRoot'] $bindingName
    if (Test-Path -LiteralPath $src) { Copy-Item -LiteralPath $src -Destination (Join-Path $backupPath $bindingName) -Force }
    foreach ($name in @('guard-settings.json','protected-claude.json','protected-firefox.json','protection-admission.json','admission-policy.json','guard-continuity-policy.json')) {
        $src = Join-Path $normalized['TrustRoot'] $name
        if (Test-Path -LiteralPath $src) { Copy-Item -LiteralPath $src -Destination (Join-Path $backupPath $name) -Force }
    }
    if (Test-Path -LiteralPath $normalized['CodeRoot'] -PathType Container) {
        $codeBackupDir = Join-Path $backupPath 'code'
        [void][IO.Directory]::CreateDirectory($codeBackupDir)
        $pendingDirs = New-Object Collections.Generic.Queue[string]
        $pendingDirs.Enqueue($normalized['CodeRoot'])
        $codeBaseLen = $normalized['CodeRoot'].TrimEnd('\').Length
        while ($pendingDirs.Count -gt 0) {
            $curDir = $pendingDirs.Dequeue()
            foreach ($sub in @(Get-ChildItem -LiteralPath $curDir -Directory -Force -ErrorAction SilentlyContinue)) {
                if (($sub.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0) {
                    $pendingDirs.Enqueue($sub.FullName)
                }
            }
            foreach ($cf in @(Get-ChildItem -LiteralPath $curDir -File -Force -ErrorAction SilentlyContinue)) {
                if (($cf.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { continue }
                $rel = $cf.FullName.Substring($codeBaseLen).TrimStart('\')
                $dstFile = Join-Path $codeBackupDir $rel
                $dstParent = [IO.Path]::GetDirectoryName($dstFile)
                if (-not (Test-Path -LiteralPath $dstParent -PathType Container)) { [void][IO.Directory]::CreateDirectory($dstParent) }
                Copy-Item -LiteralPath $cf.FullName -Destination $dstFile -Force
            }
        }
    }
    Write-Step ('备份到 ' + $backupPath)
}

# 记录安装前现场快照，用于第 6/7/8 步任何失败时自动回滚 CodeRoot、install-binding.json 与新建空目录
$codeDirExisted  = Test-Path -LiteralPath $normalized['CodeRoot'] -PathType Container
$stateDirExisted = Test-Path -LiteralPath $normalized['StateRoot'] -PathType Container
$priorCodeBytes = [ordered]@{}
foreach ($row in $package.Manifest.Files) {
    $to = Join-Path $normalized['CodeRoot'] $row.Name
    if (Test-Path -LiteralPath $to -PathType Leaf) {
        $priorCodeBytes[$to] = [IO.File]::ReadAllBytes($to)
    }
}
$createdCodePaths = New-Object Collections.Generic.List[string]
$bindingFilePath = Join-Path $normalized['StateRoot'] 'install-binding.json'
$priorBindingBytes = if (Test-Path -LiteralPath $bindingFilePath -PathType Leaf) { [IO.File]::ReadAllBytes($bindingFilePath) } else { $null }

function Write-InstallBytesAtomic([string]$Path, [byte[]]$Bytes) {
    $dir = [IO.Path]::GetDirectoryName($Path)
    $tmp = Join-Path $dir ('.install-' + $PID + '-' + [guid]::NewGuid().ToString('N') + '.tmp')
    try {
        $fs = [IO.File]::Open($tmp, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
        try {
            $fs.Write($Bytes, 0, $Bytes.Length)
            $fs.Flush($true)
        } finally {
            $fs.Dispose()
        }
        for ($attempt = 0; $attempt -lt 5; $attempt++) {
            try {
                if ([IO.File]::Exists($Path)) {
                    [IO.File]::Replace($tmp, $Path, [System.Management.Automation.Language.NullString]::Value)
                } else {
                    [IO.File]::Move($tmp, $Path)
                }
                return
            } catch {
                $failure = $_.Exception.GetBaseException(); $code = $failure.HResult -band 65535
                if ($failure -is [IO.IOException] -and $code -in @(32, 33, 183) -and $attempt -lt 4) { Start-Sleep -Milliseconds 35; continue }
                throw
            }
        }
    } finally {
        if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
    }
}

function Invoke-InstallRollback {
    $rbErrors = New-Object Collections.Generic.List[string]
    foreach ($kv in $priorCodeBytes.GetEnumerator()) {
        try { Write-InstallBytesAtomic $kv.Key $kv.Value } catch { $rbErrors.Add($kv.Key + ': ' + $_.Exception.Message) }
    }
    for ($k = $createdCodePaths.Count - 1; $k -ge 0; $k--) {
        $cp = $createdCodePaths[$k]
        try { if (Test-Path -LiteralPath $cp -PathType Leaf) { Remove-Item -LiteralPath $cp -Force -ErrorAction Stop } } catch { $rbErrors.Add($cp + ': ' + $_.Exception.Message) }
    }
    if (-not $codeDirExisted -and (Test-Path -LiteralPath $normalized['CodeRoot'] -PathType Container)) {
        try {
            if (@(Get-ChildItem -LiteralPath $normalized['CodeRoot'] -Force -ErrorAction SilentlyContinue).Count -eq 0) {
                Remove-Item -LiteralPath $normalized['CodeRoot'] -Force -ErrorAction SilentlyContinue
            }
        } catch {}
    }
    try {
        if ($null -ne $priorBindingBytes) {
            Write-InstallBytesAtomic $bindingFilePath $priorBindingBytes
        } elseif (Test-Path -LiteralPath $bindingFilePath -PathType Leaf) {
            Remove-Item -LiteralPath $bindingFilePath -Force -ErrorAction Stop
        }
    } catch {
        $rbErrors.Add('install-binding.json: ' + $_.Exception.Message)
    }
    if (-not $stateDirExisted -and (Test-Path -LiteralPath $normalized['StateRoot'] -PathType Container)) {
        try {
            if (@(Get-ChildItem -LiteralPath $normalized['StateRoot'] -Force -ErrorAction SilentlyContinue).Count -eq 0) {
                Remove-Item -LiteralPath $normalized['StateRoot'] -Force -ErrorAction SilentlyContinue
            }
        } catch {}
    }
    if ($rbErrors.Count -gt 0) {
        return ('Rollback warnings: ' + ($rbErrors -join '; '))
    }
    return ''
}

# --- 6. 复制包内容到 CodeRoot ---
Write-Host ''
Write-Host '--- 5. 安装文件 ---'
try {
    if (-not (Test-Path -LiteralPath $normalized['CodeRoot'] -PathType Container)) {
        [void][IO.Directory]::CreateDirectory($normalized['CodeRoot'])
    }
    $installed = 0
    foreach ($row in $package.Manifest.Files) {
        $from = Join-Path $package.Runtime $row.Name
        $to = Join-Path $normalized['CodeRoot'] $row.Name
        $existedBefore = $priorCodeBytes.Contains($to)
        Assert-CGMemberNotLinked -Path $to -Label $row.Name
        $payload = [IO.File]::ReadAllBytes($from)
        Write-InstallBytesAtomic $to $payload
        if (-not $existedBefore -and -not $createdCodePaths.Contains($to)) { $createdCodePaths.Add($to) }
        $actual = (Get-FileHash -LiteralPath $to -Algorithm SHA256).Hash
        if ($actual -cne $row.Sha256) { throw ('Installed file changed: ' + $row.Name) }
        $installed++
    }
    Write-Step ('已安装 ' + $installed + ' 文件')
} catch {
    $rbNote = Invoke-InstallRollback
    $msg = $_.Exception.Message
    if ($rbNote) { $msg += ' (' + $rbNote + ')' }
    return Fail 'install-failed' $msg
}

# --- 7. 生成并写安装绑定 ---
Write-Host ''
Write-Host '--- 6. 写安装绑定 ---'
try {
    $binding = New-CGInstallBinding `
        -CodeRoot $normalized['CodeRoot'] `
        -TrustRoot $normalized['TrustRoot'] `
        -StateRoot $normalized['StateRoot'] `
        -UserDataRoot $normalized['UserDataRoot'] `
        -PackageId $package.Manifest.PackageId `
        -ReleaseId $ReleaseId
    $bindingPath = Write-CGInstallBinding -StateRoot $normalized['StateRoot'] -Binding $binding
    Write-Step ('InstallId: ' + $binding.InstallId)
    Write-Step ('Generation: ' + $binding.Generation)
    Write-Step ('绑定: ' + $bindingPath)
} catch {
    $rbNote = Invoke-InstallRollback
    $msg = $_.Exception.Message
    if ($rbNote) { $msg += ' (' + $rbNote + ')' }
    return Fail 'binding-failed' $msg
}

# --- 8. 校验安装后状态 ---
Write-Host ''
Write-Host '--- 7. 校验安装后状态 ---'
$verify = Read-CGInstallBinding -StateRoot $normalized['StateRoot'] -ExpectedPackageId $package.Manifest.PackageId
if (-not $verify.Valid) {
    $rbNote = Invoke-InstallRollback
    $msg = $verify.Code + ' ' + $verify.Reason
    if ($rbNote) { $msg += ' (' + $rbNote + ')' }
    return Fail 'verify-failed' $msg
}
Write-Step '绑定读回校验通过'

Write-Host ''
Write-Host '=== 安装完成 ===' -ForegroundColor Cyan
Write-Host ('PackageId: ' + $package.Manifest.PackageId)
Write-Host ('InstallId: ' + $binding.InstallId)
Write-Host ('CodeRoot : ' + $normalized['CodeRoot'])
Write-Host ('StateRoot: ' + $normalized['StateRoot'])
if ($backupPath) { Write-Host ('备份     : ' + $backupPath) }
Write-Host ''
Write-Host '未修改：计划任务、快捷方式、代理、TUN、DNS、防火墙。' -ForegroundColor Yellow

return [pscustomobject]@{
    Installed  = $true
    Succeeded  = $true
    Code       = 'code-and-binding-installed'
    NeedsRecovery = $false
    RollbackStatus = 'not-required'
    PackageId  = $package.Manifest.PackageId
    InstallId  = $binding.InstallId
    Generation = $binding.Generation
    CodeRoot   = $normalized['CodeRoot']
    StateRoot  = $normalized['StateRoot']
    BackupPath = $backupPath
    ProductionActions = 0
}
