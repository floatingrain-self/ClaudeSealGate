<#
.SYNOPSIS
    ClaudeGuard 封印级联更新（Reseal）。

.DESCRIPTION
    把切换/迁移时必须按序完成的封印更新固化成一次事务：

      第 1 层  模块封印      guard-settings.json 的 8 个 *ModuleHash
      第 2 层  清单摘要      protected-claude.json 的 ModuleHashes + Sources
      第 3 层  准入门        protection-admission.json 的 ClaudeHash / FirefoxHash

    顺序不能颠倒：第 2 层改变 protected-claude.json 的字节，第 3 层的
    ClaudeHash 正是该文件的 SHA256。先改第 3 层就会立刻报
    'Manifest generation mismatch'。

    设计约束（与 M1-M4 的既有边界一致）：
      - 只读 CodeRoot 计算摘要，只写 TrustRoot 的清单文件。
      - 不碰 StateRoot、不碰生产目录、不碰计划任务、不启动/停止任何守卫进程。
      - 默认 DRY-RUN：必须显式 -Apply 才落盘。
      - 落盘前把清单备份到 TrustRoot 下的 reseal-backup-<utc>。
      - 每层写完立即回读校验，任一层失败即停止，不继续下一层。
      - 保持原文件的 BOM 与 CRLF / 4 空格缩进格式，避免无谓的字节漂移。

.PARAMETER CodeRoot
    代码根（只读）。摘要从这里计算。

.PARAMETER TrustRoot
    信任根（写入）。清单文件所在目录。

.PARAMETER Apply
    真正落盘。省略时只做差异报告。

.PARAMETER SkipBackup
    跳过备份。仅用于已确认可丢弃的合成目录；生产切换不要用。

.EXAMPLE
    .\Reseal.ps1 -CodeRoot C:\...\m4\code -TrustRoot C:\...\m4\trust

.EXAMPLE
    .\Reseal.ps1 -CodeRoot C:\...\m4\code -TrustRoot C:\...\m4\trust -Apply
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$CodeRoot,
    [Parameter(Mandatory=$true)][string]$TrustRoot,
    [switch]$Apply,
    [switch]$SkipBackup
)

$ErrorActionPreference = 'Stop'

# ---------------------------------------------------------------- 常量

# 封印清单从 config/seal-manifest.json 读，不在本脚本内重复定义。
# 新增模块时只改那个文件，Setup.ps1 与本脚本自动同步。
$script:SealManifestPath = Join-Path (Split-Path $PSScriptRoot -Parent) 'config\seal-manifest.json'
if (-not (Test-Path -LiteralPath $script:SealManifestPath -PathType Leaf)) {
    throw ('Seal manifest missing: ' + $script:SealManifestPath)
}
$script:SealManifest = Get-Content -LiteralPath $script:SealManifestPath -Raw -Encoding UTF8 | ConvertFrom-Json

# 第 1 层：guard-settings.json 字段 -> CodeRoot 下的文件名。
$script:Layer1Map = [ordered]@{}
foreach ($prop in $script:SealManifest.Layer1.Fields.PSObject.Properties) {
    $script:Layer1Map[$prop.Name] = [string]$prop.Value
}

# 第 2 层：protected-claude.json 的 ModuleHashes 与 Sources 条目。
$script:Layer2ModuleHashes = @($script:SealManifest.Layer2.ModuleHashes)
$script:Layer2Sources      = @($script:SealManifest.Layer2.Sources)

if ($script:Layer1Map.Count -eq 0) { throw 'Seal manifest has no Layer1 fields' }
if ($script:Layer2ModuleHashes.Count -eq 0) { throw 'Seal manifest has no Layer2 module hashes' }
if ($script:Layer2Sources.Count -eq 0) { throw 'Seal manifest has no Layer2 sources' }

$script:SettingsFile         = 'guard-settings.json'
$script:ManifestFile         = 'protected-claude.json'
$script:FirefoxFile          = 'protected-firefox.json'
$script:GateFile             = 'protection-admission.json'
$script:PolicyFile           = 'admission-policy.json'
$script:ContinuityPolicyFile = 'guard-continuity-policy.json'

# ---------------------------------------------------------------- 工具

function Get-ResealNormPath([string]$Path) {
    $full = [IO.Path]::GetFullPath($Path)
    if ($full -cmatch '^[A-Za-z]:\\$') { return $full }
    return $full.TrimEnd('\')
}

function Assert-ResealSafeAncestors([string]$Path) {
    $cursor = Get-ResealNormPath $Path
    if ([string]::IsNullOrWhiteSpace($cursor)) { throw 'Path is empty' }
    $guard = 0
    while ($cursor -and $guard -lt 64) {
        $guard++
        if (Test-Path -LiteralPath $cursor) {
            $it = Get-Item -LiteralPath $cursor -Force -ErrorAction Stop
            if (($it.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw ("Reparse point refused: $cursor")
            }
        }
        $parent = [IO.Path]::GetDirectoryName($cursor)
        if (-not $parent -or $parent -ceq $cursor) { break }
        $cursor = $parent
    }
}

if (-not ('ClaudeResealFileProbe' -as [type])) {
    Add-Type -ErrorAction Stop -TypeDefinition @'
using System;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

public static class ClaudeResealFileProbe {
    [StructLayout(LayoutKind.Sequential)]
    struct BY_HANDLE_FILE_INFORMATION {
        public uint FileAttributes;
        public System.Runtime.InteropServices.ComTypes.FILETIME CreationTime;
        public System.Runtime.InteropServices.ComTypes.FILETIME LastAccessTime;
        public System.Runtime.InteropServices.ComTypes.FILETIME LastWriteTime;
        public uint VolumeSerialNumber;
        public uint FileSizeHigh;
        public uint FileSizeLow;
        public uint NumberOfLinks;
        public uint FileIndexHigh;
        public uint FileIndexLow;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern SafeFileHandle CreateFile(
        string lpFileName, uint dwDesiredAccess, uint dwShareMode,
        IntPtr lpSecurityAttributes, uint dwCreationDisposition,
        uint dwFlagsAndAttributes, IntPtr hTemplateFile);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool GetFileInformationByHandle(SafeFileHandle hFile, out BY_HANDLE_FILE_INFORMATION info);

    public static void AssertRegularFile(string path, bool allowMissing) {
        string full = Path.GetFullPath(path);
        using (var h = CreateFile(full, 0, 7, IntPtr.Zero, 3, 0x02200000, IntPtr.Zero)) {
            if (h.IsInvalid) {
                int err = Marshal.GetLastWin32Error();
                if (allowMissing && (err == 2 || err == 3)) { return; }
                throw new IOException("Unreadable target: " + full, unchecked((int)(0x80070000u | (uint)err)));
            }
            BY_HANDLE_FILE_INFORMATION info;
            if (!GetFileInformationByHandle(h, out info)) {
                throw new IOException("Inspect failed: " + full);
            }
            if ((info.FileAttributes & 0x400u) != 0) {
                throw new InvalidOperationException("Refusing non-regular or linked target: " + full);
            }
            if ((info.FileAttributes & 0x10u) != 0) {
                throw new InvalidOperationException("Refusing directory target: " + full);
            }
            if (info.NumberOfLinks > 1u) {
                throw new InvalidOperationException("Hard-linked target refused: " + full);
            }
        }
    }
}
'@
}

function Assert-ResealRegularFile([string]$Path, [switch]$AllowMissing) {
    $parent = [IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($Path))
    if ($parent) { Assert-ResealSafeAncestors $parent }
    [ClaudeResealFileProbe]::AssertRegularFile($Path, [bool]$AllowMissing)
}

function Write-Step([string]$Text) { Write-Host ''; Write-Host "=== $Text ===" -ForegroundColor Cyan }
function Write-Ok([string]$Text)   { Write-Host "  [OK]   $Text" -ForegroundColor Green }
function Write-Chg([string]$Text)  { Write-Host "  [CHG]  $Text" -ForegroundColor Yellow }
function Write-Bad([string]$Text)  { Write-Host "  [FAIL] $Text" -ForegroundColor Red }
function Write-Inf([string]$Text)  { Write-Host "  $Text" }

function Get-Sha256([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "Missing file: $Path"
    }
    (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash
}

# 读取 JSON：显式 UTF8，容忍 BOM。
function Read-JsonFile([string]$Path) {
    $text = [IO.File]::ReadAllText($Path, [Text.Encoding]::UTF8)
    if ([string]::IsNullOrWhiteSpace($text)) { throw "Empty JSON file: $Path" }
    $text | ConvertFrom-Json
}

function Test-ResealFileHasBom([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $false }
    $raw = [IO.File]::ReadAllBytes($Path)
    return ($raw.Length -ge 3 -and $raw[0] -eq 0xEF -and $raw[1] -eq 0xBB -and $raw[2] -eq 0xBF)
}

function ConvertTo-ResealJsonBytes($Object, [bool]$UseBom) {
    $json = $Object | ConvertTo-Json -Depth 24
    if (-not $json.EndsWith("`r`n")) { $json += "`r`n" }
    $enc = New-Object Text.UTF8Encoding($UseBom)
    $preamble = $enc.GetPreamble()
    $body = $enc.GetBytes($json)
    if ($preamble.Length -eq 0) { return $body }
    $all = New-Object byte[] ($preamble.Length + $body.Length)
    [Buffer]::BlockCopy($preamble, 0, $all, 0, $preamble.Length)
    [Buffer]::BlockCopy($body, 0, $all, $preamble.Length, $body.Length)
    return $all
}

function Get-ResealBytesSha256([byte[]]$Bytes) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        return ([BitConverter]::ToString($sha.ComputeHash($Bytes))).Replace('-', '')
    } finally {
        $sha.Dispose()
    }
}

# 写回 JSON：保持原文件 BOM 策略与 CRLF + 4 空格缩进。
# PS5.1 的 ConvertTo-Json 输出格式与本项目现有清单一致（4 空格、键值双空格），
# 因此只需补回 BOM 与结尾 CRLF，不做任何文本重排。
function Write-JsonFile([string]$Path, $Object, $UseBom = $null, [switch]$CreateNew) {
    Assert-ResealRegularFile $Path -AllowMissing
    $hadBom = $false
    if ($null -ne $UseBom) {
        $hadBom = [bool]$UseBom
    } elseif (Test-Path -LiteralPath $Path -PathType Leaf) {
        $hadBom = Test-ResealFileHasBom $Path
    }
    if (-not $CreateNew -and (Test-Path -LiteralPath $Path)) {
        $existing = Get-Item -LiteralPath $Path -Force
        if ($existing.PSIsContainer -or ($existing.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw ('Refusing non-regular or linked target: ' + $Path)
        }
        Assert-ResealRegularFile $Path
    }
    $bytes = ConvertTo-ResealJsonBytes $Object $hadBom
    $mode = if ($CreateNew) { [IO.FileMode]::CreateNew } else { [IO.FileMode]::Create }
    $fs = [IO.File]::Open($Path, $mode, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try {
        $fs.Write($bytes, 0, $bytes.Length)
        $fs.Flush($true)
    } finally {
        $fs.Dispose()
    }
}

function Restore-FileBytesAtomic([string]$Path, [byte[]]$Bytes) {
    Assert-ResealRegularFile $Path -AllowMissing
    $dir = [IO.Path]::GetDirectoryName($Path)
    $tmp = Join-Path $dir ('.reseal-restore-' + $PID + '-' + [guid]::NewGuid().ToString('N') + '.tmp')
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

# 原子写：先检测目标 BOM 策略并写同目录独占临时文件，再 File.Replace 替换。避免中途失败留下半截清单。
function Write-JsonFileAtomic([string]$Path, $Object) {
    Assert-ResealRegularFile $Path -AllowMissing
    if (Test-Path -LiteralPath $Path) {
        $existing = Get-Item -LiteralPath $Path -Force
        if ($existing.PSIsContainer -or ($existing.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw ('Refusing non-regular or linked target: ' + $Path)
        }
        Assert-ResealRegularFile $Path
    }
    $hadBom = $false
    if (Test-Path -LiteralPath $Path -PathType Leaf) {
        $raw = [IO.File]::ReadAllBytes($Path)
        $hadBom = ($raw.Length -ge 3 -and $raw[0] -eq 0xEF -and $raw[1] -eq 0xBB -and $raw[2] -eq 0xBF)
    }
    $dir = [IO.Path]::GetDirectoryName($Path)
    $tmp = Join-Path $dir ('.reseal-' + $PID + '-' + [guid]::NewGuid().ToString('N') + '.tmp')
    try {
        Write-JsonFile $tmp $Object -UseBom $hadBom -CreateNew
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

# ---------------------------------------------------------------- 前置检查

Write-Step '0. 前置检查'

if (-not (Test-Path -LiteralPath $CodeRoot -PathType Container)) { throw "CodeRoot not found: $CodeRoot" }
if (-not (Test-Path -LiteralPath $TrustRoot -PathType Container)) { throw "TrustRoot not found: $TrustRoot" }

$CodeRoot  = Get-ResealNormPath $CodeRoot
$TrustRoot = Get-ResealNormPath $TrustRoot

if ($TrustRoot -ieq $CodeRoot) { throw 'CodeRoot and TrustRoot must differ' }
if ($TrustRoot.StartsWith($CodeRoot.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) { throw 'TrustRoot must not be inside CodeRoot' }
if ($CodeRoot.StartsWith($TrustRoot.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) { throw 'CodeRoot must not be inside TrustRoot' }

foreach ($p in @($CodeRoot, $TrustRoot)) {
    Assert-ResealSafeAncestors $p
}

$settingsPath   = Join-Path $TrustRoot $script:SettingsFile
$manifestPath   = Join-Path $TrustRoot $script:ManifestFile
$firefoxPath    = Join-Path $TrustRoot $script:FirefoxFile
$gatePath       = Join-Path $TrustRoot $script:GateFile
$policyPath     = Join-Path $TrustRoot $script:PolicyFile
$continuityPath = Join-Path $TrustRoot $script:ContinuityPolicyFile

foreach ($p in @($settingsPath, $manifestPath, $firefoxPath, $gatePath, $policyPath)) {
    if (-not (Test-Path -LiteralPath $p -PathType Leaf)) { throw "Missing trust file: $p" }
    Assert-ResealRegularFile $p
}

$settingsPreview   = Read-JsonFile $settingsPath
$hasContinuityProp = [bool]($settingsPreview.PSObject.Properties['ContinuityPolicyHash'])
$hasContinuityFile = Test-Path -LiteralPath $continuityPath
$trackContinuity   = $hasContinuityProp -or $hasContinuityFile
if ($trackContinuity) {
    if (-not (Test-Path -LiteralPath $continuityPath -PathType Leaf)) { throw "Missing trust file: $continuityPath" }
    Assert-ResealRegularFile $continuityPath
}

Write-Ok "CodeRoot  = $CodeRoot"
Write-Ok "TrustRoot = $TrustRoot"
Write-Inf "模式: $(if ($Apply) { 'APPLY（会写盘）' } else { 'DRY-RUN（只报告，加 -Apply 才写）' })"

$before = [ordered]@{
    $script:SettingsFile = Get-Sha256 $settingsPath
    $script:ManifestFile = Get-Sha256 $manifestPath
    $script:FirefoxFile  = Get-Sha256 $firefoxPath
    $script:GateFile     = Get-Sha256 $gatePath
    $script:PolicyFile   = Get-Sha256 $policyPath
}
if ($trackContinuity) {
    $before[$script:ContinuityPolicyFile] = Get-Sha256 $continuityPath
}
Write-Inf ''
Write-Inf '写前摘要：'
foreach ($k in $before.Keys) { Write-Inf ("  {0,-30} {1}" -f $k, $before[$k]) }

# ---------------------------------------------------------------- 第 1 层

Write-Step '1. 模块封印（guard-settings.json）'

$settings = Read-JsonFile $settingsPath
$layer1Changed = 0
$layer1Missing = @()

foreach ($field in $script:Layer1Map.Keys) {
    $fileName = $script:Layer1Map[$field]
    $filePath = Join-Path $CodeRoot $fileName

    if (-not (Test-Path -LiteralPath $filePath -PathType Leaf)) {
        $layer1Missing += "$field -> $fileName"
        Write-Bad "$field : 缺文件 $fileName"
        continue
    }

    $actual  = Get-Sha256 $filePath
    $prop    = $settings.PSObject.Properties[$field]
    $current = if ($prop -and $null -ne $prop.Value) { [string]$prop.Value } else { '' }

    if ($current -ceq $actual) {
        Write-Inf "$field : 一致"
        continue
    }

    $oldShow = if ([string]::IsNullOrWhiteSpace($current)) { '(空)' } elseif ($current.Length -gt 16) { $current.Substring(0,16) } else { $current }
    $newShow = if ($actual.Length -gt 16) { $actual.Substring(0,16) } else { $actual }
    Write-Chg ("{0} : {1} -> {2}" -f $field, $oldShow, $newShow)
    $settings | Add-Member -NotePropertyName $field -NotePropertyValue $actual -Force
    $layer1Changed++
}

if ($layer1Missing.Count -gt 0) {
    throw ("第 1 层有 $($layer1Missing.Count) 个封印字段找不到对应文件，拒绝继续：`n  " + ($layer1Missing -join "`n  "))
}

$continuityActual = ''
if ($trackContinuity) {
    $continuityActual = Get-Sha256 $continuityPath
    $contProp = $settings.PSObject.Properties['ContinuityPolicyHash']
    $contCurrent = if ($contProp -and $null -ne $contProp.Value) { [string]$contProp.Value } else { '' }
    if ($contCurrent -ceq $continuityActual) {
        Write-Inf 'ContinuityPolicyHash : 一致'
    } else {
        $oldContShow = if ([string]::IsNullOrWhiteSpace($contCurrent)) { '(空)' } elseif ($contCurrent.Length -gt 16) { $contCurrent.Substring(0,16) } else { $contCurrent }
        Write-Chg ("ContinuityPolicyHash : {0} -> {1}" -f $oldContShow, $continuityActual.Substring(0,16))
        $settings | Add-Member -NotePropertyName ContinuityPolicyHash -NotePropertyValue $continuityActual -Force
        $layer1Changed++
    }
}

Write-Inf ''
Write-Inf "第 1 层需更新: $layer1Changed / $($script:Layer1Map.Count)"

# 策略哈希是独立封印，不属于级联，但必须一致，否则后续准入必然失败。
$policyActual = Get-Sha256 $policyPath
if ($settings.AdmissionPolicyHash -cne $policyActual) {
    throw "AdmissionPolicyHash 与 admission-policy.json 实际摘要不符。这是策略文件被改动，不是级联更新能修的：`n  清单: $($settings.AdmissionPolicyHash)`n  实际: $policyActual"
}
Write-Ok 'AdmissionPolicyHash 与 admission-policy.json 一致'

# ---------------------------------------------------------------- 第 2 层

Write-Step '2. 清单摘要（protected-claude.json）'

$manifest = Read-JsonFile $manifestPath
$layer2ModuleChanged = 0
$layer2SourceChanged = 0

if (-not $manifest.PSObject.Properties['ModuleHashes'] -or $null -eq $manifest.ModuleHashes) {
    throw 'protected-claude.json 缺少 ModuleHashes 节点'
}
foreach ($name in $script:Layer2ModuleHashes) {
    $filePath = Join-Path $CodeRoot $name
    if (-not (Test-Path -LiteralPath $filePath -PathType Leaf)) {
        throw "第 2 层 ModuleHashes 指向缺失文件: $name"
    }
    $actual  = Get-Sha256 $filePath
    $modProp = $manifest.ModuleHashes.PSObject.Properties[$name]
    $current = if ($modProp -and $null -ne $modProp.Value) { [string]$modProp.Value } else { '' }
    if ($current -ceq $actual) { continue }
    $oldShow = if ([string]::IsNullOrWhiteSpace($current)) { '(空)' } elseif ($current.Length -gt 16) { $current.Substring(0,16) } else { $current }
    $newShow = if ($actual.Length -gt 16) { $actual.Substring(0,16) } else { $actual }
    Write-Chg ("ModuleHashes.{0} : {1} -> {2}" -f $name, $oldShow, $newShow)
    $manifest.ModuleHashes | Add-Member -NotePropertyName $name -NotePropertyValue $actual -Force
    $layer2ModuleChanged++
}

$oldSources = @{}
foreach ($row in @($manifest.Sources)) {
    if (-not $row) { continue }
    $n = [string]$row.Name
    if (-not [string]::IsNullOrWhiteSpace($n) -and -not $oldSources.ContainsKey($n)) {
        $oldSources[$n] = [string]$row.Hash
    }
}
$newSources = New-Object System.Collections.Generic.List[object]
$seenSource = @{}
foreach ($name in $script:Layer2Sources) {
    if ($seenSource.ContainsKey($name)) { throw "seal-manifest Layer2.Sources 中重复条目: $name" }
    $seenSource[$name] = $true

    $filePath = Join-Path $CodeRoot $name
    if (-not (Test-Path -LiteralPath $filePath -PathType Leaf)) {
        throw "第 2 层 Sources 指向缺失文件: $name"
    }
    $actual = Get-Sha256 $filePath
    $newSources.Add([pscustomobject]@{ Name = $name; Hash = $actual })
    if (-not $oldSources.ContainsKey($name)) {
        Write-Chg ("Sources.{0} : (新增) -> {1}" -f $name, $actual.Substring(0,16))
        $layer2SourceChanged++
    } elseif ($oldSources[$name] -cne $actual) {
        $oldShow = if ([string]::IsNullOrWhiteSpace($oldSources[$name])) { '(空)' } elseif ($oldSources[$name].Length -gt 16) { $oldSources[$name].Substring(0,16) } else { $oldSources[$name] }
        Write-Chg ("Sources.{0} : {1} -> {2}" -f $name, $oldShow, $actual.Substring(0,16))
        $layer2SourceChanged++
    }
}
if ($oldSources.Count -ne $script:Layer2Sources.Count -or $layer2SourceChanged -gt 0) {
    foreach ($k in $oldSources.Keys) {
        if (-not $seenSource.ContainsKey($k)) {
            Write-Chg ("Sources.{0} : (移除多余项)" -f $k)
            if ($layer2SourceChanged -eq 0) { $layer2SourceChanged++ }
        }
    }
    $manifest | Add-Member -NotePropertyName Sources -NotePropertyValue ($newSources.ToArray()) -Force
}

$firefox = Read-JsonFile $firefoxPath
$fxProxyPath = Join-Path $CodeRoot 'FirefoxProxy.ps1'
$fxProxyActual = Get-Sha256 $fxProxyPath
$fxProxyProp = $firefox.PSObject.Properties['ProxyModuleHash']
$fxProxyCurrent = if ($fxProxyProp -and $null -ne $fxProxyProp.Value) { [string]$fxProxyProp.Value } else { '' }
$layer2FirefoxChanged = 0
if ($fxProxyCurrent -cne $fxProxyActual) {
    $oldFxShow = if ([string]::IsNullOrWhiteSpace($fxProxyCurrent)) { '(空)' } elseif ($fxProxyCurrent.Length -gt 16) { $fxProxyCurrent.Substring(0,16) } else { $fxProxyCurrent }
    Write-Chg ("protected-firefox.ProxyModuleHash : {0} -> {1}" -f $oldFxShow, $fxProxyActual.Substring(0,16))
    $firefox | Add-Member -NotePropertyName ProxyModuleHash -NotePropertyValue $fxProxyActual -Force
    $layer2FirefoxChanged = 1
} else {
    Write-Inf 'protected-firefox.ProxyModuleHash : 一致'
}

Write-Inf ''
Write-Inf "第 2 层 ModuleHashes 需更新: $layer2ModuleChanged / $($script:Layer2ModuleHashes.Count)"
Write-Inf "第 2 层 Sources 需更新: $layer2SourceChanged / $($script:Layer2Sources.Count)"
Write-Inf "第 2 层 Firefox ProxyModuleHash 需更新: $layer2FirefoxChanged / 1"

# ---------------------------------------------------------------- 预演第 3 层

Write-Step '3. 准入门（protection-admission.json）— 预演'

$gate = Read-JsonFile $gatePath

# 第 3 层的 ClaudeHash 是 protected-claude.json 的字节摘要。
# 第 2 层一旦改动，这里必然变化，所以必须在第 2 层之后计算。
# 预演用与正式写入完全相同的内存编码逻辑计算字节摘要，不触及系统临时目录。
# 第 3 层：只有在第 2 层实际需改写对应清单时，才按本脚本序列化字节预演；
# 否则直接取磁盘现存文件摘要，避免与 GuardEnrollment（无尾随 CRLF）等合规写盘产生虚假差异。
if ($layer2ModuleChanged -gt 0 -or $layer2SourceChanged -gt 0) {
    $futureClaudeHash = Get-ResealBytesSha256 (ConvertTo-ResealJsonBytes $manifest (Test-ResealFileHasBom $manifestPath))
} else {
    $futureClaudeHash = Get-Sha256 $manifestPath
}
if ($layer2FirefoxChanged -gt 0) {
    $futureFirefoxHash = Get-ResealBytesSha256 (ConvertTo-ResealJsonBytes $firefox (Test-ResealFileHasBom $firefoxPath))
} else {
    $futureFirefoxHash = Get-Sha256 $firefoxPath
}

$gateChanged = 0
$curClaudeShow = if ([string]::IsNullOrWhiteSpace([string]$gate.ClaudeHash)) { '(空)' } elseif (([string]$gate.ClaudeHash).Length -gt 16) { ([string]$gate.ClaudeHash).Substring(0,16) } else { [string]$gate.ClaudeHash }
if ($gate.ClaudeHash -cne $futureClaudeHash) {
    Write-Chg ("ClaudeHash  : {0} -> {1}" -f $curClaudeShow, $futureClaudeHash.Substring(0,16))
    $gateChanged++
} else {
    Write-Inf 'ClaudeHash  : 一致'
}
$curFxShow = if ([string]::IsNullOrWhiteSpace([string]$gate.FirefoxHash)) { '(空)' } elseif (([string]$gate.FirefoxHash).Length -gt 16) { ([string]$gate.FirefoxHash).Substring(0,16) } else { [string]$gate.FirefoxHash }
if ($gate.FirefoxHash -cne $futureFirefoxHash) {
    Write-Chg ("FirefoxHash : {0} -> {1}" -f $curFxShow, $futureFirefoxHash.Substring(0,16))
    $gateChanged++
} else {
    Write-Inf 'FirefoxHash : 一致'
}
if ($gate.PolicyHash -cne $policyActual) {
    throw "准入门 PolicyHash 与 admission-policy.json 不符：`n  门: $($gate.PolicyHash)`n  实际: $policyActual"
}
Write-Ok 'PolicyHash 一致'

# ExpectedCount 必须与两份清单实际枚举出的程序数一致，否则准入报
# 'Approval generation count differs'。
$expectedCount = @($manifest.Programs).Count + @((Read-JsonFile $firefoxPath).Rules | Where-Object { $_.Role -eq 'Browser' }).Count
Write-Inf "ExpectedCount: 门内 $($gate.ExpectedCount) / 清单枚举 $expectedCount"
if ($gate.ExpectedCount -ne $expectedCount) {
    Write-Bad 'ExpectedCount 与清单枚举不一致，本次不予修正（属于清单内容变更，不是封印刷新）'
    throw "ExpectedCount 不匹配：门 $($gate.ExpectedCount) vs 清单 $expectedCount"
}

Write-Inf ''
Write-Inf "第 3 层需更新: $gateChanged / 2"

# ---------------------------------------------------------------- 汇总

Write-Step '汇总'

$totalChanges = $layer1Changed + $layer2ModuleChanged + $layer2SourceChanged + $layer2FirefoxChanged + $gateChanged
Write-Inf "第 1 层 模块封印      : $layer1Changed"
Write-Inf "第 2 层 ModuleHashes  : $layer2ModuleChanged"
Write-Inf "第 2 层 Sources       : $layer2SourceChanged"
Write-Inf "第 2 层 Firefox 模块  : $layer2FirefoxChanged"
Write-Inf "第 3 层 准入门        : $gateChanged"
Write-Inf "合计变更字段          : $totalChanges"

if ($totalChanges -eq 0) {
    Write-Host ''
    Write-Host '封印已是最新，无需写入。' -ForegroundColor Green
    return [pscustomobject]@{
        Applied = $false
        Reason  = 'already-current'
        Changes = 0
        Before  = $before
        After   = $before
    }
}

if (-not $Apply) {
    Write-Host ''
    Write-Host 'DRY-RUN：未写入任何文件。加 -Apply 执行。' -ForegroundColor Yellow
    return [pscustomobject]@{
        Applied = $false
        Reason  = 'dry-run'
        Changes = $totalChanges
        Before  = $before
        After   = $null
    }
}

# ---------------------------------------------------------------- 备份

Write-Step '4. 备份'

$backupDir = $null
if (-not $SkipBackup) {
    $stamp = [datetime]::UtcNow.ToString('yyyyMMdd-HHmmssfff') + '-' + [guid]::NewGuid().ToString('N').Substring(0,8)
    $backupDir = Join-Path $TrustRoot ("reseal-backup-$stamp")
    if (Test-Path -LiteralPath $backupDir) {
        $bi = Get-Item -LiteralPath $backupDir -Force
        if (($bi.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw "Reparse point refused: $backupDir" }
    }
    $null = [IO.Directory]::CreateDirectory($backupDir)
    $names = @($script:SettingsFile, $script:ManifestFile, $script:FirefoxFile, $script:GateFile, $script:PolicyFile)
    if ($trackContinuity) { $names += $script:ContinuityPolicyFile }
    foreach ($name in $names) {
        Copy-Item -LiteralPath (Join-Path $TrustRoot $name) -Destination (Join-Path $backupDir $name) -Force
    }
    $backupIndex = [ordered]@{ CreatedUtc = [datetime]::UtcNow.ToString('o'); Files = [ordered]@{} }
    foreach ($name in $names) {
        $backupIndex.Files[$name] = Get-Sha256 (Join-Path $backupDir $name)
    }
    Write-JsonFile (Join-Path $backupDir 'backup-index.json') $backupIndex
    Write-Ok "备份目录: $backupDir"
} else {
    Write-Inf '已按 -SkipBackup 跳过备份'
}

# ---------------------------------------------------------------- 落盘（严格按序，含失败自动回滚）

Write-Step '5. 落盘（严格按序）'

$rollbackBytes = [ordered]@{
    $settingsPath = [IO.File]::ReadAllBytes($settingsPath)
    $manifestPath = [IO.File]::ReadAllBytes($manifestPath)
    $firefoxPath  = [IO.File]::ReadAllBytes($firefoxPath)
    $gatePath     = [IO.File]::ReadAllBytes($gatePath)
}
$writtenPaths = New-Object System.Collections.Generic.List[string]

$afterSettings = $null
$afterManifest = $null
$afterGate     = $null
$after         = $null

try {
    if ($layer1Changed -gt 0) {
        $writtenPaths.Add($settingsPath)
        Write-JsonFileAtomic $settingsPath $settings
        $afterSettings = Get-Sha256 $settingsPath
        if ($afterSettings -ceq $before[$script:SettingsFile]) {
            throw '第 1 层写入后摘要未变，写入未生效'
        }
        Write-Ok "第 1 层已写: $afterSettings"
    } else {
        $afterSettings = Get-Sha256 $settingsPath
        Write-Inf "第 1 层未变，跳过写盘: $afterSettings"
    }

    $verify1 = Read-JsonFile $settingsPath
    foreach ($field in $script:Layer1Map.Keys) {
        $expect = Get-Sha256 (Join-Path $CodeRoot $script:Layer1Map[$field])
        if ([string]$verify1.$field -cne $expect) {
            throw "第 1 层回读失败: $field 与 $($script:Layer1Map[$field]) 实际摘要不符"
        }
    }
    if ($trackContinuity) {
        if ([string]$verify1.ContinuityPolicyHash -cne $continuityActual) {
            throw '第 1 层回读失败: ContinuityPolicyHash 与 guard-continuity-policy.json 实际摘要不符'
        }
    }
    Write-Ok '第 1 层回读通过'

    if ($layer2ModuleChanged -gt 0 -or $layer2SourceChanged -gt 0) {
        $writtenPaths.Add($manifestPath)
        Write-JsonFileAtomic $manifestPath $manifest
        $afterManifest = Get-Sha256 $manifestPath
        Write-Ok "第 2 层已写: $afterManifest"
    } else {
        $afterManifest = Get-Sha256 $manifestPath
        Write-Inf "第 2 层未变，跳过写盘: $afterManifest"
    }

    $verify2 = Read-JsonFile $manifestPath
    foreach ($name in $script:Layer2ModuleHashes) {
        $expect = Get-Sha256 (Join-Path $CodeRoot $name)
        if ([string]$verify2.ModuleHashes.$name -cne $expect) {
            throw "第 2 层回读失败: ModuleHashes.$name 不符"
        }
    }
    foreach ($row in @($verify2.Sources)) {
        $expect = Get-Sha256 (Join-Path $CodeRoot ([string]$row.Name))
        if ([string]$row.Hash -cne $expect) {
            throw "第 2 层回读失败: Sources.$($row.Name) 不符"
        }
    }
    Write-Ok '第 2 层回读通过'

    # 第 2b 层：若 protected-firefox.json 的 ProxyModuleHash 需更新，须在重算第 3 层前落盘并回读校验。
    if ($layer2FirefoxChanged -gt 0) {
        $writtenPaths.Add($firefoxPath)
        Write-JsonFileAtomic $firefoxPath $firefox
        $verifyFx = Read-JsonFile $firefoxPath
        if ([string]$verifyFx.ProxyModuleHash -cne (Get-Sha256 $fxProxyPath)) {
            throw '第 2 层回读失败: protected-firefox ProxyModuleHash 不符'
        }
        Write-Ok '第 2 层 protected-firefox ProxyModuleHash 回读通过'
    }

    # 第 3 层：用真实落盘后的摘要，而不是预演值。
    if ($gateChanged -gt 0) {
        $gate.ClaudeHash  = $afterManifest
        $gate.FirefoxHash = Get-Sha256 $firefoxPath
        $writtenPaths.Add($gatePath)
        Write-JsonFileAtomic $gatePath $gate
        $afterGate = Get-Sha256 $gatePath
        Write-Ok "第 3 层已写: $afterGate"
    } else {
        $afterGate = Get-Sha256 $gatePath
        Write-Inf "第 3 层未变，跳过写盘: $afterGate"
    }

    $verify3 = Read-JsonFile $gatePath
    if ([string]$verify3.ClaudeHash -cne $afterManifest) {
        throw '第 3 层回读失败: ClaudeHash 与 protected-claude.json 实际摘要不符'
    }
    if ([string]$verify3.FirefoxHash -cne (Get-Sha256 $firefoxPath)) {
        throw '第 3 层回读失败: FirefoxHash 不符'
    }
    Write-Ok '第 3 层回读通过'

    # ---------------------------------------------------------------- 终检

    Write-Step '6. 终检'

    $after = [ordered]@{
        $script:SettingsFile = $afterSettings
        $script:ManifestFile = $afterManifest
        $script:FirefoxFile  = Get-Sha256 $firefoxPath
        $script:GateFile     = $afterGate
        $script:PolicyFile   = Get-Sha256 $policyPath
    }
    if ($trackContinuity) {
        $after[$script:ContinuityPolicyFile] = Get-Sha256 $continuityPath
    }
    foreach ($k in $after.Keys) {
        $mark = if ($after[$k] -ceq $before[$k]) { '未变' } else { '已变' }
        Write-Inf ("{0,-30} {1}  {2}" -f $k, $after[$k], $mark)
    }

    if ($after[$script:PolicyFile] -cne $before[$script:PolicyFile]) { throw 'admission-policy.json 被意外修改' }
    if ($trackContinuity -and $after[$script:ContinuityPolicyFile] -cne $before[$script:ContinuityPolicyFile]) { throw 'guard-continuity-policy.json 被意外修改' }
    if ($layer2FirefoxChanged -eq 0 -and $after[$script:FirefoxFile] -cne $before[$script:FirefoxFile]) { throw 'protected-firefox.json 被意外修改' }
} catch {
    $primaryError = $_.Exception.Message
    $restoreErrors = New-Object System.Collections.Generic.List[string]
    for ($idx = $writtenPaths.Count - 1; $idx -ge 0; $idx--) {
        $rp = $writtenPaths[$idx]
        if (-not $rollbackBytes.Contains($rp)) { continue }
        try {
            Restore-FileBytesAtomic $rp $rollbackBytes[$rp]
        } catch {
            $restoreErrors.Add($rp + ': ' + $_.Exception.Message)
        }
    }
    if ($restoreErrors.Count -eq 0) {
        Write-Bad ("落盘失败，已自动回滚 $($writtenPaths.Count) 个已写入清单: $primaryError")
        throw $primaryError
    }
    $combined = $primaryError + ' | rollback failed: ' + ($restoreErrors -join '; ')
    Write-Bad $combined
    throw $combined
}

Write-Host ''
Write-Host '封印级联更新完成。' -ForegroundColor Green
if ($backupDir) { Write-Host "回退：把 $backupDir 下的清单文件复制回 TrustRoot。" -ForegroundColor DarkGray }

[pscustomobject]@{
    Applied    = $true
    Reason     = 'applied'
    Changes    = $totalChanges
    Layer1     = $layer1Changed
    Layer2Hash = $layer2ModuleChanged
    Layer2Src  = $layer2SourceChanged
    Layer3     = $gateChanged
    Backup     = $backupDir
    Before     = $before
    After      = $after
}
