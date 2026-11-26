# 安装绑定：把发布包与机器安装关系分开核验。
# 无顶层副作用。绑定文件由安装事务生成，守卫启动时校验。
# 绑定不匹配或缺失时拒绝启动，不回退任何默认根。
# 不在顶层启用 StrictMode，避免通过 dot-source 动态继承到调用方模块。

$script:CGInstallBindingSchema = 1

function Get-CGInstallBindingDigest {
    <#
    绑定摘要：对规范化后的绑定字段做 SHA256。
    任何字段变化都会改变摘要，用于检测篡改。
    #>
    param([Parameter(Mandatory=$true)]$Binding)
    $canon = @(
        'schema=' + $script:CGInstallBindingSchema
        'install=' + ([string]$Binding.InstallId).ToLowerInvariant()
        'owner=' + [string]$Binding.OwnerSid
        'release=' + [string]$Binding.ReleaseId
        'generation=' + ([string]$Binding.Generation).ToLowerInvariant()
        'code=' + ([string]$Binding.CodeRoot).ToLowerInvariant()
        'trust=' + ([string]$Binding.TrustRoot).ToLowerInvariant()
        'state=' + ([string]$Binding.StateRoot).ToLowerInvariant()
        'user=' + ([string]$Binding.UserDataRoot).ToLowerInvariant()
        'package=' + ([string]$Binding.PackageId).ToLowerInvariant()
    ) -join "`n"
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        return ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($canon)))).Replace('-','')
    } finally { $sha.Dispose() }
}

function Get-CGBindingNormPath([string]$Path) {
    $full = [IO.Path]::GetFullPath($Path)
    if ($full -cmatch '^[A-Za-z]:\\$') { return $full }
    return $full.TrimEnd('\')
}
function Initialize-CGBindingFileProbe {
    if ('ClaudeBindingFileProbe' -as [type]) { return }
    Add-Type -ErrorAction Stop -TypeDefinition @'
using System;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
public static class ClaudeBindingFileProbe {
    [StructLayout(LayoutKind.Sequential)]
    struct FILEINFO {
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
    static extern SafeFileHandle CreateFile(string name, uint access, uint share, IntPtr sa, uint disp, uint flags, IntPtr tpl);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool GetFileInformationByHandle(SafeFileHandle h, out FILEINFO info);
    public static void CheckRegularFile(string path, bool allowMissing) {
        string full = Path.GetFullPath(path);
        using (var h = CreateFile(full, 0, 7, IntPtr.Zero, 3, 0x02200000, IntPtr.Zero)) {
            if (h.IsInvalid) {
                int err = Marshal.GetLastWin32Error();
                if (allowMissing && (err == 2 || err == 3)) return;
                throw new IOException("Unreadable binding target: " + full, unchecked((int)(0x80070000u | (uint)err)));
            }
            FILEINFO info;
            if (!GetFileInformationByHandle(h, out info)) throw new IOException("Inspect binding failed: " + full);
            if ((info.FileAttributes & 0x400u) != 0) throw new InvalidOperationException("Binding file is a reparse point");
            if ((info.FileAttributes & 0x10u) != 0) throw new InvalidOperationException("Binding path is a directory");
            if (info.NumberOfLinks > 1) throw new InvalidOperationException("Hard-linked binding file refused");
        }
    }
    // 在同一句柄上完成属性核验、长度上界与读取：分三次按路径打开会让成员在
    // 检查与读取之间被换成硬链接或超大文件，长度上界也会读到过期的 FileInfo 快照。
    // 使用 share=7 与 BACKUP_SEMANTICS|OPEN_REPARSE_POINT，兼容并发原子替换与目录识别。
    public static byte[] ReadRegularFileBounded(string path, long maxBytes) {
        string full = Path.GetFullPath(path);
        using (var h = CreateFile(full, 0x80000000u, 7, IntPtr.Zero, 3, 0x02200000u, IntPtr.Zero)) {
            if (h.IsInvalid) {
                int err = Marshal.GetLastWin32Error();
                if (err == 2 || err == 3) {
                    throw new FileNotFoundException("Binding file not found: " + full);
                }
                throw new IOException("Unreadable binding target: " + full, unchecked((int)(0x80070000u | (uint)err)));
            }
            FILEINFO info;
            if (!GetFileInformationByHandle(h, out info)) throw new IOException("Inspect binding failed: " + full);
            if ((info.FileAttributes & 0x400u) != 0) throw new InvalidOperationException("Binding file is a reparse point");
            if ((info.FileAttributes & 0x10u) != 0) throw new InvalidOperationException("Binding path is a directory");
            if (info.NumberOfLinks > 1) throw new InvalidOperationException("Hard-linked binding file refused");
            long size = ((long)info.FileSizeHigh << 32) | (long)info.FileSizeLow;
            if (size > maxBytes) throw new InvalidOperationException("Binding file exceeds size bound");
            using (var fs = new FileStream(h, FileAccess.Read))
            using (var ms = new MemoryStream()) {
                var chunk = new byte[4096];
                int n;
                while ((n = fs.Read(chunk, 0, chunk.Length)) > 0) {
                    if (ms.Length + n > maxBytes) {
                        throw new InvalidOperationException("Binding file exceeds size bound");
                    }
                    ms.Write(chunk, 0, n);
                }
                return ms.ToArray();
            }
        }
    }
}
'@
}

function New-CGInstallBinding {
    <#
    生成安装绑定。四根必须两两不同（strict），且都是规范本地绝对路径。
    InstallId 由四根 + OwnerSid 派生，对同一安装稳定。
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)][string]$CodeRoot,
        [Parameter(Mandatory=$true)][string]$TrustRoot,
        [Parameter(Mandatory=$true)][string]$StateRoot,
        [Parameter(Mandatory=$true)][string]$UserDataRoot,
        [Parameter(Mandatory=$true)][string]$PackageId,
        [Parameter(Mandatory=$true)][string]$ReleaseId,
        [string]$Generation = ''
    )

    if ($PackageId -cnotmatch '^[a-f0-9]{32}$') { throw 'PackageId must be 32 lowercase hex' }
    if ($ReleaseId -cnotmatch '^[A-Za-z0-9._-]{1,64}$') { throw 'ReleaseId must be 1-64 safe characters' }

    $code  = Get-CGBindingNormPath $CodeRoot
    $trust = Get-CGBindingNormPath $TrustRoot
    $state = Get-CGBindingNormPath $StateRoot
    $user  = Get-CGBindingNormPath $UserDataRoot

    foreach ($pair in @(@($code,'CodeRoot'),@($trust,'TrustRoot'),@($state,'StateRoot'),@($user,'UserDataRoot'))) {
        if ($pair[0] -cnotmatch '^[A-Za-z]:\\') { throw ($pair[1] + ' must be a local absolute path') }
    }
    # strict：四根两两不同且互相不包含
    $roots = @($code,$trust,$state,$user)
    for ($i = 0; $i -lt 4; $i++) {
        $pi = if ($roots[$i] -cmatch '^[A-Za-z]:\\$') { $roots[$i] } else { $roots[$i] + '\' }
        for ($j = $i + 1; $j -lt 4; $j++) {
            $pj = if ($roots[$j] -cmatch '^[A-Za-z]:\\$') { $roots[$j] } else { $roots[$j] + '\' }
            if ($roots[$i] -ieq $roots[$j] -or
                $roots[$i].StartsWith($pj, [StringComparison]::OrdinalIgnoreCase) -or
                $roots[$j].StartsWith($pi, [StringComparison]::OrdinalIgnoreCase)) {
                throw 'Install roots must be pairwise distinct and non-nested'
            }
        }
    }

    $sid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    if ($sid -cnotmatch '^S-1-[0-9-]+$') { throw 'Owner SID is malformed' }

    $seed = 'install|' + $code.ToLowerInvariant() + '|' + $state.ToLowerInvariant() + '|' + $sid
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $installId = ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($seed)))).Replace('-','').ToLowerInvariant().Substring(0,32)
        if (-not $Generation) {
            $Generation = ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($seed + '|gen|' + $PackageId + '|' + $ReleaseId)))).Replace('-','').ToLowerInvariant()
        }
    } finally { $sha.Dispose() }

    $binding = [pscustomobject]@{
        Schema       = $script:CGInstallBindingSchema
        InstallId    = $installId
        OwnerSid     = $sid
        ReleaseId    = $ReleaseId
        Generation   = $Generation
        PackageId    = $PackageId
        CodeRoot     = $code
        TrustRoot    = $trust
        StateRoot    = $state
        UserDataRoot = $user
        CreatedUtc   = [datetime]::UtcNow.ToString('o')
    }
    $binding | Add-Member -NotePropertyName BindingDigest -NotePropertyValue (Get-CGInstallBindingDigest $binding)
    return $binding
}

function Test-CGInstallBinding {
    <#
    校验安装绑定。返回 @{ Valid; Code; Reason }。
    不抛异常——调用方决定拒绝方式。
    #>
    [CmdletBinding()]
    param(
        $Binding,
        [string]$ExpectedPackageId = '',
        [string]$ExpectedOwnerSid = ''
    )

    try {
        if ($null -eq $Binding) { return [pscustomobject]@{ Valid=$false; Code='binding-missing'; Reason='Install binding is required' } }
        if ((-not ($Binding.Schema -is [int] -or $Binding.Schema -is [long])) -or ([long]$Binding.Schema -ne [long]$script:CGInstallBindingSchema)) {
            return [pscustomobject]@{ Valid=$false; Code='binding-schema'; Reason='Unsupported binding schema' }
        }

        foreach ($n in 'InstallId','OwnerSid','ReleaseId','Generation','PackageId','CodeRoot','TrustRoot','StateRoot','UserDataRoot','BindingDigest') {
            if (-not $Binding.PSObject.Properties[$n] -or [string]::IsNullOrWhiteSpace([string]$Binding.$n)) {
                return [pscustomobject]@{ Valid=$false; Code='binding-incomplete'; Reason=('Missing field: ' + $n) }
            }
        }

        if ([string]$Binding.InstallId -cnotmatch '^[a-f0-9]{32}$') { return [pscustomobject]@{ Valid=$false; Code='binding-installid'; Reason='InstallId malformed' } }
        if ([string]$Binding.OwnerSid -cnotmatch '^S-1-[0-9-]+$') { return [pscustomobject]@{ Valid=$false; Code='binding-owner'; Reason='OwnerSid malformed' } }
        if ([string]$Binding.Generation -cnotmatch '^[a-f0-9]{64}$') { return [pscustomobject]@{ Valid=$false; Code='binding-generation'; Reason='Generation malformed' } }
        if ([string]$Binding.PackageId -cnotmatch '^[a-f0-9]{32}$') { return [pscustomobject]@{ Valid=$false; Code='binding-package'; Reason='PackageId malformed' } }

        # 摘要必须能由当前字段重算出来；不匹配即篡改。
        $recomputed = Get-CGInstallBindingDigest $Binding
        if ($recomputed -cne [string]$Binding.BindingDigest) {
            return [pscustomobject]@{ Valid=$false; Code='binding-tampered'; Reason='Binding digest does not match its fields' }
        }

        # 四根必须两两不同且无包含/相对/正斜杠/流/UNC 越界（并拒绝非盘符根目录末尾反斜杠）
        $roots = @([string]$Binding.CodeRoot,[string]$Binding.TrustRoot,[string]$Binding.StateRoot,[string]$Binding.UserDataRoot)
        for ($i = 0; $i -lt 4; $i++) {
            $ri = $roots[$i]
            if ($ri -match '^[\\/]{2}' -or $ri -cnotmatch '^[A-Za-z]:\\' -or $ri.Contains('/') -or $ri -match '(^|[\\/])\.\.?([\\/]|$)' -or $ri -match '[\r\n\x00]' -or $ri -match ':.*:' -or ($ri.EndsWith('\') -and $ri -cnotmatch '^[A-Za-z]:\\$')) {
                return [pscustomobject]@{ Valid=$false; Code='binding-root'; Reason='Root is not a canonical plain local absolute path' }
            }
            $ni = if ($ri -cmatch '^[A-Za-z]:\\$') { $ri } else { $ri.TrimEnd('\') }
            for ($j = $i + 1; $j -lt 4; $j++) {
                $rj = $roots[$j]
                $nj = if ($rj -cmatch '^[A-Za-z]:\\$') { $rj } else { $rj.TrimEnd('\') }
                if ($ni -ieq $nj -or $ni.StartsWith($nj.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase) -or $nj.StartsWith($ni.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) {
                    return [pscustomobject]@{ Valid=$false; Code='binding-root-collision'; Reason='Install roots must differ and stay distinct' }
                }
            }
        }

        if ($ExpectedPackageId -and [string]$Binding.PackageId -cne $ExpectedPackageId) {
            return [pscustomobject]@{ Valid=$false; Code='binding-package-mismatch'; Reason='Binding belongs to a different package' }
        }
        if ($ExpectedOwnerSid -and [string]$Binding.OwnerSid -cne $ExpectedOwnerSid) {
            return [pscustomobject]@{ Valid=$false; Code='binding-owner-mismatch'; Reason='Binding belongs to a different user' }
        }

        return [pscustomobject]@{ Valid=$true; Code='ok'; Reason='' }
    } catch {
        return [pscustomobject]@{ Valid=$false; Code='binding-error'; Reason=$_.Exception.Message }
    }
}

function Read-CGInstallBinding {
    <#
    从 StateRoot 读绑定文件并校验。
    文件缺失、是链接、超大、或校验失败都返回无效——不回退任何默认根。
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)][string]$StateRoot,
        [string]$ExpectedPackageId = '',
        [string]$ExpectedOwnerSid = ''
    )
    try {
        $cursor = Get-CGBindingNormPath $StateRoot
        $guard = 0
        while ($cursor -and $guard -lt 64) {
            $guard++
            if (Test-Path -LiteralPath $cursor) {
                $ci = Get-Item -LiteralPath $cursor -Force -ErrorAction Stop
                if (($ci.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                    return [pscustomobject]@{ Valid=$false; Code='binding-linked'; Reason=('StateRoot traverses a reparse point: ' + $cursor); Binding=$null }
                }
            }
            $parent = [IO.Path]::GetDirectoryName($cursor)
            if (-not $parent -or $parent -ceq $cursor) { break }
            $cursor = $parent
        }
    } catch {
        return [pscustomobject]@{ Valid=$false; Code='binding-linked'; Reason=$_.Exception.Message; Binding=$null }
    }
    $path = Join-Path $StateRoot 'install-binding.json'
    # 属性核验、长度上界、缺失判定与字节读取必须在同一个句柄上完成：分次按路径检查/打开，
    # 成员可在检查与读取之间被换成硬链接或超大文件，长度上界也会读到过期快照。
    try {
        Initialize-CGBindingFileProbe
        $bytes = [ClaudeBindingFileProbe]::ReadRegularFileBounded($path, 65536)
        $raw = [Text.Encoding]::UTF8.GetString($bytes).TrimStart([char]0xFEFF)
        $binding = $raw | ConvertFrom-Json
    } catch {
        $baseEx = $_.Exception.GetBaseException()
        $msg = $_.Exception.Message
        $code = if ($baseEx -is [IO.FileNotFoundException] -or $msg -match 'not found') { 'binding-missing' }
                elseif ($msg -match 'exceeds size bound') { 'binding-oversized' }
                elseif ($msg -match 'is a directory') { 'binding-invalid' }
                elseif ($msg -match 'reparse point|Hard-linked') { 'binding-linked' }
                else { 'binding-unparsable' }
        return [pscustomobject]@{ Valid=$false; Code=$code; Reason=$msg; Binding=$null }
    }
    $check = Test-CGInstallBinding -Binding $binding -ExpectedPackageId $ExpectedPackageId -ExpectedOwnerSid $ExpectedOwnerSid
    return [pscustomobject]@{ Valid=$check.Valid; Code=$check.Code; Reason=$check.Reason; Binding=$binding }
}

function Write-CGInstallBinding {
    <#
    原子写绑定文件到 StateRoot。排他新建临时文件，避免预占。
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)][string]$StateRoot,
        [Parameter(Mandatory=$true)]$Binding
    )
    $check = Test-CGInstallBinding -Binding $Binding
    if (-not $check.Valid) { throw ('Refusing to write invalid binding: ' + $check.Code + ' ' + $check.Reason) }

    $cursor = Get-CGBindingNormPath $StateRoot
    $guard = 0
    while ($cursor -and $guard -lt 64) {
        $guard++
        if (Test-Path -LiteralPath $cursor) {
            $ci = Get-Item -LiteralPath $cursor -Force -ErrorAction Stop
            if (($ci.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw ('Refusing linked StateRoot ancestor: ' + $cursor)
            }
        }
        $parent = [IO.Path]::GetDirectoryName($cursor)
        if (-not $parent -or $parent -ceq $cursor) { break }
        $cursor = $parent
    }
    if (-not (Test-Path -LiteralPath $StateRoot -PathType Container)) {
        [void][IO.Directory]::CreateDirectory($StateRoot)
    }
    $path = Join-Path $StateRoot 'install-binding.json'
    Initialize-CGBindingFileProbe
    [ClaudeBindingFileProbe]::CheckRegularFile($path, $true)
    $temp = $path + '.' + $PID + '.' + [guid]::NewGuid().ToString('N') + '.tmp'
    $utf8 = New-Object Text.UTF8Encoding($false)
    $bytes = $utf8.GetBytes(($Binding | ConvertTo-Json -Depth 8))
    try {
        $stream = [IO.File]::Open($temp, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
        try { $stream.Write($bytes, 0, $bytes.Length); $stream.Flush() } finally { $stream.Dispose() }
        for ($attempt = 0; $attempt -lt 5; $attempt++) {
            try {
                if ([IO.File]::Exists($path)) {
                    [IO.File]::Replace($temp, $path, [System.Management.Automation.Language.NullString]::Value)
                } else {
                    [IO.File]::Move($temp, $path)
                }
                break
            } catch {
                $failure = $_.Exception.GetBaseException(); $code = $failure.HResult -band 65535
                if ($failure -is [IO.IOException] -and $code -in @(32,33,183) -and $attempt -lt 4) { Start-Sleep -Milliseconds 35; continue }
                throw
            }
        }
    } finally {
        if (Test-Path -LiteralPath $temp) { Remove-Item -LiteralPath $temp -Force -ErrorAction SilentlyContinue }
    }
    return $path
}