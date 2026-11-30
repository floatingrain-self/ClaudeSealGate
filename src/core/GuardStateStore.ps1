# Decoupling phase 1: function bodies moved byte-for-byte from SwitcherHealth.ps1.
# No startup, recovery, update, or UI actions belong to this module.
function Initialize-SwitcherFileGuard {
    if ('ClaudeSwitcherFileGuard' -as [type]) { return }
    Add-Type -ErrorAction Stop -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
public static class ClaudeSwitcherFileGuard {
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern SafeFileHandle CreateFile(string path, uint access, uint share, IntPtr security, uint creation, uint flags, IntPtr template);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool GetFileInformationByHandle(SafeFileHandle h, out BY_HANDLE_FILE_INFORMATION info);
    [StructLayout(LayoutKind.Sequential)]
    public struct BY_HANDLE_FILE_INFORMATION {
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
    public static void AssertHandleRegularFile(SafeFileHandle handle) {
        BY_HANDLE_FILE_INFORMATION info;
        if (!GetFileInformationByHandle(handle, out info)) throw new Win32Exception(Marshal.GetLastWin32Error());
        if ((info.FileAttributes & 0x0400) != 0) throw new InvalidOperationException("Target member is a reparse point");
        if ((info.FileAttributes & 0x0010) != 0) throw new InvalidOperationException("Target member is a directory");
        if (info.NumberOfLinks > 1) throw new InvalidOperationException("Target member has multiple hard links");
    }
    public static SafeFileHandle OpenPinnedDirectory(string dir) {
        var h = CreateFile(dir, 1, 3, IntPtr.Zero, 3, 0x02200000, IntPtr.Zero);
        if (h.IsInvalid) { int err = Marshal.GetLastWin32Error(); h.Dispose(); throw new Win32Exception(err); }
        try {
            BY_HANDLE_FILE_INFORMATION info;
            if (!GetFileInformationByHandle(h, out info)) throw new Win32Exception(Marshal.GetLastWin32Error());
            if ((info.FileAttributes & 0x0400) != 0) throw new InvalidOperationException("Target directory is a reparse point");
            if ((info.FileAttributes & 0x0010) == 0) throw new InvalidOperationException("Target directory is not a directory");
            return h;
        } catch { h.Dispose(); throw; }
    }
    public static SafeFileHandle OpenLockFileHandle(string fullPath) {
        SafeFileHandle handle = CreateFile(fullPath, 0xC0000000u, 0, IntPtr.Zero, 4, 0x00200000u, IntPtr.Zero);
        if (handle.IsInvalid) {
            int err = Marshal.GetLastWin32Error();
            if (err == 32 || err == 33) throw new IOException("Lock file busy", unchecked((int)(0x80070000u | (uint)err)));
            throw new Win32Exception(err);
        }
        try {
            AssertHandleRegularFile(handle);
            return handle;
        } catch {
            handle.Dispose();
            throw;
        }
    }
    public static void AssertRegularFileOrMissing(string path) {
        using (var h = CreateFile(path, 0, 7, IntPtr.Zero, 3, 0x02200000, IntPtr.Zero)) {
            if (h.IsInvalid) {
                int err = Marshal.GetLastWin32Error();
                if (err == 2 || err == 3) return;
                throw new Win32Exception(err);
            }
            AssertHandleRegularFile(h);
        }
    }
}
public sealed class ClaudeAdmissionFileLock : IDisposable {
    sealed class Entry { public FileStream Stream; public int Count; public int OwnerThreadId; }
    static readonly object Gate = new object();
    static readonly Dictionary<string, Entry> Locks = new Dictionary<string, Entry>(StringComparer.OrdinalIgnoreCase);
    readonly string key;
    bool released;
    ClaudeAdmissionFileLock(string key) { this.key = key; }
    public static ClaudeAdmissionFileLock Acquire(string path) {
        string full = Path.GetFullPath(path);
        int tid = System.Threading.Thread.CurrentThread.ManagedThreadId;
        lock (Gate) {
            Entry e;
            if (Locks.TryGetValue(full, out e)) {
                if (e.OwnerThreadId != tid) throw new IOException("Admission lock busy on another thread", unchecked((int)0x80070020u));
                e.Count++;
                return new ClaudeAdmissionFileLock(full);
            }
            SafeFileHandle h = ClaudeSwitcherFileGuard.OpenLockFileHandle(full);
            FileStream fs;
            try {
                fs = new FileStream(h, FileAccess.ReadWrite);
            } catch {
                h.Dispose();
                throw;
            }
            Locks[full] = new Entry { Stream = fs, Count = 1, OwnerThreadId = tid };
            return new ClaudeAdmissionFileLock(full);
        }
    }
    public void ReleaseMutex() {
        lock (Gate) {
            if (released) return;
            released = true;
            Entry e;
            if (Locks.TryGetValue(key, out e)) {
                e.Count--;
                if (e.Count <= 0) {
                    Locks.Remove(key);
                    e.Stream.Dispose();
                }
            }
        }
    }
    public void Dispose() { ReleaseMutex(); }
}
'@
}
function Assert-SwitcherSafeAncestors([string]$Path, [string]$Label) {
    $full = [IO.Path]::GetFullPath($Path)
    $cursor = if ($full -cmatch '^[A-Za-z]:\\$') { $full } else { $full.TrimEnd('\') }
    if (-not $cursor) { return }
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
function Write-SwitcherJson([string]$Path, $Value) {
    $fullPath = [IO.Path]::GetFullPath($Path)
    $dir = [IO.Path]::GetDirectoryName($fullPath)
    Assert-SwitcherSafeAncestors $dir 'Target directory'
    if (Test-Path -LiteralPath $dir) {
        $di = Get-Item -LiteralPath $dir -Force -ErrorAction Stop
        if (-not $di.PSIsContainer -or ($di.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw ('Refusing non-directory or linked target directory: ' + $dir)
        }
    } else {
        [void][IO.Directory]::CreateDirectory($dir)
    }
    Initialize-SwitcherFileGuard
    $pin = [ClaudeSwitcherFileGuard]::OpenPinnedDirectory($dir)
    $temporary = ''
    try {
        [ClaudeSwitcherFileGuard]::AssertRegularFileOrMissing($fullPath)
        $temporary = $fullPath + '.' + $PID + '.' + [guid]::NewGuid().ToString('N') + '.tmp'
        $utf8 = New-Object Text.UTF8Encoding($false)
        $bytes = $utf8.GetBytes(($Value | ConvertTo-Json -Depth 12))
        $fs = [IO.File]::Open($temporary, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
        try {
            $fs.Write($bytes, 0, $bytes.Length)
            $fs.Flush()
        } finally {
            $fs.Dispose()
        }
        for ($attempt = 0; $attempt -lt 5; $attempt++) {
            try {
                if ([IO.File]::Exists($fullPath)) {
                    [ClaudeSwitcherFileGuard]::AssertRegularFileOrMissing($fullPath)
                    [IO.File]::Replace($temporary, $fullPath, [System.Management.Automation.Language.NullString]::Value)
                } else {
                    [IO.File]::Move($temporary, $fullPath)
                }
                return
            } catch {
                $failure = $_.Exception.GetBaseException(); $code = $failure.HResult -band 65535
                if ($failure -is [IO.IOException] -and $code -in @(32, 33, 183) -and $attempt -lt 4) { Start-Sleep -Milliseconds 35; continue }
                throw
            }
        }
    } finally {
        if ($temporary -and (Test-Path -LiteralPath $temporary)) { Remove-Item -LiteralPath $temporary -Force -ErrorAction SilentlyContinue }
        if ($pin) { $pin.Dispose() }
    }
}
