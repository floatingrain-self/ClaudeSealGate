# Shared by the scheduled guard and the launcher. No top-level side effects.
function Read-SwitcherJson([string]$Path) {
    for($attempt=0;$attempt -lt 5;$attempt++){
        $stream=$null;$reader=$null
        try{
            $stream=[IO.File]::Open($Path,[IO.FileMode]::Open,[IO.FileAccess]::Read,([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
            $reader=New-Object IO.StreamReader($stream,[Text.Encoding]::UTF8,$true)
            return ($reader.ReadToEnd()|ConvertFrom-Json -ErrorAction Stop)
        }catch{
            $failure=$_.Exception.GetBaseException();$code=$failure.HResult -band 65535
            if($failure -is [IO.IOException] -and $code -in @(32,33) -and $attempt -lt 4){Start-Sleep -Milliseconds 35;continue}
            throw
        }finally{if($reader){$reader.Dispose()}elseif($stream){$stream.Dispose()}}
    }
}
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
function Open-ClaudeSealedModuleStream([string]$LiteralPath,[string]$ExpectedHash,[switch]$CaseSensitiveHash){
    $fullPath=[IO.Path]::GetFullPath($LiteralPath)
    if([string]::IsNullOrWhiteSpace($ExpectedHash) -or $ExpectedHash -cnotmatch '^[A-Fa-f0-9]{64}$'){throw 'Module source seal missing'}
    $stream=[IO.File]::Open($fullPath,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try{
        $sha=[Security.Cryptography.SHA256]::Create()
        try{$actual=([BitConverter]::ToString($sha.ComputeHash($stream))).Replace('-','')}finally{$sha.Dispose()}
        if(($CaseSensitiveHash -and $actual -cne $ExpectedHash) -or (-not $CaseSensitiveHash -and $actual -ne $ExpectedHash)){throw 'Module source seal differs'}
        return $stream
    }catch{$stream.Dispose();throw}
}
function Get-ClaudeVerifiedModuleBlock([string]$LiteralPath,[string]$ExpectedHash,[switch]$CaseSensitiveHash){
    $fullPath=[IO.Path]::GetFullPath($LiteralPath)
    if(-not(Get-Variable -Name ClaudeVerifiedModuleBlocks -Scope Script -ErrorAction SilentlyContinue)){$script:ClaudeVerifiedModuleBlocks=@{}}
    try{
        if([string]::IsNullOrWhiteSpace($ExpectedHash) -or $ExpectedHash -cnotmatch '^[A-Fa-f0-9]{64}$'){throw 'Module source seal missing'}
        $stream=[IO.File]::Open($fullPath,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
        try{
            $memory=New-Object IO.MemoryStream
            try{$stream.CopyTo($memory);$bytes=$memory.ToArray()}finally{$memory.Dispose()}
        }finally{$stream.Dispose()}
        $sha=[Security.Cryptography.SHA256]::Create()
        try{$observed=([BitConverter]::ToString($sha.ComputeHash($bytes))).Replace('-','')}finally{$sha.Dispose()}
        if(($CaseSensitiveHash -and $observed -cne $ExpectedHash) -or (-not $CaseSensitiveHash -and $observed -ne $ExpectedHash)){throw 'Module source seal differs'}
        $cached=$script:ClaudeVerifiedModuleBlocks[$fullPath]
        if($cached -and $cached.Hash -ceq $observed){return $cached.Block}
        $utf8=New-Object Text.UTF8Encoding($false,$true);$text=$utf8.GetString($bytes)
        if($text.Length -and $text[0] -eq [char]0xFEFF){$text=$text.Substring(1)}
        $tokens=$null;$errors=$null
        $ast=[Management.Automation.Language.Parser]::ParseInput($text,$fullPath,[ref]$tokens,[ref]$errors)
        if($errors.Count){throw 'Verified module syntax invalid'}
        $block=$ast.GetScriptBlock()
        if(-not $script:ClaudeVerifiedModuleBlocks.ContainsKey($fullPath) -and $script:ClaudeVerifiedModuleBlocks.Count -ge 8){$script:ClaudeVerifiedModuleBlocks.Clear()}
        $script:ClaudeVerifiedModuleBlocks[$fullPath]=[pscustomobject]@{Hash=$observed;Block=$block}
        $block
    }catch{$script:ClaudeVerifiedModuleBlocks.Remove($fullPath);throw}
}
function Enter-ClaudeAdmissionLock([string]$StateRoot = '') {
    if (-not [string]::IsNullOrWhiteSpace($StateRoot)) {
        $fullRaw = [IO.Path]::GetFullPath($StateRoot)
        $fullRoot = if ($fullRaw -cmatch '^[A-Za-z]:\\$') { $fullRaw } else { $fullRaw.TrimEnd('\') }
        Assert-SwitcherSafeAncestors $fullRoot 'StateRoot'
        if (Test-Path -LiteralPath $fullRoot) {
            $ri = Get-Item -LiteralPath $fullRoot -Force -ErrorAction Stop
            if (-not $ri.PSIsContainer -or ($ri.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw ('Refusing linked or non-directory lock root: ' + $fullRoot)
            }
        } else {
            [void][IO.Directory]::CreateDirectory($fullRoot)
        }
        Initialize-SwitcherFileGuard
        $lockPath = Join-Path $fullRoot '.claude-admission.lock'
        [ClaudeSwitcherFileGuard]::AssertRegularFileOrMissing($lockPath)
        try {
            return [ClaudeAdmissionFileLock]::Acquire($lockPath)
        } catch {
            $failure = $_.Exception.GetBaseException(); $code = $failure.HResult -band 65535
            if ($failure -is [IO.IOException] -and $code -in @(32, 33)) {
                throw 'Upgrade maintenance or another protected entry is active'
            }
            throw
        }
    }
    $mutex=New-Object Threading.Mutex($false,'Local\ClaudeUpgradeAdmissionCommit')
    try{
        try{$held=$mutex.WaitOne(0)}catch [Threading.AbandonedMutexException]{$held=$true}
        if(-not $held){throw 'Upgrade maintenance or another protected entry is active'}
        return $mutex
    }catch{$mutex.Dispose();throw}
}
function Invoke-ClaudeAdmissionCheck {
    <#
    准入检查。两种调用形式：
      -Base <path>     旧安装：模块、设置、封印全部来自同一 Base
      -Context <ctx>   新安装：模块来自 CodeRoot，设置与封印来自 TrustRoot
    #>
    [CmdletBinding(DefaultParameterSetName='Base')]
    param(
        [Parameter(ParameterSetName='Base',Position=0)][string]$Base,
        [Parameter(ParameterSetName='Context',Mandatory=$true)]$Context,
        [Parameter(Position=1)][ValidateSet('Generation','RuntimeGeneration','Inventory','VerifyHashes')][string]$Operation='Generation'
    )

    if ($PSCmdlet.ParameterSetName -eq 'Context') {
        Assert-CGContext -Context $Context
        $codePath  = [string]$Context['CodeRoot']
        $trustPath = [string]$Context['TrustRoot']
        $cacheKeyRoot = ([string]$Context['InstallId']) + '|' + ([string]$Context['BindingDigest'])
    } else {
        $codePath  = $Base
        $trustPath = $Base
        $cacheKeyRoot = [IO.Path]::GetFullPath($Base).TrimEnd('\').ToUpperInvariant()
    }

    $admStream=$null
    try{
        $settings=Read-SwitcherJson (Join-Path $trustPath 'guard-settings.json');$module=Join-Path $codePath 'GuardAdmission.ps1'
        $expectedAdmissionHash=if($settings.PSObject.Properties['AdmissionModuleHash']){[string]$settings.AdmissionModuleHash}else{''}
        if($expectedAdmissionHash -cnotmatch '^[A-F0-9]{64}$'){throw 'Admission module seal missing or changed'}
        try{$admStream=Open-ClaudeSealedModuleStream $module $expectedAdmissionHash -CaseSensitiveHash}catch{throw 'Admission module seal missing or changed'}
        $moduleHash=$expectedAdmissionHash
        if($Operation -ceq 'RuntimeGeneration'){
            # Cache only validated scalars. Every hit keeps the original content
            # hashes and final gate/manifest rechecks; timestamps are not trust.
            if(-not(Get-Variable -Name ClaudeRuntimeGenerationCache -Scope Script -ErrorAction SilentlyContinue)){$script:ClaudeRuntimeGenerationCache=$null}
            $digests=@{}
            foreach($name in @('protection-admission.json','admission-policy.json','protected-claude.json','protected-firefox.json')){
                $digests[$name]=(Get-FileHash -LiteralPath (Join-Path $trustPath $name) -ErrorAction Stop).Hash
            }
            $key=$cacheKeyRoot+'|'+$moduleHash+'|'+[string]$settings.AdmissionPolicyHash
            foreach($name in @('protection-admission.json','admission-policy.json','protected-claude.json','protected-firefox.json')){$key+='|'+$digests[$name]}
            if($script:ClaudeRuntimeGenerationCache -and $script:ClaudeRuntimeGenerationCache.Key -ceq $key){
                $generation=$script:ClaudeRuntimeGenerationCache.Generation;$expectedCount=$script:ClaudeRuntimeGenerationCache.ExpectedCount
            }else{
                $script:ClaudeRuntimeGenerationCache=$null
                . $module
                $verified=Get-ClaudeAdmissionGenerationStatus $trustPath $settings
                if(-not $verified.Healthy){return $verified}
                # Bind the validated objects to the exact digest-keyed bytes.
                # A version that changes and changes back during cold validation
                # must never persist its other-version result under this key.
                foreach($pair in @(@('protection-admission.json','Gate'),@('admission-policy.json','Policy'),@('protected-claude.json','Manifest'),@('protected-firefox.json','Firefox'))){
                    $bytes=[IO.File]::ReadAllBytes((Join-Path $trustPath $pair[0]));$sha=[Security.Cryptography.SHA256]::Create()
                    try{$observed=([BitConverter]::ToString($sha.ComputeHash($bytes))).Replace('-','')}finally{$sha.Dispose()}
                    if($observed -cne $digests[$pair[0]]){throw 'Admission cold snapshot changed'}
                    $parsed=[Text.Encoding]::UTF8.GetString($bytes).TrimStart([char]0xFEFF)|ConvertFrom-Json
                    if(($parsed|ConvertTo-Json -Compress -Depth 32) -cne ($verified.($pair[1])|ConvertTo-Json -Compress -Depth 32)){throw 'Admission verified objects differ from digest-keyed inputs'}
                }
                if($verified.Generation -cne $verified.Gate.Generation -or $verified.ExpectedCount -ne $verified.Gate.ExpectedCount){throw 'Admission scalar differs from verified map'}
                $generation=[string]$verified.Generation;$expectedCount=[int]$verified.ExpectedCount
            }
            foreach($name in @('protection-admission.json','admission-policy.json','protected-claude.json','protected-firefox.json')){
                if((Get-FileHash -LiteralPath (Join-Path $trustPath $name) -ErrorAction Stop).Hash -cne $digests[$name]){throw 'Admission inputs changed during runtime read'}
            }
            $script:ClaudeRuntimeGenerationCache=[pscustomobject]@{Key=$key;Generation=$generation;ExpectedCount=$expectedCount}
            return [pscustomobject]@{Healthy=$true;Code='active';Generation=$generation;ExpectedCount=$expectedCount}
        }
        . $module
        if($Operation -ceq 'Generation'){return (Get-ClaudeAdmissionGenerationStatus $trustPath $settings)}
        Get-ClaudeAdmissionInventoryStatus $trustPath $settings ($Operation -ceq 'VerifyHashes')
    }catch{$script:ClaudeRuntimeGenerationCache=$null;[pscustomobject]@{Healthy=$false;Code='admission-unverified';ExpectedCount=0;Reason=$_.Exception.Message;NeedsRepair=$true;HashesVerified=$false}}
    finally{if($admStream){$admStream.Dispose()}}
}
function Get-ClaudeGuardMaintenanceStatus {
    <#
    维护状态。两种调用形式：
      -Base <path>     旧安装：模块、设置、策略、记录全部来自同一 Base
      -Context <ctx>   新安装：模块来自 CodeRoot，设置/策略/记录来自 TrustRoot/StateRoot
    #>
    [CmdletBinding(DefaultParameterSetName='Base')]
    param(
        [Parameter(ParameterSetName='Base',Position=0)][string]$Base,
        [Parameter(ParameterSetName='Context',Mandatory=$true)]$Context,
        $Settings=$null
    )

    if ($PSCmdlet.ParameterSetName -eq 'Context') {
        Assert-CGContext -Context $Context
        $codePath  = [string]$Context['CodeRoot']
        $trustPath = [string]$Context['TrustRoot']
        $statePath = [string]$Context['StateRoot']
    } else {
        $codePath = $Base; $trustPath = $Base; $statePath = $Base
    }

    if(-not $Settings){$Settings=Read-SwitcherJson (Join-Path $trustPath 'guard-settings.json')}
    # StrictMode 下访问不存在的属性会抛异常；用 PSObject.Properties 显式判断。
    if(-not ($Settings.PSObject.Properties['ContinuityModuleHash'] -and $Settings.ContinuityModuleHash)){return [pscustomobject]@{Mode='none';Legacy=$true}}
    $module=Join-Path $codePath 'GuardContinuity.ps1'
    $contHash=[string]$Settings.ContinuityModuleHash
    if($contHash -cnotmatch '^[A-F0-9]{64}$'){throw 'Maintenance module seal differs'}
    $contStream=$null
    try{$contStream=Open-ClaudeSealedModuleStream $module $contHash -CaseSensitiveHash}catch{throw 'Maintenance module seal differs'}
    try{ . $module }finally{ $contStream.Dispose() }
    $null=Read-ClaudeContinuityPolicy -CodeRoot $codePath -TrustRoot $trustPath;$record=Read-ClaudeGuardMaintenance $statePath
    [pscustomobject]@{Mode=$(if($record.Status -in @('none','closed')){'none'}else{$record.Status});Legacy=$false}
}
function Resolve-GuardStatus($Task, [object[]]$Processes, $Heartbeat, [datetime]$NowUtc = [datetime]::UtcNow,[int]$ExpectedCount=24) {
    $bad = @{code='fail';detail='守护未运行或证据不完整'}
    if($Task -and $Task.Settings.Enabled -eq $false){return @{code='fail';detail='守护任务已禁用，维护状态禁止受控启动'}}
    if (-not $Task -or [string]$Task.State -ne 'Running') { return $bad }
    if (@($Processes).Count -ne 1 -or -not $Heartbeat) { return $bad }
    try {
        $age = ($NowUtc.ToUniversalTime() - ([datetime]$Heartbeat.HeartbeatUtc).ToUniversalTime()).TotalSeconds
        $startDelta = [math]::Abs((([datetime]$Heartbeat.ProcessStartUtc).ToUniversalTime() - ([datetime]$Processes[0].CreationDate).ToUniversalTime()).TotalSeconds)
        if ($age -lt -2 -or $age -gt 15 -or $startDelta -gt 1 -or [int]$Heartbeat.Pid -ne [int]$Processes[0].ProcessId) { return $bad }
        if ($Heartbeat.State -ne 'running' -or $Heartbeat.Healthy -isnot [bool] -or -not $Heartbeat.Healthy) { return @{code='fail';detail='守护在线，但保护尚未确认健康';Heartbeat=$Heartbeat} }
        if($Heartbeat.Version -cin @('clash-boundary-20261027','clash-boundary-optimized-20261028')){
            $b=$Heartbeat.Boundary
            $boundaryAge=($NowUtc.ToUniversalTime()-([datetime]$b.CheckedUtc).ToUniversalTime()).TotalSeconds
            if($ExpectedCount -lt 3 -or $ExpectedCount -gt 128 -or $Heartbeat.IntegrityVerified -ne $true -or $b.Healthy -ne $true -or $b.Rules.Healthy -ne $true -or $b.Rules.Count -ne $ExpectedCount -or $b.Inventory.Healthy -ne $true -or $boundaryAge -lt -2 -or $boundaryAge -gt 90){return @{code='fail';detail='应用阻断或程序完整性证据尚未确认';Heartbeat=$Heartbeat}}
            if($Heartbeat.TunRequired -eq $true -and ($Heartbeat.Tun.Healthy -ne $true -or $Heartbeat.Tun.Verified -ne $true -or [int]$Heartbeat.Tun.TunIndex -lt 1 -or $Heartbeat.Tun.TunIndex -ne $Heartbeat.Tun.SelectedRouteIndex)){return @{code='fail';detail='严格 TUN 或实际选路尚未确认';Heartbeat=$Heartbeat}}
        }elseif($Heartbeat.Version -notin @('entries-20261026','clash-20261027')){return $bad}
        return @{code='ok';detail=('运行中，心跳 {0:N0} 秒' -f [math]::Max(0,$age));Heartbeat=$Heartbeat}
    } catch { return $bad }
}
function Get-GuardStatus {
    <#
    状态读取器。两种调用形式：
      Get-GuardStatus -Base <path>     旧安装：脚本、心跳、准入、设置全部来自同一 Base
      Get-GuardStatus -Context <ctx>   新安装：按用途分别取 CodeRoot / StateRoot / TrustRoot

    关键：不能用同一个 Base 混读。新安装下脚本来自 CodeRoot、心跳来自 StateRoot、
    准入与设置来自 TrustRoot；混读会把别的安装的心跳当成自己的。
    #>
    [CmdletBinding(DefaultParameterSetName='Base')]
    param(
        [Parameter(ParameterSetName='Base',Position=0)][string]$Base,
        [Parameter(ParameterSetName='Context',Mandatory=$true)]$Context
    )

    if ($PSCmdlet.ParameterSetName -eq 'Context') {
        Assert-CGContext -Context $Context
        $scriptPath   = Join-Path ([string]$Context['CodeRoot'])  'claude-bodyguard.ps1'
        $beatPath     = Join-Path ([string]$Context['StateRoot']) 'guard-heartbeat.json'
        $settingsPath = Join-Path ([string]$Context['TrustRoot']) 'guard-settings.json'
    } else {
        $scriptPath   = Join-Path $Base 'claude-bodyguard.ps1'
        $beatPath     = Join-Path $Base 'guard-heartbeat.json'
        $settingsPath = Join-Path $Base 'guard-settings.json'
    }

    try {
    $maintenance=if ($PSCmdlet.ParameterSetName -eq 'Context') { Get-ClaudeGuardMaintenanceStatus -Context $Context } else { Get-ClaudeGuardMaintenanceStatus $Base }
    if($maintenance.Mode -cne 'none'){return @{code='fail';detail='守护处于维护或恢复维护中，暂不允许启动'}}
    $taskName='ClaudeBodyguard'
    $trustDir=Split-Path -Parent $settingsPath
    $polPath=Join-Path $trustDir 'guard-continuity-policy.json'
    if(Test-Path -LiteralPath $polPath -PathType Leaf){
        try{
            $pol=Read-SwitcherJson $polPath
            if($pol -and $pol.PSObject.Properties['TaskName'] -and [string]$pol.TaskName -cmatch '^(ClaudeBodyguard|ClaudeGuardFixture-[a-f0-9]{32})$'){$taskName=[string]$pol.TaskName}
        }catch{}
    }
    $pattern = '(?i)(?:^|\s)-File\s+"?' + [regex]::Escape($scriptPath) + '"?(?:\s|$)'
    $task = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
    $processes = @(Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" -ErrorAction SilentlyContinue | Where-Object { $_.CommandLine -match $pattern })
    $beat = $null
    try { $beat = Read-SwitcherJson $beatPath } catch {}
    $admission=if ($PSCmdlet.ParameterSetName -eq 'Context') { Invoke-ClaudeAdmissionCheck -Context $Context -Operation 'Generation' } else { Invoke-ClaudeAdmissionCheck $Base 'Generation' }
    $beatGen = if ($beat -and $beat.PSObject.Properties['AdmissionGeneration']) { [string]$beat.AdmissionGeneration } else { $null }
    if(-not $admission.Healthy -or -not $beat -or $beatGen -cne [string]$admission.Generation){return @{code='fail';detail='升级准入代次未确认或正在变更'}}
    if ($PSCmdlet.ParameterSetName -eq 'Context') {
        $beatBind = if ($beat.PSObject.Properties['BindingDigest']) { [string]$beat.BindingDigest } else { '' }
        $beatInst = if ($beat.PSObject.Properties['InstallId']) { [string]$beat.InstallId } else { '' }
        if ($beatBind -cne [string]$Context['BindingDigest'] -or $beatInst -cne [string]$Context['InstallId']) {
            return @{code='fail';detail='守护心跳安装绑定与当前上下文不一致';Heartbeat=$beat}
        }
    }
    $status=Resolve-GuardStatus $task $processes $beat ([datetime]::UtcNow) $admission.ExpectedCount
    if($status.code -eq 'ok'){
        $settings=Read-SwitcherJson $settingsPath
        $boundaryHash = if ($settings -and $settings.PSObject.Properties['BoundaryModuleHash']) { [string]$settings.BoundaryModuleHash } else { '' }
        if($boundaryHash){
            $beatVersion = if ($beat.PSObject.Properties['Version']) { [string]$beat.Version } else { '' }
            $beatBoundary = if ($beat.PSObject.Properties['Boundary']) { $beat.Boundary } else { $null }
            $beatBoundaryHash = if ($beatBoundary -and $beatBoundary.PSObject.Properties['ModuleHash']) { [string]$beatBoundary.ModuleHash } else { '' }
            $beatTunReq = [bool]($beat.PSObject.Properties['TunRequired'] -and $beat.TunRequired)
            $settingsTunReq = [bool]($settings.PSObject.Properties['RequireClashTun'] -and $settings.RequireClashTun)
            if($beatVersion -cnotin @('clash-boundary-20261027','clash-boundary-optimized-20261028') -or $beatBoundaryHash -cne $boundaryHash -or $beatTunReq -ne $settingsTunReq){return @{code='fail';detail='当前守护版本或保护范围与设置不一致';Heartbeat=$beat}}
        }
    }
    return $status
    } catch {return @{code='fail';detail='守护状态采集失败，未确认在线'}}
}
function Resolve-ProxyHealth($Observed) {
    $reasons = @()
    foreach ($required in @('v2rayN','sing-box','xray')) {
        if (@($Observed.Processes) -notcontains $required) { $reasons += "内核缺失: $required" }
    }
    if (-not $Observed.TunUp) { $reasons += '指定 TUN 不在线' }
    if (-not $Observed.TunIndex -or $Observed.SelectedRouteIndex -ne $Observed.TunIndex) { $reasons += '受控目标的系统选路未使用指定 TUN' }
    if (-not $Observed.ListenerOwnerIsXray) { $reasons += '本地代理监听缺失或所属进程不符' }
    return [pscustomobject]@{Healthy=($reasons.Count -eq 0);Reasons=$reasons;Observed=$Observed}
}
function Get-SingBoxMode($Config) {
    $endpoint = [string]$Config.experimental.clash_api.external_controller
    if ($endpoint -notmatch '^127\.0\.0\.1:\d+$') { return 'unknown' }
    try {
        $request = [Net.HttpWebRequest]::Create("http://$endpoint/configs")
        $request.Proxy=$null; $request.Timeout=1500; $request.ReadWriteTimeout=1500
        if ($Config.experimental.clash_api.secret) { $request.Headers['Authorization']='Bearer '+$Config.experimental.clash_api.secret }
        $response=$request.GetResponse()
        try { $reader=New-Object IO.StreamReader($response.GetResponseStream());try { $body=$reader.ReadToEnd()|ConvertFrom-Json } finally { $reader.Dispose() } } finally { $response.Close() }
        $mode=([string]$body.mode).ToLowerInvariant()
        if ($mode -in @('rule','global','direct')) { return $mode }
    } catch {}
    return 'unknown'
}
function Test-ProxyOutbound($Outbounds,[string]$Tag,[string]$Engine) {
    $selected=@($Outbounds | Where-Object { $_.tag -eq $Tag })
    if ($selected.Count -ne 1) { return $false }
    $protocol=if($Engine -eq 'xray'){$selected[0].protocol}else{$selected[0].type}
    return $protocol -in @('vless','vmess','trojan','shadowsocks','socks','http','hysteria2','tuic','wireguard')
}
function Get-SwitcherPropertyValue {
    param($Object,[string]$Name)
    if($null -eq $Object){return $null}
    if($Object -is [System.Collections.IDictionary]){
        if($Object.Contains($Name)){return $Object[$Name]}
        return $null
    }
    $prop=$Object.PSObject.Properties[$Name]
    if($prop){return $prop.Value}
    return $null
}
# Conservative first-match evaluator: unsupported earlier matchers remain unknown.
function Resolve-DomainRoute($Rules,$Outbounds,[string]$Domain,[string]$Engine,[string]$Mode) {
    foreach($rule in @($Rules)) {
        $keys=@($rule.PSObject.Properties.Name)
        if($rule -is [System.Collections.IDictionary]){$keys=@($rule.Keys)}
        $target=if($Engine -eq 'xray'){[string](Get-SwitcherPropertyValue $rule 'outboundTag')}else{[string](Get-SwitcherPropertyValue $rule 'outbound')}
        if(Get-SwitcherPropertyValue $rule 'invert'){return 'warn'}
        $rNetwork = Get-SwitcherPropertyValue $rule 'network'
        $rPort    = Get-SwitcherPropertyValue $rule 'port'
        $rClash   = Get-SwitcherPropertyValue $rule 'clash_mode'
        $rAction  = Get-SwitcherPropertyValue $rule 'action'
        $rProc    = Get-SwitcherPropertyValue $rule 'process_path'
        $rDomSuf  = Get-SwitcherPropertyValue $rule 'domain_suffix'
        $rDomain  = Get-SwitcherPropertyValue $rule 'domain'
        $rIpCidr  = Get-SwitcherPropertyValue $rule 'ip_cidr'
        # This verdict is deliberately scoped to TCP/443, not QUIC, STUN or all traffic.
        if($rNetwork -and (@($rNetwork) -join ',') -eq 'udp'){continue}
        if($rPort){
            $ports=@($rPort)
            if(@($ports|Where-Object {[string]$_ -notmatch '^\d+$'}).Count -eq 0 -and $ports -notcontains 443 -and $ports -notcontains '443'){continue}
        }
        if($Engine -eq 'sing') {
            if($rClash) {
                if($Mode -eq 'unknown'){return 'warn'}
                if(([string]$rClash).ToLowerInvariant() -ne $Mode){continue}
            }
            if($rAction -in @('sniff','hijack-dns') -or ($rPort -and @($rPort).Count -eq 1 -and [int]@($rPort)[0] -eq 53)){continue}
            if($rProc -and -not $rDomSuf -and -not $rDomain){
                if(@($rProc|Where-Object {$_ -notmatch '(?i)\\(?:xray|sing-box)\.exe$'}).Count -eq 0){continue}
            }
            if($rIpCidr -and -not $target -and -not $rDomSuf -and -not $rDomain){
                if(@($rIpCidr|Where-Object {$_ -notin @('224.0.0.0/3','ff00::/8','172.18.0.1/32')}).Count -eq 0){continue}
                return 'warn'
            }
        }
        $matches=$false; $hasDomain=$false; $opaque=$false
        if($Engine -eq 'xray') {
            if($rDomain){foreach($entry in @($rDomain)) {
                if(-not $entry){continue}
                $hasDomain=$true
                if($entry -like 'domain:*'){$d=$entry.Substring(7);if($Domain -eq $d -or $Domain.EndsWith('.'+$d)){$matches=$true}}
                elseif($entry -like 'full:*'){if($Domain -eq $entry.Substring(5)){$matches=$true}}
                else{$opaque=$true}
            }}
        } else {
            if($rDomSuf){foreach($entry in @($rDomSuf)) { if(-not $entry){continue};$hasDomain=$true;if($Domain -eq $entry -or $Domain.EndsWith('.'+$entry)){$matches=$true} }}
            if($rDomain){foreach($entry in @($rDomain)) { if(-not $entry){continue};$hasDomain=$true;if($Domain -eq $entry){$matches=$true} }}
        }
        if($opaque){return 'warn'}
        if($hasDomain -and -not $matches){continue}
        $unsupported=@($keys|Where-Object {$_ -notin @('type','domain','domain_suffix','outbound','outboundTag','clash_mode','action','network','port')})
        if($rPort -and @($rPort|Where-Object {[string]$_ -notmatch '^\d+$'}).Count){return 'warn'}
        if($rNetwork -and (@($rNetwork) -join ',') -notin @('tcp','tcp,udp','udp,tcp')){return 'warn'}
        if($unsupported.Count){return 'warn'}
        if(-not $target -and $rAction -notin @('reject','route')){return 'warn'}
        if($rAction -eq 'reject'){return 'fail'}
        if(Test-ProxyOutbound $Outbounds $target $Engine){return 'ok'}
        return 'fail'
    }
    return 'warn'
}
function Get-V2rayConfigStatus([string]$Root,[string]$ClashMode='unknown') {
    $result=@{Routes=@{code='warn';detail='配置未读取，未验证'};Dns=@{code='warn';detail='DNS 流量未验证';Mode='unknown';ProxyConfigured=$false};Mode=$ClashMode}
    try {
        $x=Read-SwitcherJson (Join-Path $Root 'binConfigs\config.json')
        $s=Read-SwitcherJson (Join-Path $Root 'binConfigs\configPre.json')
        $g=Read-SwitcherJson (Join-Path $Root 'guiConfigs\guiNConfig.json')
        if($ClashMode -eq 'unknown'){$ClashMode=Get-SingBoxMode $s}
        $result.Mode=$ClashMode
        $states=@()
        foreach($domain in @('anthropic.com','claude.ai','claude.com')) {
            $states+=Resolve-DomainRoute $x.routing.rules $x.outbounds $domain 'xray' $ClashMode
            $states+=Resolve-DomainRoute $s.route.rules $s.outbounds $domain 'sing' $ClashMode
        }
        $code=if($states -contains 'fail'){'fail'}elseif($states -contains 'warn'){'warn'}else{'ok'}
        $detail=switch($code){ok {'三项主域 TCP/443 在两内核配置中指向代理；未覆盖全部域名与 UDP'};fail {'发现主域被直连或拒绝规则覆盖'};default {'路由含无法静态判定的条件或运行模式未知'}}
        $result.Routes=@{code=$code;detail=$detail}
        $dnsMode=if($g.simpleDNSItem.FakeIP){'fake-ip'}else{'real-ip'}
        $server=@($s.dns.servers|Where-Object tag -eq $s.dns.final)|Select-Object -First 1
        $proxyConfigured=[bool]($server -and $server.detour -and (Test-ProxyOutbound $s.outbounds $server.detour 'sing'))
        $result.Dns=@{code='warn';detail="$dnsMode；默认解析器代理配置=$proxyConfigured；实际 DNS 流量未验收";Mode=$dnsMode;ProxyConfigured=$proxyConfigured}
        $result.SingConfig=$s
        return $result
    } catch { $result.Routes.detail='配置缺失或无法解析，未验证';return $result }
}
function Get-ProxyHealth($Settings,[string]$TrustRoot='',[string]$StateRoot='') {
    try {
        if([string](Get-SwitcherPropertyValue $Settings 'Mode') -eq 'Clash'){
            $fxPath=Join-Path $PSScriptRoot 'FirefoxProxy.ps1'
            $fxHash=[string](Get-SwitcherPropertyValue $Settings 'FirefoxProxyModuleHash')
            if($fxHash -cnotmatch '^[A-F0-9]{64}$'){throw 'FirefoxProxy observer seal missing or invalid'}
            $fxStream=Open-ClaudeSealedModuleStream $fxPath $fxHash -CaseSensitiveHash
            try{ . $fxPath }finally{ $fxStream.Dispose() }
            $status=Get-ClaudeFirefoxProxyStatus $Settings -TrustRoot $TrustRoot -StateRoot $StateRoot
            $healthy=[bool]$status.Healthy
            $recPre=Get-SwitcherPropertyValue $status 'RecoveryPrerequisites'
            $tun=$null
            $boundaryHash=[string](Get-SwitcherPropertyValue $Settings 'BoundaryModuleHash')
            $requireTun=[bool](Get-SwitcherPropertyValue $Settings 'RequireClashTun')
            if($boundaryHash){
                $module=Join-Path $PSScriptRoot 'GuardBoundary.ps1'
                if($boundaryHash -cnotmatch '^[A-F0-9]{64}$'){throw 'Boundary observer seal differs'}
                $bStream=$null
                try{$bStream=Open-ClaudeSealedModuleStream $module $boundaryHash -CaseSensitiveHash}catch{throw 'Boundary observer seal differs'}
                try{ . $module }finally{ $bStream.Dispose() }
                $liveTun=Get-SwitcherPropertyValue $status 'LiveTun'
                if($null -eq $liveTun -and $null -ne $recPre){$liveTun=Get-SwitcherPropertyValue $recPre 'LiveTun'}
                $tun=Get-ClaudeBoundaryTunStatus $Settings $liveTun
                if(-not $tun.Healthy){$healthy=$false}
            }elseif($requireTun){throw 'Required TUN observer unavailable'}
            $corePid=Get-SwitcherPropertyValue $status 'CorePid'
            if(($null -eq $corePid -or [int]$corePid -le 0) -and $null -ne $recPre){$corePid=Get-SwitcherPropertyValue $recPre 'CorePid'}
            $observed=[pscustomobject]@{Provider='Clash';Processes=$(if($corePid){@('verge-mihomo')}else{@()});ClashCorePid=$corePid;ListenerOwnerIsClash=[bool]$status.Healthy;ListenerOwnerIsXray=$false;TunUp=$null;TunIndex=$null;SelectedRouteIndex=$null;TunRequired=$false}
            if($tun){$observed.TunUp=$tun.TunUp;$observed.TunIndex=$tun.TunIndex;$observed.SelectedRouteIndex=$tun.SelectedRouteIndex;$observed.TunRequired=$tun.Required}
            $routeCode=if($healthy){'ok'}else{'warn'}
            $routeDetail=if($healthy){'Clash 专用 HTTP 入口指向所选单一节点；上游可达、外部工具与 VM 另行验收'}else{'Clash 专用入口或固定节点尚未确认: '+($status.Reasons -join '; ')}
            $config=[pscustomobject]@{Mode='dedicated-listener';Routes=@{code=$routeCode;detail=$routeDetail};Dns=@{code='warn';detail='显式 HTTP 代理；实际 DNS 流量未验收';Mode='unknown';ProxyConfigured=$null}}
            $reasons=@($status.Reasons);if($tun -and -not $tun.Healthy){$reasons+=@('TUN boundary: '+$tun.Code)}
            return [pscustomobject]@{Healthy=$healthy;Reasons=$reasons;Observed=$observed;Config=$config;TunRequired=$requireTun;Scope=(Get-SwitcherPropertyValue $status 'Scope');Tun=$tun}
        }
        $processes=@(Get-Process -Name 'v2rayN','sing-box','xray' -ErrorAction SilentlyContinue)
        $nic=@(Get-NetAdapter -Name $Settings.TunName -ErrorAction Stop)
        $selected=@(Find-NetRoute -RemoteIPAddress '1.1.1.1' -ErrorAction Stop)|Select-Object -Last 1
        $listeners=@(Get-NetTCPConnection -State Listen -LocalPort ([int]$Settings.ProxyPort) -ErrorAction SilentlyContinue|Where-Object LocalAddress -eq '127.0.0.1')
        $xrayIds=@($processes|Where-Object ProcessName -eq 'xray'|ForEach-Object Id)
        $owns=@($listeners|Where-Object {$xrayIds -contains $_.OwningProcess}).Count -gt 0
        $health=Resolve-ProxyHealth @{Processes=@($processes|ForEach-Object ProcessName);TunUp=($nic.Count -eq 1 -and $nic[0].Status -eq 'Up');TunIndex=if($nic.Count -eq 1){$nic[0].ifIndex}else{0};SelectedRouteIndex=$selected.InterfaceIndex;ListenerOwnerIsXray=$owns}
        $config=Get-V2rayConfigStatus $Settings.V2rayRoot
        if($config.Routes.code -ne 'ok'){$health.Healthy=$false;$health.Reasons+=('路由检查: '+$config.Routes.detail)}
        $health|Add-Member NoteProperty Config $config
        return $health
    } catch {return [pscustomobject]@{Healthy=$false;Reasons=@('健康采集失败: '+$_.Exception.Message);Observed=$null;Config=$null}}
}
function Test-SwitcherLaunch {
    [CmdletBinding(DefaultParameterSetName='Base')]
    param(
        [Parameter(ParameterSetName='Base',Position=0)][string]$Base,
        [Parameter(ParameterSetName='Base',Position=1)][string]$TrustRoot='',
        [Parameter(ParameterSetName='Base',Position=2)][string]$StateRoot='',
        [Parameter(ParameterSetName='Context',Mandatory=$true)]$Context
    )
    if ($PSCmdlet.ParameterSetName -eq 'Context') {
        try { Assert-CGContext -Context $Context } catch { return @{Allowed=$false;Reason='运行上下文无效'} }
        $TrustRoot = [string]$Context['TrustRoot']
        $StateRoot = [string]$Context['StateRoot']
        $guard = Get-GuardStatus -Context $Context
    } else {
        # 非默认 -Base 且四根分离时必须传入 -Context；否则 Get-GuardStatus -Base 会把单根混用，必然失败。
        if (-not $TrustRoot) { $TrustRoot = $Base }
        if (-not $StateRoot) { $StateRoot = $Base }
        $normBase  = if ([string]::IsNullOrWhiteSpace($Base)) { '' } else { $f = [IO.Path]::GetFullPath($Base); if ($f -cmatch '^[A-Za-z]:\\$') { $f } else { $f.TrimEnd('\') } }
        $normTrust = if ([string]::IsNullOrWhiteSpace($TrustRoot)) { '' } else { $f = [IO.Path]::GetFullPath($TrustRoot); if ($f -cmatch '^[A-Za-z]:\\$') { $f } else { $f.TrimEnd('\') } }
        $normState = if ([string]::IsNullOrWhiteSpace($StateRoot)) { '' } else { $f = [IO.Path]::GetFullPath($StateRoot); if ($f -cmatch '^[A-Za-z]:\\$') { $f } else { $f.TrimEnd('\') } }
        if ($normBase -ine $normTrust -or $normBase -ine $normState) {
            return @{Allowed=$false;Reason='分离四根部署必须传入已验证 -Context 供守护状态核验'}
        }
        $guard = Get-GuardStatus $Base
    }
    if($guard.code -ne 'ok'){return @{Allowed=$false;Reason=$guard.detail}}
    try {$settings=Read-SwitcherJson (Join-Path $TrustRoot 'guard-settings.json');$health=Get-ProxyHealth $settings $TrustRoot -StateRoot $StateRoot}
    catch {return @{Allowed=$false;Reason='健康检查配置不可用'}}
    if(-not $health.Healthy){return @{Allowed=$false;Reason=($health.Reasons -join '; ')}}
    return @{Allowed=$true;Reason='守护与本机代理路径检查通过；轮询保护'}
}
