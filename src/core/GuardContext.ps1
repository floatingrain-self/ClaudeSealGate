# ClaudeGuard 运行上下文：唯一根解析与固定用途路径。
# 无顶层副作用；不读取环境变量决定授权根；不搜索目录猜根。
# M1 范围：只提供 Context 工厂与固定成员解析，不改造既有调用方。
# 不在顶层启用 StrictMode，避免通过 dot-source 动态继承到调用方模块。

$script:CGContextSchema = 1

# 固定成员白名单：Resolve 只接受这些名字，不接受任意相对路径。
$script:CGMembers = @{
    Code = @(
        'claude-bodyguard.ps1','SwitcherHealth.ps1','FirefoxProxy.ps1','ClaudeEntry.ps1',
        'GuardBoundary.ps1','GuardAdmission.ps1','GuardRouteRecovery.ps1','GuardEnrollment.ps1',
        'Update-GuardProtection.ps1','GuardContinuity.ps1','Set-GuardMaintenance.ps1',
        'Watch-ClaudeGuard.ps1','ClashProxy.ps1','ClashService.ps1','WebRTCProbe.ps1',
        'claude-switch.ps1','Start-ClaudeFirefox.ps1','Start-ClaudeProtected.ps1',
        'Verify-ClaudeClashRoute.ps1','Dashboard.xaml','DashboardAction.ps1','DashboardModel.ps1',
        'DashboardPanelModel.ps1','DashboardPanelProbe.ps1','DashboardProbe.ps1',
        'DashboardRtcProbe.ps1','DashboardWorker.ps1','SwitcherUI.ps1',
        'DashboardPaths.ps1','DashboardNodes.ps1',
        'GuardContext.ps1','GuardRuntime.ps1','InstallBinding.ps1',
        'ClaudeGuardWatchdogHost.exe'
    )
    Trust = @(
        'guard-settings.json','admission-policy.json','protected-claude.json',
        'protected-firefox.json','protection-admission.json','guard-continuity-policy.json'
    )
    State = @(
        'guard-heartbeat.json','bodyguard.log','bodyguard.log.previous',
        'guard-recovery-state.json','guard-continuity-status.json',
        'guard-maintenance.json','install-binding.json',
        'guard-watchdog-host-status.json','guard-watchdog-host-status.json.previous',
        'clash-route-proof.json','clash-route-proof.json.previous',
        'dashboard-history.json','dashboard-last-full.json','dashboard-ui-status.json',
        'dashboard-theme.txt',
        'current.txt','last-check.txt','lastip.txt','proxy-mode.txt','claude-switch.log','.claude-admission.lock'
    )
    User = @(
        'accounts','backups'
    )
}

function Test-CGPlainAbsolutePath {
    param([string]$Path,[string]$Label)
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

function Test-CGNoReparsePoint {
    param([string]$Path,[string]$Label)
    # 逐级向上检查，任一层是重解析点即拒绝。不跟随链接。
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

function Initialize-CGPathProbe {
    # 幂等加载路径探测类型。任何用到 ClaudeGuardPathProbe 的入口都必须先调用它。
    if ('ClaudeGuardPathProbe' -as [type]) { return }
    Add-Type -TypeDefinition @"
using System;
using System.Text;
using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
public static class ClaudeGuardPathProbe {
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern SafeFileHandle CreateFile(string path, uint access, uint share, IntPtr security, uint creation, uint flags, IntPtr template);
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern uint GetFinalPathNameByHandle(SafeFileHandle h, StringBuilder path, uint size, uint flags);
    public static string Resolve(string path) {
        using (var h = CreateFile(path, 0, 7, IntPtr.Zero, 3, 0x02000000, IntPtr.Zero)) {
            if (h.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
            var b = new StringBuilder(32768);
            uint n = GetFinalPathNameByHandle(h, b, (uint)b.Capacity, 0);
            if (n == 0 || n >= b.Capacity) throw new Win32Exception(Marshal.GetLastWin32Error());
            string p = b.ToString();
            if (p.StartsWith(@"\\?\")) {
                if (p.StartsWith(@"\\?\UNC\")) throw new InvalidOperationException("UNC path refused");
                p = p.Substring(4);
            }
            return p;
        }
    }
    // access=FILE_LIST_DIRECTORY(1) + share=READ|WRITE(3)：实测阻止目录改名/替换。
    public static SafeFileHandle OpenDirectory(string path) {
        var h = CreateFile(path, 1, 3, IntPtr.Zero, 3, 0x02000000, IntPtr.Zero);
        if (h.IsInvalid) {
            int err = Marshal.GetLastWin32Error();
            h.Dispose();
            throw new Win32Exception(err);
        }
        return h;
    }
    public static string PhysicalFromHandle(SafeFileHandle h) {
        var b = new StringBuilder(32768);
        uint n = GetFinalPathNameByHandle(h, b, (uint)b.Capacity, 0);
        if (n == 0 || n >= b.Capacity) throw new Win32Exception(Marshal.GetLastWin32Error());
        string p = b.ToString();
        if (p.StartsWith(@"\\?\")) {
            if (p.StartsWith(@"\\?\UNC\")) throw new InvalidOperationException("UNC path refused");
            p = p.Substring(4);
        }
        return p;
    }
}
"@
}

function Get-CGPhysicalPath {
    <#
    返回目录的真实物理路径（解析 junction / 符号链接 / 8.3 短名）。
    用 GetFinalPathNameByHandle，而不是字符串比较，避免 junction 替换绕过。
    仅接受本地卷；UNC 或无法解析时抛错。
    #>
    param([string]$Path,[string]$Label = 'Path')
    if (-not (Test-Path -LiteralPath $Path -PathType Container)) { throw ($Label + ' does not exist') }
    Initialize-CGPathProbe
    $phys = [ClaudeGuardPathProbe]::Resolve($Path)
    if ($phys -cmatch '^[A-Za-z]:\\$') { return $phys }
    return $phys.TrimEnd('\')
}

function Initialize-CGFileProbe {
    # 幂等加载文件成员探测类型。任何用到 ClaudeGuardFileProbe 的入口都必须先调用它。
    if ('ClaudeGuardFileProbe' -as [type]) { return }
    Add-Type -TypeDefinition @"
using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;
public static class ClaudeGuardFileProbe {
    const uint FILE_ATTRIBUTE_DIRECTORY     = 0x00000010;
    const uint FILE_ATTRIBUTE_REPARSE_POINT = 0x00000400;
    const uint FILE_ATTRIBUTE_NORMAL        = 0x00000080;
    const uint FILE_FLAG_BACKUP_SEMANTICS   = 0x02000000;
    const uint FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000;

    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern SafeFileHandle CreateFile(string path, uint access, uint share, IntPtr security, uint creation, uint flags, IntPtr template);
    [DllImport("kernel32.dll", SetLastError=true)]
    static extern bool GetFileInformationByHandle(SafeFileHandle h, out BY_HANDLE_FILE_INFORMATION info);
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern uint GetFinalPathNameByHandle(SafeFileHandle h, StringBuilder path, uint size, uint flags);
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
    private static string PhysicalFromHandle(SafeFileHandle h) {
        var b = new StringBuilder(32768);
        uint n = GetFinalPathNameByHandle(h, b, (uint)b.Capacity, 0);
        if (n == 0 || n >= b.Capacity) throw new Win32Exception(Marshal.GetLastWin32Error());
        string p = b.ToString();
        if (p.StartsWith(@"\\?\")) {
            if (p.StartsWith(@"\\?\UNC\")) throw new InvalidOperationException("UNC path refused");
            p = p.Substring(4);
        }
        return p;
    }
    private static SafeFileHandle OpenAppendHandle(string path, uint creation, string expectedFinalPath, out uint links) {
        var h = CreateFile(path, 0x0004, 1, IntPtr.Zero, creation, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, IntPtr.Zero);
        if (h.IsInvalid) { int err = Marshal.GetLastWin32Error(); h.Dispose(); throw new Win32Exception(err); }
        try {
            BY_HANDLE_FILE_INFORMATION info;
            if (!GetFileInformationByHandle(h, out info)) { int err = Marshal.GetLastWin32Error(); throw new Win32Exception(err); }
            if ((info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
                throw new InvalidOperationException("File member is a reparse point");
            }
            if ((info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
                throw new InvalidOperationException("File member is a directory");
            }
            string actual = PhysicalFromHandle(h);
            if (!string.IsNullOrEmpty(expectedFinalPath) && !string.Equals(actual, expectedFinalPath, StringComparison.OrdinalIgnoreCase)) {
                throw new InvalidOperationException("File member final path drifted: " + actual);
            }
            links = info.NumberOfLinks;
            return h;
        } catch {
            h.Dispose();
            throw;
        }
    }
    public static uint LinkCount(string path) {
        using (var h = CreateFile(path, 0, 7, IntPtr.Zero, 3, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, IntPtr.Zero)) {
            if (h.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
            BY_HANDLE_FILE_INFORMATION info;
            if (!GetFileInformationByHandle(h, out info)) throw new Win32Exception(Marshal.GetLastWin32Error());
            if ((info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
                throw new InvalidOperationException("File member is a reparse point");
            }
            return info.NumberOfLinks;
        }
    }
    // 打开成员用于追加，并在同一句柄上核验非重解析点、路径与链接数。
    // share=READ(1) 不含 WRITE/DELETE：句柄持有期间其他执行者不能替换或删除该成员。
    public static SafeFileHandle OpenForAppendVerified(string path, out uint links) {
        return OpenAppendHandle(path, 3, null, out links);
    }
    // 新建成员用于追加（不存在时），排他创建避免预占。
    public static SafeFileHandle CreateNewForAppend(string path, out uint links) {
        return OpenAppendHandle(path, 1, null, out links);
    }
    // 原子打开或新建用于追加（OPEN_ALWAYS=4），并在同一句柄上校验最终物理路径与非重解析点。
    public static SafeFileHandle OpenOrCreateForAppendVerified(string path, string expectedFinalPath, out uint links) {
        return OpenAppendHandle(path, 4, expectedFinalPath, out links);
    }
}
"@
}

function Assert-CGMemberNotLinked {
    <#
    拒绝指向其他位置的已存在文件成员。
    硬链接不是重解析点，目录/重解析点检查覆盖不到。
    注意：本函数只做静态检查；调用方若需覆盖「检查后替换」的竞态，
    必须改用 OpenForAppendVerified 在同一句柄上核验并写入。
    #>
    param([string]$Path,[string]$Label = 'member')
    if (-not (Test-Path -LiteralPath $Path)) { return }
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if ($item.PSIsContainer) { throw ($Label + ' is a directory') }
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw ($Label + ' is a reparse point')
    }
    Initialize-CGFileProbe
    $links = [ClaudeGuardFileProbe]::LinkCount($Path)
    if ($links -gt 1) {
        throw ($Label + ' has ' + $links + ' hard links; refusing to write through a linked member')
    }
}

function Test-CGContainedBy {
    param([string]$Child,[string]$Parent)
    $cNorm = if ($Child -cmatch '^[A-Za-z]:\\$') { $Child } else { $Child.TrimEnd('\') }
    $pNorm = if ($Parent -cmatch '^[A-Za-z]:\\$') { $Parent } else { $Parent.TrimEnd('\') }
    if ($cNorm -ieq $pNorm) { return $true }
    $prefix = if ($pNorm.EndsWith('\')) { $pNorm } else { $pNorm + '\' }
    return $cNorm.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)
}

function Assert-CGDistinctRoots {
    param([string]$Code,[string]$Trust,[string]$State,[string]$User,[string]$Mode = 'strict')
    # strict：新安装，四种根必须两两不同。
    # legacy：旧安装，所有内容仍在同一个每用户目录；显式标记，不假装已分离。
    if ($Mode -ceq 'legacy') {
        # legacy：旧安装，四根同目录是既有事实，仅校验四根等同；不得假装已分离。
        if ($Code -ine $Trust -or $Code -ine $State -or $Code -ine $User) {
            throw 'legacy mode requires all four roots to resolve to the same directory'
        }
        return
    }
    $pairs = @(
        @('CodeRoot','TrustRoot',$Code,$Trust),
        @('CodeRoot','StateRoot',$Code,$State),
        @('CodeRoot','UserDataRoot',$Code,$User),
        @('TrustRoot','StateRoot',$Trust,$State),
        @('TrustRoot','UserDataRoot',$Trust,$User),
        @('StateRoot','UserDataRoot',$State,$User)
    )
    foreach ($p in $pairs) {
        if ($p[2] -ieq $p[3]) { throw ($p[0] + ' and ' + $p[1] + ' must differ') }
    }
    # StateRoot 不得包含 CodeRoot/TrustRoot，且四根任意两根不得互相包含。
    if (Test-CGContainedBy -Child $Code -Parent $State) { throw 'StateRoot must not contain CodeRoot' }
    if (Test-CGContainedBy -Child $Trust -Parent $State) { throw 'StateRoot must not contain TrustRoot' }
    foreach ($p in $pairs) {
        if ((Test-CGContainedBy -Child $p[2] -Parent $p[3]) -or (Test-CGContainedBy -Child $p[3] -Parent $p[2])) {
            throw ($p[0] + ' and ' + $p[1] + ' must not contain each other')
        }
    }
    # strict：必须保证状态目录不会成为可执行模块来源；如果 StateRoot 里存在可执行模块，拒绝加载。
    # 模块清单从 config/seal-manifest.json 读；缺失时退回内置集。
    $stateModules = @('GuardContext.ps1','GuardRuntime.ps1','InstallBinding.ps1','GuardBoundary.ps1','GuardAdmission.ps1','GuardRouteRecovery.ps1','GuardEnrollment.ps1','GuardContinuity.ps1','Update-GuardProtection.ps1','ClashProxy.ps1','ClashService.ps1','SwitcherHealth.ps1','FirefoxProxy.ps1','ClaudeEntry.ps1','claude-bodyguard.ps1','Set-GuardMaintenance.ps1','Watch-ClaudeGuard.ps1','WebRTCProbe.ps1','Verify-ClaudeClashRoute.ps1','claude-switch.ps1','Start-ClaudeProtected.ps1','Start-ClaudeFirefox.ps1','DashboardModel.ps1','DashboardPaths.ps1','DashboardNodes.ps1','DashboardPanelModel.ps1','DashboardPanelProbe.ps1','DashboardAction.ps1','DashboardRtcProbe.ps1','DashboardProbe.ps1','DashboardWorker.ps1','SwitcherUI.ps1','ClaudeGuardWatchdogHost.exe')
    # $PSScriptRoot 在 -Command / Invoke-Expression / 模块作用域下是空串而不是 $null；
    # Split-Path 的 -Path 是 Mandatory，空串会在绑定阶段就抛，守卫必须放在调用之前。
    $scriptParent = if ([string]::IsNullOrWhiteSpace($PSScriptRoot)) { '' } else { Split-Path $PSScriptRoot -Parent }
    $manifestPath = if (-not [string]::IsNullOrWhiteSpace($scriptParent)) { Join-Path $scriptParent '..\config\seal-manifest.json' } else { '' }
    if ($manifestPath -and (Test-Path -LiteralPath $manifestPath -PathType Leaf)) {
        try {
            $m = Get-Content -LiteralPath $manifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
            $fromManifest = @($m.LegacyStateModules.Names)
            if ($fromManifest.Count -gt 0) { $stateModules = $fromManifest }
        } catch { }
    }
    foreach ($name in $stateModules) {
        if (Test-Path -LiteralPath (Join-Path $State $name) -PathType Leaf) {
            throw ('strict StateRoot contains an executable module: ' + $name)
        }
    }
}

function Assert-CGInstallBinding {
    param($Binding,[string]$Code,[string]$Trust,[string]$State,[string]$User)
    if ($null -eq $Binding) { throw 'Install binding is required' }
    foreach ($n in 'InstallId','OwnerSid','ReleaseId','Generation','CodeRoot','TrustRoot','StateRoot','UserDataRoot') {
        if (-not $Binding.PSObject.Properties[$n]) { throw ('Install binding missing ' + $n) }
        if ([string]::IsNullOrWhiteSpace([string]$Binding.$n)) { throw ('Install binding has empty ' + $n) }
    }
    if ([string]$Binding.InstallId -cnotmatch '^[A-Fa-f0-9]{32}$') { throw 'Install binding InstallId is malformed' }
    if ([string]$Binding.OwnerSid -cnotmatch '^S-1-[0-9-]+$') { throw 'Install binding OwnerSid is malformed' }
    if ([string]$Binding.Generation -cnotmatch '^[A-Fa-f0-9]{64}$') { throw 'Install binding Generation is malformed' }
    # 绑定里的根必须与传入的根逐一相符；不匹配即拒绝，不回退。
    if ([string]$Binding.CodeRoot -ine $Code) { throw 'Install binding CodeRoot differs' }
    if ([string]$Binding.TrustRoot -ine $Trust) { throw 'Install binding TrustRoot differs' }
    if ([string]$Binding.StateRoot -ine $State) { throw 'Install binding StateRoot differs' }
    if ([string]$Binding.UserDataRoot -ine $User) { throw 'Install binding UserDataRoot differs' }
}

function New-ClaudeGuardContext {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)][string]$CodeRoot,
        [Parameter(Mandatory=$true)][string]$TrustRoot,
        [Parameter(Mandatory=$true)][string]$StateRoot,
        [Parameter(Mandatory=$true)][string]$UserDataRoot,
        [Parameter(Mandatory=$true)]$InstallBinding,
        [ValidateSet('strict','legacy')][string]$Mode = 'strict',
        [switch]$AllowCreateState
    )

    # 顺序很重要：全部验证通过之前不做任何 mkdir / 日志 / 写入。
    $code  = Test-CGPlainAbsolutePath -Path $CodeRoot     -Label 'CodeRoot'
    $trust = Test-CGPlainAbsolutePath -Path $TrustRoot    -Label 'TrustRoot'
    $state = Test-CGPlainAbsolutePath -Path $StateRoot    -Label 'StateRoot'
    $user  = Test-CGPlainAbsolutePath -Path $UserDataRoot -Label 'UserDataRoot'

    Assert-CGDistinctRoots -Code $code -Trust $trust -State $state -User $user -Mode $Mode
    Assert-CGInstallBinding -Binding $InstallBinding -Code $code -Trust $trust -State $state -User $user

    # 代码与信任根必须已存在且不是链接；状态/用户根可不存在（首次安装），但不得穿越链接或映射别名。
    foreach ($pair in @(@($code,'CodeRoot'),@($trust,'TrustRoot'))) {
        if (-not (Test-Path -LiteralPath $pair[0] -PathType Container)) {
            throw ($pair[1] + ' does not exist')
        }
        Test-CGNoReparsePoint -Path $pair[0] -Label $pair[1]
        $phys = Get-CGPhysicalPath -Path $pair[0] -Label $pair[1]
        if ($phys -ine $pair[0]) { throw ($pair[1] + ' physical path differs: ' + $phys) }
    }
    foreach ($pair in @(@($state,'StateRoot'),@($user,'UserDataRoot'))) {
        if (Test-Path -LiteralPath $pair[0] -PathType Leaf) {
            throw ($pair[1] + ' is not a directory')
        }
        Test-CGNoReparsePoint -Path $pair[0] -Label $pair[1]
        if (Test-Path -LiteralPath $pair[0] -PathType Container) {
            $phys = Get-CGPhysicalPath -Path $pair[0] -Label $pair[1]
            if ($phys -ine $pair[0]) { throw ($pair[1] + ' physical path differs: ' + $phys) }
        } else {
            $anc = [IO.Path]::GetDirectoryName($pair[0])
            $gAnc = 0
            while ($anc -and $gAnc -lt 64) {
                $gAnc++
                if (Test-Path -LiteralPath $anc -PathType Container) {
                    $physAnc = Get-CGPhysicalPath -Path $anc -Label $pair[1]
                    if ($physAnc -ine $anc) { throw ($pair[1] + ' ancestor physical path differs: ' + $physAnc) }
                    break
                }
                $nextAnc = [IO.Path]::GetDirectoryName($anc)
                if (-not $nextAnc -or $nextAnc -ceq $anc) { break }
                $anc = $nextAnc
            }
        }
    }

    $bindingDigest = Get-CGContextDigest -Code $code -Trust $trust -State $state -User $user -Binding $InstallBinding -Mode $Mode

    $d = New-Object 'System.Collections.Generic.Dictionary[string,object]' ([StringComparer]::Ordinal)
    $d['Schema']        = $script:CGContextSchema
    $d['CodeRoot']      = $code
    $d['TrustRoot']     = $trust
    $d['StateRoot']     = $state
    $d['UserDataRoot']  = $user
    $d['InstallId']     = [string]$InstallBinding.InstallId
    $d['OwnerSid']      = [string]$InstallBinding.OwnerSid
    $d['ReleaseId']     = [string]$InstallBinding.ReleaseId
    $d['Generation']    = [string]$InstallBinding.Generation
    $d['BindingDigest'] = $bindingDigest
    $d['Mode']          = $Mode
    $d['Validated']     = $true
    return [System.Collections.ObjectModel.ReadOnlyDictionary[string,object]]::new($d)
}

function Get-CGContextDigest {
    param([string]$Code,[string]$Trust,[string]$State,[string]$User,$Binding,[string]$Mode = 'strict')
    $canon = @(
        'schema=' + $script:CGContextSchema
        'mode=' + $Mode.ToLowerInvariant()
        'code=' + $Code.ToLowerInvariant()
        'trust=' + $Trust.ToLowerInvariant()
        'state=' + $State.ToLowerInvariant()
        'user=' + $User.ToLowerInvariant()
        'install=' + ([string]$Binding.InstallId).ToLowerInvariant()
        'owner=' + [string]$Binding.OwnerSid
        'release=' + [string]$Binding.ReleaseId
        'generation=' + ([string]$Binding.Generation).ToLowerInvariant()
    ) -join "`n"
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        return ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($canon)))).Replace('-','')
    } finally { $sha.Dispose() }
}

function Assert-CGContext {
    <#
    复核上下文不变量。只读容器与 Validated 标记都不是信任来源：
    手工构造同类型字典同样能通过类型检查，所以这里必须重算并比对。
    #>
    param($Context)
    if ($null -eq $Context) { throw 'Context is required' }
    if (-not ($Context -is [System.Collections.ObjectModel.ReadOnlyDictionary[string,object]])) {
        throw 'Context must be a validated read-only context'
    }
    if ($Context['Schema'] -ne $script:CGContextSchema) { throw 'Context schema unsupported' }
    if ($Context['Validated'] -ne $true) { throw 'Context is not validated' }
    foreach ($k in 'CodeRoot','TrustRoot','StateRoot','UserDataRoot','InstallId','OwnerSid','ReleaseId','Generation','BindingDigest') {
        if (-not $Context.ContainsKey($k) -or [string]::IsNullOrWhiteSpace([string]$Context[$k])) {
            throw ('Context missing ' + $k)
        }
    }

    # 1) strict 模式下四种根必须两两不同，且 StateRoot 不包含 Code/Trust。
    #    legacy 模式显式标记为旧安装，不假装已分离。
    $ctxMode = if ($Context.ContainsKey('Mode')) { [string]$Context['Mode'] } else { 'strict' }
    if ($ctxMode -cnotin @('strict','legacy')) { throw 'Context mode unsupported' }
    Assert-CGDistinctRoots -Mode $ctxMode -Code ([string]$Context['CodeRoot']) -Trust ([string]$Context['TrustRoot']) `
        -State ([string]$Context['StateRoot']) -User ([string]$Context['UserDataRoot'])

    # 2) 每个根必须仍是规范本地绝对路径。
    foreach ($pair in @(
        @('CodeRoot','CodeRoot'),@('TrustRoot','TrustRoot'),
        @('StateRoot','StateRoot'),@('UserDataRoot','UserDataRoot'))) {
        $norm = Test-CGPlainAbsolutePath -Path ([string]$Context[$pair[0]]) -Label $pair[1]
        if ($norm -cne [string]$Context[$pair[0]]) { throw ($pair[1] + ' is no longer canonical') }
    }

    # 3) BindingDigest 必须能由当前字段（含 Mode）重算出来；不匹配即伪造。
    $recomputed = Get-CGContextDigest -Code ([string]$Context['CodeRoot']) -Trust ([string]$Context['TrustRoot']) `
        -State ([string]$Context['StateRoot']) -User ([string]$Context['UserDataRoot']) `
        -Mode $ctxMode -Binding ([pscustomobject]@{
            InstallId  = [string]$Context['InstallId']
            OwnerSid   = [string]$Context['OwnerSid']
            ReleaseId  = [string]$Context['ReleaseId']
            Generation = [string]$Context['Generation']
        })
    if ($recomputed -cne [string]$Context['BindingDigest']) { throw 'Context BindingDigest does not match its fields' }

    # 4) 身份字段格式。
    if ([string]$Context['InstallId'] -cnotmatch '^[A-Fa-f0-9]{32}$') { throw 'Context InstallId is malformed' }
    if ([string]$Context['OwnerSid'] -cnotmatch '^S-1-[0-9-]+$') { throw 'Context OwnerSid is malformed' }
    if ([string]$Context['Generation'] -cnotmatch '^[A-Fa-f0-9]{64}$') { throw 'Context Generation is malformed' }
}

function Resolve-ClaudeGuardPath {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]$Context,
        [Parameter(Mandatory=$true)][ValidateSet('Code','Trust','State','User')][string]$Kind,
        [Parameter(Mandatory=$true)][string]$Name
    )
    Assert-CGContext -Context $Context
    $allowed = $script:CGMembers[$Kind]
    if ($allowed -cnotcontains $Name) { throw ('Unknown ' + $Kind + ' member: ' + $Name) }
    # 显式字段映射：User 用途对应 UserDataRoot，不能用 Kind + 'Root' 拼接。
    $rootField = switch ($Kind) {
        'Code'  { 'CodeRoot' }
        'Trust' { 'TrustRoot' }
        'State' { 'StateRoot' }
        'User'  { 'UserDataRoot' }
        default { throw ('Unsupported kind: ' + $Kind) }
    }
    $root = [string]$Context[$rootField]
    $full = Join-Path $root $Name
    # 解析结果必须仍在根内（成员名是固定白名单，这里是纵深防御）。
    if (-not (Test-CGContainedBy -Child $full -Parent $root)) { throw 'Resolved path escaped its root' }
    return $full
}

function Get-ClaudeGuardContextSummary {
    param($Context)
    Assert-CGContext -Context $Context
    return [pscustomobject]@{
        Schema        = $Context['Schema']
        Mode          = if ($Context.ContainsKey('Mode')) { [string]$Context['Mode'] } else { 'strict' }
        CodeRoot      = $Context['CodeRoot']
        TrustRoot     = $Context['TrustRoot']
        StateRoot     = $Context['StateRoot']
        UserDataRoot  = $Context['UserDataRoot']
        InstallId     = $Context['InstallId']
        OwnerSid      = $Context['OwnerSid']
        ReleaseId     = $Context['ReleaseId']
        Generation    = $Context['Generation']
        BindingDigest = $Context['BindingDigest']
    }
}
