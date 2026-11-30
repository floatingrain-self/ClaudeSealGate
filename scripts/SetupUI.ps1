[CmdletBinding()]
param(
    [string]$InstallRoot = '',
    [switch]$RenderOnly,
    [string]$CapturePath,
    [ValidateSet('Light','Dark')][string]$Theme = 'Light'
)
$ErrorActionPreference = 'Stop'
if ($PSVersionTable.PSEdition -cne 'Desktop' -or $PSVersionTable.PSVersion.Major -ne 5) { throw 'SetupUI requires Windows PowerShell 5.1' }
Add-Type -AssemblyName PresentationFramework,PresentationCore,WindowsBase -ErrorAction Stop
$project = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..')).TrimEnd('\')
. (Join-Path $PSScriptRoot 'Setup.Plan.ps1')
if (-not $InstallRoot) { $InstallRoot = Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::UserProfile)) '.claude-seal-gate' }
$xaml = [xml](Get-Content -LiteralPath (Join-Path $PSScriptRoot 'SetupUI.xaml') -Raw -Encoding UTF8)
$reader = New-Object Xml.XmlNodeReader $xaml
$window = [Windows.Markup.XamlReader]::Load($reader)
$controls = @{}
foreach ($name in @('Subtitle','InstallRoot','Detect','Dependencies','Progress','Details','Acquire','Deploy','Recover','Cancel','BtnSetupTheme','SetupThemeIcon')) { $controls[$name] = $window.FindName($name) }
$controls.InstallRoot.Text = $InstallRoot
$script:CurrentPlan = $null
$script:CurrentPlanPath = ''
$script:CurrentPlanSha256 = ''
$script:SetupRoot = Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::LocalApplicationData)) 'ClaudeSealGate\setup'
$script:Busy = $false
$script:ActiveProcess = $null
$script:CancelRequested = $false
# These are UI wait budgets, not a claim that a killed deployment was rolled back.
$script:SetupChildTimeoutSeconds = @{ Acquire = 2400; Deploy = 900; Rollback = 300 }
$script:SetupChildStopWaitMilliseconds = 5000

if (-not ('ClaudeGuardSetupDwm' -as [type])) {
    Add-Type -TypeDefinition @'
using System;using System.Runtime.InteropServices;
public static class ClaudeGuardSetupDwm {
    [DllImport("dwmapi.dll", PreserveSig = true)]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int attrValue, int attrSize);
    [DllImport("dwmapi.dll", PreserveSig = true)]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref uint attrValue, int attrSize);
    public static void ApplyChrome(IntPtr hwnd, bool dark, uint captionBgr, uint textBgr, uint borderBgr) {
        if (hwnd == IntPtr.Zero) { return; }
        try {
            int d = dark ? 1 : 0;
            DwmSetWindowAttribute(hwnd, 20, ref d, 4);
            DwmSetWindowAttribute(hwnd, 35, ref captionBgr, 4);
            DwmSetWindowAttribute(hwnd, 36, ref textBgr, 4);
            DwmSetWindowAttribute(hwnd, 34, ref borderBgr, 4);
        } catch {}
    }
}
'@
}
$script:SetupHasNotoSC = $false
try { foreach ($ff in [Windows.Media.Fonts]::SystemFontFamilies) { if ($ff.Source -ceq 'Noto Sans SC') { $script:SetupHasNotoSC = $true; break } } } catch {}
$script:SetupEmphasisWeight = if ($script:SetupHasNotoSC) { [Windows.FontWeights]::Medium } else { [Windows.FontWeights]::SemiBold }
$window.Resources.set_Item('UiHeadingWeight', $script:SetupEmphasisWeight)
$window.Resources.set_Item('UiEmphasisWeight', $script:SetupEmphasisWeight)
$script:SetupTheme = if ($Theme -ieq 'Dark') { 'dark' } else { 'light' }
$script:SetupThemes = @{
    light = @{
        ThemeTip = '切换到深色模式'
        ThemeIconData = 'M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z'
        Brushes = @{
            CanvasBrush='#F8F9FA'; SurfaceBrush='#FFFFFF'; SurfaceTonalBrush='#F0F4F9'
            StateLayerBrush='#1F1F1F'; PrimaryStateLayerBrush='#FFFFFF'; FocusRingBrush='#0B57D0'
            BorderBrush='#E3E6EC'; BorderHoverBrush='#C2CAD6'; DividerBrush='#E7EAF0'; PillBorderBrush='#D6DCE5'
            ThumbBrush='#D2D6DC'; ThumbHoverBrush='#B0B7C0'
            TextPrimaryBrush='#1F1F1F'; TextSecondaryBrush='#444746'; MutedBrush='#5F6368'; SubtleBrush='#6E7379'
            AccentBrush='#0B57D0'; PrimaryForegroundBrush='#FFFFFF'; AccentSoftBrush='#0B57D0'
            AccentBgBrush='#D3E3FD'; AccentOnContainerBrush='#041E49'; InfoBgBrush='#E8F0FE'
            PassBrush='#146C2E'; PassBgBrush='#E6F4EA'; WarnBrush='#9A5B00'; WarnBgBrush='#FEF7E0'
            FailBrush='#B3261E'; FailBgBrush='#FCE8E6'
        }
    }
    dark = @{
        ThemeTip = '切换到浅色模式'
        ThemeIconData = 'M12 4V2 M12 22v-2 M4.93 4.93 3.51 3.51 M20.49 20.49l-1.42-1.42 M2 12h2 M20 12h2 M4.93 19.07l-1.42 1.42 M20.49 3.51l-1.42 1.42 M12 8a4 4 0 1 0 0 8 4 4 0 1 0 0-8Z'
        Brushes = @{
            CanvasBrush='#131314'; SurfaceBrush='#1E1F20'; SurfaceTonalBrush='#282A2C'
            StateLayerBrush='#E3E3E3'; PrimaryStateLayerBrush='#062E6F'; FocusRingBrush='#A8C7FA'
            BorderBrush='#313336'; BorderHoverBrush='#4B4E53'; DividerBrush='#2C2E30'; PillBorderBrush='#3C4043'
            ThumbBrush='#44474A'; ThumbHoverBrush='#5F6368'
            TextPrimaryBrush='#E3E3E3'; TextSecondaryBrush='#C4C7C5'; MutedBrush='#9AA0A6'; SubtleBrush='#8A9096'
            AccentBrush='#A8C7FA'; PrimaryForegroundBrush='#062E6F'; AccentSoftBrush='#A8C7FA'
            AccentBgBrush='#004A77'; AccentOnContainerBrush='#C2E7FF'; InfoBgBrush='#182538'
            PassBrush='#6DD58C'; PassBgBrush='#15291E'; WarnBrush='#FCD663'; WarnBgBrush='#2A2312'
            FailBrush='#F2B8B5'; FailBgBrush='#32191A'
        }
    }
}
function ConvertTo-SetupColorRef([string]$Hex) {
    $h = $Hex.TrimStart('#')
    [uint32](([Convert]::ToUInt32($h.Substring(4,2),16) -shl 16) -bor ([Convert]::ToUInt32($h.Substring(2,2),16) -shl 8) -bor [Convert]::ToUInt32($h.Substring(0,2),16))
}
function Apply-SetupWindowChrome {
    try {
        $hwnd = (New-Object Windows.Interop.WindowInteropHelper($window)).Handle
        if ($hwnd -eq [IntPtr]::Zero) { return }
        $t = $script:SetupThemes[$script:SetupTheme]
        [ClaudeGuardSetupDwm]::ApplyChrome($hwnd, ($script:SetupTheme -ceq 'dark'), (ConvertTo-SetupColorRef $t.Brushes.CanvasBrush), (ConvertTo-SetupColorRef $t.Brushes.TextPrimaryBrush), (ConvertTo-SetupColorRef $t.Brushes.BorderBrush))
    } catch {}
}
function Apply-SetupTheme([string]$Name) {
    $resolved = if ($Name -ieq 'dark') { 'dark' } else { 'light' }
    $script:SetupTheme = $resolved
    $t = $script:SetupThemes[$resolved]
    foreach ($kv in $t.Brushes.GetEnumerator()) {
        $c = [Windows.Media.ColorConverter]::ConvertFromString([string]$kv.Value)
        $b = New-Object Windows.Media.SolidColorBrush $c
        if ($b.CanFreeze) { $b.Freeze() }
        $window.Resources.set_Item($kv.Key, $b.psobject.BaseObject)
    }
    if ($controls.SetupThemeIcon) {
        $controls.SetupThemeIcon.Data = [Windows.Media.Geometry]::Parse($t.ThemeIconData)
        if ($controls.BtnSetupTheme) { $controls.BtnSetupTheme.ToolTip = $t.ThemeTip }
    }
    Apply-SetupWindowChrome
}
$window.Add_SourceInitialized({
    Apply-SetupWindowChrome
    try {
        $dpi = [Windows.Media.VisualTreeHelper]::GetDpi($window)
        $mode = if ($dpi.DpiScaleX -le 1.05) { [Windows.Media.TextFormattingMode]::Display } else { [Windows.Media.TextFormattingMode]::Ideal }
        [Windows.Media.TextOptions]::SetTextFormattingMode($window, $mode)
    } catch {}
})
Apply-SetupTheme $script:SetupTheme

function Set-SetupMessage([string]$Text, [string]$Detail = '') {
    $controls.Progress.Text = $Text
    if ($Detail) { $controls.Details.Text = $Detail }
}
function Set-SetupBusy([bool]$Busy) {
    $script:Busy = $Busy
    foreach ($name in @('Detect','Acquire','Deploy','Recover')) { $controls[$name].IsEnabled = -not $Busy }
    $controls.Cancel.Content = $(if ($Busy) { '取消' } else { '关闭' })
}
function Update-SetupActions {
    $controls.Acquire.IsEnabled = (-not $script:Busy -and $null -ne $script:CurrentPlan -and @($script:CurrentPlan.Actions | Where-Object Operation -ceq 'download-install').Count -gt 0)
    $controls.Deploy.IsEnabled = (-not $script:Busy -and $null -ne $script:CurrentPlan)
}
function Show-SetupReport($Report) {
    $controls.Dependencies.ItemsSource = @($Report.Dependencies)
    $missing = @($Report.Dependencies | Where-Object { $_.Required -and $_.Status -cne 'present' })
    $pending = @($Report.Pending)
    $controls.Subtitle.Text = $(if ($missing.Count) { '缺少必需环境。可以先查看手动步骤，部署尚未开始。' } elseif ($pending.Count) { '环境已检测到，仍需完成私有配置与安全选择。' } else { '环境检查完成。下载与部署仍需分别批准。' })
    $detail = New-Object Text.StringBuilder
    foreach ($action in @($Report.Actions)) { [void]$detail.AppendLine(($action.DependencyId + ': ' + $action.Operation + ' ' + $action.OfficialUri)) }
    foreach ($item in $pending) { [void]$detail.AppendLine(($item.Code + ': ' + $item.Reason)) }
    $controls.Details.Text = $detail.ToString()
}
function Invoke-SetupDetect {
    if ($script:Busy) { return $false }
    $script:CurrentPlan = $null; $script:CurrentPlanPath = ''; $script:CurrentPlanSha256 = ''
    try {
        $root = $controls.InstallRoot.Text.Trim()
        $report = Get-CGSetupReport -InstallRoot $root
        $plan = New-CGSetupPlan -ProjectRoot $project -InstallRoot $root
        [void][IO.Directory]::CreateDirectory($script:SetupRoot)
        $script:CurrentPlanPath = Join-Path $script:SetupRoot ($plan.PlanId + '.plan.json')
        $written = Write-CGSetupPlanFile $script:CurrentPlanPath $plan
        $script:CurrentPlan = $plan; $script:CurrentPlanSha256 = $written.Sha256
        $report.Actions = $plan.Actions
        Show-SetupReport $report
        Set-SetupMessage ('检查完成。计划：' + $written.Sha256.Substring(0,16) + '…') $controls.Details.Text
    } catch { Set-SetupMessage '检查失败' $_.Exception.Message }
    Update-SetupActions
    return ($null -ne $script:CurrentPlan)
}
function Wait-SetupChildProcess($Process, [string]$Operation, [int]$TimeoutSeconds, [string]$Stdout = '', [string]$Stderr = '') {
    if ($Operation -cnotin @('Acquire','Deploy','Rollback')) { throw 'Unsupported setup child operation' }
    if ($TimeoutSeconds -lt 1) { throw 'Setup child timeout must be positive' }
    $watch = [Diagnostics.Stopwatch]::StartNew()
    try {
        while (-not $Process.WaitForExit(200)) {
            if ($script:CancelRequested -or $watch.Elapsed.TotalSeconds -ge $TimeoutSeconds) {
                $timedOut = -not $script:CancelRequested
                $stopError = ''
                try { $Process.Kill() } catch { $stopError = $_.Exception.Message }
                $exited = $false
                try { $exited = $Process.WaitForExit($script:SetupChildStopWaitMilliseconds) } catch { $stopError = $(if ($stopError) { $stopError + '; ' } else { '' }) + $_.Exception.Message }
                $reason = $(if ($timedOut) { '操作超过明确时限；已请求终止，结果未确认，不会批准后续部署。' } else { '用户取消；已请求终止，结果未确认，不会批准后续部署。' })
                if (-not $exited) { $reason += ' 子进程退出未确认，请保留现场并按恢复手册处理。' }
                if ($stopError) { $reason += ' ' + $stopError }
                return [pscustomobject]@{ ExitCode = $(if ($timedOut) { 33 } else { 20 }); Stdout = ''; Stderr = $reason; TimedOut = $timedOut; Cancelled = (-not $timedOut); ExitConfirmed = $exited }
            }
            $window.Dispatcher.Invoke([action]{}, [Windows.Threading.DispatcherPriority]::Background)
        }
        $text = $(if ($Stdout -and (Test-Path -LiteralPath $Stdout)) { [IO.File]::ReadAllText($Stdout) } else { '' })
        $errors = $(if ($Stderr -and (Test-Path -LiteralPath $Stderr)) { [IO.File]::ReadAllText($Stderr) } else { '' })
        [pscustomobject]@{ ExitCode = $Process.ExitCode; Stdout = $text; Stderr = $errors; TimedOut = $false; Cancelled = $false; ExitConfirmed = $true }
    } finally { $watch.Stop() }
}
function Invoke-SetupChild([string]$Operation, [string]$ApprovalPath, [switch]$Approve, [switch]$Execute) {
    $native = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $args = @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',(Join-Path $project 'scripts\Setup.ps1'),'-Operation',$Operation,'-InstallRoot',$controls.InstallRoot.Text.Trim(),'-PlanPath',$script:CurrentPlanPath,'-ApprovalPath',$ApprovalPath)
    if ($Operation -ceq 'Acquire') { $args += @('-DownloadRoot',(Join-Path $script:SetupRoot 'downloads')) }
    if ($Approve) { $args += '-Approve' }
    if ($Execute) { $args += '-Execute' }
    $quoted = @($args | ForEach-Object { if ($_ -match '[\s"]') { '"' + ($_ -replace '"','\"') + '"' } else { $_ } }) -join ' '
    $stdout = Join-Path $script:SetupRoot ($Operation + '-' + [guid]::NewGuid().ToString('N') + '.out')
    $stderr = $stdout + '.err'
    $script:CancelRequested = $false
    $process = Start-Process -FilePath $native -ArgumentList $quoted -NoNewWindow -PassThru -RedirectStandardOutput $stdout -RedirectStandardError $stderr
    $script:ActiveProcess = $process
    try {
        $timeout = $(if ($Operation -ceq 'Acquire' -and $Execute) { $script:SetupChildTimeoutSeconds.Acquire } else { $script:SetupChildTimeoutSeconds[$Operation] })
        Wait-SetupChildProcess $process $Operation $timeout $stdout $stderr
    } finally { $script:ActiveProcess = $null; $process.Dispose() }
}
function Confirm-SetupAction([string]$Text, [string]$Caption, [string]$Icon = 'Question') {
    if ($script:SetupUiProbe -and $script:SetupUiConfirmation) { return (& $script:SetupUiConfirmation $Text $Caption $Icon) }
    $buttons = $(if ($Icon -ceq 'Warning') { [Windows.MessageBoxButton]::YesNo } else { [Windows.MessageBoxButton]::YesNo })
    [Windows.MessageBox]::Show($Text, $Caption, $buttons, $Icon)
}
function Invoke-SetupAcquire {
    if ($script:Busy -or -not $script:CurrentPlan) { return }
    $answer = Confirm-SetupAction '只允许从已审阅的官方来源下载缺失依赖。不会部署、修改防火墙或创建任务。是否继续？' '批准下载' 'Question'
    if ($answer -ne 'Yes') { Set-SetupMessage '已取消下载'; return }
    Set-SetupBusy $true
    try {
        $approval = Join-Path $script:SetupRoot ($script:CurrentPlan.PlanId + '.acquire.approval.json')
        $approved = Invoke-SetupChild Acquire $approval -Approve
        if ($approved.ExitCode -ne 0) { throw $approved.Stdout + $approved.Stderr }
        $result = Invoke-SetupChild Acquire $approval -Execute
        if ($result.ExitCode -eq 0) {
            $script:CurrentPlan = $null; $script:CurrentPlanPath = ''; $script:CurrentPlanSha256 = ''
            $controls.Deploy.IsEnabled = $false; $controls.Acquire.IsEnabled = $false
            Set-SetupBusy $false
            $detected = Invoke-SetupDetect
            if (-not $detected) { throw '下载后的重新检测未生成新计划' }
            Set-SetupMessage '下载与复验完成；已重新检测。请审阅新计划后单独批准部署。' $controls.Details.Text
        } else { Set-SetupMessage '下载未完成；未进入部署。' ($result.Stdout + $result.Stderr) }
    } catch { Set-SetupMessage '下载未完成' $_.Exception.Message } finally { Set-SetupBusy $false; Update-SetupActions }
}
function Invoke-SetupDeploy {
    if ($script:Busy -or -not $script:CurrentPlan) { return }
    $answer = Confirm-SetupAction '部署会写入安装目录，并在管理员确认后修改防火墙与计划任务。不会自动准备私有代理配置。是否继续？' '批准部署' 'Warning'
    if ($answer -ne 'Yes') { Set-SetupMessage '已取消部署'; return }
    Set-SetupBusy $true
    try {
        $approval = Join-Path $script:SetupRoot ($script:CurrentPlan.PlanId + '.deploy.approval.json')
        $approved = Invoke-SetupChild Deploy $approval -Approve
        if ($approved.ExitCode -ne 0) { throw $approved.Stdout + $approved.Stderr }
        $result = Invoke-SetupChild Deploy $approval -Execute
        Set-SetupMessage $(if ($result.ExitCode -eq 0) { '部署已提交；仍需独立验证。' } else { '部署未完成；请查看恢复状态。' }) ($result.Stdout + $result.Stderr)
    } catch { Set-SetupMessage '部署未完成' $_.Exception.Message } finally { Set-SetupBusy $false; Update-SetupActions }
}
function Invoke-SetupRecover {
    if ($script:Busy) { return }
    $journalPath = ''
    if ($script:SetupUiProbe -and $script:SetupUiRecoveryJournalPath) {
        $journalPath = [string]$script:SetupUiRecoveryJournalPath
    } else {
        $dialog = New-Object Microsoft.Win32.OpenFileDialog
        $dialog.Filter = 'Setup journal (journal.json)|journal.json'
        $dialog.Title = '选择需要恢复的部署事务'
        if ($dialog.ShowDialog() -ne $true) { return }
        $journalPath = $dialog.FileName
    }
    $answer = Confirm-SetupAction '只恢复该事务明确拥有的文件、防火墙和任务。是否继续？' '恢复事务' 'Warning'
    if ($answer -ne 'Yes') { return }
    Set-SetupBusy $true
    $process = $null
    try {
        $native = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $args = @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',(Join-Path $project 'scripts\Setup.ps1'),'-Operation','Rollback','-InstallRoot',$controls.InstallRoot.Text.Trim(),'-JournalPath',$journalPath,'-Execute')
        $quoted = @($args | ForEach-Object { if ($_ -match '[\s"]') { '"' + ($_ -replace '"','\"') + '"' } else { $_ } }) -join ' '
        $stdout = Join-Path $script:SetupRoot ('Rollback-' + [guid]::NewGuid().ToString('N') + '.out')
        $stderr = $stdout + '.err'
        $script:CancelRequested = $false
        $process = Start-Process -FilePath $native -ArgumentList $quoted -NoNewWindow -PassThru -RedirectStandardOutput $stdout -RedirectStandardError $stderr
        $script:ActiveProcess = $process
        $result = Wait-SetupChildProcess $process 'Rollback' $script:SetupChildTimeoutSeconds.Rollback $stdout $stderr
        Set-SetupMessage $(if ($result.ExitCode -eq 0) { '事务已恢复。' } else { '恢复未完全成功，请保留事务证据。' }) ($result.Stdout + $result.Stderr)
    } catch { Set-SetupMessage '恢复失败' $_.Exception.Message }
    finally { $script:ActiveProcess = $null; if ($process) { $process.Dispose() }; Set-SetupBusy $false; Update-SetupActions }
}
if ($script:SetupUiProbe) { return }
if ($controls.BtnSetupTheme) { $controls.BtnSetupTheme.Add_Click({ $next = if ($script:SetupTheme -ceq 'light') { 'dark' } else { 'light' }; Apply-SetupTheme $next }) }
$controls.Detect.Add_Click({ Invoke-SetupDetect })
$controls.Acquire.Add_Click({ Invoke-SetupAcquire })
$controls.Deploy.Add_Click({ Invoke-SetupDeploy })
$controls.Recover.Add_Click({ Invoke-SetupRecover })
$controls.Cancel.Add_Click({
    if ($script:Busy) {
        $script:CancelRequested = $true
        Set-SetupMessage '正在取消当前子进程；不会继续部署。'
    } else { $window.Close() }
})
$window.Add_Closing({
    if ($script:Busy) {
        $script:CancelRequested = $true
        if ($script:ActiveProcess) { try { $script:ActiveProcess.Kill() } catch {} }
    }
})
if (-not $RenderOnly) { $window.Add_Loaded({ Invoke-SetupDetect }) }
if ($RenderOnly) {
    if (-not $CapturePath) { throw 'RenderOnly requires CapturePath' }
    $window.Show()
    $window.UpdateLayout()
    $window.Dispatcher.Invoke([action]{}, [Windows.Threading.DispatcherPriority]::Render)
    $visual = New-Object Windows.Media.Imaging.RenderTargetBitmap([int]$window.ActualWidth,[int]$window.ActualHeight,96,96,[Windows.Media.PixelFormats]::Pbgra32)
    $visual.Render($window)
    $encoder = New-Object Windows.Media.Imaging.PngBitmapEncoder
    $encoder.Frames.Add([Windows.Media.Imaging.BitmapFrame]::Create($visual))
    $stream = [IO.File]::Create($CapturePath)
    try { $encoder.Save($stream) } finally { $stream.Dispose() }
    $window.Close()
    return
}
[void]$window.ShowDialog()
