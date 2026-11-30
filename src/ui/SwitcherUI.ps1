param([string]$InstallBase='',[string]$CodeRoot='',[string]$TrustRoot='',[string]$StateRoot='',[string]$UserDataRoot='',[string]$SnapshotPath='',[string]$CapturePath='',[int]$PreviewWidth=1120,[int]$PreviewHeight=820,[switch]$RenderOnly,[string]$Theme='')
$ErrorActionPreference='Stop'
Add-Type -AssemblyName PresentationFramework,PresentationCore,WindowsBase
. (Join-Path $PSScriptRoot 'DashboardPanelModel.ps1')
. (Join-Path $PSScriptRoot 'DashboardWorker.ps1')
. (Join-Path $PSScriptRoot 'DashboardNodes.ps1')
. (Join-Path $PSScriptRoot 'DashboardPaths.ps1')
Set-StrictMode -Off  # UI models rely on loose script-variable semantics
$ctx=New-DashboardPaths -InstallBase $InstallBase -CodeRoot $CodeRoot -TrustRoot $TrustRoot -StateRoot $StateRoot -UserDataRoot $UserDataRoot
$settingsPath=Resolve-DashboardPath $ctx 'guard-settings.json'
if(Test-Path -LiteralPath $settingsPath -PathType Leaf){
 $preSettings=[IO.File]::ReadAllText($settingsPath,[Text.Encoding]::UTF8).TrimStart([char]0xFEFF)|ConvertFrom-Json
 $GuardMaintenanceQueryModuleHash=[string]$preSettings.GuardMaintenanceQueryModuleHash
}
. (Resolve-DashboardPath $ctx 'SwitcherHealth.ps1') -MaintenanceTrustRoot ([string]$ctx['TrustRoot'])
$BASE=[string]$ctx['StateRoot']
$CORE=Resolve-DashboardPath $ctx 'claude-switch.ps1'
$rootArgs=Get-DashboardRootArgs $ctx
$native=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$win=[Windows.Markup.XamlReader]::Load((New-Object Xml.XmlNodeReader ([xml](Get-Content -LiteralPath (Join-Path $PSScriptRoot 'Dashboard.xaml') -Raw -Encoding UTF8))))
$controls=@{}
foreach($name in @('OverallStatus','LastUpdated','GuardHeadline','GuardSubline','CountHeadline','CountSubline','MainTabs','DetailColumn','OnlyAttention','CheckCards','DetailTitle','DetailState','DetailSummary','DetailEvidence','DetailMethod','DetailScope','DetailAction','DetailTime','HistoryLimited','HistoryAdmin','HistorySource','PolicyCurrent','LogEntries','RunProgress','RunMessage','CurrentAccount','BtnA','BtnB','BtnFix','BtnRefresh','BtnCancel','BtnFull','BtnFullForce','BtnExport','NodeCountText','NodeFitBadge','BtnNodeScan','NodeConfigLine','NodeTypeLine','NodeList','NodeEmpty','NodeGroupTitle','NodeGroupFit','NodeGroupMembers','NodeSourceLine','NodePickBox','NodePickName','BtnNodeRequest','NodeRiskPanel','NodeRiskAck','BtnNodeConfirm','BtnNodeCancel','NodeChangeResult')){$controls[$name]=$win.FindName($name)}
$controls.ActionOutcome=$win.FindName('ActionOutcome');$controls.BtnCardAction=$win.FindName('BtnCardAction');$controls.BtnProxySettings=$win.FindName('BtnProxySettings')
$controls.EmptyState=$win.FindName('EmptyState');$controls.BtnTheme=$win.FindName('BtnTheme');$controls.OverallStatusBadge=$win.FindName('OverallStatusBadge');$controls.DetailStateBadge=$win.FindName('DetailStateBadge');$controls.GuardAccentBar=$win.FindName('GuardAccentBar');$controls.NodeFitPill=$win.FindName('NodeFitPill')
$controls.ThemeIconPath=$win.FindName('ThemeIconPath');$controls.OverallStatusDot=$win.FindName('OverallStatusDot');$controls.IdleDivider=$win.FindName('IdleDivider')
$script:QueuedAction=$null;$script:PendingRepair=$null;$script:WorkerCosts=New-Object Collections.Generic.List[object]
$script:Records=@(Get-DashboardDefinitions|ForEach-Object {New-DashboardRecord $_.Id 'pending' '等待采集' '' @() 'local'})
$script:CurrentJob=$null;$script:ActionJob=$null;$script:SelectedId='guard';$script:Closing=$false;$script:GuardJob=$null;$script:LastWatch=[datetime]::MinValue;$script:LastLocal=[datetime]::MinValue;$script:LastLog=[datetime]::MinValue
$script:Account=@{Current='none';HasA=$false;HasB=$false}
$script:InstanceId=[guid]::NewGuid().ToString('N')
$script:LastNetworkUtc=$null
if(-not ('DashboardCard' -as [type])){Add-Type -TypeDefinition @'
using System;using System.ComponentModel;
public sealed class DashboardCard:INotifyPropertyChanged{
 public event PropertyChangedEventHandler PropertyChanged;void Changed(string name){var handler=PropertyChanged;if(handler!=null)handler(this,new PropertyChangedEventArgs(name));}
 string _Id;public string Id{get{return _Id;}set{if(_Id!=value){_Id=value;Changed("Id");}}}
 string _Group;public string Group{get{return _Group;}set{if(_Group!=value){_Group=value;Changed("Group");}}}
 string _Title;public string Title{get{return _Title;}set{if(_Title!=value){_Title=value;Changed("Title");}}}
 string _State;public string State{get{return _State;}set{if(_State!=value){_State=value;Changed("State");}}}
 string _StateLabel;public string StateLabel{get{return _StateLabel;}set{if(_StateLabel!=value){_StateLabel=value;Changed("StateLabel");}}}
 string _Color;public string Color{get{return _Color;}set{if(_Color!=value){_Color=value;Changed("Color");}}}
 string _Value;public string Value{get{return _Value;}set{if(_Value!=value){_Value=value;Changed("Value");}}}
 string _ValueColor;public string ValueColor{get{return _ValueColor;}set{if(_ValueColor!=value){_ValueColor=value;Changed("ValueColor");}}}
 string _BadgeBg;public string BadgeBg{get{return _BadgeBg;}set{if(_BadgeBg!=value){_BadgeBg=value;Changed("BadgeBg");}}}
 string _ActionLabel;public string ActionLabel{get{return _ActionLabel;}set{if(_ActionLabel!=value){_ActionLabel=value;Changed("ActionLabel");}}}
 string _ActionHint;public string ActionHint{get{return _ActionHint;}set{if(_ActionHint!=value){_ActionHint=value;Changed("ActionHint");}}}
 string _ActionBackground;public string ActionBackground{get{return _ActionBackground;}set{if(_ActionBackground!=value){_ActionBackground=value;Changed("ActionBackground");}}}
 string _ActionForeground;public string ActionForeground{get{return _ActionForeground;}set{if(_ActionForeground!=value){_ActionForeground=value;Changed("ActionForeground");}}}
 string _DisplayTime;public string DisplayTime{get{return _DisplayTime;}set{if(_DisplayTime!=value){_DisplayTime=value;Changed("DisplayTime");}}}
 bool _ActionEnabled;public bool ActionEnabled{get{return _ActionEnabled;}set{if(_ActionEnabled!=value){_ActionEnabled=value;Changed("ActionEnabled");}}}
}
'@
}
if(-not ('ClaudeGuardDwm' -as [type])){Add-Type -TypeDefinition @'
using System;using System.Runtime.InteropServices;
public static class ClaudeGuardDwm{
 [DllImport("dwmapi.dll",PreserveSig=true)]
 private static extern int DwmSetWindowAttribute(IntPtr hwnd,int attr,ref int attrValue,int attrSize);
 [DllImport("dwmapi.dll",PreserveSig=true)]
 private static extern int DwmSetWindowAttribute(IntPtr hwnd,int attr,ref uint attrValue,int attrSize);
 public static void ApplyChrome(IntPtr hwnd,bool dark,uint captionBgr,uint textBgr,uint borderBgr){
  if(hwnd==IntPtr.Zero){return;}
  try{
   int d=dark?1:0;
   DwmSetWindowAttribute(hwnd,20,ref d,4);
   DwmSetWindowAttribute(hwnd,35,ref captionBgr,4);
   DwmSetWindowAttribute(hwnd,36,ref textBgr,4);
   DwmSetWindowAttribute(hwnd,34,ref borderBgr,4);
  }catch{}
 }
}
'@
}
$script:HasNotoSC=$false
try{foreach($ff in [Windows.Media.Fonts]::SystemFontFamilies){if($ff.Source -ceq 'Noto Sans SC'){$script:HasNotoSC=$true;break}}}catch{}
$script:UiEmphasisWeight=if($script:HasNotoSC){[Windows.FontWeights]::Medium}else{[Windows.FontWeights]::SemiBold}
$win.Resources.set_Item('UiHeadingWeight',$script:UiEmphasisWeight)
$win.Resources.set_Item('UiEmphasisWeight',$script:UiEmphasisWeight)
$script:CardIndex=@{}
$cards=New-Object Collections.ObjectModel.ObservableCollection[Object]
$view=[Windows.Data.CollectionViewSource]::GetDefaultView($cards);$view.GroupDescriptions.Add((New-Object Windows.Data.PropertyGroupDescription('Group')));$controls.CheckCards.ItemsSource=$view
function Local-Time($Utc) {try{([datetime]$Utc).ToLocalTime().ToString('MM-dd HH:mm:ss')}catch{'未知'}}
function Message([string]$Text){$controls.RunMessage.Text=$Text}
function Invoke-Core([string[]]$coreArgs) {
    # Compatibility entry point; interactive UI actions use background processes below.
    $coreNative=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $rootInvokeArgs=if($ctx['Mode'] -ceq 'separated'){@('-CodeRoot',[string]$ctx['CodeRoot'],'-TrustRoot',[string]$ctx['TrustRoot'],'-StateRoot',[string]$ctx['StateRoot'],'-UserDataRoot',[string]$ctx['UserDataRoot'])}else{@('-Base',$BASE)}
    $fullCoreArgs=@($coreArgs)+$rootInvokeArgs
    if($coreArgs[0] -eq 'checkdetail'){
        $last=Join-Path $BASE 'last-check.txt'
        if(Test-Path -LiteralPath $last){Remove-Item -LiteralPath $last -Force}
        & $coreNative -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $CORE @fullCoreArgs 2>$null|Out-Null
        if($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $last)){return ''}
        return ((Get-Content -LiteralPath $last -Encoding UTF8) -join "`n").Trim()
    }
    $out=& $coreNative -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $CORE @fullCoreArgs 2>$null
    if($LASTEXITCODE -ne 0){return 'FAIL:操作未完成'}
    ($out|Out-String).Trim()
}
$script:CurrentTheme='light'
$script:Themes=@{
 light=@{
  ButtonLabel='深色模式'
  ThemeTip='切换到深色模式'
  ThemeIconData='M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z'
  ProgressStart='#0B57D0'; ProgressEnd='#4285F4'
  CardActionBg=@{normal='Transparent';warn='#FEF7E0';fail='#FCE8E6'}
  Brushes=@{
   CanvasBrush='#F8F9FA'; SurfaceBrush='#FFFFFF'; SurfaceTonalBrush='#F0F4F9'; SurfaceCardHoverBrush='#FAFCFF'; SurfaceElevatedBrush='#EEF2F7'
   SurfaceHoverBrush='#E8EDF5'; SurfacePressedBrush='#DCE4F0'; SurfaceSelectedBrush='#EDF4FF'; SurfaceRecessedBrush='#F4F6FA'
   StateLayerBrush='#1F1F1F'; PrimaryStateLayerBrush='#FFFFFF'; FocusRingBrush='#0B57D0'
   BorderBrush='#E3E6EC'; BorderHoverBrush='#C2CAD6'; DividerBrush='#E7EAF0'; PillBorderBrush='#D6DCE5'
   ThumbBrush='#D2D6DC'; ThumbHoverBrush='#B0B7C0'; ThumbDragBrush='#8E96A0'
   CheckBoxBgBrush='#FFFFFF'; CheckBoxBorderBrush='#747775'
   TextPrimaryBrush='#1F1F1F'; TextSecondaryBrush='#444746'; MutedBrush='#5F6368'; SubtleBrush='#6E7379'
   AccentBrush='#0B57D0'; AccentHoverBrush='#0842A0'; AccentPressedBrush='#06327A'; PrimaryForegroundBrush='#FFFFFF'
   AccentSoftBrush='#0B57D0'; AccentBgBrush='#D3E3FD'; AccentOnContainerBrush='#041E49'; AccentBorderBrush='#B8D2FA'; PrimaryBorderBrush='#0B57D0'
   TonalHoverBgBrush='#C2D7FC'; TonalPressedBgBrush='#AEC9FA'
   SecondaryBgBrush='#F0F4F9'; SecondaryBorderBrush='#D6DCE5'; SecondaryHoverBgBrush='#E4ECF7'; SecondaryHoverBorderBrush='#BCC6D4'; SecondaryPressedBgBrush='#D7E2F2'
   GhostHoverBgBrush='#EEF2F7'; GhostPressedBgBrush='#E2E8F0'
   DangerBgBrush='#B3261E'; DangerHoverBgBrush='#9B1E17'; DangerPressedBgBrush='#801812'; DangerBorderBrush='#B3261E'; DangerForegroundBrush='#FFFFFF'
   PassBrush='#146C2E'; PassBgBrush='#E6F4EA'; PassBorderBrush='#C4E5CE'
   WarnBrush='#9A5B00'; WarnBgBrush='#FEF7E0'; WarnBorderBrush='#FBE4A4'
   FailBrush='#B3261E'; FailBgBrush='#FCE8E6'; FailBorderBrush='#F6C7C2'
   InfoBrush='#0B57D0'; InfoBgBrush='#E8F0FE'; InfoBorderBrush='#C7DCFC'
   ProgressTrackBrush='#E3E8F0'
  }
  States=@{
   pass=@{fg='#146C2E';bg='#E6F4EA';bd='#C4E5CE'}
   warn=@{fg='#9A5B00';bg='#FEF7E0';bd='#FBE4A4'}
   fail=@{fg='#B3261E';bg='#FCE8E6';bd='#F6C7C2'}
   unknown=@{fg='#5F6368';bg='#EEF2F7';bd='#D6DCE5'}
   info=@{fg='#0B57D0';bg='#E8F0FE';bd='#C7DCFC'}
   pending=@{fg='#6B3FA0';bg='#F3E8FD';bd='#E0C8FA'}
   cancelled=@{fg='#5F6368';bg='#EEF2F7';bd='#D6DCE5'}
   stale=@{fg='#9A5B00';bg='#FEF7E0';bd='#FBE4A4'}
  }
 }
 dark=@{
  ButtonLabel='浅色模式'
  ThemeTip='切换到浅色模式'
  ThemeIconData='M12 4V2 M12 22v-2 M4.93 4.93 3.51 3.51 M20.49 20.49l-1.42-1.42 M2 12h2 M20 12h2 M4.93 19.07l-1.42 1.42 M20.49 3.51l-1.42 1.42 M12 8a4 4 0 1 0 0 8 4 4 0 1 0 0-8Z'
  ProgressStart='#8AB4F8'; ProgressEnd='#C2E7FF'
  CardActionBg=@{normal='Transparent';warn='#2A2312';fail='#32191A'}
  Brushes=@{
   CanvasBrush='#131314'; SurfaceBrush='#1E1F20'; SurfaceTonalBrush='#282A2C'; SurfaceCardHoverBrush='#252628'; SurfaceElevatedBrush='#282A2C'
   SurfaceHoverBrush='#313336'; SurfacePressedBrush='#3A3D41'; SurfaceSelectedBrush='#1D2A3D'; SurfaceRecessedBrush='#18191A'
   StateLayerBrush='#E3E3E3'; PrimaryStateLayerBrush='#062E6F'; FocusRingBrush='#A8C7FA'
   BorderBrush='#313336'; BorderHoverBrush='#4B4E53'; DividerBrush='#2C2E30'; PillBorderBrush='#3C4043'
   ThumbBrush='#44474A'; ThumbHoverBrush='#5F6368'; ThumbDragBrush='#7A7F85'
   CheckBoxBgBrush='#1E1F20'; CheckBoxBorderBrush='#8E918F'
   TextPrimaryBrush='#E3E3E3'; TextSecondaryBrush='#C4C7C5'; MutedBrush='#9AA0A6'; SubtleBrush='#8A9096'
   AccentBrush='#A8C7FA'; AccentHoverBrush='#BDD6FF'; AccentPressedBrush='#8AB4F8'; PrimaryForegroundBrush='#062E6F'
   AccentSoftBrush='#A8C7FA'; AccentBgBrush='#004A77'; AccentOnContainerBrush='#C2E7FF'; AccentBorderBrush='#1A5C8C'; PrimaryBorderBrush='#A8C7FA'
   TonalHoverBgBrush='#085A8C'; TonalPressedBgBrush='#0A68A0'
   SecondaryBgBrush='#282A2C'; SecondaryBorderBrush='#3C4043'; SecondaryHoverBgBrush='#313336'; SecondaryHoverBorderBrush='#52565B'; SecondaryPressedBgBrush='#3A3D41'
   GhostHoverBgBrush='#282A2C'; GhostPressedBgBrush='#313336'
   DangerBgBrush='#F2B8B5'; DangerHoverBgBrush='#F6CBC8'; DangerPressedBgBrush='#E99E9A'; DangerBorderBrush='#F2B8B5'; DangerForegroundBrush='#601410'
   PassBrush='#6DD58C'; PassBgBrush='#15291E'; PassBorderBrush='#224230'
   WarnBrush='#FCD663'; WarnBgBrush='#2A2312'; WarnBorderBrush='#473A1B'
   FailBrush='#F2B8B5'; FailBgBrush='#32191A'; FailBorderBrush='#53292B'
   InfoBrush='#A8C7FA'; InfoBgBrush='#182538'; InfoBorderBrush='#283E5E'
   ProgressTrackBrush='#2C2E30'
  }
  States=@{
   pass=@{fg='#6DD58C';bg='#15291E';bd='#224230'}
   warn=@{fg='#FCD663';bg='#2A2312';bd='#473A1B'}
   fail=@{fg='#F2B8B5';bg='#32191A';bd='#53292B'}
   unknown=@{fg='#9AA0A6';bg='#282A2C';bd='#3C4043'}
   info=@{fg='#A8C7FA';bg='#182538';bd='#283E5E'}
   pending=@{fg='#D0BCFF';bg='#261F38';bd='#3E325C'}
   cancelled=@{fg='#9AA0A6';bg='#282A2C';bd='#3C4043'}
   stale=@{fg='#FCD663';bg='#2A2312';bd='#473A1B'}
  }
 }
}
function ConvertTo-ColorRef([string]$Hex){
 $h=$Hex.TrimStart('#')
 [uint32](([Convert]::ToUInt32($h.Substring(4,2),16) -shl 16) -bor ([Convert]::ToUInt32($h.Substring(2,2),16) -shl 8) -bor [Convert]::ToUInt32($h.Substring(0,2),16))
}
function Apply-WindowChrome{
 try{
  $hwnd=(New-Object Windows.Interop.WindowInteropHelper($win)).Handle
  if($hwnd -eq [IntPtr]::Zero){return}
  $t=$script:Themes[$script:CurrentTheme]
  [ClaudeGuardDwm]::ApplyChrome($hwnd,($script:CurrentTheme -ceq 'dark'),(ConvertTo-ColorRef $t.Brushes.CanvasBrush),(ConvertTo-ColorRef $t.Brushes.TextPrimaryBrush),(ConvertTo-ColorRef $t.Brushes.BorderBrush))
 }catch{}
}
function Apply-DpiTextMode{
 try{
  $dpi=[Windows.Media.VisualTreeHelper]::GetDpi($win)
  $mode=if($dpi.DpiScaleX -le 1.05){[Windows.Media.TextFormattingMode]::Display}else{[Windows.Media.TextFormattingMode]::Ideal}
  [Windows.Media.TextOptions]::SetTextFormattingMode($win,$mode)
 }catch{}
}
function Get-ThemeColor([string]$State){
 $t=$script:Themes[$script:CurrentTheme]
 $s=$t.States[$State]; if(-not $s){$s=$t.States['unknown']}
 $s.fg
}
function Set-StatusPill($Border,$TextBlock,[string]$State){
 $t=$script:Themes[$script:CurrentTheme]
 $s=$t.States[$State]; if(-not $s){$s=$t.States['unknown']}
 if($TextBlock){$TextBlock.Foreground=$s.fg}
 if($Border){$Border.Background=$s.bg;$Border.BorderBrush='Transparent'}
 if($Border -eq $controls.OverallStatusBadge -and $controls.OverallStatusDot){$controls.OverallStatusDot.Background=$s.fg}
}
function Apply-Theme([string]$Name,[switch]$NoRefresh){
 $resolved=if($Name -ceq 'dark'){'dark'}else{'light'}
 $script:CurrentTheme=$resolved
 $t=$script:Themes[$resolved]
 foreach($kv in $t.Brushes.GetEnumerator()){
  $c=[Windows.Media.ColorConverter]::ConvertFromString([string]$kv.Value)
  $b=New-Object Windows.Media.SolidColorBrush $c
  if($b.CanFreeze){$b.Freeze()}
  $win.Resources.set_Item($kv.Key,$b.psobject.BaseObject)
 }
 $grad=New-Object Windows.Media.LinearGradientBrush
 $grad.StartPoint=New-Object Windows.Point(0,0);$grad.EndPoint=New-Object Windows.Point(1,0)
 $grad.GradientStops.Add((New-Object Windows.Media.GradientStop ([Windows.Media.ColorConverter]::ConvertFromString($t.ProgressStart)),0))
 $grad.GradientStops.Add((New-Object Windows.Media.GradientStop ([Windows.Media.ColorConverter]::ConvertFromString($t.ProgressEnd)),1))
 if($grad.CanFreeze){$grad.Freeze()}
 $win.Resources.set_Item('ProgressIndicatorBrush',$grad.psobject.BaseObject)
 if($controls.ThemeIconPath){
  $controls.ThemeIconPath.Data=[Windows.Media.Geometry]::Parse($t.ThemeIconData)
  if($controls.BtnTheme){$controls.BtnTheme.ToolTip=$t.ThemeTip}
 }elseif($controls.BtnTheme){$controls.BtnTheme.Content=$t.ButtonLabel}
 Apply-WindowChrome
 # 切主题后必须按新主题重新解析已显示反馈的颜色：ActionOutcome 之前存的是上一主题的
 # 静态色值，不重解析就会残留旧色（深色背景上留着浅色文字）。
 if($controls.ActionOutcome -and $controls.ActionOutcome.Visibility -eq 'Visible'){
  $controls.ActionOutcome.Foreground=Get-ThemeColor $(if($script:ActionOutcomeState){$script:ActionOutcomeState}else{'unknown'})
 }
 if(-not $NoRefresh){
  # 不能调 Update-NodePanel：它会整表替换 NodeList.ItemsSource，触发 SelectionChanged
  # 清空 $script:NodePick 并折叠风控确认框，用户选中的节点和确认状态被切主题抹掉。
  # 节点面板只在扫描或显式刷新时重建；这里只重绘依赖主题的部分。
  Refresh-Display;Refresh-Logs;Refresh-NodeThemeColors
  if($script:NodePick){Update-NodePickState}
 }
}
function Show-Detail([string]$Id) {
    $source=@($script:Records|Where-Object Id -eq $Id)|Select-Object -First 1
    if(-not $source){return}
    $r=Get-DashboardDisplayRecord $source
    $controls.DetailTitle.Text=$r.Title;$controls.DetailState.Text=$r.StateLabel+' · '+$r.KindLabel
    $pillState=if($r.State -eq 'stale' -and $r.ObservedState -eq 'fail'){'fail'}else{[string]$r.State}
    Set-StatusPill $controls.DetailStateBadge $controls.DetailState $pillState
    $controls.DetailSummary.Text=$r.Summary
    $evidenceKey=$Id+[char]31+(@($r.Evidence) -join [char]30)
    if($script:DetailEvidenceKey -cne $evidenceKey){$controls.DetailEvidence.ItemsSource=@($r.Evidence);$script:DetailEvidenceKey=$evidenceKey}
    $controls.DetailMethod.Text=$r.Method;$controls.DetailScope.Text=$r.Scope;$controls.DetailAction.Text=$r.NextAction
    $controls.DetailTime.Text='采集时间：'+(Local-Time $r.CheckedUtc)
    $action=Get-DashboardCardAction $r.Id $r.State;$controls.BtnCardAction.Content=$action.Label;$controls.BtnProxySettings.Visibility=if($Id -in @('core','tun')){'Visible'}else{'Collapsed'}
}
function Set-BusyControls($Summary=$null) {
    $busy=[bool]($script:CurrentJob -or $script:ActionJob -or $script:QueuedAction)
    if(-not $Summary){$Summary=Get-DashboardSummary $script:Records}
    $controls.BtnRefresh.IsEnabled= -not $busy;$controls.BtnFull.IsEnabled= -not $busy;$controls.BtnFullForce.IsEnabled= -not $busy;$controls.BtnFix.IsEnabled= -not $busy
    $controls.BtnA.IsEnabled= -not $busy -and $summary.CanLaunch;$controls.BtnB.IsEnabled= -not $busy -and $summary.CanLaunch
    $controls.BtnCancel.Visibility=if($script:CurrentJob){'Visible'}else{'Collapsed'}
    $controls.BtnExport.IsEnabled= -not [bool]$script:ActionJob
    $controls.BtnCardAction.IsEnabled= -not $busy;$controls.BtnProxySettings.IsEnabled= -not $busy
    foreach($row in $cards){$row.ActionEnabled= -not $busy}
    $controls.BtnNodeScan.IsEnabled= -not $busy
    if($busy){
        $controls.BtnNodeRequest.IsEnabled=$false
        $controls.BtnNodeConfirm.IsEnabled=$false
    }else{
        $pick=$script:NodePick
        $isGen=($script:NodeConfigGenerated -and $script:NodeConfigGenerated.IsGenerated)
        $isUnsupported=($pick -and ($pick.Type -cne 'vless' -or $pick.FullName -cin @('DIRECT','REJECT')))
        $controls.BtnNodeRequest.IsEnabled=([bool]$pick -and -not $pick.IsConfigured -and -not $isGen -and -not $isUnsupported)
        $controls.BtnNodeConfirm.IsEnabled=($script:NodeConfirmArmed -and ($controls.NodeRiskAck.IsChecked -eq $true))
    }
}
function Refresh-Display {
    $script:SelectedId=if($controls.CheckCards.SelectedItem){$controls.CheckCards.SelectedItem.Id}else{$script:SelectedId}
    $visible=New-Object Collections.Generic.List[object]
    foreach($record in $script:Records){
        $r=Get-DashboardDisplayRecord $record
        if($controls.OnlyAttention.IsChecked -and $r.State -in @('pass','info')){continue}
        $a=Get-DashboardCardAction $r.Id $r.State
        if(-not $script:CardIndex.ContainsKey($r.Id)){$script:CardIndex[$r.Id]=New-Object DashboardCard}
        $card=$script:CardIndex[$r.Id]
        foreach($name in @('Id','Group','Title','State','StateLabel','Value')){$card.$name=[string]$r.$name}
        $cardThemeState=if($r.State -eq 'stale' -and $r.ObservedState -eq 'fail'){'fail'}else{[string]$r.State}
        $t=$script:Themes[$script:CurrentTheme]
        $cardStateObj=$t.States[$cardThemeState]; if(-not $cardStateObj){$cardStateObj=$t.States['unknown']}
        $card.Color=$cardStateObj.fg
        $card.ValueColor=if($cardThemeState -in @('fail','warn','stale','pending')){$cardStateObj.fg}else{$t.Brushes.TextSecondaryBrush}
        $card.BadgeBg=if($cardThemeState -in @('fail','warn','stale','pending')){$cardStateObj.bg}else{'Transparent'}
        $acBg=$t.CardActionBg
        $card.ActionLabel=$a.Label;$card.ActionEnabled= -not [bool]($script:CurrentJob -or $script:ActionJob -or $script:QueuedAction)
        $card.ActionHint=$r.NextAction
        $card.ActionBackground=if($cardThemeState -eq 'fail'){$acBg.fail}elseif($r.State -in @('warn','stale')){$acBg.warn}else{$acBg.normal}
        $card.ActionForeground=if($cardThemeState -eq 'fail'){$t.States.fail.fg}elseif($r.State -in @('warn','stale')){$t.States.warn.fg}else{$t.Brushes.AccentSoftBrush}
        $card.DisplayTime=(Local-Time $r.CheckedUtc).Split(' ')[-1]
        $visible.Add($card)
    }
    $membershipChanged=$false
    for($i=0;$i -lt $visible.Count;$i++){
        $card=$visible[$i];$oldIndex=$cards.IndexOf($card)
        if($oldIndex -lt 0){$cards.Insert($i,$card);$membershipChanged=$true}
        elseif($oldIndex -ne $i){$cards.Move($oldIndex,$i);$membershipChanged=$true}
    }
    while($cards.Count -gt $visible.Count){$cards.RemoveAt($cards.Count-1);$membershipChanged=$true}
    $controls.EmptyState.Visibility=if($cards.Count){'Collapsed'}else{'Visible'}
    $selected=@($cards|Where-Object Id -eq $script:SelectedId)|Select-Object -First 1
    if(-not $selected -and $cards.Count){$selected=$cards[0];$script:SelectedId=$selected.Id}
    if($selected){$controls.CheckCards.SelectedItem=$selected}
    Show-Detail $script:SelectedId
    $s=Get-DashboardSummary $script:Records
    $controls.CountHeadline.Text="$($s.Pass) / 14 通过"
    $controls.CountSubline.Text="$($s.Warn) 关注 · $($s.Fail) 失败 · $($s.Unknown) 未验证"
    $controls.RunProgress.Value=$s.Completed
    $showProg=[bool]($script:CurrentJob -or $script:ActionJob -or $s.Pending -gt 0)
    $controls.RunProgress.Visibility=if($showProg){'Visible'}else{'Collapsed'}
    if($controls.IdleDivider){$controls.IdleDivider.Visibility=if($showProg){'Collapsed'}else{'Visible'}}
    $g=Get-DashboardDisplayRecord (@($script:Records|Where-Object Id -eq 'guard')|Select-Object -First 1)
    $controls.GuardHeadline.Text=if($g.State -eq 'pass'){'守护在线'}elseif($g.State -eq 'pending'){'正在核对'}else{'守护未确认'}
    $gThemeState=if($g.State -eq 'stale' -and $g.ObservedState -eq 'fail'){'fail'}else{[string]$g.State}
    $gColor=Get-ThemeColor $gThemeState
    if($controls.GuardAccentBar){$controls.GuardAccentBar.Background=$gColor}
    $controls.GuardHeadline.Foreground=if($gThemeState -eq 'pass'){$script:Themes[$script:CurrentTheme].Brushes.TextPrimaryBrush}else{$gColor};$controls.GuardSubline.Text=$(if($g.State -eq 'stale'){'上次记录：'+$g.Value}else{$g.Value})
    if($script:ActionJob -or $script:QueuedAction){$controls.OverallStatus.Text='正在处理';Set-StatusPill $controls.OverallStatusBadge $controls.OverallStatus 'pending'}
    elseif($script:CurrentJob){$controls.OverallStatus.Text='检测进行中';Set-StatusPill $controls.OverallStatusBadge $controls.OverallStatus 'pending'}
    elseif($s.Fail -gt 0){$controls.OverallStatus.Text='存在失败项';Set-StatusPill $controls.OverallStatusBadge $controls.OverallStatus 'fail'}
    elseif($s.Warn -gt 0 -or $s.Unknown -gt 0){$controls.OverallStatus.Text='存在未验证项';Set-StatusPill $controls.OverallStatusBadge $controls.OverallStatus 'warn'}
    else{$controls.OverallStatus.Text='本次检查已返回';Set-StatusPill $controls.OverallStatusBadge $controls.OverallStatus 'pass'}
    $controls.CurrentAccount.Text='当前账号：'+$(if($script:Account.Current -in @('A','B')){$script:Account.Current}else{'未初始化'})
    $controls.BtnA.Content=if($script:Account.Current -eq 'A'){'启动 A'}else{'切换 A'}
    $controls.BtnB.Content=if($script:Account.Current -eq 'B'){'启动 B'}else{'切换 B'}
    Set-BusyControls $s;if($membershipChanged){[void]$win.Dispatcher.BeginInvoke([action]{Resize-Cards},[Windows.Threading.DispatcherPriority]::Loaded)}
}
function Merge-Snapshot($Snapshot) {
    $script:Records=@(Merge-DashboardRows $script:Records @($Snapshot.Records) $Snapshot.Mode $Snapshot.CheckId)
    if($Snapshot.Mode -ne 'Guard'){$script:Account=$Snapshot.Account}
    if($Snapshot.Policy){$controls.PolicyCurrent.Text=$Snapshot.Policy.Summary+"`nClaude 登录自启动：$($Snapshot.Policy.Startup)。采集时间：$(Local-Time $Snapshot.Policy.CheckedUtc)。`n既有桌面规则绑定安装路径与 WLAN；桌面端、CLI 与 VM 的完整覆盖仍待验收。";if($Snapshot.Policy.Firefox){$controls.PolicyCurrent.Text+="`n`n"+$Snapshot.Policy.Firefox.Summary}}
    if($Snapshot.Mode -eq 'Full'){$script:LastNetworkUtc=$Snapshot.UpdatedUtc;$controls.LastUpdated.Text='联网检测 '+(Local-Time $Snapshot.UpdatedUtc)}
    elseif(-not $script:LastNetworkUtc -and $Snapshot.Mode -eq 'Local'){$controls.LastUpdated.Text='本机状态 '+(Local-Time $Snapshot.UpdatedUtc)}
    Refresh-Display
}
function Get-JobTargets([string]$Mode,[string]$CheckId=''){
 if($Mode -eq 'Card'){return @(Get-DashboardProbeIds $CheckId)}
 if($Mode -eq 'Guard'){return @('guard')}
 if($Mode -eq 'Local'){return @('core','tun','guard','routes','timezone','region','locale','ipv6')}
 @(Get-DashboardDefinitions|ForEach-Object Id)
}
function Set-JobRecords([string[]]$Targets,[string]$State,[string]$Text,[switch]$OnlyPending){
 foreach($r in @($script:Records|Where-Object {$_.Id -in $Targets})){
  if($OnlyPending -and $r.State -ne 'pending'){continue}
  $next=New-DashboardRecord $r.Id $State $Text ''
  $next.PreviousActive=if($r.Kind -eq 'active' -and $r.State -ne 'pending'){$r}else{$r.PreviousActive}
  $script:Records[[array]::IndexOf($script:Records,$r)]=$next
 }
}
function Close-DashboardWorker($Job,[bool]$Terminate=$false,[int]$GraceMs=0){
 $ok=$true
 try{
  if($Terminate -and $GraceMs -gt 0 -and -not $Job.Process.HasExited){
   $grace=[Diagnostics.Stopwatch]::StartNew()
   while($grace.ElapsedMilliseconds -lt $GraceMs -and -not $Job.Process.HasExited){Start-Sleep -Milliseconds 50}
  }
  if($Terminate -or -not $Job.Process.HasExited){$Job.Process.Kill();$Job.Process.Dispose()}else{$Job.Process.Complete()}
 }catch{$ok=$false}
 finally{try{$Job.Process.Dispose()}catch{$ok=$false};Record-WorkerCost $Job}
 $ok
}
function Begin-Probe([string]$Mode,[string]$CheckId='',[switch]$Force) {
    if($script:CurrentJob -or $script:ActionJob -or $script:Closing){return}
    if($script:GuardJob){$script:QueuedAction=@{Kind='Probe';Mode=$Mode;Id=$CheckId;Force=[bool]$Force};Request-GuardCancel;Set-BusyControls;return}
    $targets=@(Get-JobTargets $Mode $CheckId)
    # 增量：Full 默认只重算过期/失败项，未过期的本机项直接复用。
    $reuseIds=@();$reuseFile=''
    if($Mode -eq 'Full' -and -not $Force){
        $reuseIds=@(Get-DashboardReusableIds $script:Records)
        if($reuseIds.Count){
            $reuseFile=Join-Path $BASE ('dashboard-cache\'+$script:InstanceId+'\reuse.json')
            $reusePayload=[pscustomobject]@{ReuseIds=$reuseIds;Records=@($script:Records|Where-Object Id -in $reuseIds)}
            try{
                $reuseDir=Split-Path -Parent $reuseFile
                if(-not(Test-Path -LiteralPath $reuseDir)){New-Item -ItemType Directory -Path $reuseDir -Force|Out-Null}
                Write-DashboardJson $reuseFile $reusePayload
            }catch{$reuseIds=@();$reuseFile=''}
        }
    }
    $recalcTargets=@($targets|Where-Object {$_ -notin $reuseIds})
    $pendingTargets=if($Mode -eq 'Card'){@($CheckId)}else{$recalcTargets}
    Set-JobRecords $pendingTargets 'pending' '等待本次检测';Refresh-Display
    $p=$null
    try{
    $id=[guid]::NewGuid().ToString('N');$directory=if($Mode -eq 'Local'){Join-Path $BASE ('dashboard-cache\'+$script:InstanceId+'\local')}else{Join-Path $BASE ('dashboard-runs\'+$id)}
    New-Item -ItemType Directory -Path $directory -Force|Out-Null
    if(Test-Path -LiteralPath (Join-Path $directory 'cancel')){Remove-Item -LiteralPath (Join-Path $directory 'cancel') -Force}
    $worker=Join-Path $PSScriptRoot 'DashboardPanelProbe.ps1'
    $arguments='-NoProfile -NonInteractive -ExecutionPolicy Bypass -File '+(ConvertTo-DashboardCommandLineArg $worker)+' -RunId '+$id+' -Mode '+$Mode+' -RunDirectory '+(ConvertTo-DashboardCommandLineArg $directory)+' -InstallBase '+(ConvertTo-DashboardCommandLineArg $BASE)
    $arguments+=$rootArgs
    if($Mode -eq 'Card'){$arguments+=' -CheckId '+(ConvertTo-DashboardCommandLineArg $CheckId)}
    if($reuseFile){$arguments+=' -ReuseFile '+(ConvertTo-DashboardCommandLineArg $reuseFile)}
    $p=Start-DashboardProcess -FilePath $native -NoNewWindow -ArgumentList $arguments -RedirectStandardError (Join-Path $directory 'worker-error.txt') -PassThru
    $script:CurrentJob=@{Id=$id;Mode=$Mode;Directory=$directory;Process=$p;Deadline=(Get-Date).AddSeconds(210);LastStamp=0;Terminal=$false;CheckId=$CheckId;Targets=$pendingTargets;ReuseIds=$reuseIds}
    Message $(if($Mode -eq 'Full' -and $reuseIds.Count){'增量检测：复用 '+$reuseIds.Count+' 项未过期结果，只重算其余项。'}elseif($Mode -eq 'Full'){'正在全部检测；浏览器项目仍须满足原网络准入。'}elseif($Mode -eq 'Card'){'正在检测：'+(@(Get-DashboardDefinitions|Where-Object Id -eq $CheckId)[0].Title)}else{'正在后台读取本机状态…'})
    }catch{if($p){try{$p.Dispose()}catch{}};$script:CurrentJob=$null;$script:LastLocal=Get-Date;Set-JobRecords $pendingTargets 'unknown' '本次检测未能启动，请重新检测。';Message '本次检测未能启动，已清除本次目标的旧状态。';Complete-RepairFeedback}
    Refresh-Display
}
function Begin-GuardProbe {
    if($script:GuardJob -or $script:CurrentJob -or $script:ActionJob -or $script:Closing){return}
    $p=$null;$script:LastWatch=Get-Date
    try{
    $id=[guid]::NewGuid().ToString('N');$directory=Join-Path $BASE ('dashboard-cache\'+$script:InstanceId+'\guard')
    New-Item -ItemType Directory -Path $directory -Force|Out-Null
    if(Test-Path -LiteralPath (Join-Path $directory 'cancel')){Remove-Item -LiteralPath (Join-Path $directory 'cancel') -Force}
    $worker=Join-Path $PSScriptRoot 'DashboardPanelProbe.ps1'
    $gargs='-NoProfile -NonInteractive -ExecutionPolicy Bypass -File '+(ConvertTo-DashboardCommandLineArg $worker)+' -RunId '+$id+' -Mode Guard -RunDirectory '+(ConvertTo-DashboardCommandLineArg $directory)+' -InstallBase '+(ConvertTo-DashboardCommandLineArg $BASE)
    $gargs+=$rootArgs
    $p=Start-DashboardProcess -FilePath $native -NoNewWindow -ArgumentList $gargs -PassThru
    $script:GuardJob=@{Id=$id;Mode='Guard';Directory=$directory;Process=$p;Deadline=(Get-Date).AddSeconds(15);LastStamp=0;Terminal=$false;Targets=@('guard')}
    }catch{if($p){try{$p.Dispose()}catch{}};$script:GuardJob=$null;Set-JobRecords @('guard') 'unknown' '本次守护状态读取未能启动。';Refresh-Display}
}
function Read-Job($Job) {
    $path=Join-Path $Job.Directory 'snapshot.json'
    $readSnap={param([bool]$Force)
    if(Test-Path -LiteralPath $path){
        $stamp=0;try{$stamp=(Get-Item -LiteralPath $path).LastWriteTimeUtc.Ticks}catch{}
        if($Force -or $stamp -ne $Job.LastStamp){
            try {
                # 轮询读取必须允许写方替换：写方用 File.Replace/Move 换文件，
                # 若这里以默认共享打开，替换会被拒（共享冲突），探测偶发中断。
                $fs=$null
                try{
                    $fs=[IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete)
                    $reader=New-Object IO.StreamReader($fs,[Text.Encoding]::UTF8)
                    try{$raw=$reader.ReadToEnd()}finally{$reader.Dispose()}
                }finally{if($fs){$fs.Dispose()}}
                $snapshot=$raw|ConvertFrom-Json
                if((Test-DashboardSnapshot $snapshot $Job.Id) -and $snapshot.Mode -ceq $Job.Mode -and ($Job.Mode -ne 'Card' -or $snapshot.CheckId -ceq $Job.CheckId)){
                    Merge-Snapshot $snapshot;$Job.LastStamp=$stamp
                    if($Job.Mode -ne 'Guard'){Message ($snapshot.Stage+$(if($Job.Mode -eq 'Local'){'；联网项目请点“重新检测”。'}else{''})+$(if($snapshot.Error){'：'+$snapshot.Error}else{''}))}
                    if($snapshot.Status -ne 'running'){$Job.Terminal=$true}
                }
            }catch{}
        }
    }
    }
    . $readSnap $false
    $failed=$false;$expired=(Get-Date) -gt $Job.Deadline;$exited=$false
    try{$Job.Process.Refresh();$exited=$Job.Process.HasExited}catch{$failed=$true}
    if($expired){try{Set-Content -LiteralPath (Join-Path $Job.Directory 'cancel') -Value 'timeout'}catch{}}
    if($exited -or $expired -or $failed){
        $graceMs=if($expired -and -not $failed){2500}else{0}
        $clean=Close-DashboardWorker $Job ($expired -or $failed) $graceMs
        if($clean -and -not $failed -and -not $Job.Terminal){. $readSnap $true}
        if(-not $clean -or $failed){$Job.Terminal=$false;Set-JobRecords $Job.Targets 'unknown' '本次后台检测收尾失败，请重新检测。'}
        if(-not $Job.Terminal){
            if($Job.Mode -eq 'Local' -or $Job.Mode -eq 'Guard'){Set-JobRecords $Job.Targets 'unknown' '本次后台检测未返回有效结果，请重新检测。'}else{Set-JobRecords $Job.Targets 'unknown' '本次后台检测未返回有效结果，请重新检测。' -OnlyPending}
            if($Job.Mode -ne 'Guard'){Message '检测进程已结束，但结果不完整。请重新检测；旧绿灯不会替代本次结果。'}
        }
        return $true
    }
    return $false
}
function Begin-Action([string]$Verb,[string]$Account='') {
    if($script:CurrentJob -or $script:ActionJob -or $script:QueuedAction -or $script:Closing){return}
    if($script:GuardJob){$script:QueuedAction=@{Kind='Action';Verb=$Verb;Account=$Account};Request-GuardCancel;Message '正在结束当前状态读取，随后执行操作…';Set-BusyControls;return}
    $dir=Join-Path $BASE ('dashboard-runs\action-'+[guid]::NewGuid().ToString('N'));$p=$null;try{New-Item -ItemType Directory -Path $dir -Force|Out-Null
    $argsText='-NoProfile -NonInteractive -ExecutionPolicy Bypass -File '+(ConvertTo-DashboardCommandLineArg $CORE)+' '+$Verb
    if($Account){$argsText+=' '+$Account}
    if($ctx['Mode'] -ceq 'separated'){$argsText+=$rootArgs}else{$argsText+=' -Base '+(ConvertTo-DashboardCommandLineArg $BASE)}
    $p=Start-Process -FilePath $native -NoNewWindow -ArgumentList $argsText -RedirectStandardOutput (Join-Path $dir 'output.txt') -RedirectStandardError (Join-Path $dir 'error.txt') -PassThru
    $script:ActionJob=@{Kind='Switch';Process=$p;Directory=$dir;Verb=$Verb;Account=$Account;Deadline=(Get-Date).AddSeconds(180);TimedOut=$false}
    $controls.ActionOutcome.Visibility='Collapsed'
    Message $(if($Verb -eq 'fix'){'正在尝试恢复守护…'}else{"正在切换或启动账号 $Account；账号操作期间请等待完成。"})}catch{if($p){try{$p.Dispose()}catch{}};$script:ActionJob=$null;Set-ActionOutcome '操作未能启动，请检查守护状态或运行记录。' 'warn'}
    Set-BusyControls
}

function Request-GuardCancel {
 if($script:GuardJob){try{Set-Content -LiteralPath (Join-Path $script:GuardJob.Directory 'cancel') -Value 'queue'}catch{};$script:GuardJob.Deadline=(Get-Date).AddSeconds(2)}
}
function Record-WorkerCost($Job){
 try{$script:WorkerCosts.Add([pscustomobject]@{Utc=[datetime]::UtcNow.ToString('o');Mode=$Job.Mode;Pid=$Job.Process.Id;CpuMs=$Job.Process.CpuMs;PeakBytes=$Job.Process.PeakWorkingSetBytes});while($script:WorkerCosts.Count -gt 12){$script:WorkerCosts.RemoveAt(0)};Write-DashboardJson (Join-Path $BASE 'dashboard-ui-status.json') @{Schema=1;UiPid=$PID;Utc=[datetime]::UtcNow.ToString('o');Workers=$script:WorkerCosts.ToArray()}}catch{}
}
function Open-ProxySettings {
 $proxy=Join-Path $env:ProgramFiles 'Clash Verge\clash-verge.exe'
 if(Test-Path -LiteralPath $proxy){Start-Process -FilePath $proxy;Message '已打开代理客户端；处理后请重新检查。'}else{Message '未找到已安装的 Clash Verge，请手动打开当前代理客户端。'}
}
function Begin-CardAction([string]$Id){
 if($script:CurrentJob -or $script:ActionJob -or $script:QueuedAction -or $script:Closing){return}
 $r=@($script:Records|Where-Object Id -eq $Id)|Select-Object -First 1;if(-not $r){return};$script:SelectedId=$Id;Show-Detail $Id
 $a=Get-DashboardCardAction $Id (Get-DashboardDisplayRecord $r).State
 switch($a.Kind){
  OpenProxy {Open-ProxySettings;return}
  OpenSettings {Start-Process -FilePath $a.Target;Message '已打开设置；更改后请重新检查。';return}
  Guide {$controls.DetailAction.Text='在 Claude 的设置中核对显示语言。未通过启动检查时，请先处理代理与保护中的异常。';Message '已显示语言设置指引。';return}
  Probe {Begin-Probe 'Card' $Id;return}
 }
 if($script:GuardJob){$script:QueuedAction=@{Kind='Repair';Id=$Id};Request-GuardCancel;Message '正在结束当前状态读取，随后处理此卡片…';Set-BusyControls;return}
 Start-CardRepair $Id
}
function Start-CardRepair([string]$Id){
 if($Id -notin @('guard','routes')){throw 'Unknown repair target'}
 $p=$null
 try{
 $run=[guid]::NewGuid().ToString('N');$dir=Join-Path $BASE ('dashboard-runs\action-'+$run);New-Item -ItemType Directory -Path $dir -Force|Out-Null
 $worker=Join-Path $PSScriptRoot 'DashboardAction.ps1'
 $arguments='-NoProfile -NonInteractive -ExecutionPolicy Bypass -File '+(ConvertTo-DashboardCommandLineArg $worker)+' -RunId '+$run+' -CheckId '+$Id+' -RunDirectory '+(ConvertTo-DashboardCommandLineArg $dir)+' -InstallBase '+(ConvertTo-DashboardCommandLineArg $BASE)
 $arguments+=$rootArgs
 $p=Start-DashboardProcess -FilePath $native -NoNewWindow -ArgumentList $arguments -PassThru
 $script:ActionJob=@{Kind='Repair';Id=$run;CheckId=$Id;Directory=$dir;Process=$p;Mode='Repair';Deadline=(Get-Date).AddSeconds(60)}
 $controls.ActionOutcome.Visibility='Collapsed';Message $(if($Id -eq 'guard'){'正在核对原恢复条件与维护状态…'}else{'正在复验固定线路…'});Refresh-Display
 }catch{if($p){try{$p.Dispose()}catch{}};$script:ActionJob=$null;Set-JobRecords @($Id) 'unknown' '本次操作未能启动。';Set-ActionOutcome '操作未能启动，请重新检查此卡片。' 'warn';Refresh-Display}
}
function Finish-Repair($Job){
 $result=@{Schema=1;RunId=$Job.Id;CheckId=$Job.CheckId;Code='inspection-failed';CompletedUtc=[datetime]::UtcNow.ToString('o')}
 $exited=$false;try{$exited=$Job.Process.HasExited}catch{}
 try{
  $clean=Close-DashboardWorker $Job (-not $exited)
  if(-not $exited){$result.Code='timeout'}
  elseif($clean){try{$candidate=Get-Content -LiteralPath (Join-Path $Job.Directory 'action-result.json') -Raw -Encoding UTF8|ConvertFrom-Json;if($candidate.Schema -ne 1 -or $candidate.RunId -cne $Job.Id -or $candidate.CheckId -cne $Job.CheckId -or $Job.Process.ExitCode -ne 0){throw 'Unverified action'};$result=$candidate}catch{}}
 }finally{$script:ActionJob=$null}
 $script:ActionJob=$null;$script:PendingRepair=$result;Message '操作已返回，正在读取新的状态；结果以复查为准。';Begin-Probe 'Card' $Job.CheckId
}
function Set-ActionOutcome([string]$Text,[string]$State){
 # Foreground 必须是 DynamicResource 或按当前主题解析的色值，不能存静态颜色：
 # 存静态色值后切主题不会刷新，且失败/超时后残留的旧颜色会把下一次成功也染成错误色。
 # 这里只记录状态名，颜色在 Apply-Theme 时按当前主题重新解析。
 $script:ActionOutcomeState=$State
 $controls.ActionOutcome.Text=$Text
 $controls.ActionOutcome.Foreground=Get-ThemeColor $State
 $controls.ActionOutcome.Visibility='Visible'
}
function Complete-RepairFeedback {
 if($script:PendingRepair){$action=$script:PendingRepair;$record=@($script:Records|Where-Object Id -eq $action.CheckId)|Select-Object -First 1;$feedback=Resolve-DashboardRepairFeedback $action $record;Set-ActionOutcome $feedback.Text $(if($feedback.Success){'pass'}else{'warn'});$script:PendingRepair=$null}
}
function Resize-Cards {
 $available=$controls.CheckCards.ActualWidth-22;if($available -le 0){return};$columns=if($available -ge 690){3}else{2};$width=[math]::Max(180,[math]::Floor($available/$columns)-12);$controls.CheckCards.Tag=$width
 $nodes=New-Object Collections.Generic.Stack[object];$nodes.Push($controls.CheckCards)
 while($nodes.Count){$node=$nodes.Pop();if($node -is [Windows.Controls.ListBoxItem]){$node.Width=[double]$width};for($i=0;$i -lt [Windows.Media.VisualTreeHelper]::GetChildrenCount($node);$i++){$nodes.Push([Windows.Media.VisualTreeHelper]::GetChild($node,$i))}}
}

$script:NodePick = $null          # 当前选中待设置的节点
$script:NodePickId = ''           # 选中项身份，用于判断是否换了节点
$script:NodeConfirmArmed = $false # 是否已展开风控确认
$script:NodeConfigGenerated = $null # 当前 Clash 配置是否由 Verge Script.js 生成
$script:NodeChangeResultState = '' # 节点修改结果状态名，供切主题重着色
$script:NodeFitThemeState = ''     # 固定组徽章状态名，供切主题重着色
$script:NodeGroupFitState = ''     # 固定组说明文字状态名，供切主题重着色

function Set-NodeChangeResult([string]$Text,[string]$State) {
    $script:NodeChangeResultState = $State
    $controls.NodeChangeResult.Text = $Text
    $controls.NodeChangeResult.Foreground = (Get-ThemeColor $State)
    $controls.NodeChangeResult.Visibility = 'Visible'
}

function Refresh-NodeThemeColors {
    if ($controls.NodeChangeResult -and $controls.NodeChangeResult.Visibility -eq 'Visible' -and $script:NodeChangeResultState) {
        $controls.NodeChangeResult.Foreground = (Get-ThemeColor $script:NodeChangeResultState)
    }
    if ($controls.NodeGroupFit -and $script:NodeGroupFitState) {
        $controls.NodeGroupFit.Foreground = (Get-ThemeColor $script:NodeGroupFitState)
    }
    if ($script:NodeFitThemeState) {
        Set-StatusPill $controls.NodeFitPill $controls.NodeFitBadge $script:NodeFitThemeState
    }
    if ($controls.NodeList -and $controls.NodeList.ItemsSource) {
        foreach ($nr in $controls.NodeList.ItemsSource) {
            $nr.Color = if ($nr.IsConfigured) { Get-ThemeColor 'info' } elseif ($nr.InClaudeGroup) { Get-ThemeColor 'warn' } else { Get-ThemeColor 'unknown' }
        }
        $view = [Windows.Data.CollectionViewSource]::GetDefaultView($controls.NodeList.ItemsSource)
        if ($view) { $view.Refresh() }
    }
}

function Reset-NodeConfirm {
    # 清空确认区状态；选中项变化、重新扫描、切换页签时都调用。
    $script:NodeConfirmArmed = $false
    $controls.NodeRiskPanel.Visibility = 'Collapsed'
    $controls.NodeRiskAck.IsChecked = $false
    $controls.BtnNodeConfirm.IsEnabled = $false
}

function Update-NodePickState {
    # 根据选中项刷新"设为固定组成员"按钮与确认区。
    $pick = $script:NodePick
    # 选中项一变，之前为旧节点展开的确认立即失效。
    if ($script:NodePickId -cne $(if ($pick) { [string]$pick.FullName } else { '' })) {
        $script:NodePickId = if ($pick) { [string]$pick.FullName } else { '' }
        Reset-NodeConfirm
    }
    if (-not $pick) {
        $controls.NodePickName.Text = '未选择'
        $controls.BtnNodeRequest.IsEnabled = $false
        $controls.NodeRiskPanel.Visibility = 'Collapsed'
        $script:NodeConfirmArmed = $false
        $controls.NodeRiskAck.IsChecked = $false
        $controls.BtnNodeConfirm.IsEnabled = $false
        return
    }
    $label = if ($pick.Country) { '[' + $pick.Country + '] ' + $pick.Name } else { $pick.Name }
    $controls.NodePickName.Text = $label
    # 已经是当前使用中的节点、受 Clash Verge Script.js 托管、或非 vless/内置策略时禁止修改
    $isGen = ($script:NodeConfigGenerated -and $script:NodeConfigGenerated.IsGenerated)
    $isUnsupported = ($pick.Type -cne 'vless' -or $pick.FullName -cin @('DIRECT','REJECT'))
    $controls.BtnNodeRequest.IsEnabled = (-not $pick.IsConfigured -and -not $isGen -and -not $isUnsupported)
    if ($isGen) {
        $controls.BtnNodeRequest.Content = '由 Script.js 管理'
        Reset-NodeConfirm
    } elseif ($pick.IsConfigured) {
        $controls.BtnNodeRequest.Content = '已是固定组成员'
        Reset-NodeConfirm
    } elseif ($isUnsupported) {
        $controls.BtnNodeRequest.Content = '仅支持 vless 节点'
        Reset-NodeConfirm
    } else {
        $controls.BtnNodeRequest.Content = '设为固定组成员'
    }
}

function Show-NodeRiskConfirm {
    # 第一步：展开风控提示，尚未可确认。
    if ($script:CurrentJob -or $script:ActionJob -or $script:QueuedAction -or $script:Closing) {
        Message '当前有检测或操作正在进行，请等待完成后再修改节点。'
        return
    }
    if (-not $script:NodePick) { return }
    if ($script:NodeConfigGenerated -and $script:NodeConfigGenerated.IsGenerated) {
        Message 'Clash Verge 生成配置禁止直接覆写，请修改 Script.js 的 approvedNode 并重新应用。'
        return
    }
    if ($script:NodePick.Type -cne 'vless' -or $script:NodePick.FullName -cin @('DIRECT','REJECT')) {
        Message ('守卫仅允许 vless 节点（当前为 ' + $script:NodePick.Type + '）。')
        return
    }
    $script:NodeConfirmArmed = $true
    $controls.NodeRiskPanel.Visibility = 'Visible'
    $controls.NodeRiskAck.IsChecked = $false
    $controls.BtnNodeConfirm.IsEnabled = $false
    $controls.NodeChangeResult.Visibility = 'Collapsed'
    Message '固定组只保留一个节点；请阅读风险提示并勾选确认。'
}

function Invoke-NodeChange {
    # 第二步：勾选后才允许执行。写配置 + 写 guard-settings，均带备份。
    if ($script:CurrentJob -or $script:ActionJob -or $script:QueuedAction -or $script:Closing) {
        Message '当前有检测或操作正在进行，请等待完成后再修改节点。'
        return
    }
    if (-not $script:NodePick -or -not $script:NodeConfirmArmed) { return }
    if ($controls.NodeRiskAck.IsChecked -ne $true) { return }
    $pick = $script:NodePick
    try {
        $settingsPath = Resolve-DashboardPath $ctx 'guard-settings.json'
        $settings = Read-SwitcherJson $settingsPath
        $configPath = [string]$settings.ClashConfigPath
        $groupName = [string]$settings.ClashGroupName

        $gen = Test-DashboardClashGeneratedConfig -ConfigPath $configPath
        if ($gen.IsGenerated) {
            throw ('Clash Verge 生成配置禁止直接覆写：请改 ' + $gen.ScriptPath + ' 的 approvedNode 后重新应用。')
        }
        $preInv = Read-DashboardClashConfig -Path $configPath
        $preCheck = Test-DashboardNodeSwitchCandidate -Inventory $preInv -GroupName $groupName -NodeName $pick.FullName
        if (-not $preCheck.Valid) { throw $preCheck.Reason }

        $r1 = Set-DashboardClashGroupMember -ConfigPath $configPath -GroupName $groupName -NodeName $pick.FullName -RequireVless -Apply
        $r2 = $null
        try {
            $r2 = Set-DashboardConfiguredNode -SettingsPath $settingsPath -NodeName $pick.FullName -Apply
        } catch {
            # 第二步失败：把配置回滚到第一步的备份，避免"配置新节点 / settings 旧节点"的不一致。
            $rollbackNote = ''
            if ($r1 -and $r1.Applied -and $r1.Backup -and (Test-Path -LiteralPath $r1.Backup)) {
                try {
                    Restore-DashboardNodesAtomicFromBackup -BackupPath $r1.Backup -TargetPath $configPath
                    $rollbackNote = '；配置已回滚到备份'
                } catch {
                    $rollbackNote = '；配置回滚失败，请手工恢复 ' + $r1.Backup
                }
            }
            throw ($_.Exception.Message + $rollbackNote)
        }

        $controls.NodeRiskPanel.Visibility = 'Collapsed'
        $script:NodeConfirmArmed = $false
        $controls.NodeRiskAck.IsChecked = $false
        $controls.BtnNodeConfirm.IsEnabled = $false
        # 写后复核：重新解析配置，确认组恰好 1 个成员且为目标 vless 节点；不通过则双双回滚。
        $verify = Read-DashboardClashConfig -Path $configPath
        $vfit = Test-DashboardClashGroupFit -Inventory $verify -GroupName $groupName -NodeName $pick.FullName
        if (-not $vfit.GuardCompatible) {
            $rbNotes = New-Object Collections.Generic.List[string]
            if ($r1 -and $r1.Applied -and $r1.Backup -and (Test-Path -LiteralPath $r1.Backup)) {
                try { Restore-DashboardNodesAtomicFromBackup -BackupPath $r1.Backup -TargetPath $configPath; $rbNotes.Add('配置已回滚') }
                catch { $rbNotes.Add('配置回滚失败:' + $r1.Backup) }
            }
            if ($r2 -and $r2.Applied -and $r2.Backup -and (Test-Path -LiteralPath $r2.Backup)) {
                try { Restore-DashboardNodesAtomicFromBackup -BackupPath $r2.Backup -TargetPath $settingsPath; $rbNotes.Add('设置已回滚') }
                catch { $rbNotes.Add('设置回滚失败:' + $r2.Backup) }
            }
            Set-NodeChangeResult ('写后复核未通过（' + $vfit.MemberCount + ' 成员 / 类型 ' + $vfit.NodeType + '），' + ($rbNotes -join '，')) 'fail'
            Message '写后复核未通过，已自动回滚配置与 guard-settings。'
            Update-NodePanel
            return
        }
        Set-NodeChangeResult ('已设为固定组唯一成员：' + $(if ($pick.Country) { '[' + $pick.Country + '] ' } else { '' }) + $pick.Name + '；备份：' + [IO.Path]::GetFileName($r1.Backup)) 'pass'
        Message '已设为固定组唯一成员；请在 Clash 重载配置并在检测页重新“复验线路”后启动 Claude。'
        Update-NodePanel
    } catch {
        Set-NodeChangeResult ('设置失败：' + $_.Exception.Message) 'fail'
    }
}

function Update-NodePanel {
    $script:NodeConfigGenerated = $null
    # 只读：扫描 Clash 配置并展示节点。不写配置、不改封印、不调控制接口。
    try {
        $settings = $null
        try { $settings = Read-SwitcherJson (Resolve-DashboardPath $ctx 'guard-settings.json') } catch {}
        $configPath = if ($settings -and $settings.ClashConfigPath) { [string]$settings.ClashConfigPath } else { '' }
        $groupName = if ($settings -and $settings.ClashGroupName) { [string]$settings.ClashGroupName } else { 'Claude固定线路' }
        $nodeName = if ($settings -and $settings.ClashNodeName) { [string]$settings.ClashNodeName } else { '' }

        if (-not $configPath -or -not (Test-Path -LiteralPath $configPath)) {
            $controls.NodeCountText.Text = '未找到 Clash 配置'
            $controls.NodeFitBadge.Text = '无法扫描'
            $script:NodeFitThemeState = 'fail'
            Set-StatusPill $controls.NodeFitPill $controls.NodeFitBadge 'fail'
            $controls.NodeConfigLine.Text = '配置路径：' + $(if ($configPath) { $configPath } else { '未配置' })
            $controls.NodeTypeLine.Text = ''
            $controls.NodeGroupTitle.Text = ConvertFrom-DashboardGroupName -Name $groupName
            $controls.NodeGroupFit.Text = '无法读取配置，未做适配检查。'
            $script:NodeGroupFitState = 'warn'
            $controls.NodeGroupFit.Foreground = (Get-ThemeColor 'warn')
            $controls.NodeGroupMembers.Text = '组内成员：无'
            $controls.NodeList.ItemsSource = @()
            $controls.NodeEmpty.Visibility = 'Visible'
            $controls.NodeSourceLine.Text = '来源：guard-settings.json 的 ClashConfigPath'
            return
        }

        $inv = Read-DashboardClashConfig -Path $configPath
        $fit = Test-DashboardClashGroupFit -Inventory $inv -GroupName $groupName -NodeName $nodeName
        $summary = Get-DashboardNodeSummary -Inventory $inv -Fit $fit -ConfiguredNode $nodeName
        $rows = @(Get-DashboardNodeView -Inventory $inv -ConfiguredNode $nodeName -ClaudeGroup $groupName)

        foreach($nr in $rows){
            $nr.Color = if ($nr.IsConfigured) { Get-ThemeColor 'info' } elseif ($nr.InClaudeGroup) { Get-ThemeColor 'warn' } else { Get-ThemeColor 'unknown' }
        }
        $fitThemeState = if ($summary.FitOk) { 'pass' } else { 'warn' }
        $fitThemeColor = Get-ThemeColor $fitThemeState
        $controls.NodeCountText.Text = ('节点 ' + $summary.NodeCount + ' · 组 ' + $summary.GroupCount)
        $controls.NodeFitBadge.Text = $(if ($summary.FitOk) { '固定组合规' } else { '固定组不合规' })
        $script:NodeFitThemeState = $fitThemeState
        Set-StatusPill $controls.NodeFitPill $controls.NodeFitBadge $fitThemeState
        $parsedCurrent = if ($nodeName) { ConvertFrom-DashboardNodeName -Name $nodeName } else { $null }
        $currentText = if ($parsedCurrent) { $(if ($parsedCurrent.Code) { '[' + $parsedCurrent.Code + '] ' } else { '' }) + $parsedCurrent.Display } else { '未配置' }
        $controls.NodeConfigLine.Text = '当前节点：' + $currentText
        $controls.NodeTypeLine.Text = '类型分布：' + $summary.TypeText
        $controls.NodeGroupTitle.Text = ConvertFrom-DashboardGroupName -Name $groupName
        $controls.NodeGroupFit.Text = $summary.FitText
        $script:NodeGroupFitState = $fitThemeState
        $controls.NodeGroupFit.Foreground = $fitThemeColor
        $memberText = (@($fit.MemberViews | ForEach-Object { $(if ($_.Country) { $_.Country + ' ' } else { '' }) + $_.Display }) -join ' · ')
        $controls.NodeGroupMembers.Text = $(if ($memberText) { '组内成员：' + $memberText } else { '组内成员：无' })
        $controls.NodeList.ItemsSource = $rows
        $controls.NodeEmpty.Visibility = $(if ($rows.Count) { 'Collapsed' } else { 'Visible' })
        $script:NodeConfigGenerated = Test-DashboardClashGeneratedConfig -ConfigPath $configPath
        if ($script:NodeConfigGenerated.IsGenerated) {
            $controls.NodeSourceLine.Text = 'Clash Verge 生成配置：请改 ' + $script:NodeConfigGenerated.ScriptPath + ' 的 approvedNode 常量并重新应用。'
        } else {
            $controls.NodeSourceLine.Text = '来源：' + $configPath
        }
        Update-NodePickState
    } catch {
        $controls.NodeCountText.Text = '扫描失败'
        $controls.NodeFitBadge.Text = '错误'
        $script:NodeFitThemeState = 'fail'
        Set-StatusPill $controls.NodeFitPill $controls.NodeFitBadge 'fail'
        $controls.NodeConfigLine.Text = [string]$_.Exception.Message
        $controls.NodeTypeLine.Text = ''
        $controls.NodeList.ItemsSource = @()
        $controls.NodeEmpty.Visibility = 'Visible'
    }
}
function Refresh-Logs {
    try{$rows=@();$path=Join-Path $BASE 'bodyguard.log'
    if(Test-Path -LiteralPath $path){foreach($line in @(Get-Content -LiteralPath $path -Tail 24 -Encoding UTF8)){
        try{
            $event=$line|ConvertFrom-Json
            $title=switch($event.Event){start{'守护启动'}health{if($event.Data.Healthy){'代理路径恢复'}else{'代理路径异常'}}terminated{'已结束受控进程'}'terminate-failed'{'结束进程失败'}fatal{'守护异常退出'}stop{'守护退出'}default{'运行事件'}}
            $detail=if($event.Data.Error){[string]$event.Data.Error}elseif($event.Data.Reasons){@($event.Data.Reasons) -join '；'}elseif($event.Data.ProcessId){"$($event.Data.Name) · PID $($event.Data.ProcessId)"}else{"守护 PID $($event.Pid)"}
            $rows+=[pscustomobject]@{Time=(Local-Time $event.TimeUtc);Title=$title;Detail=$detail;Color=$(if($event.Event -in @('fatal','terminate-failed')){Get-ThemeColor 'fail'}elseif($event.Event -eq 'health' -and -not $event.Data.Healthy){Get-ThemeColor 'warn'}else{Get-ThemeColor 'pass'})}
        }catch{}
    }}
    [array]::Reverse($rows);$controls.LogEntries.ItemsSource=$rows;$script:LastLog=Get-Date}catch{}
}
function Load-History {
    try {
        $path=Resolve-DashboardPath $ctx 'dashboard-history.json';$history=Get-Content -LiteralPath $path -Raw -Encoding UTF8|ConvertFrom-Json
        $controls.HistoryLimited.Text="暂停真实 sing-box 后，普通权限测试进程在 $($history.Limited.TerminationSeconds) 秒被守护结束；启动检查拒绝，恢复完成。`n记录时间：$(Local-Time $history.Limited.TimeUtc)（历史）"
        $controls.HistoryAdmin.Text="管理员权限测试进程未被普通权限守护终止，日志记录拒绝访问。这个进程终止权限边界仍存在；新增防火墙属于独立控制，不能由此推导其是否命中。`n记录时间：$(Local-Time $history.Admin.TimeUtc)（历史）"
        $controls.HistorySource.Text='来源：本机已保存的两次受控实验。当前界面不会自动重新断线测试。'
    }catch{$controls.HistoryLimited.Text='尚未导入有效的历史记录，不能视为通过。';$controls.HistoryAdmin.Text='管理员权限保护尚未确认。'}
}
$controls.CheckCards.Add_SelectionChanged({if($controls.CheckCards.SelectedItem){$script:SelectedId=$controls.CheckCards.SelectedItem.Id;Show-Detail $script:SelectedId}})
$controls.OnlyAttention.Add_Checked({Refresh-Display});$controls.OnlyAttention.Add_Unchecked({Refresh-Display})
$controls.BtnNodeScan.Add_Click({
    $script:NodePick = $null
    $script:NodePickId = ''
    Reset-NodeConfirm
    Update-NodePanel
    Message '已重新扫描代理节点。'
})
$controls.NodeList.Add_SelectionChanged({
    $script:NodePick = $controls.NodeList.SelectedItem
    Update-NodePickState
})
$controls.BtnNodeRequest.Add_Click({Show-NodeRiskConfirm})
$controls.NodeRiskAck.Add_Checked({if($script:NodeConfirmArmed -and -not ($script:CurrentJob -or $script:ActionJob -or $script:QueuedAction -or $script:Closing)){$controls.BtnNodeConfirm.IsEnabled=$true}})
$controls.NodeRiskAck.Add_Unchecked({$controls.BtnNodeConfirm.IsEnabled=$false})
$controls.BtnNodeConfirm.Add_Click({Invoke-NodeChange})
$controls.BtnNodeCancel.Add_Click({$controls.NodeRiskPanel.Visibility='Collapsed';$script:NodeConfirmArmed=$false;$controls.NodeRiskAck.IsChecked=$false;$controls.BtnNodeConfirm.IsEnabled=$false;Message '已取消。'})
$controls.BtnRefresh.Add_Click({Begin-Probe 'Local'});$controls.BtnFull.Add_Click({Begin-Probe 'Full'});$controls.BtnFullForce.Add_Click({Begin-Probe 'Full' -Force})
$controls.BtnCancel.Add_Click({if($script:CurrentJob){Set-Content -LiteralPath (Join-Path $script:CurrentJob.Directory 'cancel') -Value 'user';Message '正在取消，等待当前有时限的请求结束…'}})
$controls.BtnFix.Add_Click({Begin-CardAction 'guard'})
$controls.BtnCardAction.Add_Click({Begin-CardAction $script:SelectedId})
$controls.BtnProxySettings.Add_Click({Open-ProxySettings})
$controls.CheckCards.AddHandler([Windows.Controls.Button]::ClickEvent,[Windows.RoutedEventHandler]{param($sender,$eventArgs);$button=$eventArgs.OriginalSource;if($button -is [Windows.Controls.Button] -and $button.Tag){Begin-CardAction ([string]$button.Tag);$eventArgs.Handled=$true}})
$controls.CheckCards.Add_SizeChanged({Resize-Cards})
$controls.BtnA.Add_Click({Begin-Action 'switch' 'A'});$controls.BtnB.Add_Click({Begin-Action 'switch' 'B'})
$controls.BtnExport.Add_Click({
    $dialog=New-Object Microsoft.Win32.SaveFileDialog;$dialog.Filter='JSON 报告|*.json';$dialog.FileName='Claude-检测-'+(Get-Date -Format 'yyyyMMdd-HHmmss')+'.json'
    if($dialog.ShowDialog($win)){
        try{Write-DashboardJson $dialog.FileName (ConvertTo-DashboardExport $script:Records $true);Message '报告已导出，IP 地址已隐去。'}
        catch{Message ('报告导出失败：'+$_.Exception.Message)}
    }
})
$timer=New-Object Windows.Threading.DispatcherTimer;$timer.Interval=[TimeSpan]::FromSeconds(1)
$timer.Add_Tick({
    try {
        if($script:CurrentJob){if(Read-Job $script:CurrentJob){$script:CurrentJob=$null;$script:LastLocal=Get-Date;Complete-RepairFeedback;Refresh-Display}}
        if($script:GuardJob){if(Read-Job $script:GuardJob){$script:GuardJob=$null;Refresh-Display}}
        if($script:ActionJob){
            $job=$script:ActionJob;$job.Process.Refresh()
            if($job.Kind -eq 'Repair'){if($job.Process.HasExited -or (Get-Date) -gt $job.Deadline){Finish-Repair $job}}
            elseif($job.TimedOut){
                # 已超时：进程仍在后台跑。保留 job 引用阻止并发点击，等它自然退出再清理。
                if($job.Process.HasExited){try{$job.Process.Dispose()}catch{};$script:ActionJob=$null;Begin-Probe 'Local'}
            }
            elseif((Get-Date) -gt $job.Deadline){
                # 账号操作不支持 cancel；不杀进程，只标记超时并提示。
                # 关窗逻辑见 TimedOut 标记；此处保留 job 引用防止并发 switch。
                $job.TimedOut=$true
                Set-ActionOutcome '账号操作超时；进程仍在后台运行，请检查守护状态。' 'warn'
            }
            elseif($job.Process.HasExited){
                $outPath=Join-Path $job.Directory 'output.txt';$errPath=Join-Path $job.Directory 'error.txt';$text=if(Test-Path -LiteralPath $outPath){Get-Content -LiteralPath $outPath -Raw -Encoding UTF8}else{''};$errText=if(Test-Path -LiteralPath $errPath){Get-Content -LiteralPath $errPath -Raw -Encoding UTF8}else{''}
                # 走 Set-ActionOutcome 而不是直接赋 Text/Visibility：
                # 直接赋值不会更新 $script:ActionOutcomeState，切主题后
                # Apply-Theme 会按上一次的状态重新上色，颜色与实际结果不符。
                $outcomeText=if($job.Process.ExitCode -ne 0 -or $text -match '(?m)^FAIL:' -or -not $text){if($text -match '(?m)^FAIL:.*'){$Matches[0]}elseif(-not [string]::IsNullOrWhiteSpace($errText)){$errText.Trim()}else{'操作未完成，请检查守护状态或运行记录。'}}else{$text.Trim()}
                $outcomeState=if($job.Process.ExitCode -ne 0 -or $text -match '(?m)^FAIL:' -or -not $text){'warn'}else{'pass'}
                Set-ActionOutcome $outcomeText $outcomeState
                try{$job.Process.Dispose()}catch{};$script:ActionJob=$null;Begin-Probe 'Local'
            }
        }
        if($script:QueuedAction -and -not $script:GuardJob -and -not $script:CurrentJob -and -not $script:ActionJob){$queued=$script:QueuedAction;$script:QueuedAction=$null;if($queued.Kind -eq 'Probe'){Begin-Probe -Mode $queued.Mode -CheckId $queued.Id -Force:$queued.Force}elseif($queued.Kind -eq 'Action'){Begin-Action $queued.Verb $queued.Account}else{Start-CardRepair $queued.Id}}
        if(-not $script:CurrentJob -and -not $script:ActionJob -and -not $script:QueuedAction){
            if(((Get-Date)-$script:LastLocal).TotalSeconds -gt 120){Begin-Probe 'Local'}
            elseif(((Get-Date)-$script:LastWatch).TotalSeconds -gt 8){Begin-GuardProbe}
        }
        if(((Get-Date)-$script:LastLog).TotalSeconds -gt 15){Refresh-Logs}
    }catch{Message '界面仍可操作；本次状态读取失败，请重新检测。'}
})
$win.Add_Closing({
    param($sender,$eventArgs)
    if($script:ActionJob -and $script:ActionJob.Kind -ne 'Repair' -and -not $script:ActionJob.TimedOut){$eventArgs.Cancel=$true;Message '账号操作尚未结束，请等待完成后关闭面板。';return}
    $script:Closing=$true;$timer.Stop()
    $closingJobs=@($script:CurrentJob,$script:GuardJob,$script:ActionJob|Where-Object {$_})
    foreach($job in $closingJobs){if($job.Kind -ne 'Switch'){try{Set-Content -LiteralPath (Join-Path $job.Directory 'cancel') -Value 'window-closed'}catch{}}}
    $closeWatch=[Diagnostics.Stopwatch]::StartNew()
    while($closeWatch.ElapsedMilliseconds -lt 2000){
        $anyAlive=$false
        foreach($job in $closingJobs){try{$job.Process.Refresh();if(-not $job.Process.HasExited){$anyAlive=$true;break}}catch{}}
        if(-not $anyAlive){break}
        Start-Sleep -Milliseconds 50
    }
    foreach($job in $closingJobs){try{$job.Process.Dispose()}catch{}}
})
try {
    $cached=if($SnapshotPath){$SnapshotPath}else{Join-Path $BASE 'dashboard-last-full.json'}
    if(Test-Path -LiteralPath $cached){$data=Get-Content -LiteralPath $cached -Raw -Encoding UTF8|ConvertFrom-Json;if(Test-DashboardSnapshot $data $data.RunId){$script:Records=@($data.Records);$script:Account=$data.Account;$script:LastNetworkUtc=$data.UpdatedUtc;$controls.LastUpdated.Text='上次联网 '+(Local-Time $data.UpdatedUtc)}}
}catch{}
$initialTheme=if($Theme -iin @('light','dark')){$Theme.ToLowerInvariant()}else{''}
function Save-DashboardTheme([string]$Name){
 # 主题文件也是 StateRoot 里的固定成员，必须走与其它状态文件相同的写入纪律：
 # 钉住父目录、拒绝重解析点/硬链接目标、排他建临时文件、替换前复核、原子替换、失败清理临时文件。
 # 直接 WriteAllText 会跟随链接写到别处，也会在并发时留下半截文件。
 $resolved=if($Name -ceq 'dark'){'dark'}else{'light'}
 $dir=if($ctx){Resolve-DashboardPath $ctx 'dashboard-theme.txt'}else{Join-Path $BASE 'dashboard-theme.txt'}
 if(-not $dir){return}
 $fullPath=[IO.Path]::GetFullPath($dir)
 $parent=[IO.Path]::GetDirectoryName($fullPath)
 if(-not (Test-Path -LiteralPath $parent -PathType Container)){return}
 $cursor=if($parent -cmatch '^[A-Za-z]:\\$'){$parent}else{$parent.TrimEnd('\')};$guard=0
 while($cursor -and $guard -lt 64){
  $guard++
  if(Test-Path -LiteralPath $cursor){
   $ci=Get-Item -LiteralPath $cursor -Force -ErrorAction Stop
   if(($ci.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw ('Theme directory traverses a reparse point: '+$cursor)}
  }
  $up=[IO.Path]::GetDirectoryName($cursor)
  if(-not $up -or $up -ceq $cursor){break}
  $cursor=$up
 }
 $pi=Get-Item -LiteralPath $parent -Force -ErrorAction Stop
 if(-not $pi.PSIsContainer -or ($pi.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw ('Theme directory is not a regular directory: '+$parent)}
 Initialize-SwitcherFileGuard
 $pin=[ClaudeSwitcherFileGuard]::OpenPinnedDirectory($parent)
 $tmp=''
 try{
  [ClaudeSwitcherFileGuard]::AssertRegularFileOrMissing($fullPath)
  $bytes=(New-Object Text.UTF8Encoding($false)).GetBytes($resolved)
  $tmp=$fullPath+'.'+$PID+'.'+[guid]::NewGuid().ToString('N')+'.tmp'
  $fs=[IO.File]::Open($tmp,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
  try{$fs.Write($bytes,0,$bytes.Length);$fs.Flush($true)}finally{$fs.Dispose()}
  for($attempt=0;$attempt -lt 5;$attempt++){
   try{
    if([IO.File]::Exists($fullPath)){
     [ClaudeSwitcherFileGuard]::AssertRegularFileOrMissing($fullPath)
     [IO.File]::Replace($tmp,$fullPath,[System.Management.Automation.Language.NullString]::Value)
    }else{
     [ClaudeSwitcherFileGuard]::AssertRegularFileOrMissing($fullPath)
     [IO.File]::Move($tmp,$fullPath)
    }
    return
   }catch{
    $failure=$_.Exception.GetBaseException();$code=$failure.HResult -band 65535
    if($failure -is [IO.IOException] -and $code -in @(32,33,183) -and $attempt -lt 4){Start-Sleep -Milliseconds 35;continue}
    throw
   }
  }
 }finally{
  if($tmp -and (Test-Path -LiteralPath $tmp)){Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue}
  if($pin){$pin.Dispose()}
 }
}
function Read-DashboardTheme {
 $tf=if($ctx){Resolve-DashboardPath $ctx 'dashboard-theme.txt'}else{Join-Path $BASE 'dashboard-theme.txt'}
 if(-not $tf -or -not (Test-Path -LiteralPath $tf)){return ''}
 $parent=Split-Path -Parent $tf
 $cursor=$parent;$guard=0
 while($cursor -and $guard -lt 64){
  $guard++
  if(Test-Path -LiteralPath $cursor){
   $ci=Get-Item -LiteralPath $cursor -Force -ErrorAction Stop
   if(($ci.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw ('Theme directory traverses a reparse point: '+$cursor)}
  }
  $up=[IO.Path]::GetDirectoryName($cursor)
  if(-not $up -or $up -ceq $cursor){break}
  $cursor=$up
 }
 $ti=Get-Item -LiteralPath $tf -Force -ErrorAction Stop
 if($ti.PSIsContainer){throw 'Theme path is a directory'}
 if(($ti.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'Theme file is a reparse point'}
 if($ti.Length -gt 64){throw 'Theme file exceeds size bound'}
 $fs=[IO.File]::Open($tf,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete)
 try{
  $sr=New-Object IO.StreamReader($fs,[Text.Encoding]::UTF8,$true)
  try{$tv=$sr.ReadToEnd().Trim().ToLowerInvariant()}finally{$sr.Dispose()}
 }finally{$fs.Dispose()}
 if($tv -in @('light','dark')){return $tv}
 return ''
}
if(-not $initialTheme){try{$tv=Read-DashboardTheme;if($tv){$initialTheme=$tv}}catch{}}
if(-not $initialTheme){$initialTheme='light'}
$win.Add_SourceInitialized({Apply-WindowChrome;Apply-DpiTextMode})
Apply-Theme $initialTheme -NoRefresh
if($controls.BtnTheme){$controls.BtnTheme.Add_Click({$next=if($script:CurrentTheme -ceq 'light'){'dark'}else{'light'};Apply-Theme $next;try{Save-DashboardTheme $script:CurrentTheme}catch{}})}
Load-History;Refresh-Logs;Update-NodePanel;Refresh-Display
if($RenderOnly){
    $win.Width=$PreviewWidth;$win.Height=$PreviewHeight;$win.MinHeight=[math]::Min(600,$PreviewHeight);$win.MinWidth=[math]::Min(860,$PreviewWidth)
    $win.Show();$win.UpdateLayout();$win.Dispatcher.Invoke([action]{},[Windows.Threading.DispatcherPriority]::Render)
    Resize-Cards;$win.UpdateLayout()
    if($CapturePath){
        $boxes=@(foreach($name in @('BtnFull','BtnRefresh','BtnA','BtnB','BtnExport','BtnCardAction','CheckCards')){$control=$controls[$name];$point=$control.TranslatePoint((New-Object Windows.Point(0,0)),$win);[pscustomobject]@{Name=$name;X=$point.X;Y=$point.Y;Width=$control.ActualWidth;Height=$control.ActualHeight;Visible=$control.IsVisible}})
        $layoutNodes=New-Object Collections.Generic.List[object];$scan=New-Object Collections.Generic.Stack[object];$scan.Push($controls.CheckCards);while($scan.Count){$node=$scan.Pop();if($node -is [Windows.Controls.WrapPanel] -or $node -is [Windows.Controls.GroupItem] -or $node -is [Windows.Controls.ListBoxItem]){$layoutNodes.Add(@{Type=$node.GetType().Name;Width=$node.ActualWidth;DesiredWidth=$node.DesiredSize.Width})};for($i=0;$i -lt [Windows.Media.VisualTreeHelper]::GetChildrenCount($node);$i++){$scan.Push([Windows.Media.VisualTreeHelper]::GetChild($node,$i))}}
        Write-DashboardJson ($CapturePath+'.layout.json') @{Width=$win.ActualWidth;Height=$win.ActualHeight;CardWidth=$controls.CheckCards.Tag;Controls=$boxes;LayoutNodes=$layoutNodes.ToArray()}

        $bitmap=New-Object Windows.Media.Imaging.RenderTargetBitmap([int]$win.ActualWidth,[int]$win.ActualHeight,96,96,[Windows.Media.PixelFormats]::Pbgra32)
        $bitmap.Render($win);$encoder=New-Object Windows.Media.Imaging.PngBitmapEncoder;$encoder.Frames.Add([Windows.Media.Imaging.BitmapFrame]::Create($bitmap))
        $file=[IO.File]::Create($CapturePath);try{$encoder.Save($file)}finally{$file.Close()}
    }
    $win.Close();exit 0
}
$area=[Windows.SystemParameters]::WorkArea
$win.Width=[math]::Min(1240,$area.Width-32);$win.Height=[math]::Min(860,$area.Height-32)
$win.MinHeight=[math]::Min(600,$area.Height-32);$win.MinWidth=[math]::Min(860,$area.Width-32)
$win.Add_ContentRendered({Begin-Probe 'Local';$timer.Start()})
[void]$win.ShowDialog()
