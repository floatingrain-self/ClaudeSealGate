param([Parameter(Mandatory=$true)][string]$Source,[Parameter(Mandatory=$true)][string]$OutputRoot,[string]$Tag='test',[string]$SnapshotPath='')
# Artifact-bound test entry: validate all paths before the first write.
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot '..\..\scripts\Project.ps1')
$OutputRoot=Initialize-CGRegressionOutput $OutputRoot $Tag $Source

$ErrorActionPreference='Stop';$root=[IO.Path]::GetFullPath((Join-Path $OutputRoot '..'));$fixture=Join-Path $OutputRoot ($Tag+'-'+[guid]::NewGuid().ToString('N'));New-Item -ItemType Directory -Path $fixture|Out-Null;Get-ChildItem -LiteralPath $Source -File|Copy-Item -Destination $fixture
[IO.File]::WriteAllText((Join-Path $fixture 'guard-settings.json'),([pscustomobject]@{GuardMaintenanceQueryModuleHash=(Get-FileHash -LiteralPath (Join-Path $fixture 'GuardMaintenanceQuery.ps1') -Algorithm SHA256).Hash}|ConvertTo-Json -Compress),(New-Object Text.UTF8Encoding($false)))
$body=Get-Content -LiteralPath (Join-Path $fixture 'SwitcherUI.ps1') -Raw -Encoding UTF8
# This test copy owns its WPF window; keep it offscreen and do not activate it.
$body=$body.Replace('$win.Show();', '$win.WindowStartupLocation="Manual";$win.ShowActivated=$false;$win.ShowInTaskbar=$false;$win.Left=-32000;$win.Top=-32000;$win.Show();')
$driver=@'
    $calls=New-Object Collections.Generic.List[string];$assertions=New-Object Collections.Generic.List[object]
    function Begin-Probe([string]$Mode,[string]$CheckId,[switch]$Force){$calls.Add($Mode+':'+$CheckId+$(if($Force){':Force'}else{''}))}
    function Start-CardRepair([string]$Id){$calls.Add('Repair:'+$Id)}
    function Find-CardButton([string]$Id){$stack=New-Object Collections.Generic.Stack[object];$stack.Push($controls.CheckCards);while($stack.Count){$node=$stack.Pop();if($node -is [Windows.Controls.Button] -and [string]$node.Tag -ceq $Id){return $node};for($i=0;$i -lt [Windows.Media.VisualTreeHelper]::GetChildrenCount($node);$i++){$stack.Push([Windows.Media.VisualTreeHelper]::GetChild($node,$i))}};throw 'Card button missing'}
    # Guard pending means an active check, so its canonical action is Probe.
    # Use a fresh failed result to exercise the independent repair route.
    $guardRecord=@($script:Records|Where-Object Id -eq 'guard')[0];$guardRecord.State='fail';$guardRecord.CheckedUtc=[datetime]::UtcNow.ToString('o');Refresh-Display
    foreach($target in @(@('dns','Card:dns'),@('guard','Repair:guard'),@('routes','Repair:routes'))){try{$before=$calls.Count;$button=Find-CardButton $target[0];$button.RaiseEvent((New-Object Windows.RoutedEventArgs([Windows.Controls.Button]::ClickEvent,$button)));if($calls.Count -ne ($before+1) -or $calls[-1] -cne $target[1]){throw 'Wrong button route'};$assertions.Add(@{Name=$target[0];Passed=$true})}catch{$assertions.Add(@{Name=$target[0];Passed=$false;Error=$_.Exception.Message})}}
    try{$script:SelectedId='guard';Show-Detail 'guard';$controls.BtnCardAction.RaiseEvent((New-Object Windows.RoutedEventArgs([Windows.Controls.Button]::ClickEvent,$controls.BtnCardAction)));if($calls[-1] -ne 'Repair:guard'){throw 'Detail action unmapped'};$assertions.Add(@{Name='Detail action';Passed=$true})}catch{$assertions.Add(@{Name='Detail action';Passed=$false;Error=$_.Exception.Message})}
    try{$script:CurrentJob=@{Test=$true};Set-BusyControls;$before=$calls.Count;Begin-CardAction 'dns';if($controls.BtnCardAction.IsEnabled -or $calls.Count -ne $before){throw 'Duplicate action allowed'};$script:CurrentJob=$null;$assertions.Add(@{Name='Busy serializes actions';Passed=$true})}catch{$assertions.Add(@{Name='Busy serializes actions';Passed=$false;Error=$_.Exception.Message})}
    $script:CurrentJob=$null;$script:Records|ForEach-Object {$_.State='pass';$_.CheckedUtc=[datetime]::UtcNow.ToString('o')};$controls.OnlyAttention.IsChecked=$true;Refresh-Display
    try{if($cards.Count -ne 0 -or -not $controls.EmptyState -or $controls.EmptyState.Visibility -ne 'Visible'){throw 'Empty attention result not clearly displayed'};$assertions.Add(@{Name='Empty attention filter';Passed=$true})}catch{$assertions.Add(@{Name='Empty attention filter';Passed=$false;Error=$_.Exception.Message})}
    $controls.OnlyAttention.IsChecked=$false;Refresh-Display
    $cost=[Diagnostics.Stopwatch]::StartNew();$cpu=(Get-Process -Id $PID).TotalProcessorTime.TotalMilliseconds;for($i=0;$i -lt 20;$i++){Refresh-Display};$win.UpdateLayout();$win.Dispatcher.Invoke([action]{},[Windows.Threading.DispatcherPriority]::Loaded);$cost.Stop();$self=Get-Process -Id $PID
    $result=[pscustomobject]@{Passed=@($assertions|Where-Object {-not $_.Passed}).Count -eq 0;Assertions=$assertions.ToArray();RefreshBatchCount=20;RefreshBatchMs=$cost.Elapsed.TotalMilliseconds;RefreshBatchCpuMs=($self.TotalProcessorTime.TotalMilliseconds-$cpu);ProcessPeakWorkingSetMB=($self.PeakWorkingSet64/1MB);ActualProductionActions=0;Calls=$calls.ToArray()}
    Write-DashboardJson (Join-Path $InstallBase 'button-result.json') $result
    $win.Close();if(-not $result.Passed){exit 1};exit 0
'@
if(-not $body.Contains('$win.Close();exit 0')){throw 'Render harness anchor missing'};$body=$body.Replace('$win.Close();exit 0',$driver)
[IO.File]::WriteAllText((Join-Path $fixture 'SwitcherUI.ps1'),$body,(New-Object Text.UTF8Encoding($true)))
$native=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe';$saved=$ErrorActionPreference;try{$ErrorActionPreference='Continue';& $native -NoProfile -STA -File (Join-Path $fixture 'SwitcherUI.ps1') -RenderOnly -InstallBase $fixture -SnapshotPath $SnapshotPath -PreviewWidth 1240 -PreviewHeight 860 2>&1|Out-File (Join-Path $fixture 'run.log')}finally{$ErrorActionPreference=$saved}
$result=Get-Content -LiteralPath (Join-Path $fixture 'button-result.json') -Raw -Encoding UTF8|ConvertFrom-Json;$result|ConvertTo-Json -Depth 10|Set-Content (Join-Path $OutputRoot ($Tag+'.json')) -Encoding UTF8;$result|Select-Object Passed,RefreshBatchMs,RefreshBatchCpuMs,ProcessPeakWorkingSetMB,@{n='Count';e={@($_.Assertions).Count}}|ConvertTo-Json -Compress;if(-not $result.Passed){$result.Assertions|Where-Object {-not $_.Passed}|ConvertTo-Json;exit 1}
