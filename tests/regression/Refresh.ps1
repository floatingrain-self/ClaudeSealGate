param([Parameter(Mandatory=$true)][string]$Source,[Parameter(Mandatory=$true)][string]$OutputRoot,[string]$Tag='test',[string]$SnapshotPath='')
# Artifact-bound test entry: validate all paths before the first write.
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot '..\..\scripts\Project.ps1')
$OutputRoot=Initialize-CGRegressionOutput $OutputRoot $Tag $Source

$ErrorActionPreference='Stop';$fixture=Join-Path $OutputRoot ($Tag+'-'+[guid]::NewGuid().ToString('N'));New-Item -ItemType Directory -Path $fixture|Out-Null;Get-ChildItem -LiteralPath $Source -File|Copy-Item -Destination $fixture
[IO.File]::WriteAllText((Join-Path $fixture 'guard-settings.json'),([pscustomobject]@{GuardMaintenanceQueryModuleHash=(Get-FileHash -LiteralPath (Join-Path $fixture 'GuardMaintenanceQuery.ps1') -Algorithm SHA256).Hash}|ConvertTo-Json -Compress),(New-Object Text.UTF8Encoding($false)))
$body=Get-Content -LiteralPath (Join-Path $fixture 'SwitcherUI.ps1') -Raw -Encoding UTF8
# This test copy owns its WPF window; keep it offscreen and do not activate it.
$body=$body.Replace('$win.Show();', '$win.WindowStartupLocation="Manual";$win.ShowActivated=$false;$win.ShowInTaskbar=$false;$win.Left=-32000;$win.Top=-32000;$win.Show();')
$driver=@'
 $assertions=New-Object Collections.Generic.List[object]
 function Check($Name,[scriptblock]$Body){try{& $Body;$assertions.Add(@{Name=$Name;Passed=$true})}catch{$assertions.Add(@{Name=$Name;Passed=$false;Error=$_.Exception.Message})}}
 function Assert($Value,$Text){if(-not $Value){throw $Text}}
 function Drain-Layout{$win.UpdateLayout();$win.Dispatcher.Invoke([action]{},[Windows.Threading.DispatcherPriority]::Loaded);$win.UpdateLayout()}
 function Find-Node($Root,[type]$Type){$s=New-Object Collections.Generic.Stack[object];$s.Push($Root);while($s.Count){$n=$s.Pop();if($n -is $Type){return $n};for($i=0;$i -lt [Windows.Media.VisualTreeHelper]::GetChildrenCount($n);$i++){$s.Push([Windows.Media.VisualTreeHelper]::GetChild($n,$i))}}}
 $controls.OnlyAttention.IsChecked=$false;Refresh-Display;Drain-Layout
 $script:Resets=0;$script:Structural=0;$viewChanged=[Collections.Specialized.NotifyCollectionChangedEventHandler]{param($s,$e) if($e.Action -eq 'Reset'){$script:Resets++};$script:Structural++};$view.add_CollectionChanged($viewChanged)
 $beforeCard=@($cards|Where-Object Id -eq 'guard')[0];$beforeContainer=$controls.CheckCards.ItemContainerGenerator.ContainerFromItem($beforeCard)
 $controls.CheckCards.SelectedItem=$beforeCard;$scroll=Find-Node $controls.CheckCards ([Windows.Controls.ScrollViewer]);$scroll.ScrollToVerticalOffset(100);Drain-Layout;$offset=$scroll.VerticalOffset
 $clock=[Diagnostics.Stopwatch]::StartNew();for($i=0;$i -lt 20;$i++){Refresh-Display;Drain-Layout};$clock.Stop()
 Check 'Unchanged refresh emits no collection resets or membership changes' {Assert ($script:Resets -eq 0 -and $script:Structural -eq 0) ('Resets='+$script:Resets+' changes='+$script:Structural)}
 Check 'Card and generated visual container survive periodic refresh' {$after=@($cards|Where-Object Id -eq 'guard')[0];Assert ([object]::ReferenceEquals($beforeCard,$after) -and [object]::ReferenceEquals($beforeContainer,$controls.CheckCards.ItemContainerGenerator.ContainerFromItem($after))) 'Card/container replaced'}
 Check 'Selection and scrolling stay stable' {Assert ($controls.CheckCards.SelectedItem.Id -eq 'guard' -and [math]::Abs($scroll.VerticalOffset-$offset) -lt 1) 'Selection or scroll jumped'}
 $script:Resets=0;$script:Structural=0;$observed=@($script:Records|Where-Object Id -eq 'guard')[0];$observed.State='fail';$observed.Value='Updated guard status';$observed.CheckedUtc=[datetime]::UtcNow.ToString('o');Refresh-Display;Drain-Layout
 Check 'Changed result updates actual bound text without replacing card' {$after=@($cards|Where-Object Id -eq 'guard')[0];$text=@([string]$after.Value);$container=$controls.CheckCards.ItemContainerGenerator.ContainerFromItem($after);$stack=New-Object Collections.Generic.Stack[object];$stack.Push($container);$found=$false;while($stack.Count){$n=$stack.Pop();if($n -is [Windows.Controls.TextBlock] -and $n.Text -ceq 'Updated guard status'){$found=$true};for($i=0;$i -lt [Windows.Media.VisualTreeHelper]::GetChildrenCount($n);$i++){$stack.Push([Windows.Media.VisualTreeHelper]::GetChild($n,$i))}};Assert ($found -and [object]::ReferenceEquals($beforeCard,$after) -and $script:Resets -eq 0) 'Changed value did not update in place'}
 $script:Resets=0;$script:CurrentJob=@{Test=$true};Set-BusyControls;Drain-Layout
 Check 'Busy button updates use notifications without resetting view' {$card=@($cards|Where-Object Id -eq 'guard')[0];$container=$controls.CheckCards.ItemContainerGenerator.ContainerFromItem($card);$button=Find-Node $container ([Windows.Controls.Button]);Assert (-not $card.ActionEnabled -and -not $button.IsEnabled -and $script:Resets -eq 0 -and [object]::ReferenceEquals($beforeContainer,$container)) 'Busy update reset collection or missed bound button'}
 $script:CurrentJob=$null;Set-BusyControls;$controls.OnlyAttention.IsChecked=$true;Refresh-Display;Drain-Layout
 Check 'Attention filter still has exact visible membership' {$expected=@($script:Records|ForEach-Object {Get-DashboardDisplayRecord $_}|Where-Object State -notin @('pass','info')|ForEach-Object Id);Assert (@($cards).Count -eq $expected.Count -and -not @($cards|Where-Object Id -notin $expected).Count) 'Filter membership wrong'}
 $controls.OnlyAttention.IsChecked=$false;Refresh-Display;Drain-Layout;$evidence=$controls.DetailEvidence.ItemsSource;Refresh-Display;Drain-Layout
 Check 'Unchanged detail evidence keeps its item source' {Assert ([object]::ReferenceEquals($evidence,$controls.DetailEvidence.ItemsSource)) 'Evidence list replaced'}
 $result=[pscustomobject]@{Passed=@($assertions|Where-Object {-not $_.Passed}).Count -eq 0;Assertions=$assertions.ToArray();RefreshBatch=20;RefreshBatchMs=$clock.Elapsed.TotalMilliseconds;ActualProductionActions=0};Write-DashboardJson (Join-Path $InstallBase 'refresh-result.json') $result;$win.Close();if(-not $result.Passed){exit 1};exit 0
'@
$body=$body.Replace('$win.Close();exit 0',$driver);[IO.File]::WriteAllText((Join-Path $fixture 'SwitcherUI.ps1'),$body,(New-Object Text.UTF8Encoding($true)))
$native=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe';$snapshot=$SnapshotPath;$saved=$ErrorActionPreference;try{$ErrorActionPreference='Continue';& $native -NoProfile -STA -File (Join-Path $fixture 'SwitcherUI.ps1') -RenderOnly -InstallBase $fixture -SnapshotPath $snapshot -PreviewWidth 1240 -PreviewHeight 860 2>&1|Out-File (Join-Path $fixture 'run.log')}finally{$ErrorActionPreference=$saved}
$result=Get-Content -LiteralPath (Join-Path $fixture 'refresh-result.json') -Raw -Encoding UTF8|ConvertFrom-Json;$result|ConvertTo-Json -Depth 8|Set-Content -LiteralPath (Join-Path $OutputRoot ($Tag+'.json')) -Encoding UTF8;$result|Select-Object Passed,RefreshBatchMs,@{n='Count';e={@($_.Assertions).Count}}|ConvertTo-Json -Compress;if(-not $result.Passed){$result.Assertions|Where-Object {-not $_.Passed}|Select-Object Name,Error|ConvertTo-Json;exit 1}
