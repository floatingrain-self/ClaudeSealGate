param([Parameter(Mandatory=$true)][string]$RunId,[Parameter(Mandatory=$true)][string]$RunDirectory,[ValidateSet('Full','Local','Guard')][string]$Mode='Local',[string]$InstallBase='',[string]$CodeRoot='',[string]$TrustRoot='',[string]$StateRoot='',[string]$UserDataRoot='')
$ErrorActionPreference='Stop'
# 旧文件名的兼容入口；采集、取消、发布和错误处理只在 DashboardPanelProbe.ps1 实现。
# 旧调用方只支持 Full/Local/Guard，不在这里重新引入第二套探测流程。
& (Join-Path $PSScriptRoot 'DashboardPanelProbe.ps1') -RunId $RunId -RunDirectory $RunDirectory -Mode $Mode -InstallBase $InstallBase -CodeRoot $CodeRoot -TrustRoot $TrustRoot -StateRoot $StateRoot -UserDataRoot $UserDataRoot
# 不把 curl 等已处理原生命码的陈旧 $LASTEXITCODE 误报为脚本失败；未处理错误仍由 Stop 传播并非零退出。
