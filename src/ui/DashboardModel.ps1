# Dashboard 模型的兼容入口。
# 权威实现只有 DashboardPanelModel.ps1；保留本文件是因为旧 WebRTCProbe 与既有封印仍引用此文件名。
# 新代码不得直接加载本文件；旧调用方获得与现行面板相同的定义、快照和状态判定。
. (Join-Path $PSScriptRoot 'DashboardPanelModel.ps1')
