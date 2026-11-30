# ADR-0003：验封对象必须是实际执行对象

日期：2026-11-28  
状态：已实施

## 背景

`DashboardAction`、`DashboardPanelProbe`、`DashboardRtcProbe` 和 `DashboardPaths` 各自实现模块哈希、读取和加载。部分路径先验证文件流，再按路径 dot-source，导致验证对象与执行对象不是同一个对象；硬链接别名或路径替换可能绕过封印。

## 方案比较

1. **继续各 UI 手写验封**：重复且已产生执行路径缺口，否决。
2. **只统一 SHA 函数，仍按路径执行**：减少重复但不关闭信任根缺口，否决。
3. **核心加载器从已验流生成 ScriptBlock，并在持有流期间执行**：选择。首跳也从同一流解析执行，后续模块统一使用核心接口。
4. **引入新的 UI 加载器**：会再增加一层并行实现，未通过 Deletion Test，否决。

## 决策

- `GuardModuleLoader.ps1` 新增 `Get-ClaudePinnedModuleBlockFromStream` 与 `Get-ClaudePinnedModuleBlock`。
- 返回对象持有同一已验流的读取句柄；调用方负责在执行后释放。
- `DashboardAction`、`DashboardPanelProbe`、`DashboardRtcProbe` 的首跳和后续模块均从已验流 `ParseInput → GetScriptBlock` 执行，不再 `. $path`。
- `DashboardPaths` 的上下文复核使用核心 `Open-ClaudeSealedModuleStream`，不再手写 SHA。
- legacy 单根未验封兼容加载保留，明确不属于已验流路径。

## Deletion Test

删除核心加载器会把哈希、流回绕、AST 解析和句柄所有权重新扩散到 UI；该抽象值得保留。再增加 UI 加载器只会复制同一职责，不保留。

## 验证

- `CardModel` 覆盖写锁、错误哈希、流解析和脚本块执行。
- 新增 `DashboardAction` 独立子进程行为测试：首跳与 Continuity 真实执行并返回 `guard-observed`，可捕获空流和加载器未进入问题。
- 文本防回归禁止目标 UI 再出现 `. $path` / `. $healthPath` / `. $modPath` / `. $module` 形式。
- 独立复审先后发现按路径执行和首跳未回绕问题，均已修复；最终复审无 BLOCKER/MAJOR。
- 最终全量：28 组、417 断言全过，`InputsStable=true`。
