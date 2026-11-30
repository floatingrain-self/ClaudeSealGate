# ADR-0004：运行文件数量由 source map 推导

日期：2026-11-28  
状态：已实施

## 背景

新增一个运行模块曾需要同步修改 source map、schema 的 min/max、`Project.ps1` 的 45/44/46、`Tooling.ps1` 的 45/46/47，以及 `Context.ps1` 的固定数量契约。数量不是独立业务规则，重复硬编码只会制造漂移。

## 方案比较

1. **继续固定数量**：能阻止意外增删，但每次合法模块演进都要改多处，否决。
2. **完全删除结构校验**：会减少重复但失去包完整性，否决。
3. **数量从 source map 推导，保留成员与宿主约束**：选择。schema 只要求非空；构建要求至少一个 PS1、恰好一个 Dashboard.xaml、固定编译宿主；包文件数必须等于映射数加宿主。

## 决策

- `source-map.schema.json` 不再固定 min/max 数量。
- `Project.ps1` 不再硬编码 45/44/46；包和运行目录数量由 map 推导。
- `Tooling.ps1` 的构建、Stage、Rollback 数量由 map 推导。
- `Context.ps1` 的旧计数契约改为 schema 边界与必需 XAML 成员校验。
- 新增测试证明隔离副本加入一个映射模块后，不修改任何数字即可通过 source map 校验。

## Deletion Test

删除固定数字后，复杂性消失且校验仍保留：非法重复、缺失源、篡改、缺少 XAML、错误宿主和包篡改仍被拒绝。该变化不是删除约束，而是删除重复的约束来源。

## 验证

- `Tooling.ps1`：15 项断言通过，包括新增映射模块派生计数。
- `Context.ps1`：88/88 通过。
- 全量：28 组、418 断言通过，`InputsStable=true`。
