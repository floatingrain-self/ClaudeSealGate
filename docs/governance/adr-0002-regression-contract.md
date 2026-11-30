# ADR-0002：共享最小回归契约，不共享业务 fixture

日期：2026-11-28  
状态：已实施

## 背景

26 个回归脚本共 7,521 行，24 份定义自己的 `Assert`，23 份定义自己的 `Check`，回执 JSON、失败摘要和退出码也重复。重复已造成行为差异：部分成功断言带 `Error=''`，部分没有；`throw $Text` 可能产生路径异常；动态作用域会遮蔽测试变量。

## 方案比较

1. **保持局部实现**：没有迁移成本，但每个修复都要复制，已否决。
2. **一次性迁移全部测试**：能立刻统一，但改动面覆盖全部测试脚本，冲突与回归风险过高，已否决。
3. **建立最小共享契约，先迁移三组**：选择。公共模块只拥有断言、用例记录、回执和退出码；fixture 与业务断言仍属于各测试。
4. **引入 Pester 或新测试框架**：增加依赖和运行布局变化，不符合当前无第三方依赖约束，已否决。

## 决策

`tests/Regression.ps1` 暴露三个入口：

- `Assert`：失败时抛明确 `InvalidOperationException`。
- `Invoke-CGRegressionCase -Rows -Name -Body`：执行一个用例并记录成功或错误。
- `Complete-CGRegression`：写 `Tag/Passed/Assertions` 与可选元数据，输出摘要，失败时 `exit 1`。

首批迁移 `RtcModel`、`RtcAdmission`、`StunProtocol`，删除其局部 `Assert/Check` 与重复回执实现（其余常规回归组随后已在 `TEST-001B` 中完成迁移，并由 `Architecture.ps1` 门禁守护）。

## Deletion Test

删除公共模块会把断言记录、JSON 回执和失败退出逻辑重新扩散到每个测试，因此该抽象值得保留。把业务 fixture 也放进公共模块则会造成跨领域耦合，明确不做。

## 验证

- 三组原业务断言名称、数量和回执字段保持一致：9/13/13。
- 新增公共契约负对照：故意失败的用例生成 `Passed=false`、1 条失败记录、错误文本 `injected`，进程退出 1。
- 独立复审发现 STUN 旧 `Reject` 的 `$bad` 与畸形报文变量同名，8 个负对照可能因动态作用域假绿。已改为 `Assert-StunFrameRejected -Frame -Transaction` 显式参数，只捕获 `InvalidDataException`；合法帧正对照通过。
- 最终全量结果记录在 `docs/validation.md` 与 `CHANGELOG.md`。

## 后续约束

- 新迁移测试不得再声明局部 `Assert/Check`。
- 测试脚本块中避免使用公共执行器局部名 `Rows/Name/Body`；循环 fixture 使用业务语义名称。
- 负对照必须验证异常类型或结果，不得用宽泛 `catch` 把参数绑定失败当成业务拒绝。
