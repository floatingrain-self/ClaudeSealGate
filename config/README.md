# 配置与映射

- `source-map.json`：构建输入、运行文件和来源摘要的白名单，构建脚本据此执行完整校验与数量推导。
- `seal-manifest.json`：三层部署封印与传统目录冲突清单契约；字段集合由清单自身与架构/构建门禁约束，不在文档中复制易漂移的固定计数。
- `dependency-sources.json`：首次运行外部依赖的官方参考目录，默认所有条目均为 `AutoInstallSupported=false`（不自动联网下载或安装）。
- `reason-codes.json`：守卫与探针原因码的权威属主目录，与 `tests/regression/Architecture.ps1` 门禁双向校验。
- `test-origins.json`：迁移回归的最初来源摘要与转换说明。
- `examples/`：人工构造的规划与受管脚本结构参考（如 `Script.js.example`、`deployment-input.example.json`），不含真实节点或本机数据，不作为 `guard-settings.json` 或批准清单使用。
- `schema/`：`source-map.schema.json` 与 `setup-plan.schema.json` 的结构提示；PowerShell 5.1 构建验证不依赖下载外部 JSON Schema 工具。

本机封印、私钥、服务所有者令牌、用户 SID、代理配置和保护清单均在受控安装时于本地单独建立，不从示例获得信任。
