# 配置与映射

- source-map.json：构建输入、运行文件和来源摘要的白名单，构建脚本执行实际约束。
- seal-manifest.json：三层部署封印与传统目录冲突清单契约（`Layer1.Fields` 14 项、`Layer2.ModuleHashes` 24 项、`Layer2.Sources` 34 项、`LegacyStateModules.Names` 33 项）。
- test-origins.json：迁移回归的最初来源摘要与转换说明。
- examples：人工构造的规划输入，只说明需要哪些本机信息；不作为 guard-settings 或批准清单使用。
- schema：源码映射的编辑器提示；PowerShell 5.1 构建验证不依赖下载 JSON Schema 工具。

本机封印、私钥、服务所有者令牌、用户 SID、代理配置和保护清单在受控安装时单独建立，不从示例获得信任。
