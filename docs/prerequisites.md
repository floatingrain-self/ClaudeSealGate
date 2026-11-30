# 部署前置条件

ClaudeSealGate 是 Windows 本地守卫源码工程。它不分发任何代理订阅、节点、凭据或预生成的准入清单；这些必须由部署者在自己的机器上准备。本文说明构建和运行前需要哪些外部条件。

## 1. 运行环境

- Windows 11，64 位
- Windows PowerShell 5.1
- 系统自带 .NET Framework 4.x 编译器（`csc.exe`）
- Claude Desktop（Appx 包 `Claude_pzs8sxrjxfjjc`）与原生 Claude CLI（`claude.exe`）
- Firefox（官方签名版，用于受保护网页入口）
- Clash Verge + `clash-verge-service`

无需 Node.js、npm 或第三方 PowerShell 模块。所有构建依赖来自系统。

## 1.1 首次运行与依赖来源

先运行 `scripts/Setup.ps1 -Operation Detect -InstallRoot <路径>`，或使用独立 `scripts/SetupUI.ps1`。检测只读，不创建安装目录。`Plan` 只写指定计划文件，并绑定用户、源码摘要、安装根和依赖状态。

`config/dependency-sources.json` 默认仅提供官方资料链接，所有条目的 `AutoInstallSupported=false`。项目不会默认下载或安装 Claude Desktop、Firefox、Claude CLI 或 Clash Verge。需要启用受控下载时，部署者必须审阅并固定版本、HTTPS 主机、大小、SHA256 和所需签名发布者，再分别批准下载与部署。下载成功、第三方安装成功、四根部署成功和 `ProtectedReady` 是不同状态。

私有订阅、节点、凭据、`profiles/Script.js`、Desktop/Firefox 策略和本机准入清单永不自动获取或伪造。Windows、PowerShell、.NET、管理员权限和 Clash 服务/TUN 只检测与引导，不盲目安装旧组件或静默降低保护。

## 2. Clash 受管脚本（Script.js）

守卫**不分发** `Script.js`。它是 Clash Verge 的预处理脚本，由部署者自己维护，负责把 Claude 相关域名钉到固定线路、创建专用 HTTP 监听器、锁定 DNS 分流。守卫只做两件事：

1. 从脚本里读取三个常量：`groupName`、`listenerName`、`listenerPort`
2. 校验脚本结构完整，并把文件哈希写入受管清单

脚本必须位于 Clash Verge 配置目录（`%APPDATA%\io.github.clash-verge-rev.clash-verge-rev\profiles\Script.js`），并至少满足：

- 定义 `function main(config, profileName)`
- 定义字符串常量 `groupName`（代理组名）
- 定义字符串常量 `listenerName`（监听器名）
- 定义整数常量 `listenerPort`（监听端口）
- 构造的代理组含 `"empty-fallback": "REJECT"` 字段
- 在 Clash 默认 `rule` 模式下，设置 `config["find-process-mode"] = "strict"` 并将 `PROCESS-NAME,claude.exe,<groupName>` 置顶于 `config.rules` 首条（或紧随单条 `AND,((NETWORK,udp),(DST-PORT,443)),REJECT` 之后）

[config/examples/Script.js.example](../config/examples/Script.js.example) 是一份**结构参考**，所有节点名、server 地址、域名都是占位符。它不是可直接使用的策略，部署者必须按自己的订阅和线路改写。守卫不会读取示例文件，只读取部署者安装到 Clash Verge 的真实脚本。

关键：脚本里的节点名、server、线路是你的私有配置，不要提交到公开仓库。

## 3. 私有运行时状态（不入库）

以下文件由安装事务在本机生成，含本机路径、SID、哈希和任务绑定，绝不提交：

- `guard-settings.json`
- `admission-policy.json`
- `protected-claude.json`
- `protected-firefox.json`
- `protection-admission.json`
- `guard-continuity-policy.json`
- `install-binding.json`

`.gitignore` 已排除这些名字，但真正的安全来自不把它们加入历史。

## 4. 权限

- 构建和测试：普通用户即可
- 创建防火墙规则、注册计划任务：需要管理员
- 完整安装（`Setup.ps1 -Execute` 且不带 `-SkipTask`）：建议管理员

## 5. 构建与测试

```powershell
.\scripts\Test-Source.ps1
$package = .\scripts\Build.ps1
.\scripts\Test-Package.ps1 -PackagePath $package.PackagePath
.\scripts\Test.ps1
```

工程路径过深会导致系统编译器路径超长，构建会提前拒绝。使用较短的源码目录。

## 6. 发布合规与许可证

见 [开源发布边界与合规审查清单](publication.md)。许可证与第三方引用声明见仓库根目录 [LICENSE](../LICENSE) 和 [NOTICE](../NOTICE)。
