# Working on ClaudeSealGate

Read README.md, docs/architecture.md, and docs/governance/README.md before editing. Use Windows PowerShell 5.1 and preserve UTF8 BOM for Unicode scripts. Build the categorized source into the flat runtime layout rather than executing entrypoints from src.

This source snapshot is not a production installer. Keep machine settings, account material, tokens, proxy configurations, manifests, task XML, raw logs and evidence out of public files. Do not reseal an installed generation or elevate user-writable code to make a test pass.

Run scripts/Test-Source.ps1 and scripts/Test.ps1 for relevant source/tooling changes. Public requests and machine-changing acceptance require a separately authorized concrete plan and backup. Preserve failures and unknown coverage. Keep existing performance and silent-window behavior in acceptance.
