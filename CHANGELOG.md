# Changelog

## Unreleased — Google Material 3 (GM3) UI theme upgrade & first-run bounded wait hardening

- **Material 3 (GM3) Light & Dark UI redesign** (`src/ui/Dashboard.xaml`, `src/ui/SwitcherUI.ps1`, `scripts/SetupUI.xaml`, `scripts/SetupUI.ps1`): upgraded both the main dashboard and first-run setup wizard to a unified GM3 Light / warm-charcoal Dark (`#131314` / `#1E1F20` / `#A8C7FA`) visual system with Latin-first `Segoe UI Variable` + `Noto Sans SC` dynamic font-weight calibration, tabular numerals, Windows 11 DWM native title-bar tinting (`dwmapi.dll`), DPI-aware text rendering, state-layer hover transitions, and active `-Theme Light|Dark` support in `SetupUI.ps1`, while preserving `SwitcherUI.ps1`'s `MaintenanceTrustRoot` sealing and `SetupUI.ps1`'s bounded wait budgets.
- **First-run bounded waits & cancellation hardening** (`scripts/SetupUI.ps1`, `scripts/Setup.Deploy.ps1`, `scripts/Setup.Acquire.ps1`): added bounded wait budgets and 5000 ms termination confirmation across `SetupUI` `Acquire` / `Deploy` / `Rollback` (2400 / 900 / 300 s) with Rollback busy/cancel integration, 60 s `ValidateOnly` budgets across Desktop / CLI / Firefox, and cumulative cancellation deadlines on stalled HTTP download response bodies with `.partial` cleanup.
- **Maintenance composition, evidence lifecycle & governance drafts** (`src/core/SwitcherHealth.ps1`, `src/core/GuardBoundaryEvidence.ps1`, `src/continuity/GuardContinuity.ps1`, `tests/regression/SetupComposition.ps1`, `docs/governance/`): enforced strict `MaintenanceTrustRoot` sealing, structured maintenance composition, fail-closed rejection of cancelled / `Stopped` boundary results, two-phase `Setup` composition verification, and added `ADR-0005`, `ADR-0006` (WebRTC Schema 1 draft), and the `SEC-001` production runbook draft.
- **Verified**: offline full suite passed **32/32 groups, 488 assertions** (`InputsStable=true`, `PublicRequests=0`, `ProductionActions=0`) plus isolated cancel-guard mutation negative control (35/35 control pass, mutant rejected as expected). Real public downloads, third-party installation, live production firewall/task changes, production reseal, reboot, and Cowork VM remain unexecuted and separately authorized.

## Unreleased — first-run detection, approval and deployment transactions

- Added read-only dependency detection, reviewed plan binding, separate acquisition/deployment approvals, bounded acquisition, independent SetupUI and recovery journal.
- Default dependency catalog is manual-only (`AutoInstallSupported=false`); no public source is silently trusted and old `Setup -Execute` does not gain network access.
- Deployment failures, pending private configuration and validation pending are no longer reported as protected success. Existing tasks require a successful backup before replacement; firewall/task/seal failures fail closed.
- Added isolated `FirstRun`, `DependencyDownload` and `SetupTransaction` regressions. Loopback HTTP and mocked recovery are not public-network or production acceptance.
- Real public downloads, third-party installation, production firewall/task changes, restart and protected-runtime acceptance remain separately authorized and unexecuted.


## Unreleased — architecture decoupling, sealing gates & shared regression harness

- **Core, proxy, continuity & update decoupling**: extracted shared contracts, read-only query modules, pinned stream loader, state store, trust publisher, task control, boundary evidence, and maintenance query modules (`GuardContracts`, `GuardStateStore`, `GuardModuleLoader`, `GuardCoordination`, `GuardQuery`, `GuardEntryQuery`, `GuardStateQuery`, `GuardProxyQuery`, `GuardTaskControl`, `GuardTrustPublisher`, `Get-DependencyEvidence`, `GuardBoundaryQuery`, `GuardMaintenanceQuery`, `GuardBoundaryEvidence`) so guard execution no longer loads startup, maintenance, update, or UI modules.
- **Canonical Dashboard & pinned module execution**: converged `DashboardModel.ps1` / `DashboardProbe.ps1` into thin compatibility entrypoints delegating to `DashboardPanelModel.ps1` / `DashboardPanelProbe.ps1` (`ADR-0001`); migrated `DashboardAction`, `DashboardPanelProbe`, `DashboardRtcProbe`, and `DashboardPaths` to execute script blocks parsed directly from held, SHA-256-verified streams (`ADR-0003`); derived runtime file counts from `config/source-map.json` (`ADR-0004`); read host `BudgetMs` from `config/source-map.json`; extracted `$script:ClaudeBoundaryEvidenceDeadlineSeconds`; deduplicated six continuity helpers from `GuardStateQuery.ps1` into `GuardMaintenanceQuery.ps1`; removed unused `backups` and `proxy-mode.txt` members from `GuardContext.ps1`.
- **Comprehensive architecture & sealing gates (`tests/regression/Architecture.ps1`, `config/reason-codes.json`)**:
  - Enforced 3-way case-sensitive parity across `config/source-map.json`, `GuardContext.ps1`, and `config/seal-manifest.json` (`Layer1` ⊂ `Layer2.ModuleHashes` executable-only ⊂ `Layer2.Sources`; strict `StateRoot` executable denial list; all four UI path kinds; zero executables in Trust/State/User data roots; `Field='...ModuleHash'` name validation).
  - Enforced bootstrap stream-hash-then-verify parity across core entrypoints, UI probes, and watch entrypoints (`Get-WatchNormRoot`, `Assert-WatchSafeAncestors`, `ClaudeWatchLinkProbe`).
  - Enforced cross-implementation path normalization & containment parity (`DashboardPaths` vs `GuardContext`), distinct JSON writer trust boundaries (`Write-CGJson` / `Write-SwitcherJson` / `Write-DashboardJson`), self-contained query/hash boundaries, bidirectional `config/reason-codes.json` parity, and `scripts/Test.ps1` full regression-directory scheduling coverage.
- **Shared regression contract (`tests/Regression.ps1`, `ADR-0002`)**: consolidated standard regression suites onto shared `Assert` / `Invoke-CGRegressionCase` / `Complete-CGRegression` helpers with an Architecture gate preventing unrecorded duplicate harness definitions (explicitly exempting `Context`, `ImportantBatch2B`, `Buttons`, and `Refresh`), and fixed eight STUN negative controls against dynamic-scope variable shadowing.
- **Independent review remediation & governance docs**: closed maintenance-query seal chains across `SwitcherHealth`, entrypoints, UI, and workers; hardened `GuardBoundaryEvidence` stale invalidation and bounded cancellation reclamation; added `docs/governance/` (architecture/state-ownership map, ADRs, task pool). See `docs/governance/README.md`, `docs/governance/task-pool.md`, and `docs/validation.md` for architecture boundaries and verification records.

## Unreleased — fourth regression review round (13 defects/gaps fixed & verified)

A fourth independent review pass was run against the Round 3 closing baseline (and the initial uncommitted 4-fix batch) with the explicit goal of finding regressions introduced by the previous round's fixes rather than confirming them. In addition to the initial 4 defects, 9 further regressions/edge-case gaps were reproduced against 64-bit Windows PowerShell 5.1, fixed, and covered in `Round4Fixes.ps1` / `Round3Remaining.ps1`. Four further reported hypotheses were **rejected after measurement** and are recorded at the end so they are not re-litigated.

### Fixed

- **`src/proxy/ClashProxy.ps1` — listener keys, root keys, and duplicate-root-key detection were case-insensitive.** YAML keys are case-sensitive, but the parser matched them with `-match` and stored them in a case-insensitive `@{}`. A listener written with `Proxy: CG` or a capitalized root key (`Mode: rule`, `Listeners:`, `Rules:`) could pass validation while the core's YAML decoder saw a different mapping. Listener-item/property patterns, allowed-key checks (`-cnotin`), `users` comparisons (`-ceq`), `Test-ClaudeClashRuleProcessPin` (`rules:` header), and root-key extraction (`listeners:`, `mode:`, `external-controller-pipe:`, `secret:`) now use case-sensitive matching, and the root-key set is an ordinal `Dictionary[string,bool]` (so `Port:` and `port:` are distinct keys while true duplicates are rejected).
- **`src/core/GuardContext.ps1` — the empty-`$PSScriptRoot` guard was placed after the call that throws.** `Split-Path`'s `-Path` is `Mandatory`, so an empty string fails parameter binding before the guard on the next line can run. `$PSScriptRoot` is `''` (not `$null`) when loaded from a scriptblock, `-Command`, or module scope. The guard now tests `$PSScriptRoot` before calling `Split-Path`.
- **`src/core/GuardRuntime.ps1` — the legacy binding producer emitted uppercase hex while the strict validator accepts lowercase only.** Both derived values (`InstallId` and `Generation`) now end in `.ToLowerInvariant()`.
- **`src/core/InstallBinding.ps1` — single-handle bounded binding read, sharing compatibility, and directory code contract.** Replaced the three separate path opens (`Get-Item`, `CheckRegularFile`, `File.Open`) and stale `$item.Length` snapshot with `ClaudeBindingFileProbe.ReadRegularFileBounded`, using `FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE` (`share=7`) and `FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT` (`0x02200000`) on one `CreateFile` handle, bounded chunked `MemoryStream` reads up to `maxBytes`, `FileNotFoundException` -> `binding-missing`, and directory attributes -> `binding-invalid`.
- **`src/ui/DashboardPaths.ps1` — `Test-DashboardContainedBy` broke on Windows drive roots (`C:\`).** Appending `'\'` to `'C:\'` produced `'C:\\'`, causing `Resolve-DashboardPath (New-DashboardPaths -InstallBase 'C:\') 'guard-settings.json'` to throw `'Resolved path escaped its root'` and letting `New-DashboardPaths` accept `C:\Windows` nested under `C:\`. Normalized drive roots cleanly matching `GuardContext.ps1`.
- **`src/core/SwitcherHealth.ps1` — `Test-SwitcherLaunch` broke on separated four-root installs.** Calling `Get-GuardStatus $StateRoot` failed in separated-root deployments because `Get-GuardStatus -Base` expects code, trust, and state in one directory. Added a `-Context` parameter set forwarding `Get-GuardStatus -Context $Context` and explicitly refusing mismatched separated `-Base`/`-TrustRoot`/`-StateRoot` without `-Context`.
- **`src/core/claude-bodyguard.ps1` — `Get-ClaudeGuardProxyStamp` checked `ClashServiceMode` under `Mode='v2rayN'`.** Guarded `$svcMode` on `$Settings.Mode -ceq 'Clash'` so a stale `ClashServiceMode=$true` in `v2rayN` mode does not call `Get-ClaudeServiceProofPath`.
- **`scripts/Setup.ps1` — Step 8 rollback safety and I19 YAML helper edge cases.** `Invoke-SetupRollback` no longer unregisters a pre-existing scheduled task if `Export-ScheduledTask` fails (`$setupPriorTaskXml` empty), and `Get-ScheduledTask`/`Register-ScheduledTask` consistently specify `-TaskPath '\'`. `Unquote-SetupYamlScalar` now preserves quoted scalars followed by `# comment`; `Get-ClashSelectedNode` handles `now:`-before-`name:` without cross-item bleed and `current:` appearing after `items:`; `Get-ClashGroupMembers` uses quote-aware `Split-SetupYamlFlowList` and `Remove-SetupYamlComment` for flow lists containing `#` or `,`.
- **`scripts/Install.ps1` — drive-root nesting and `TrimEnd('\')` handling.** Normalized nesting prefixes (`C:\` vs `C:\Windows`) and preserved drive-root trailing backslash when comparing package embedded roots.
- **`scripts/Reseal.ps1` — idempotent dry-run and selective layer writes on `GuardEnrollment`-format manifests.** `Reseal.ps1` now re-serializes `protected-claude.json` for preview only when Layer 2 changes are needed (matching `protected-firefox.json`), and skips re-writing unchanged layers in `-Apply` while still running read-back verification. An already-sealed manifest written without trailing CRLF (e.g., by `GuardEnrollment.ps1`) now reports `Reason='already-current'` and `Changes=0`.
- **`tests/regression/Round3Remaining.ps1` — fixed non-vacuous M2 negative control and updated I10/I19.** Replaced the undefined `Start-ClaudeGuardLoop` call (which previously passed by throwing `CommandNotFoundException`) with real `Invoke-ClaudeGuardRuntime` positive and negative controls (`-MaxIterations -1`, `-PollMilliseconds -1`), updated `I10` to assert `-Context` forwarding, and updated `I19` AST imports.

### Added

- `tests/regression/Round4Fixes.ps1` registered in `scripts/Test.ps1` as group 26: **9** behavioural assertions (`R4-01`–`R4-09`) covering case-variant listener & root keys, empty-`$PSScriptRoot` `Assert-CGDistinctRoots`, lowercase legacy hex contract, single-handle bounded `Read-CGInstallBinding` (missing / oversized / valid / BOM / concurrent `ReadWrite` / directory `binding-invalid`), `DashboardPaths` drive-root containment & nesting rejection, `Test-SwitcherLaunch -Context` forwarding, `Setup.ps1` YAML edge cases & Step 8 rollback AST check, `Install.ps1` drive-root nesting & `claude-bodyguard.ps1` `v2rayN` stamp, and `Reseal.ps1` `already-current` dry-run + `config/source-map.json` true 2-space indent/no-BOM verification.

### Verified

- `scripts/Test.ps1 -Tag rev4-v3`: `Assertions=395` across **26/26** groups, `InputsStable=True`, `Passed=True` (run in authorized local user context because the default sandbox blocks junctions/hardlinks and alters `LOCALAPPDATA`).
- `scripts/Test-Source.ps1`: `Passed=True`, `PublicFiles=91`, `PowerShellParsed=69`, `UnicodeScriptsWithBom=68`, `KnownPrivatePatterns=0`.
- `scripts/Package-Atomic.ps1`: `Passed=True`, `Files=34`, `HostGui=True`, `PerchRestored=True`.
- Read-only dry-run checks: `Setup.ps1` (without `-Execute`, local user context) returned `Ready=True`, `Reason=dry-run`, `TargetCreated=False` (6 dependencies found, optional `Clash 服务模式` skipped without admin); `Reseal.ps1` (without `-Apply`, synthetic fixture) returned `Applied=False; Reason=dry-run; Changes=1` with unchanged bytes and `Backups=0` on stale inputs, and `Applied=False; Reason=already-current; Changes=0` on `GuardEnrollment`-format inputs.
- Offscreen Light & Dark UI render (`SwitcherUI.ps1 -RenderOnly`): `1120x820`, 7/7 controls `Visible=True` with non-zero and identical geometry (`GeomMatch=True`), Light canvas/card `#F8F9FA`/`#FFFFFF`, Dark `#111215`/`#17191E`.
- `config/source-map.json` re-synced for all changed runtime files and reformatted with true 2-space indent (`0/2/4/6` spaces), single-space colons, CRLF, no BOM; 33/33 `RuntimeFiles` match, host hash unchanged.

### Reported but rejected after measurement

These were raised by the review and are **not** defects; each was tested and disproved, so they should not be re-fixed:

- `[datetime]::MinValue.ToUniversalTime()` throwing east of UTC — .NET special-cases `MinValue`/`MaxValue`; it returns `0001-01-01T00:00:00Z` and does not throw on a UTC+9 host.
- `CollectionViewSource.GetDefaultView(...).Refresh()` clearing the `ListBox` selection in `Refresh-NodeThemeColors` — measured with a real `ListBox`: `SelectedItem` and `SelectedIndex` survive `Refresh()`.
- Trailing-dot path aliasing defeating the pairwise-distinctness check — `[IO.Path]::GetFullPath('C:\g\state.')` returns `C:\g\state`, so the canonical comparison already catches it.
- A lone `\r` or U+2028 hiding a YAML document boundary from `-split '\r?\n'` — the merged line then contains a control character and `ConvertFrom-ClaudeClashScalar` rejects it, so the config fails closed.


## Unreleased — third review round (4 Critical + 22 Important verified)

A third independent review reported 4 Critical and 22 Important defects. All 4 Critical and 22 Important items were reproduced against source and, where the report claimed a runtime failure, against 64-bit Windows PowerShell 5.1 before being fixed. The 9 Minor items and the remaining tooling write-transaction items are **not** included in this round.

### Critical (4/4 fixed)

- **`GuardRouteRecovery.ps1` — automatic route-proof recovery was permanently dead.** `Start-ClaudeRouteRecoveryJob` received `$moduleHash`, `$nonce` and `$key` but the worker's `$envelope` initialiser omitted `Nonce`, `ModuleHash` and `ContextKey`, and nothing assigned them afterwards. `Test-ClaudeRouteRecoveryResult` compares all three, so every candidate failed closed with `recovery-failed-closed` / `Recovery result nonce or deadline differs`. The initialiser now carries all three.
- **`claude-switch.ps1` — account switching crashed once `current.txt` existed.** `Write-CurrentAccount` passed a bare `$null` as the `File.Replace` backup argument. PowerShell 5.1 converts that to an empty string and throws `ArgumentException: The path is not of a legal form.` (reproduced on 5.1.26100.9711). Every A/B switch after the first therefore failed and rolled back. Now passes `[System.Management.Automation.Language.NullString]::Value`, matching every other call site in the project.
- **`DashboardRtcProbe.ps1` — WebRTC/STUN probing crashed on single-root installs.** `New-DashboardRtcContext` derived `$script:RtcSeparated` from `$isRoots` (the parameter set) rather than from the roots themselves, so a legacy single-root install calling with four identical roots was forced into strict mode, read a non-existent `install-binding.json`, and landed in `rtc-collection-error` / `rtc-worker-error`. Separation is now decided by comparing the four normalised roots (drive roots preserved, trailing separators trimmed).
- **`DashboardPanelModel.ps1` / `DashboardModel.ps1` — launch buttons permanently disabled under explicit proxy.** With `RequireClashTun = $false` the TUN card resolves to `info` ("显式代理，无需 TUN"), but `Get-DashboardSummary` required all four critical cards to be exactly `pass`, so `CanLaunch` was always `$false` and `BtnA`/`BtnB` stayed greyed out. `CanLaunch` now accepts `pass` or `info` for `tun` while still requiring `pass` for `core`, `guard` and `routes`, and a pending TUN still blocks. The TUN card action no longer offers "打开代理设置" for the `info` state.

### Important (22/22 fixed)

- **UI, themes and probing** (`DashboardPanelProbe.ps1`, `DashboardProbe.ps1`, `SwitcherUI.ps1`, `DashboardModel.ps1`, `DashboardPanelModel.ps1`, `DashboardNodes.ps1`): zero-byte `current.txt` / `lastip.txt` no longer throw on `.Trim()` (`Get-Content -Raw` returns `$null`); `ActionOutcome` colours are re-resolved on theme switch instead of keeping the previous theme's static value, and failure/timeout no longer leaves a stale colour that tints the next success; `Apply-Theme` no longer calls `Update-NodePanel`, which replaced `NodeList.ItemsSource` wholesale and cleared the selected node and the risk-confirmation panel; `Write-DashboardJson` retries `32/33` sharing violations with backoff and cleans its `.tmp` on failure, and `Read-Job` opens the snapshot with `FileShare.ReadWrite -bor FileShare.Delete` so the writer can replace it; the flow-mapping reader now accepts a colon followed by a quote, digit or bracket, so compact JSON nodes (`{"name":"SG01","port":443}`) parse instead of yielding empty nodes, and flow values are scalar-decoded before `TryParse` so quoted ports are not silently left at `0`.
- **Core, security and continuity** (`GuardRuntime.ps1`, `Watch-ClaudeGuard.ps1`, `GuardContext.ps1`, `DashboardPaths.ps1`, `SwitcherHealth.ps1`, `ClaudeEntry.ps1`): `New-ClaudeGuardBootstrapContext` now passes `-ExpectedOwnerSid` to `Read-CGInstallBinding`, so a binding file owned by another Windows user is rejected instead of redirecting `CodeRoot`/`TrustRoot`; legacy `-BasePath` with a trailing separator is normalised before binding comparison (`Install binding CodeRoot differs`); `Watch-ClaudeGuard.ps1` no longer falls back to `$PSScriptRoot` (the read-only CodeRoot) for `$statePath`, and refuses to write continuity status when `StateRoot` is unresolved or not a directory; `dashboard-theme.txt` and `guard-watchdog-host-status.json.previous` are now whitelisted state members, `dashboard-theme.txt` / `last-check.txt` are mapped in `DashboardPaths.ps1`, and the theme file is written atomically with reparse-point and hardlink refusal; `Test-SwitcherLaunch` accepts `-TrustRoot` / `-StateRoot` and defaults them to `$Base` instead of leaking into the production proof path; `ClaudeEntry.ps1` uses `-ErrorAction Stop` and validates returned counts for firewall rules, profiles and the `MpsSvc`/`BFE` services, closing a fail-open path when called under `$ErrorActionPreference = 'Continue'`.
- **Entry and proxy** (`Start-ClaudeProtected.ps1`, `Start-ClaudeFirefox.ps1`, `claude-switch.ps1`, `ClashProxy.ps1`, `WebRTCProbe.ps1`): the admission lock is released before any blocking `MessageBox`, so a rejected launch no longer deadlocks every other entry with `coordination-busy` while the user follows the prompt to recover the guard; `claude-switch.ps1 fix` distinguishes Clash service mode from sidecar mode and no longer calls the service-only `Verify-ClaudeClashRoute.ps1` in sidecar, where it always failed and aborted recovery; `Get-ClaudeClashConfigSpec` now rejects document boundaries, YAML directives/merges, quoted root keys and duplicate root keys, matching the protection `Test-ClaudeClashRuleProcessPin` already had; `WebRTCProbe.ps1` treats `candidate === ""` as end-of-gathering instead of appending an empty candidate that the server rejects with HTTP 400.
- **Tooling** (`Setup.ps1`, `GuardBoundary.ps1`): `Setup.ps1` validates `-TaskName` with `-cnotmatch` to match the case-sensitive `-cmatch` used by `SwitcherHealth.ps1` and `GuardEnrollment.ps1`, so an accepted name can no longer silently fall back to the production `ClaudeBodyguard` task at runtime; `GuardBoundary.ps1` no longer hardcodes the TUN device name `Mihomo`, which made every heartbeat fail on an install whose `tun.device` was customised (Setup writes the custom name and reported `[OK]`).

### Added

- `tests/regression/Round3Critical.ps1` registered in `scripts/Test.ps1`: four behavioural assertions covering the route-recovery envelope (accepts a well-formed candidate, rejects one missing any of the three fields), `Write-CurrentAccount` replacing an existing `current.txt` in a 5.1 child process, the RTC separation decision for identical / distinct / trailing-separator roots, and `CanLaunch` plus the TUN card action across `info`, `fail` and `pending`.

### Review of this batch (4 adversarial reviewers, 8 defects found and fixed)

The 26 fixes above were themselves reviewed by four independent reviewers, each scoped to a file group and each instructed to find regressions rather than confirm correctness. Eight defects were found in the fixes themselves; all are fixed and the full suite is now **23/23 green**.

- **BLOCKER — `src/core/ClaudeEntry.ps1`:** the readiness rewrite dropped the `MpsSvc`/`BFE` service check entirely. Only the firewall *profile* was validated, so with Windows filtering services stopped the launch path could still be allowed. Restored as an explicit `Get-Service MpsSvc,BFE -ErrorAction Stop` with a count check and a running-state check, placed after the profile check.
- **BLOCKER — `src/entry/Start-ClaudeProtected.ps1`:** `Release-LaunchLock` nulled only the script-scoped sentinel, not the local `$launchLock`. `exit 1` on a denied launch runs `finally`, which then called `ReleaseMutex()` on an already-disposed mutex and threw under `$ErrorActionPreference='Stop'` — an unhandled terminating error on both denied-launch paths. `Release-LaunchLock` now also clears the local via `Set-Variable -Scope 1`, and both release and dispose are individually wrapped.
- **BLOCKER — `src/ui/DashboardPanelModel.ps1`:** this file carries its own copy of `Get-DashboardSummary` (21 functions are duplicated between it and `DashboardModel.ps1`), and `SwitcherUI.ps1` dot-sources **only** this copy. The `CanLaunch` fix had been applied to `DashboardModel.ps1` only, so the production UI still disabled `BtnA`/`BtnB` when `tun` was `info`. The `pass`/`info` + `ContainsKey('tun')` logic is now in both copies, with a comment in each naming the other.
- **MAJOR — `src/proxy/ClashProxy.ps1`:** the YAML hardening described in the comment was never inserted — only the comment and the duplicate-root-key loop were. Document boundaries, `%YAML` directives, merges and quoted root keys could still reach the listener parser. The `throw 'Unsupported YAML document form'` guard is now present, immediately after `$lines` is split.
- **MAJOR — `src/ui/SwitcherUI.ps1`:** the account-action completion path still assigned `$controls.ActionOutcome.Text` and `.Visibility` directly, leaving `$script:ActionOutcomeState` stale, so a theme switch recoloured the banner from the wrong state. Converted to `Set-ActionOutcome` with an explicit `warn`/`pass` state.
- **MINOR — `src/continuity/Set-GuardMaintenance.ps1`:** the UTF-8 BOM had been stripped (HEAD has it). Restored.
- **MINOR — `scripts/Test-Package.ps1`:** BOM was already missing in HEAD, so pre-existing rather than a regression; added anyway to satisfy the all-`.ps1`-BOM rule.
- **NIT — `src/core/GuardBoundary.ps1`:** a four-line comment block was duplicated verbatim by the edit. Removed.

Reverse control on the reviewer findings: each of the three blockers was reproduced by reading the actual file bytes at the reported line before being fixed, and the `ClaudeEntry.ps1` service check was confirmed absent by a whole-file pattern search, not by trusting the report.

### Verified

- Reverse control on the pre-fix sources: all seven probes (envelope fields, bare `$null` `File.Replace` both statically and behaviourally, `$isRoots` keying, strict `CanLaunch`, `info` mislabelled as `OpenProxy`) detect the original defects, so the new assertions are not vacuous.
- `scripts/Test.ps1 -Tag r3rev`: `Assertions=376` across **23/23** groups, `InputsStable=True`, `Passed=True`.
- `config/source-map.json` re-synced for every changed runtime file; `mismatches=0`, host hash unchanged.

### Not included in this round

The 9 Minor items and the remaining tooling write-transaction items from the same report were left untouched in this round and completed in the Round 3 closing batch (Setup non-atomic writes and Step 8 rollback coverage, Setup Clash node derivation, Reseal `ExpectedCount` / `%TEMP%` preview, Install relative-path anchoring and `-ReleaseId` pre-check, `Project.ps1` trailing-separator completion, `Build.ps1` / `Test.ps1` case-insensitive `ValidatePattern`, `Package-Atomic.ps1` editor scratch directory (`.perch`) recovery). With that batch all three audit rounds are cleared.

## Unreleased — two-round bug review & hardening (97 fixes)

Two independent review passes and behavioral regressions resolved **97** issues (**65/65** Round 1: `CRIT-01`–`19`, `IMP-01`–`32`, `MIN-01`–`14`; **32/32** Round 2: `REV-CRIT-01`–`06`, `REV-IMP-01`–`18`, `REV-MIN-01`–`08`), verified in isolated clean temporary copies on 64-bit Windows PowerShell 5.1. Production installation remains unswitched to the separated layout.

### Fixed / Hardened

- **Core & Security** (`GuardContext.ps1`, `GuardRuntime.ps1`, `InstallBinding.ps1`, `SwitcherHealth.ps1`, `ClaudeEntry.ps1`, `GuardBoundary.ps1`, `GuardRouteRecovery.ps1`, `claude-bodyguard.ps1`): separated `legacy` vs `strict` validation in `Assert-CGDistinctRoots` and expanded `LegacyStateModules` checks across all 33 executable runtime files; added `Position=1` positional bindings; removed top-level `Set-StrictMode` leakage from dot-sourced libraries and switched optional JSON/property reads to null-safe `PSObject.Properties` checks; fixed separated-root boundary scan (`-TrustRoot`) and route recovery (`-CodeRoot` / `-TrustRoot` / `BoundaryModuleHash` / heartbeat `BindingDigest` & `InstallId` / `RecoveryPrerequisites` fallback); enforced single-handle `FILE_FLAG_OPEN_REPARSE_POINT` + hardlink probes (`NumberOfLinks == 1`) + drive-root normalization; replaced session-local mutexes with cross-session instance-scoped `.claude-admission.lock`; standardized sealed module loading via `Open-ClaudeSealedModuleStream -CaseSensitiveHash`; unified single-exit `claude-bodyguard.ps1` lifecycle and multi-instance desktop launch rejection.
- **Proxy, Entry & Updates** (`ClashProxy.ps1`, `ClashService.ps1`, `FirefoxProxy.ps1`, `WebRTCProbe.ps1`, `Start-ClaudeProtected.ps1`, `Start-ClaudeFirefox.ps1`, `Verify-ClaudeClashRoute.ps1`, `claude-switch.ps1`, `GuardEnrollment.ps1`, `Update-GuardProtection.ps1`): handled leaf `Vless` nodes under StrictMode; rejected duplicate keys, flow-style items, and non-exclusive port collisions across all listeners in `Get-ClaudeClashConfigSpec`; routed `ClashService.ps1` full-worker and proof paths via `-CodeRoot` / `-TrustRoot` / `-StateRoot` with `$Settings` seal checks; hardened entrypoints with Known Folder validation, pre-load module sealing, four-root support, accurate `-Param:Value` / `@splat` / bool token parsing, `$m.FirefoxSource` lookup, and `-Gate` passthrough; secured `claude-switch.ps1` `Invoke-Switch` and `Invoke-Fix` with target allowlisting, lock + maintenance checks, staging/rollback transactions, strict STUN header validation, and accurate mode labels; added fail-fast POST validation in `WebRTCProbe.ps1`; made `Update-GuardProtection.ps1` & `GuardEnrollment.ps1` separated-root and pending-`Programs` rollback safe with `-TaskPath '\'` and `FileMode.CreateNew` plan writes.
- **Continuity & Watchdog Host** (`QuietHost.cs`, `Watch-ClaudeGuard.ps1`, `Set-GuardMaintenance.ps1`, `GuardContinuity.ps1`): forwarded separated `-CodeRoot` / `-StateRoot` from `Bindings.cs` / `QuietHost.cs`; enforced ancestor reparse-point, hardlink, `BindingDigest`, and `$PSScriptRoot == CodeRoot` verification before loading `StateRoot\install-binding.json` (zero directory creation on unverified paths); moved `QuietHost.cs` `assigned = true` after `IsProcessInJob`, retried `PlainRegularFile` on Win32 sharing violations (`32`/`33`), synchronized `Tail` locking, and tightened `GuardContinuity.ps1` StrictMode/`Unspecified` DateTimeKind/quiescence checks.
- **UI & Node Switching** (`DashboardPaths.ps1`, `DashboardPanelModel.ps1`, `DashboardPanelProbe.ps1`, `DashboardProbe.ps1`, `DashboardAction.ps1`, `DashboardRtcProbe.ps1`, `DashboardNodes.ps1`, `SwitcherUI.ps1`): removed hardcoded legacy paths from `src/ui/` (`0` `.claude-switcher` / `$env:USERPROFILE` hits) and routed `legacy` vs `separated` contexts cleanly; loaded core modules in script scope (`DashboardPanelProbe.ps1` / `DashboardProbe.ps1`) with sealed hash checks and mandatory `-StateRoot` in `New-DashboardRtcContext`; hardened YAML parser/writer for underscore top-level sections, `- proxies:` list items, Clash Verge `Script.js` protection, and atomic dual-file rollback; propagated dynamic `ProxyPort` to DoH/RTC probes; fixed UI cancellation/job serialization, incremental `'pending'` card handling, and `Read-Job` same-tick completion reads.
- **Tooling, Seals & Hygiene** (`config/seal-manifest.json`, `config/source-map.json`, `scripts/Setup.ps1`, `Reseal.ps1`, `Install.ps1`, `Package-Atomic.ps1`, `Build.ps1`, `Project.ps1`, `Test-Source.ps1`, `Test.ps1`): expanded `seal-manifest.json` (`14` Layer 1 fields, `24` Layer 2 `ModuleHashes`, `34` Layer 2 `Sources`, `33` `LegacyStateModules.Names`); moved `Setup.ps1` `Script.js`, `-TaskName`, and subdir reparse validations before disk writes with automatic rollback and unconditional `guard-continuity-policy.json` generation; synced `guard-continuity-policy.json` / `ContinuityPolicyHash`, ancestor/hardlink checks, BOM preservation, and byte-level rollback in `Reseal.ps1`; added `-CodeRoot` / `-StateRoot` forwarding and editor scratch directory (`.perch`) recovery guards to `Package-Atomic.ps1`; added full `CodeRoot` upgrade backup and rollback directory cleanup in `Install.ps1`; restored UTF-8 BOM, CRLF consistency on runtime/test scripts, and 2-space `config/source-map.json` formatting.

### Added

- Ten offline behavioral regression suites in `tests/regression/` registered in `scripts/Test.ps1`: `CriticalFixes.ps1`, `ImportantBatch2A.ps1`, `ImportantBatch2B.ps1`, `ImportantBatch2C.ps1`, `ImportantBatch3.ps1`, `MinorFixes.ps1`, `Round2Critical.ps1`, `Round2ImpA.ps1`, `Round2ImpB.ps1`, and `Round2Batch3.ps1`, plus strengthened behavioral checks in `Context.ps1`, `Continuity.ps1`, and `NodeModel.ps1`.

### Verified

- `scripts/Test-Source.ps1`: `Passed=True`, `PublicFiles=88`, `PowerShellParsed=66`, `UnicodeScriptsWithBom=61`, `KnownPrivatePatterns=0`.
- `scripts/Test.ps1 -Tag r2b3`: `Passed=True`, `Assertions=372` across **23/23** groups (`FAILED_GROUPS=0`), `InputsStable=True`, `ElapsedMs=346902.6`, `BuildElapsedMs=5129.8`.


## Unreleased — node-switch review fixes

Four defects found by reviewing the uncommitted node-switch feature against the live production config.

### Fixed

- `DashboardNodes.ps1` YAML scalar guard rejected pipe-bearing node names. The reject set treated `|` and `>` as unsafe anywhere in a scalar, but they are block-scalar indicators only at the start. Names containing a mid-scalar pipe (e.g. `🇺🇸US-West-01 | 示例线路A`) are legal YAML scalars.
- `Set-DashboardClashGroupMember` rewrote the whole file with `WriteAllLines`, converting every LF to CRLF (across the entire file). It now detects the original line endings and BOM and writes them back, so only the target group lines change.
- `Set-DashboardClashGroupMember` accepted a Clash Verge generated config as a write target. `clash-verge.yaml` is produced by `profiles/Script.js`; writing it is reverted on the next profile apply and makes the Script.js group validation throw `foreign or changed group name collision`. The function now refuses a config that has `profiles/Script.js` and `profiles.yaml` beside it and names the correct edit target.

### Added

- `tests/regression/NodeModel.ps1`: 12 assertions covering the parser, group fit, node view, the YAML scalar guard (accepted and rejected cases), the generated-artifact refusal, single-line write scope, line-ending/BOM preservation, and settings idempotency. The module previously had zero test coverage.

### Verified

- Full regression: 278 assertions across 13 groups, `InputsStable=true`.
- Pipe-separated and symbol-bearing node names pass the scalar guard; 16 unsafe patterns are still rejected.
- Standalone config write changes exactly one line and preserves LF/no-BOM.


## Unreleased — state-root decoupling (M1–M4, synthetic directory only)

Production installation is **not** switched. All work below was verified in an isolated synthetic directory; the C: production root, scheduled tasks and network configuration were not modified.

### Added

- `GuardContext.ps1`: single validated context factory resolving four distinct roots (CodeRoot / TrustRoot / StateRoot / UserDataRoot), with canonical-path, containment, reparse-point and hard-link checks. Contains no `PSScriptRoot`, `InstallBase` or environment-variable root guessing.
- `GuardRuntime.ps1`: shared lifecycle, heartbeat writer and runtime log writer used by both the production entry and the regression harness. Bootstrap and finalize extracted into shared functions so tests exercise the same code as the entry.
- `InstallBinding.ps1`: install binding with `InstallId`, `OwnerSid`, four canonical roots, `ReleaseId` and a canonicalized binding digest.
- `Reseal.ps1` (tooling, outside the source map): ordered three-layer seal cascade — module hashes, manifest hashes/sources, then admission gate. Dry-run by default, backup before write, per-layer read-back verification.

### Changed

- `claude-bodyguard.ps1` is now a thin entry that delegates bootstrap and finalize to `GuardRuntime.ps1`.
- `GuardAdmission.ps1` accepts an explicit context; a missing `-Settings` is reported as a caller error rather than an unverified-admission state.
- `GuardBoundary.ps1`, `GuardContinuity.ps1`, `GuardRouteRecovery.ps1`, `SwitcherHealth.ps1`, `ClashService.ps1` and `GuardEnrollment.ps1` resolve code, trust and state paths from the context instead of a single mixed base.
- Runtime file set grew from 29 to 32 (31 source-mapped files plus the C# host).

### Verified

- Full regression: 243 assertions across 12 groups, `InputsStable=true`.
- Seal cascade on an isolated copy: 11 field changes applied, three-layer read-back passed, `protected-firefox.json` and `admission-policy.json` confirmed unchanged, idempotent re-run reports `already-current`.
- Negative control: unsealed original throws `Protection module changed` and `Boundary dependency seal differs`; sealed copy passes all 11 checks and real admission returns `Healthy=True Code=active ExpectedCount=24`.
- Portability: full suite passes from a 20-character alternate root; a 94-character root fails `ReviewFixes` on the system compiler's legacy path limit.

### Known gaps

- 13 files still default to the legacy `.claude-switcher` path; the UI layer alone accounts for 58 occurrences.
- M4 steps 8 (performance baseline) and 9 (rollback drill) require a real switchable installation and remain undone.
- Admission gate validates manifest file bytes but not the `ModuleHashes` inside them; stale entries surface later on the `ClaudeEntry.ps1` and `Update-GuardProtection` paths.

## Source baseline — unreleased

- Consolidated the installed PowerShell/XAML implementation into categorized source directories and recorded source hashes.
- Retained both legacy dashboard compatibility modules and current Panel modules.
- Replaced user-specific path literals in two scripts with Windows Known Folder bindings that reject mismatching process environment variables.
- Added source-built quiet watchdog bindings, offline package verification, isolated staging/retirement, and portable regression entrypoints.
- Automatic cross-version protection and production migration remain future work.
