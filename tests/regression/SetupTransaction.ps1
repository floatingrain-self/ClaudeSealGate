param([Parameter(Mandatory=$true)][string]$Source,[Parameter(Mandatory=$true)][string]$OutputRoot,[string]$Tag='setup-transaction',[string]$SnapshotPath='')
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot '..\..\scripts\Project.ps1')
$OutputRoot=Initialize-CGRegressionOutput $OutputRoot $Tag $Source
$project=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
$work=Join-Path $OutputRoot 'work';New-Item -ItemType Directory -Path $work -Force|Out-Null
$rows=New-Object Collections.Generic.List[object]
. (Join-Path $PSScriptRoot '..\Regression.ps1')
function Reject([scriptblock]$Body,[string]$Contains=''){ $threw=$false;try{& $Body|Out-Null}catch{$threw=$true;if($Contains){Assert ($_.Exception.Message -like ('*'+$Contains+'*')) ('Wrong refusal: '+$_.Exception.Message)}};Assert $threw 'Unsafe operation accepted' }
. (Join-Path $project 'scripts\Setup.Transaction.ps1')

Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Journal restores prior file and removes newly created file' {
 $state=Join-Path $work 'state';New-Item -ItemType Directory -Path $state -Force|Out-Null
 $tx=New-CGSetupTransaction $state ('a'*32) 'ClaudeGuardFixture-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
 $old=Join-Path $work 'old.json';[IO.File]::WriteAllText($old,'before');$new=Join-Path $work 'new.json'
 Save-CGSetupTransactionFile $tx $old;Save-CGSetupTransactionFile $tx $new
 [IO.File]::WriteAllText($old,'after');[IO.File]::WriteAllText($new,'created')
 Complete-CGSetupTransactionObservedState $tx
 $r=Restore-CGSetupTransaction $tx.Path
 Assert ($r.Succeeded -and [IO.File]::ReadAllText($old) -ceq 'before' -and -not(Test-Path -LiteralPath $new)) 'File recovery differs'
}

Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Recovery refuses foreign journal path and tampered backup' {
 $state=Join-Path $work 'foreign-state';New-Item -ItemType Directory -Path $state -Force|Out-Null
 $tx=New-CGSetupTransaction $state ('b'*32) 'ClaudeGuardFixture-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
 $file=Join-Path $work 'recover.txt';[IO.File]::WriteAllText($file,'before');Save-CGSetupTransactionFile $tx $file
 $record=@($tx.Journal.Files)[0];[IO.File]::WriteAllText($record.Backup,'tampered')
 $r=Restore-CGSetupTransaction $tx.Path;Assert (-not $r.Succeeded -and $r.Status -ceq 'rollback-failed' -and @($r.Errors).Count -gt 0) 'Tampered backup silently accepted'
 $outside=Join-Path $work 'outside.json';Copy-Item -LiteralPath $tx.Path -Destination $outside;Reject {Restore-CGSetupTransaction $outside} 'recovery path'
}

Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Task backup failure prevents overwrite' {
 $state=Join-Path $work 'task-state';New-Item -ItemType Directory -Path $state -Force|Out-Null
 $tx=New-CGSetupTransaction $state ('c'*32) 'ClaudeGuardFixture-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
 function Get-ScheduledTask {[pscustomobject]@{Name='existing'}}
 function Export-ScheduledTask {throw 'Access is denied'}
 $script:registerCalled=$false;function Register-ScheduledTask {$script:registerCalled=$true}
 Reject {Save-CGSetupTransactionTask $tx 'ClaudeGuardFixture-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' $false} 'Access is denied'
 Assert (-not $script:registerCalled) 'Task was overwritten without backup'
}

Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Foreign firewall rule is rejected before candidate creation' {
 $state=Join-Path $work 'firewall-state';New-Item -ItemType Directory -Path $state -Force|Out-Null
 $tx=New-CGSetupTransaction $state ('d'*32) 'ClaudeGuardFixture-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
 $manifest=[pscustomobject]@{Group='fixture-group';Programs=@([pscustomobject]@{Role='Desktop';Path='C:\fixture\claude.exe';Hash='A'*64;RuleName='owned-rule'})}
 $firefox=[pscustomobject]@{Group='fixture-firefox';Rules=@();ProgramHashes=@()}
 function Get-NetFirewallRule {@([pscustomobject]@{Name='foreign-rule';Group='fixture-group'})}
 $script:newRuleCalled=$false;function New-NetFirewallRule {$script:newRuleCalled=$true}
 Reject {Save-CGSetupTransactionFirewall $tx $manifest $firefox} 'foreign rules'
 Assert (-not $script:newRuleCalled) 'Foreign firewall group was modified'
}

Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Firewall backup restores a serializable owned rule snapshot' {
 $state=Join-Path $work 'firewall-restore-state';New-Item -ItemType Directory -Path $state -Force|Out-Null
 $tx=New-CGSetupTransaction $state ('e'*32) 'ClaudeGuardFixture-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
 $manifest=[pscustomobject]@{Group='fixture-group';Programs=@([pscustomobject]@{Role='Desktop';Path='C:\fixture\claude.exe';Hash='A'*64;RuleName='owned-rule'})}
 $firefox=[pscustomobject]@{Group='fixture-firefox';Rules=@();ProgramHashes=@()}
 $driver=Join-Path $work 'firewall-restore-driver.ps1'
 $content=@'
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot '..\..\..\..\..\scripts\Setup.Transaction.ps1')
$tx=New-CGSetupTransaction (Join-Path $PSScriptRoot 'state') ('e'*32) 'ClaudeGuardFixture-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
$manifest=[pscustomobject]@{Group='fixture-group';Programs=@([pscustomobject]@{Role='Desktop';Path='C:\fixture\claude.exe';Hash='A'*64;RuleName='owned-rule'})}
$firefox=[pscustomobject]@{Group='fixture-firefox';Rules=@();ProgramHashes=@()}
$script:removed=$false;$script:restored=$null
function Get-NetFirewallRule {param($PolicyStore,$Group,$Name,$ErrorAction) if($Name){return [pscustomobject]@{Name='owned-rule'}}return @([pscustomobject]@{Name='owned-rule';DisplayName='Owned rule';Group='fixture-group';Direction='Outbound';Action='Block';Enabled='True';Profile='Any';Program='C:\fixture\claude.exe';Protocol='Any';LocalAddress=@('Any');RemoteAddress=@('127.0.0.1')})}
function Remove-NetFirewallRule {param($PolicyStore,$Name,$ErrorAction)$script:removed=$true}
function New-NetFirewallRule {param($PolicyStore,$Name,$DisplayName,$Group,$Direction,$Action,$Enabled,$Profile,$Program,$Protocol,$LocalAddress,$RemoteAddress,$ErrorAction)$script:restored=[pscustomobject]@{Name=$Name;Program=$Program;RemoteAddress=$RemoteAddress}}
Save-CGSetupTransactionFirewall $tx $manifest $firefox
Complete-CGSetupTransactionObservedState $tx
$r=Restore-CGSetupTransaction $tx.Path
[pscustomobject]@{Succeeded=$r.Succeeded;Removed=$script:removed;Name=$script:restored.Name;Program=$script:restored.Program}|ConvertTo-Json -Compress
'@
 [IO.File]::WriteAllText($driver,$content,(New-Object Text.UTF8Encoding($true)))
 $native=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
 $r=(& $native -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $driver|Select-Object -Last 1)|ConvertFrom-Json
 Assert ($r.Succeeded -and $r.Removed -and $r.Name -ceq 'owned-rule' -and $r.Program -ceq 'C:\fixture\claude.exe') ('Owned firewall snapshot was not restorable: '+($r|ConvertTo-Json -Compress))
}

Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Recovery refuses a journal from another installation root' {
 $state=Join-Path $work 'root-bound-state';$tx=New-CGSetupTransaction $state ('f'*32) 'ClaudeGuardFixture-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
 $roots=[pscustomobject]@{InstallRoot='C:\one';CodeRoot='C:\one\code';TrustRoot='C:\one\trust';StateRoot='C:\one\state';UserDataRoot='C:\one\user'}
 $tx.Journal|Add-Member -NotePropertyName Roots -NotePropertyValue $roots
 $tx.Journal|Add-Member -NotePropertyName OwnerSid -NotePropertyValue ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value)
 Write-CGSetupJournal $tx.Path $tx.Journal
 $other=[pscustomobject]@{InstallRoot='C:\two';CodeRoot='C:\two\code';TrustRoot='C:\two\trust';StateRoot='C:\two\state';UserDataRoot='C:\two\user'}
 Reject {Restore-CGSetupTransaction $tx.Path -ExpectedRoots $other} 'roots differ'
}

Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Deployment driver uses project scripts and records firewall before completion' {
 $text=[IO.File]::ReadAllText((Join-Path $project 'scripts\Setup.Deploy.ps1'),[Text.Encoding]::UTF8)
 Assert ($text.Contains('$built = & $package')) 'Build receives an invalid ProjectRoot parameter'
 Assert (-not $text.Contains('ConvertTo-CGSetupLiteral')) 'Undefined path literal helper remains'
 Assert ($text.Contains('Firewall before-state was not recorded before rule creation')) 'Missing firewall before-state is accepted'
 Assert ($text.Contains('-SetupTransaction $transaction')) 'Legacy has no explicit transaction context'
 $legacy=[IO.File]::ReadAllText((Join-Path $project 'scripts\Setup.Legacy.ps1'),[Text.Encoding]::UTF8)
 $snapshot=$legacy.IndexOf('Save-CGSetupTransactionFirewall $SetupTransaction',[StringComparison]::Ordinal);$create=$legacy.IndexOf('Ensure-ClaudeUpgradeRules $claudeManifest',[StringComparison]::Ordinal)
 Assert ($snapshot -ge 0 -and $create -gt $snapshot) 'Firewall snapshot follows rule creation'
}

Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Interrupted transaction cannot delete a later independent file' {
 $state=Join-Path $work 'interrupted-state';$tx=New-CGSetupTransaction $state ('0'*32) 'ClaudeGuardFixture-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
 $file=Join-Path $work 'independent-later.txt';Save-CGSetupTransactionFile $tx $file
 [IO.File]::WriteAllText($file,'independent later data')
 $r=Restore-CGSetupTransaction $tx.Path
 Assert (-not $r.Succeeded -and (Test-Path -LiteralPath $file) -and [IO.File]::ReadAllText($file) -ceq 'independent later data') 'Later independent file was deleted'
}

Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Observed state hashes task and firewall without undefined helpers' {
 $state=Join-Path $work 'observed-state';$tx=New-CGSetupTransaction $state ('1'*32) 'ClaudeGuardFixture-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
 $tx.Journal|Add-Member -NotePropertyName Task -NotePropertyValue ([pscustomobject]@{Name='ClaudeGuardFixture-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';Skipped=$false;Existed=$false}) -Force
 $tx.Journal|Add-Member -NotePropertyName Firewall -NotePropertyValue (,([pscustomobject]@{Name='owned-rule';Existed=$false})) -Force
 function Get-ScheduledTask {param($TaskName,$TaskPath,$ErrorAction)return @()}
 function Export-ScheduledTask {return '<Task />'}
 function Get-NetFirewallRule {param($PolicyStore,$Group,$Name,$ErrorAction)return @()}
 Complete-CGSetupTransactionObservedState $tx
 Assert ($tx.Journal.Task.AfterSha256 -ceq '' -and $tx.Journal.Firewall[0].AfterSha256 -ceq '') 'Absent task/rule hashes differ'
 Assert ((Get-CGSetupBytesHash ([Text.Encoding]::UTF8.GetBytes('abc'))) -ceq 'BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD') 'Byte hash is wrong'
}

Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Firewall and task drift refuse recovery before mutation' {
 $state=Join-Path $work 'drift-state';$tx=New-CGSetupTransaction $state ('2'*32) 'ClaudeGuardFixture-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
 $tx.Journal|Add-Member -NotePropertyName Task -NotePropertyValue ([pscustomobject]@{Name='ClaudeGuardFixture-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';Skipped=$false;Existed=$false;AfterSha256='A'*64}) -Force
 $tx.Journal|Add-Member -NotePropertyName Firewall -NotePropertyValue (,([pscustomobject]@{Name='owned-rule';Existed=$false;AfterSha256='B'*64})) -Force
 Write-CGSetupJournal $tx.Path $tx.Journal
 $script:removeCalled=$false;$script:unregisterCalled=$false
 function Get-NetFirewallRule {param($PolicyStore,$Group,$Name,$ErrorAction)return @()}
 function Remove-NetFirewallRule {$script:removeCalled=$true}
 function Get-ScheduledTask {param($TaskName,$TaskPath,$ErrorAction)return @()}
 function Unregister-ScheduledTask {$script:unregisterCalled=$true}
 $r=Restore-CGSetupTransaction $tx.Path
 Assert (-not $r.Succeeded -and @($r.Errors).Count -eq 2 -and -not $script:removeCalled -and -not $script:unregisterCalled) 'Drifted task/rule was mutated'
}

Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'JSON plan roots reach deployment transaction without null paths' {
 $driver=Join-Path $work 'json-roots-driver.ps1'
 $content=@'
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot '..\..\..\..\..\scripts\Setup.Deploy.ps1')
function New-Object {param($TypeName) if($TypeName -ceq 'Security.Principal.WindowsPrincipal'){return ([pscustomobject]@{}|Add-Member -MemberType ScriptMethod -Name IsInRole -Value {param($Role)$true} -PassThru)};Microsoft.PowerShell.Utility\New-Object @PSBoundParameters}
function New-CGSetupTransaction {param($StateRoot,$PlanId,$TaskName) throw 'reached-transaction-with-valid-roots' }
$root=Join-Path $PSScriptRoot 'install'
$plan=[pscustomobject]@{PlanId='a'*32;Roots=[pscustomobject]@{InstallRoot=$root;CodeRoot=(Join-Path $root 'code');TrustRoot=(Join-Path $root 'trust');StateRoot=(Join-Path $root 'state');UserDataRoot=(Join-Path $root 'user')};Options=[pscustomobject]@{TaskName='ClaudeGuardFixture-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';SkipTask=$true}}
$plan=$plan|ConvertTo-Json -Depth 8|ConvertFrom-Json
$r=Invoke-CGSetupDeployment $plan (Join-Path $PSScriptRoot '..\..\..\..\..')
[pscustomobject]@{Reason=$r.Reason;RecoveryPath=$r.RecoveryPath;NeedsRecovery=$r.NeedsRecovery}|ConvertTo-Json -Compress
'@
 [IO.File]::WriteAllText($driver,$content,(New-Object Text.UTF8Encoding($true)))
 $native=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
 $r=(& $native -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $driver|Select-Object -Last 1)|ConvertFrom-Json
 Assert ($r.Reason -like '*reached-transaction-with-valid-roots*') ('JSON roots failed before transaction: '+$r.Reason)
}

Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Recovery exception preserves journal path and needs-recovery' {
 $driver=Join-Path $work 'recovery-error-driver.ps1'
 $content=@'
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot '..\..\..\..\..\scripts\Setup.Deploy.ps1')
function New-Object {param($TypeName) if($TypeName -ceq 'Security.Principal.WindowsPrincipal'){return ([pscustomobject]@{}|Add-Member -MemberType ScriptMethod -Name IsInRole -Value {param($Role)$true} -PassThru)};Microsoft.PowerShell.Utility\New-Object @PSBoundParameters}
function Restore-CGSetupTransaction {throw 'synthetic recovery failure'}
function Complete-CGSetupTransactionObservedState {return}
function New-CGSetupTransaction {param($StateRoot,$PlanId,$TaskName)
 $dir=Join-Path $StateRoot ('setup-transactions\'+$PlanId);[void][IO.Directory]::CreateDirectory($dir)
 $journal=[pscustomobject]@{Schema=1;Kind='claude-seal-gate-setup-transaction';PlanId=$PlanId;TaskName=$TaskName;Status='prepared';Directories=@();Files=@();Firewall=@();Task=$null;Errors=@();RollbackErrors=@()}
 $path=Join-Path $dir 'journal.json';Write-CGSetupJournal $path $journal
 [pscustomobject]@{Directory=$dir;Path=$path;Journal=$journal}
}
$root=Join-Path $PSScriptRoot 'install'
$plan=[pscustomobject]@{PlanId='a'*32;Roots=[pscustomobject]@{InstallRoot=$root;CodeRoot=(Join-Path $root 'code');TrustRoot=(Join-Path $root 'trust');StateRoot=(Join-Path $root 'state');UserDataRoot=(Join-Path $root 'user')};Options=[pscustomobject]@{TaskName='ClaudeGuardFixture-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';SkipTask=$true}}
$r=Invoke-CGSetupDeployment $plan (Join-Path $PSScriptRoot '..\..\..\..\..')
[pscustomobject]@{Code=$r.Code;ExitCode=$r.ExitCode;RecoveryPath=$r.RecoveryPath;NeedsRecovery=$r.NeedsRecovery;Actions=$r.Actions}|ConvertTo-Json -Depth 5 -Compress
'@
 [IO.File]::WriteAllText($driver,$content,(New-Object Text.UTF8Encoding($true)))
 $native=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
 $r=(& $native -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $driver|Select-Object -Last 1)|ConvertFrom-Json
 Assert ($r.Code -ceq 'needs-recovery' -and $r.ExitCode -eq 30 -and $r.NeedsRecovery -and $r.RecoveryPath -like '*journal.json') 'Recovery exception lost transaction evidence'
}

Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Legacy task export failure cannot be swallowed' {
 $path=Join-Path $project 'scripts\Setup.Legacy.ps1';$text=[IO.File]::ReadAllText($path,[Text.Encoding]::UTF8)
 Assert ($text.Contains("catch { throw '既有任务无法备份，拒绝覆盖' }")) 'Task backup failure still falls through'
 Assert ($text.Contains("throw '计划任务形状未确认，部署不能报告成功'")) 'Task shape failure still becomes a placeholder'
}

Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Plan digest excludes approval but preserves reviewed content' {
 . (Join-Path $project 'scripts\Setup.Plan.ps1')
 $plan=New-CGSetupPlan -ProjectRoot $project -InstallRoot (Join-Path $work 'digest-install')
 $before=Get-CGSetupPlanDigest $plan
 $plan|Add-Member -NotePropertyName Approval -NotePropertyValue ([pscustomobject]@{Reviewer='fixture'})
 Assert ((Get-CGSetupPlanDigest $plan) -ceq $before) 'Approval changed the reviewed plan digest'
 $plan.InstallRoot='C:\different'
 Assert ((Get-CGSetupPlanDigest $plan) -cne $before) 'Reviewed scope did not change digest'
}

Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Legacy missing dependency CLI returns structured nonzero result' {
 $native=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
 $driver=Join-Path $work 'missing-cli.ps1'
 $content="`$ErrorActionPreference='Stop';function Get-AppxPackage{throw 'not installed'};function Get-Command{param(`$Name,`$ErrorAction)return `$null};`$r=& '$(Join-Path $project 'scripts\Setup.Legacy.ps1')' -InstallRoot '$(Join-Path $work 'missing-install')';`$r|ConvertTo-Json -Compress"
 [IO.File]::WriteAllText($driver,$content,(New-Object Text.UTF8Encoding($true)))
 $out=& $native -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $driver 2>&1|Out-String
 $json=($out -split "`r?`n"|Where-Object {$_ -match '^\{'}|Select-Object -Last 1)
 Assert ($json -and ($json|ConvertFrom-Json).Reason -ceq 'required-missing' -and -not(Test-Path -LiteralPath (Join-Path $work 'missing-install'))) 'Missing dependency did not aggregate safely'
}

Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Legacy engine reports configuration pending instead of protected ready' {
 $path=Join-Path $project 'scripts\Setup.Legacy.ps1';$text=[IO.File]::ReadAllText($path,[Text.Encoding]::UTF8)
 Assert ($text -match 'Ready\s*=\s*\(\$pending\.Count -eq 0\)' -and $text -match "'configuration-required'") 'Pending configuration still reports ready'
 Assert ($text.Contains('边界规则未生效，部署不能报告成功') -and $text.Contains('计划任务未注册，部署不能报告成功')) 'Partial success remains'
}

Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Build checks compiler before allocating package output' {
 $path=Join-Path $project 'scripts\Build.ps1';$text=[IO.File]::ReadAllText($path,[Text.Encoding]::UTF8)
 $compiler=$text.IndexOf('$compiler=Join-Path',[StringComparison]::Ordinal);$allocate=$text.IndexOf('New-CGExclusiveDirectory $output',[StringComparison]::Ordinal)
 Assert ($compiler -ge 0 -and $allocate -gt $compiler) 'Compiler check still follows output allocation'
}

Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'Install rejects code and trust without binding before writes' {
 $path=Join-Path $project 'scripts\Install.ps1';$text=[IO.File]::ReadAllText($path,[Text.Encoding]::UTF8)
 Assert ($text -match 'CodeRoot contains files without a valid install binding' -and $text -match 'TrustRoot contains manifests without a valid install binding') 'Orphan install state not rejected'
}

Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'ValidateOnly child timeout is bounded and never reports protected ready' {
 . (Join-Path $project 'scripts\Setup.Deploy.ps1')
 $root=Join-Path $work 'validate-timeout';$code=Join-Path $root 'code';$state=Join-Path $root 'state';New-Item -ItemType Directory -Path $code,$state -Force|Out-Null
 $stall=Join-Path $work 'validate-stall.ps1';[IO.File]::WriteAllText($stall,'Start-Sleep -Seconds 30',(New-Object Text.UTF8Encoding($true)))
 foreach($name in @('Start-ClaudeProtected.ps1','Start-ClaudeFirefox.ps1')){Copy-Item -LiteralPath $stall -Destination (Join-Path $code $name)}
 $roots=[pscustomobject]@{CodeRoot=$code;TrustRoot=(Join-Path $root 'trust');StateRoot=$state;UserDataRoot=(Join-Path $root 'user')}
 $watch=[Diagnostics.Stopwatch]::StartNew();$r=Test-CGSetupDeployment $roots 1;$watch.Stop()
 Assert ($watch.Elapsed.TotalSeconds -lt 20) 'ValidateOnly children bypassed the production deadline'
 Assert (-not $r.Succeeded -and -not $r.Ready -and $r.ProtectedReady -eq $false -and $r.ExitCode -ne 0) 'Timed-out validation reported protected ready'
 Assert (@($r.Actions).Count -eq 3) 'Validation did not record all three entry outcomes'
 foreach($action in @($r.Actions)){Assert ($action.TimedOut -and $action.ExitCode -eq 33 -and $action.ExitConfirmed -and $action.Stderr -like '*result is unconfirmed*') ('Validation timeout was not confirmed failed: '+($action|ConvertTo-Json -Compress))}
 Assert (@($r.Pending|Where-Object Code -ceq 'entry-validation-timeout').Count -eq 3) 'Validation timeout reasons were not preserved'
 $text=[IO.File]::ReadAllText((Join-Path $project 'scripts\Setup.Deploy.ps1'),[Text.Encoding]::UTF8)
 Assert ($text -notmatch 'Start-Process[^\r\n]*-Wait' -and $text -notmatch 'WaitForExit\(\)') 'Deployment validation retains an unbounded process wait'
}

Complete-CGRegression -Tag $Tag -OutputRoot $OutputRoot -Rows $rows.ToArray() -Metadata ([ordered]@{ProductionActions=0;PublicRequests=0}) -Depth 8 -OmitReceiptTag
