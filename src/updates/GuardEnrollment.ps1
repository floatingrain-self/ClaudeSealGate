# Explicit reviewed refresh operations. The public command verifies this module's seal.
function Get-ClaudeUpgradeBytesHash([byte[]]$Bytes){$s=[Security.Cryptography.SHA256]::Create();try{([BitConverter]::ToString($s.ComputeHash($Bytes))).Replace('-','')}finally{$s.Dispose()}}
function ConvertTo-ClaudeUpgradeBytes($Value){(New-Object Text.UTF8Encoding($false)).GetBytes(($Value|ConvertTo-Json -Depth 24))}
function Read-ClaudeUpgradeReviewedPlan([string]$Path,[string]$ReviewedSha256){
 if($ReviewedSha256 -notmatch '^[a-fA-F0-9]{64}$'){throw 'Exact reviewed plan SHA is required'}
 $stream=[IO.File]::Open($Path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
 try{
  if($stream.Length -lt 2 -or $stream.Length -gt 2097152){throw 'Reviewed plan size outside bounds'}
  $memory=New-Object IO.MemoryStream;try{$stream.CopyTo($memory);$bytes=$memory.ToArray()}finally{$memory.Dispose()}
 }finally{$stream.Dispose()}
 if((Get-ClaudeUpgradeBytesHash $bytes) -cne $ReviewedSha256.ToUpperInvariant()){throw 'Reviewed plan bytes changed'}
 $json=(New-Object Text.UTF8Encoding($false,$true)).GetString($bytes).TrimStart([char]0xfeff)
 $json|ConvertFrom-Json -ErrorAction Stop
}
function Get-ClaudeUpgradeFileIdentity($File,$Policy){
 if((Get-Item -LiteralPath $File.Path -ErrorAction Stop).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Executable reparse point requires separate review'}
 $held=[IO.File]::Open($File.Path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
 try{
  $final=Get-ClaudeAdmissionFinalPath $File.Path
  if($final -ine $File.FinalPath){throw 'Candidate canonical identity changed'}
  $hash=(Get-FileHash -LiteralPath $final -ErrorAction Stop).Hash
  $sig=Get-AuthenticodeSignature -LiteralPath $final -ErrorAction Stop
  if($hash -cne (Get-FileHash -LiteralPath $File.Path).Hash -or $final -ine (Get-ClaudeAdmissionFinalPath $File.Path)){throw 'Candidate file changed during identity check'}
  $row=[pscustomobject]@{Role=$File.Role;Path=$File.Path;FinalPath=$final;Hash=$hash;SignatureStatus=[string]$sig.Status;Signer=[string]$sig.SignerCertificate.Subject;Certificate=[string]$sig.SignerCertificate.Thumbprint}
  if(-not(Test-ClaudeAdmissionPublisher $row.Role $row $Policy)){throw ('Candidate signature/publisher requires separate review: '+$row.Path)}
  $row
 }finally{$held.Dispose()}
}
function Get-ClaudeUpgradeSnapshot([string]$Base,$Settings,[string]$TrustRoot=""){
 if(-not $TrustRoot){$TrustRoot=$Base}
 $state=Get-ClaudeAdmissionGenerationStatus $TrustRoot $Settings;if(-not $state.Healthy){throw $state.Reason}
 $package=Get-ClaudeAdmissionPackage $state.Policy;$rows=@()
 foreach($file in @(Get-ClaudeAdmissionObservedPrograms $state.Policy $package)){
  $rows+=@(Get-ClaudeUpgradeFileIdentity $file $state.Policy)
 }
 $main=Join-Path $state.Policy.FirefoxRoot 'firefox.exe'
 [pscustomobject]@{Package=$package;Programs=@($rows|Sort-Object Role,Path);FirefoxVersion=[string](Get-Item -LiteralPath $main).VersionInfo.ProductVersion}
}
function Get-ClaudeUpgradeSnapshotHash($Snapshot){Get-ClaudeUpgradeBytesHash (ConvertTo-ClaudeUpgradeBytes $Snapshot)}
function Get-ClaudeUpgradeProtectedRoots($Manifest,$Policy,$Package,$Gate){
 $roots=@((Join-Path $Manifest.PackageRoot 'app'),(Join-Path $Package.InstallLocation 'app'),$Policy.FirefoxRoot)+@($Policy.CliRoots)+@($Policy.InstallationRoots|ForEach-Object FinalPath)
 if($Gate -and $Gate.PSObject.Properties['Programs'] -and $Gate.Programs){
  foreach($p in @($Gate.Programs)){if($p -and $p.PSObject.Properties['FinalPath'] -and $p.FinalPath){$roots+=@(Split-Path $p.FinalPath -Parent)}}
 }
 $resolved=@();foreach($root in @($roots|Where-Object {$_}|Sort-Object -Unique)){
  if(-not [IO.Path]::IsPathRooted($root)){throw 'Protected root is not absolute'}
  $resolved+=@([IO.Path]::GetFullPath($root))
  if(Test-Path -LiteralPath $root){$resolved+=@(Get-ClaudeAdmissionFinalPath $root)}
 }
 @($resolved|Sort-Object -Unique)
}
function Get-ClaudeUpgradeTaskShape([string]$Xml){
 [xml]$doc=$Xml;$ns=New-Object Xml.XmlNamespaceManager($doc.NameTable);$ns.AddNamespace('t','http://schemas.microsoft.com/windows/2004/02/mit/task')
 foreach($node in @($doc.SelectNodes('/t:Task/t:Settings/t:Enabled',$ns))){[void]$node.ParentNode.RemoveChild($node)}
 Get-ClaudeUpgradeBytesHash ((New-Object Text.UTF8Encoding($false)).GetBytes($doc.DocumentElement.OuterXml))
}
function Get-ClaudeUpgradeTaskName([string]$TrustRoot){
 if(-not [string]::IsNullOrWhiteSpace($TrustRoot)){
  $polPath=Join-Path $TrustRoot 'guard-continuity-policy.json'
  if(Test-Path -LiteralPath $polPath -PathType Leaf){
   try{
    $pol=Read-SwitcherJson $polPath
    if($pol -and $pol.PSObject.Properties['TaskName'] -and [string]$pol.TaskName -cmatch '^(ClaudeBodyguard|ClaudeGuardFixture-[a-f0-9]{32})$'){
     return [string]$pol.TaskName
    }
   }catch{}
  }
 }
 'ClaudeBodyguard'
}
function Read-ClaudeUpgradeMaintenance([string]$Base,[string]$Path,[string]$StateRoot="",[string]$TrustRoot=""){
 if(-not $StateRoot){$StateRoot=$Base}
 if(-not $TrustRoot){$TrustRoot=$StateRoot}
 $j=Read-SwitcherJson $Path
 $jBaseNorm=[string]$j.Base; if($jBaseNorm -cnotmatch '^[A-Za-z]:\\$'){$jBaseNorm=$jBaseNorm.TrimEnd('\')}
 $sNorm=[IO.Path]::GetFullPath($StateRoot); if($sNorm -cnotmatch '^[A-Za-z]:\\$'){$sNorm=$sNorm.TrimEnd('\')}
 if($j.Schema -ne 1 -or $j.Generation -cnotmatch '^[a-f0-9]{32}$' -or $jBaseNorm -ine $sNorm -or $j.BeforeEnabled -isnot [bool] -or [IO.Path]::GetFullPath($Path) -ine [IO.Path]::GetFullPath((Join-Path (Join-Path (Join-Path $StateRoot 'upgrade-maintenance') $j.Generation) 'journal.json'))){throw 'Maintenance journal identity differs'}
 $directory=Split-Path $Path
 foreach($p in @($StateRoot,(Split-Path $directory),$directory)){if((Get-Item -LiteralPath $p).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Linked maintenance path refused'}}
 $backup=Join-Path $directory 'task.xml'
 if((Get-FileHash -LiteralPath $backup).Hash -cne $j.TaskXmlHash -or (Get-ClaudeUpgradeTaskShape ([IO.File]::ReadAllText($backup))) -cne $j.TaskShape){throw 'Maintenance task backup differs'}
 [pscustomobject]@{Journal=$j;Path=$Path;MetadataJournal=(Join-Path (Join-Path (Join-Path $TrustRoot 'upgrade-transactions') $j.Generation) 'journal.json')}
}
function New-ClaudeUpgradeMaintenance([string]$Base,[string]$Generation,[string]$StateRoot="",[string]$TrustRoot=""){
 if(-not $StateRoot){$StateRoot=$Base}
 if(-not $TrustRoot){$TrustRoot=$StateRoot}
 if($Generation -cnotmatch '^[a-f0-9]{32}$'){throw 'Invalid maintenance generation'}
 $parent=Join-Path $StateRoot 'upgrade-maintenance';$directory=Join-Path $parent $Generation
 foreach($p in @($StateRoot,$parent)){if((Test-Path -LiteralPath $p) -and ((Get-Item -LiteralPath $p).Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Linked maintenance path refused'}}
 if(Test-Path -LiteralPath $directory){throw 'Existing maintenance must be recovered, not overwritten'}
 $taskName=Get-ClaudeUpgradeTaskName $TrustRoot
 $task=Get-ScheduledTask -TaskName $taskName -TaskPath '\' -ErrorAction Stop;$xml=Export-ScheduledTask -TaskName $taskName -TaskPath '\' -ErrorAction Stop
 $null=New-Item -ItemType Directory -Path $directory -Force;$backup=Join-Path $directory 'task.xml';[IO.File]::WriteAllText($backup,$xml,[Text.Encoding]::Unicode)
 $before=@{};foreach($name in @('protected-claude.json','protected-firefox.json','protection-admission.json')){$before[$name]=(Get-FileHash -LiteralPath (Join-Path $TrustRoot $name)).Hash}
 $sStore=[IO.Path]::GetFullPath($StateRoot); if($sStore -cnotmatch '^[A-Za-z]:\\$'){$sStore=$sStore.TrimEnd('\')}
 $j=[pscustomobject]@{Schema=1;Base=$sStore;Generation=$Generation;Status='prepared-before-disable';BeforeEnabled=[bool]$task.Settings.Enabled;TaskXmlHash=(Get-FileHash -LiteralPath $backup).Hash;TaskShape=(Get-ClaudeUpgradeTaskShape $xml);BeforeInputs=$before;StartedUtc=[datetime]::UtcNow.ToString('o')}
 $path=Join-Path $directory 'journal.json';Write-SwitcherJson $path $j;$null=Read-ClaudeUpgradeMaintenance $StateRoot $path -StateRoot $StateRoot -TrustRoot $TrustRoot;$path
}
function Suspend-ClaudeUpgradeMaintenance([string]$Base,[string]$Path,[string]$StateRoot="",[string]$CodeRoot="",[string]$TrustRoot=""){
 if(-not $StateRoot){$StateRoot=$Base}
 if(-not $CodeRoot){$CodeRoot=$StateRoot}
 if(-not $TrustRoot){$TrustRoot=$StateRoot}
 $context=Read-ClaudeUpgradeMaintenance $StateRoot $Path -StateRoot $StateRoot -TrustRoot $TrustRoot
 $taskName=Get-ClaudeUpgradeTaskName $TrustRoot
 if((Get-ClaudeUpgradeTaskShape (Export-ScheduledTask -TaskName $taskName -TaskPath '\' -ErrorAction Stop)) -cne $context.Journal.TaskShape){throw 'Independent task configuration changed'}
 Disable-ScheduledTask -TaskName $taskName -TaskPath '\' -ErrorAction Stop|Out-Null;Stop-ScheduledTask -TaskName $taskName -TaskPath '\' -ErrorAction Stop
 $pattern='(?i)(?:^|\s)-File\s+"?'+[regex]::Escape((Join-Path $CodeRoot 'claude-bodyguard.ps1'))+'"?(?:\s|$)';$watch=[Diagnostics.Stopwatch]::StartNew()
 while(@(Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" -ErrorAction Stop|Where-Object {$_.CommandLine -match $pattern}).Count){if($watch.ElapsedMilliseconds -gt 10000){throw 'Guard still active after task stop'};Start-Sleep -Milliseconds 200}
 $context.Journal.Status='paused';Write-SwitcherJson $Path $context.Journal
}
function Restore-ClaudeUpgradeMaintenance([string]$Base,[string]$Path,[string]$StateRoot="",[string]$TrustRoot=""){
 if(-not $StateRoot){$StateRoot=$Base}
 if(-not $TrustRoot){$TrustRoot=$StateRoot}
 $context=Read-ClaudeUpgradeMaintenance $StateRoot $Path -StateRoot $StateRoot -TrustRoot $TrustRoot;$taskName=Get-ClaudeUpgradeTaskName $TrustRoot;$task=Get-ScheduledTask -TaskName $taskName -TaskPath '\' -ErrorAction Stop
 if((Get-ClaudeUpgradeTaskShape (Export-ScheduledTask -TaskName $taskName -TaskPath '\' -ErrorAction Stop)) -cne $context.Journal.TaskShape -or (-not $context.Journal.BeforeEnabled -and $task.Settings.Enabled)){throw 'Independent task configuration changed; preserve it'}
 if($context.Journal.BeforeEnabled){Enable-ScheduledTask -TaskName $taskName -TaskPath '\' -ErrorAction Stop|Out-Null;Start-ScheduledTask -TaskName $taskName -TaskPath '\' -ErrorAction Stop}
 $context.Journal.Status='task-state-restored';Write-SwitcherJson $Path $context.Journal
 [pscustomobject]@{Enabled=$context.Journal.BeforeEnabled;Maintenance=$Path;Verified=$true}
}
function New-ClaudeUpgradePlan([string]$Base,$Settings,[string]$TrustRoot=""){
 if(-not $TrustRoot){$TrustRoot=$Base}
 $state=Get-ClaudeAdmissionGenerationStatus $TrustRoot $Settings;if(-not $state.Healthy){throw $state.Reason}
 $snapshot=Get-ClaudeUpgradeSnapshot $TrustRoot $Settings;$generation=[guid]::NewGuid().ToString('N')
 $next=New-ClaudeUpgradeManifests $state.Manifest $state.Firefox $snapshot $state.Policy $generation
 $expected=@{};foreach($name in @('protected-claude.json','protected-firefox.json','protection-admission.json','guard-settings.json','admission-policy.json')){$expected[$name]=(Get-FileHash -LiteralPath (Join-Path $TrustRoot $name)).Hash}
 $old=New-Object 'System.Collections.Generic.Dictionary[string,object]' ([StringComparer]::OrdinalIgnoreCase);foreach($p in @($state.Gate.Programs)){if($p -and $p.PSObject.Properties['Path'] -and -not [string]::IsNullOrWhiteSpace([string]$p.Path)){$old[[string]$p.Path]=$p}}
 $new=New-Object 'System.Collections.Generic.Dictionary[string,object]' ([StringComparer]::OrdinalIgnoreCase);foreach($p in @($snapshot.Programs)){if($p -and $p.PSObject.Properties['Path'] -and -not [string]::IsNullOrWhiteSpace([string]$p.Path)){$new[[string]$p.Path]=$p}}
 [pscustomobject]@{Schema=1;Base=[IO.Path]::GetFullPath($TrustRoot);Generation=$generation;CreatedUtc=[datetime]::UtcNow.ToString('o');ExpectedBefore=$expected;Snapshot=$snapshot;SnapshotHash=(Get-ClaudeUpgradeSnapshotHash $snapshot);Added=@($snapshot.Programs|Where-Object {-not $old.ContainsKey($_.Path)}|Select-Object Role,Path,FinalPath,Hash,Signer);Changed=@($snapshot.Programs|Where-Object {$old.ContainsKey($_.Path) -and ($old[$_.Path].Hash -cne $_.Hash -or $old[$_.Path].FinalPath -ine $_.FinalPath -or $old[$_.Path].Signer -cne $_.Signer -or $old[$_.Path].Certificate -cne $_.Certificate)}|Select-Object Role,Path,FinalPath,Hash,Signer,Certificate);Removed=@($state.Gate.Programs|Where-Object {-not $new.ContainsKey($_.Path)}|Select-Object Role,Path);ExpectedCount=(Get-ClaudeAdmissionExpectedCount $next.Claude $next.Firefox);BypassFirstPacket='unverified'}
}
function Test-ClaudeUpgradePlanCurrent([string]$Base,$Plan,$Settings,[string]$TrustRoot=""){
 if(-not $TrustRoot){$TrustRoot=$Base}
 try{
  $age=([datetime]::UtcNow-([datetime]$Plan.CreatedUtc).ToUniversalTime()).TotalSeconds
  if($Plan.Schema -ne 1 -or $Plan.Generation -cnotmatch '^[a-f0-9]{32}$' -or $Plan.Base -ine [IO.Path]::GetFullPath($TrustRoot) -or $age -lt -2 -or $age -gt 1800){return $false}
  foreach($name in @('protected-claude.json','protected-firefox.json','protection-admission.json','guard-settings.json','admission-policy.json')){if($Plan.ExpectedBefore.$name -cnotmatch '^[A-F0-9]{64}$' -or (Get-FileHash -LiteralPath (Join-Path $TrustRoot $name)).Hash -cne $Plan.ExpectedBefore.$name){return $false}}
  $current=Get-ClaudeUpgradeSnapshot $TrustRoot $Settings
  return ((Get-ClaudeUpgradeSnapshotHash $current) -ceq $Plan.SnapshotHash -and (Get-ClaudeUpgradeSnapshotHash $Plan.Snapshot) -ceq $Plan.SnapshotHash)
 }catch{return $false}
}
function New-ClaudeUpgradeManifests($Manifest,$Firefox,$Snapshot,$Policy,[string]$Generation){
 if($Generation -cnotmatch '^[a-f0-9]{32}$' -or $Snapshot.Package.PackageFamilyName -cne $Policy.PackageFamily -or $Snapshot.Package.Publisher -cne $Policy.PackagePublisher -or [version]$Snapshot.Package.Version -lt [version]$Manifest.PackageVersion){throw 'Package transition or generation rejected'}
 $rows=@($Snapshot.Programs);if($rows.Count -lt 3 -or $rows.Count -gt $Policy.MaxPrograms){throw 'Candidate program count outside bounds'}
 $seen=@{};$canonical=@{}
 foreach($p in $rows){
  if(-not(Test-ClaudeAdmissionPublisher $p.Role $p $Policy) -or $p.Hash -cnotmatch '^[A-F0-9]{64}$' -or $seen.ContainsKey($p.Path) -or $canonical.ContainsKey($p.FinalPath)){throw 'Candidate identity is invalid or ambiguous'}
  $roots=if($p.Role -ceq 'Desktop'){@((Join-Path $Snapshot.Package.InstallLocation 'app'))}elseif($p.Role -ceq 'Firefox'){@($Policy.FirefoxRoot)}else{@($Policy.CliRoots)}
  $inside=$false;foreach($root in $roots){if((Test-ClaudeAdmissionContained $p.Path $root) -and (Test-ClaudeAdmissionContained $p.FinalPath (Get-ClaudeAdmissionFinalPath $root))){$inside=$true}}
  if(-not $inside -or $p.FinalPath -ine (Get-ClaudeAdmissionFinalPath $p.Path) -or $p.Hash -cne (Get-FileHash -LiteralPath $p.Path).Hash){throw 'Candidate path or bytes no longer match bounded scope'}
  $seen[$p.Path]=$true;$canonical[$p.FinalPath]=$true
 }
 $m=$Manifest|ConvertTo-Json -Depth 24|ConvertFrom-Json;$fx=$Firefox|ConvertTo-Json -Depth 24|ConvertFrom-Json;$old=@{};foreach($p in @(Get-ClaudeAdmissionPrograms $Manifest $Firefox)){$old[$p.Path]=$p}
 $programs=@();$browser=@();$hashes=@();$index=0
 foreach($p in @($rows|Sort-Object Role,Path)){
  $index++;$rule=if($old.ContainsKey($p.Path) -and $old[$p.Path].Role -ceq $p.Role){$old[$p.Path].RuleName}else{'CVG6-'+$Generation.Substring(0,12)+'-'+$index.ToString('000')}
  if($p.Role -ceq 'Firefox'){$browser+=@([pscustomobject]@{Name=$rule;Role='Browser';Program=$p.Path;Service='Any';InterfaceType='Any';RemoteAddress=@(Get-ClaudeUpgradeRemoteRange)});$hashes+=@([pscustomobject]@{Path=$p.Path;Hash=$p.Hash})}else{$programs+=@([pscustomobject]@{Role=$p.Role;Path=$p.Path;Hash=$p.Hash;RuleName=$rule})}
 }
 $main=if($Manifest.CliEntryPath){[string]$Manifest.CliEntryPath}else{[string]@($Manifest.Programs|Where-Object {$_.Role -eq 'CLI' -and (Split-Path $_.Path -Leaf) -ieq 'claude.exe'}|Sort-Object Path|Select-Object -First 1)[0].Path}
 if(-not $main -or @($programs|Where-Object {$_.Role -eq 'CLI' -and $_.Path -ieq $main}).Count -ne 1){throw 'Approved CLI main entry moved; separate scope review required'}
 $m.Programs=$programs;$m.PackageRoot=$Snapshot.Package.InstallLocation;$m.PackageVersion=$Snapshot.Package.Version;$m.L3Accepted=$false;$m.CoworkVMVerified=$false;$m.TestResult='generation-configured-runtime-unverified'
 $m|Add-Member NoteProperty CliEntryPath $main -Force;$m|Add-Member NoteProperty AdmissionGeneration $Generation -Force
 $fx.Rules=@(@($Firefox.Rules|Where-Object Role -ne 'Browser')+$browser);$fx.ProgramHashes=$hashes;$fx.FirefoxVersion=$Snapshot.FirefoxVersion;$fx.FirefoxHash=@($hashes|Where-Object Path -eq $Firefox.FirefoxSource)[0].Hash;$fx.CurrentRuntimeVerified=$false
 $fx|Add-Member NoteProperty AdmissionGeneration $Generation -Force
 $null=Get-ClaudeAdmissionExpectedCount $m $fx
 [pscustomobject]@{Claude=$m;Firefox=$fx}
}
function Get-ClaudeUpgradeRemoteRange {@('0.0.0.0-126.255.255.255','128.0.0.0-255.255.255.255','::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff')}
function Ensure-ClaudeUpgradeRules($Claude,$Firefox){
 foreach($p in @(Get-ClaudeAdmissionPrograms $Claude $Firefox)){
  $existing=@(Get-NetFirewallRule -PolicyStore PersistentStore -Name $p.RuleName -ErrorAction SilentlyContinue)
  if($existing.Count -gt 1){throw 'Ambiguous existing firewall rule'}
  if($existing.Count -eq 0){$null=New-NetFirewallRule -PolicyStore PersistentStore -Name $p.RuleName -DisplayName $p.RuleName -Group $p.Group -Direction Outbound -Action Block -Enabled True -Profile Any -Protocol Any -Program $p.Path -LocalAddress Any -RemoteAddress (Get-ClaudeUpgradeRemoteRange)}
 }
 $verified=Get-ClaudeBoundaryRuleStatus $Claude $Firefox
 if(-not $verified.Healthy -or $verified.Count -ne (Get-ClaudeAdmissionExpectedCount $Claude $Firefox)){throw 'Candidate effective application boundary is incomplete'}
}
function Set-ClaudeUpgradePlannedFile([string]$Path,[string]$Before,[string]$After,[byte[]]$Bytes){
 if((Get-ClaudeUpgradeBytesHash $Bytes) -cne $After -or (Get-FileHash -LiteralPath $Path).Hash -cne $Before){throw 'Transaction file changed or candidate bytes differ'}
 $temp=$Path+'.'+[guid]::NewGuid().ToString('N')+'.tmp'
 try{[IO.File]::WriteAllBytes($temp,$Bytes);if((Get-FileHash -LiteralPath $Path).Hash -cne $Before){throw 'Concurrent file modification'};[IO.File]::Replace($temp,$Path,[Management.Automation.Language.NullString]::Value);if((Get-FileHash -LiteralPath $Path).Hash -cne $After){throw 'File readback differs'}}finally{if(Test-Path -LiteralPath $temp){Remove-Item -LiteralPath $temp}}
}
function Assert-ClaudeUpgradeFiles($Programs,[switch]$VerifySignature){
 foreach($p in @($Programs)){
  if((Get-FileHash -LiteralPath $p.Path).Hash -cne $p.Hash -or (Get-ClaudeAdmissionFinalPath $p.Path) -ine $p.FinalPath){throw 'Candidate executable changed before approval'}
  if($VerifySignature){$sig=Get-AuthenticodeSignature -LiteralPath $p.FinalPath -ErrorAction Stop;if([string]$sig.Status -cne 'Valid' -or [string]$sig.SignerCertificate.Subject -cne $p.Signer -or [string]$sig.SignerCertificate.Thumbprint -cne $p.Certificate){throw 'Candidate signature differs at commit'}}
 }
}
function Invoke-ClaudeAdmissionTransaction([string]$Base,$Next,$Programs,[string]$PolicyHash,$Expected,[string]$Generation,[string]$TrustRoot=""){
 if(-not $TrustRoot){$TrustRoot=$Base}
 if($Generation -cnotmatch '^[a-f0-9]{32}$' -or $PolicyHash -cnotmatch '^[A-F0-9]{64}$'){throw 'Invalid transaction identity'}
 $directory=Join-Path (Join-Path $TrustRoot 'upgrade-transactions') $Generation
 if((Get-Item -LiteralPath $TrustRoot).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Guard root must not be a reparse directory'}
 $parent=Split-Path $directory;if((Test-Path -LiteralPath $parent) -and ((Get-Item -LiteralPath $parent).Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Transaction parent must not be a reparse directory'}
 if(Test-Path -LiteralPath $directory){throw 'Transaction already exists; inspect/recover instead of retrying'}
 $null=New-Item -ItemType Directory -Path $directory -Force
 $names=@('protected-claude.json','protected-firefox.json','protection-admission.json')
 $count=Get-ClaudeAdmissionExpectedCount $Next.Claude $Next.Firefox
 $claude=ConvertTo-ClaudeUpgradeBytes $Next.Claude;$firefox=ConvertTo-ClaudeUpgradeBytes $Next.Firefox
 $gate=[pscustomobject]@{Schema=1;Status='active';Generation=$Generation;ExpectedCount=$count;ClaudeHash=(Get-ClaudeUpgradeBytesHash $claude);FirefoxHash=(Get-ClaudeUpgradeBytesHash $firefox);PolicyHash=$PolicyHash;Programs=@($Programs);ApprovedUtc=[datetime]::UtcNow.ToString('o');BypassFirstPacket='unverified'}
 $active=ConvertTo-ClaudeUpgradeBytes $gate;$pending=ConvertTo-ClaudeUpgradeBytes ([pscustomobject]@{Schema=1;Status='pending';Generation=$Generation;StartedUtc=[datetime]::UtcNow.ToString('o')})
 $data=@{'protected-claude.json'=$claude;'protected-firefox.json'=$firefox;'protection-admission.json'=$active}
 $journal=[ordered]@{Schema=1;Generation=$Generation;Status='planned';Files=@();PendingHash=(Get-ClaudeUpgradeBytesHash $pending);IntermediateHashes=@((Get-ClaudeUpgradeBytesHash $pending));RetainRules=$true}
 foreach($name in $names){$path=Join-Path $TrustRoot $name;$before=(Get-FileHash -LiteralPath $path).Hash;if($before -cne $Expected[$name]){throw 'Approval base changed before transaction'};Copy-Item -LiteralPath $path -Destination (Join-Path $directory $name);$journal.Files+=@([pscustomobject]@{Name=$name;Before=$before;After=(Get-ClaudeUpgradeBytesHash $data[$name])})}
 $journalPath=Join-Path $directory 'journal.json';Write-SwitcherJson $journalPath $journal
 $held=New-Object Collections.Generic.List[IDisposable]
 try{
  foreach($p in @($Programs)){$held.Add([IO.File]::Open($p.Path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read))}
  Assert-ClaudeUpgradeFiles $Programs -VerifySignature
  Set-ClaudeUpgradePlannedFile (Join-Path $TrustRoot 'protection-admission.json') $Expected['protection-admission.json'] $journal.PendingHash $pending
  $journal.Status='pending';Write-SwitcherJson $journalPath $journal
  Ensure-ClaudeUpgradeRules $Next.Claude $Next.Firefox
  Assert-ClaudeUpgradeFiles $Programs
  foreach($name in @('protected-claude.json','protected-firefox.json')){$file=@($journal.Files|Where-Object Name -eq $name)[0];Set-ClaudeUpgradePlannedFile (Join-Path $TrustRoot $name) $file.Before $file.After $data[$name];$journal.Status='wrote-'+$name;Write-SwitcherJson $journalPath $journal}
  Assert-ClaudeUpgradeFiles $Programs
  Set-ClaudeUpgradePlannedFile (Join-Path $TrustRoot 'protection-admission.json') $journal.PendingHash (Get-ClaudeUpgradeBytesHash $active) $active
  $journal.Status='committed';Write-SwitcherJson $journalPath $journal
 }catch{$journal.Status='failed-pending-recovery';$journal.Error=$_.Exception.Message;Write-SwitcherJson $journalPath $journal;throw}
 finally{foreach($handle in $held){$handle.Dispose()}}
 [pscustomobject]@{Status='committed';Generation=$Generation;ExpectedCount=$count;Journal=$journalPath;RetainedOldRules=$true;BypassFirstPacket='unverified'}
}
function Restore-ClaudeAdmissionTransaction([string]$Base,[string]$JournalPath,[string]$TrustRoot=""){
 if(-not $TrustRoot){$TrustRoot=$Base}
 $journal=Read-SwitcherJson $JournalPath;$directory=Split-Path $JournalPath
 if($journal.Schema -ne 1 -or $journal.Generation -cnotmatch '^[a-f0-9]{32}$' -or [IO.Path]::GetFullPath($directory) -ine [IO.Path]::GetFullPath((Join-Path (Join-Path $TrustRoot 'upgrade-transactions') $journal.Generation))){throw 'Recovery path or journal identity differs'}
 $allowed=@('protected-claude.json','protected-firefox.json','protection-admission.json')
 if(@($journal.Files).Count -ne 3 -or @($journal.Files.Name|Sort-Object -Unique).Count -ne 3){throw 'Incomplete transaction journal'}
 foreach($file in $journal.Files){if($file.Name -cnotin $allowed -or (Get-FileHash -LiteralPath (Join-Path $directory $file.Name)).Hash -cne $file.Before){throw 'Transaction backup differs'};$current=(Get-FileHash -LiteralPath (Join-Path $TrustRoot $file.Name)).Hash;$valid=@($file.Before,$file.After);if($file.Name -ceq 'protection-admission.json'){$valid+=@($journal.IntermediateHashes)};if($current -cnotin $valid){throw 'Independent generation/file changed; preserve it'}}
 # If already committed, re-enter the same known pending state before restoring.
 $gatePath=Join-Path $TrustRoot 'protection-admission.json';$gateFile=@($journal.Files|Where-Object Name -eq 'protection-admission.json')[0]
 $rollback=ConvertTo-ClaudeUpgradeBytes ([pscustomobject]@{Schema=1;Status='pending';Generation=$journal.Generation;Recovery=$true})
 $journal.PendingHash=Get-ClaudeUpgradeBytesHash $rollback;$journal.IntermediateHashes=@($journal.IntermediateHashes)+@($journal.PendingHash);Write-SwitcherJson $JournalPath $journal
 $current=(Get-FileHash -LiteralPath $gatePath).Hash;if($current -cnotin @(@($gateFile.Before,$gateFile.After)+@($journal.IntermediateHashes))){throw 'Approval changed during rollback preparation'};Set-ClaudeUpgradePlannedFile $gatePath $current $journal.PendingHash $rollback
 foreach($name in @('protected-claude.json','protected-firefox.json','protection-admission.json')){$file=@($journal.Files|Where-Object Name -eq $name)[0];$path=Join-Path $TrustRoot $name;$current=(Get-FileHash -LiteralPath $path).Hash;$valid=@($file.Before,$file.After);if($name -ceq 'protection-admission.json'){$valid+=@($journal.IntermediateHashes)};if($current -cnotin $valid){throw 'Independent file change during rollback'};if($current -cne $file.Before){Set-ClaudeUpgradePlannedFile $path $current $file.Before ([IO.File]::ReadAllBytes((Join-Path $directory $name)))}}
 $journal.Status='rolled-back-rules-retained';Write-SwitcherJson $JournalPath $journal
 [pscustomobject]@{Status=$journal.Status;Generation=$journal.Generation;OldRulesRetained=$true}
}
