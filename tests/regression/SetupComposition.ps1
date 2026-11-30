param([Parameter(Mandatory=$true)][string]$Source,[Parameter(Mandatory=$true)][string]$OutputRoot,[string]$Tag='setupcomposition',[string]$SnapshotPath='')
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot '..\..\scripts\Project.ps1')
$OutputRoot=Initialize-CGRegressionOutput $OutputRoot $Tag $Source
$projRoot=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
$work=Join-Path $OutputRoot 'work'
New-Item -ItemType Directory -Path $work -Force|Out-Null
$native=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
. (Join-Path $PSScriptRoot '..\Regression.ps1')
$rows=New-Object Collections.Generic.List[object]
function New-IsoDir([string]$Name){$p=Join-Path $work $Name;New-Item -ItemType Directory -Path $p -Force|Out-Null;$p}
function Run-PsChild([string[]]$ArgList){
    $tmpOut=Join-Path $work ('out-'+[guid]::NewGuid().ToString('N')+'.txt')
    $tmpErr=Join-Path $work ('err-'+[guid]::NewGuid().ToString('N')+'.txt')
    $quoted=@($ArgList|ForEach-Object {if($_ -match '[\s"]'){'"{0}"' -f ($_ -replace '"','\"')}else{$_}}) -join ' '
    $p=Start-Process -FilePath $native -ArgumentList $quoted -NoNewWindow -Wait -PassThru -RedirectStandardOutput $tmpOut -RedirectStandardError $tmpErr
    try{$stdout=if(Test-Path -LiteralPath $tmpOut){[IO.File]::ReadAllText($tmpOut,[Text.Encoding]::UTF8)}else{''};$stderr=if(Test-Path -LiteralPath $tmpErr){[IO.File]::ReadAllText($tmpErr,[Text.Encoding]::UTF8)}else{''};[pscustomobject]@{ExitCode=$p.ExitCode;Stdout=$stdout;Stderr=$stderr}}finally{Remove-Item -LiteralPath $tmpOut,$tmpErr -Force -ErrorAction SilentlyContinue}
}
# --- REV-MIN-09: Setup composes health only after the first seal layer ---
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'REV-MIN-09: Setup fresh and legacy settings compose health only after sealing' {
    $d09=New-IsoDir 'min09'
    $fakePf=Join-Path $d09 'pf';$fakeFx=Join-Path $fakePf 'Mozilla Firefox';$fakeClash=Join-Path $fakePf 'Clash Verge'
    $fakeApp=Join-Path $d09 'app';$fakeCfg=Join-Path $fakeApp 'io.github.clash-verge-rev.clash-verge-rev';$fakeProf=Join-Path $fakeCfg 'profiles'
    $fakeCli=Join-Path $d09 'cli';$fakeLoc=Join-Path $d09 'loc';$fakeDesktop=Join-Path $d09 'Claude_1.0.0.0_x64__pzs8sxrjxfjjc'
    foreach($mk in @($fakeFx,$fakeClash,$fakeProf,$fakeCli,$fakeLoc,$fakeDesktop)){New-Item -ItemType Directory -Path $mk -Force|Out-Null}
    $mzBytes=[IO.File]::ReadAllBytes($native)[0..255]
    [IO.File]::WriteAllBytes((Join-Path $fakeFx 'firefox.exe'),$mzBytes)
    [IO.File]::WriteAllBytes((Join-Path $fakeClash 'verge-mihomo.exe'),$mzBytes)
    [IO.File]::WriteAllBytes((Join-Path $fakeCli 'claude.exe'),$mzBytes)
    [IO.File]::WriteAllBytes((Join-Path $fakeDesktop 'claude.exe'),$mzBytes)
    [IO.File]::WriteAllText((Join-Path $fakeCfg 'clash-verge.yaml'),"proxy-groups:`r`n- name: ClaudeFixed`r`n  - NodeA`r`n",(New-Object Text.UTF8Encoding($false)))
    [IO.File]::WriteAllText((Join-Path $fakeCfg 'profiles.yaml'),"profiles:`r`n  selected:`r`n    - name: ClaudeFixed`r`n      now: NodeA`r`n",(New-Object Text.UTF8Encoding($false)))
    [IO.File]::WriteAllText((Join-Path $fakeProf 'Script.js'),"const groupName='ClaudeFixed';`r`nconst listenerName='ClaudeDedicated';`r`nconst listenerPort=17897;`r`nfunction main(config, profileName){ return config; } // empty-fallback`r`n",(New-Object Text.UTF8Encoding($false)))
    $setupText=[IO.File]::ReadAllText((Join-Path $projRoot 'scripts\Setup.Legacy.ps1'),[Text.Encoding]::UTF8)
    $setupText=$setupText.Replace("Write-Head '8. 计划任务'","[IO.File]::WriteAllText((Join-Path `$roots.StateRoot 'composition-proof.json'),([pscustomobject]@{Composition=`$script:ClaudeMaintenanceQueryComposition;Settings=(Get-Content -LiteralPath `$settingsPath -Raw -Encoding UTF8|ConvertFrom-Json)}|ConvertTo-Json -Depth 8 -Compress),(New-Object Text.UTF8Encoding(`$false)));Write-Head '8. 计划任务'")
    $setupText=$setupText.Replace(". (Join-Path `$script:ProjectRoot 'src\core\GuardAdmission.ps1')",". (Join-Path `$script:ProjectRoot 'src\core\GuardAdmission.ps1')`r`n. (Join-Path `$script:ProjectRoot 'test-double-admission.ps1')")
    $setupText=$setupText.Replace(". (Join-Path `$script:ProjectRoot 'src\core\GuardBoundaryQuery.ps1')",". (Join-Path `$script:ProjectRoot 'src\core\GuardBoundaryQuery.ps1')`r`n. (Join-Path `$script:ProjectRoot 'test-double-boundary.ps1')")
    $setupText=$setupText.Replace(". (Join-Path `$script:ProjectRoot 'src\updates\GuardEnrollment.ps1')",". (Join-Path `$script:ProjectRoot 'src\updates\GuardEnrollment.ps1')`r`n. (Join-Path `$script:ProjectRoot 'test-double-enrollment.ps1')")
    $setupText=$setupText.Replace('Ensure-ClaudeUpgradeRules $claudeManifest $firefoxManifest','. (Join-Path $InstallRoot ''prepare-boundary.ps1'');Ensure-ClaudeUpgradeRules $claudeManifest $firefoxManifest')
    $setupText=$setupText.Replace("Write-Head '8. 计划任务'","[IO.File]::WriteAllText((Join-Path `$roots.StateRoot 'boundary-proof.json'),(`$script:SetupBoundaryProof|ConvertTo-Json -Depth 8 -Compress),(New-Object Text.UTF8Encoding(`$false)));Write-Head '8. 计划任务'")
    $setupProject=Join-Path $d09 'project'
    foreach($dir in @('src','config','scripts')){Copy-Item -LiteralPath (Join-Path $projRoot $dir) -Destination (Join-Path $setupProject $dir) -Recurse -Force}
    $setupCopy=Join-Path $setupProject 'scripts\Setup.Legacy.ps1'
    [IO.File]::WriteAllText($setupCopy,$setupText,(New-Object Text.UTF8Encoding($true)))
    [IO.File]::WriteAllText((Join-Path $setupProject 'test-double-admission.ps1'),@'
function Get-ClaudeAdmissionFinalPath([string]$Path){[IO.Path]::GetFullPath($Path)}
function Get-ClaudeAdmissionPackage($Policy){[pscustomobject]@{Name='Claude';Version='1.0.0';InstallLocation=[string](Get-AppxPackage -Name Claude).InstallLocation}}
function Get-ClaudeAdmissionObservedPrograms($Policy,$Package){$desktop=[string]$Package.InstallLocation;$cli=[string](@($Policy.CliRoots)[0]);$firefox=[string]$Policy.FirefoxRoot;@([pscustomobject]@{Role='Desktop';Path=(Join-Path $desktop 'claude.exe');FinalPath=(Join-Path $desktop 'claude.exe')},[pscustomobject]@{Role='CLI';Path=(Join-Path $cli 'claude.exe');FinalPath=(Join-Path $cli 'claude.exe')},[pscustomobject]@{Role='Firefox';Path=(Join-Path $firefox 'firefox.exe');FinalPath=(Join-Path $firefox 'firefox.exe')})}
'@,(New-Object Text.UTF8Encoding($true)))
    [IO.File]::WriteAllText((Join-Path $setupProject 'test-double-enrollment.ps1'),@'
function Get-ClaudeUpgradeFileIdentity($File,$Policy){[pscustomobject]@{Role=$File.Role;Path=$File.Path;FinalPath=$File.FinalPath;Hash=(Get-FileHash -LiteralPath ([string]$File.Path)).Hash;SignatureStatus='Valid';Signer='CN=Test';Certificate=('A'*40)}}
'@,(New-Object Text.UTF8Encoding($true)))
    # Replace only firewall I/O. The production Ensure-ClaudeUpgradeRules and
    # Get-ClaudeBoundaryRuleStatus must still execute Test-ClaudeEntryRule.
    $enrollmentCopy=Join-Path $setupProject 'src\updates\GuardEnrollment.ps1'
    $enrollmentText=[IO.File]::ReadAllText($enrollmentCopy,[Text.Encoding]::UTF8)
    $enrollmentText=$enrollmentText.Replace('Get-NetFirewallRule -PolicyStore PersistentStore -Name $p.RuleName -ErrorAction SilentlyContinue','@()')
    $enrollmentText=$enrollmentText.Replace('$null=New-NetFirewallRule -PolicyStore PersistentStore -Name $p.RuleName -DisplayName $p.RuleName -Group $p.Group -Direction Outbound -Action Block -Enabled True -Profile Any -Protocol Any -Program $p.Path -LocalAddress Any -RemoteAddress (Get-ClaudeUpgradeRemoteRange)','$null=$p.RuleName')
    [IO.File]::WriteAllText($enrollmentCopy,$enrollmentText,(New-Object Text.UTF8Encoding($true)))
    [IO.File]::WriteAllText((Join-Path $setupProject 'test-double-boundary.ps1'),@'
function Get-NetFirewallProfile{param([string]$PolicyStore) @([pscustomobject]@{Enabled=$true;AllowLocalFirewallRules='True'},[pscustomobject]@{Enabled=$true;AllowLocalFirewallRules='True'},[pscustomobject]@{Enabled=$true;AllowLocalFirewallRules='True'})}
function Get-Service{param([string[]]$Name) @($Name|ForEach-Object {[pscustomobject]@{Name=$_;Status='Running'}})}
function Get-NetFirewallRule{param([string]$PolicyStore,[string[]]$Group,[string]$Name) if($PolicyStore -eq 'ActiveStore'){@($script:SetupFirewallRules|ForEach-Object Rule)}else{@()}}
function Get-ClaudeBoundaryRuleStates($Rules){@($Rules|ForEach-Object {$rule=$_;$hit=@($script:SetupFirewallRules|Where-Object {$_.Rule.Name -ceq $rule.Name});if($hit.Count -ne 1){throw 'Ambiguous test rule'};[pscustomobject]@{Rule=$hit[0].Rule;Scope=$hit[0].Scope}})}
'@,(New-Object Text.UTF8Encoding($true)))
    $boundaryCopy=Join-Path $setupProject 'src\core\GuardBoundaryQuery.ps1'
    $boundaryText=[IO.File]::ReadAllText($boundaryCopy,[Text.Encoding]::UTF8)
    $boundaryText=$boundaryText.Replace('  [pscustomobject]@{Healthy=$true;Code=''ok'';Count=$expected.Count;','  $script:SetupBoundaryProof=[pscustomobject]@{Healthy=$true;Code=''ok'';Count=$expected.Count;EntryRuleQueries=@($script:SetupEntryRuleQueries)};[pscustomobject]@{Healthy=$true;Code=''ok'';Count=$expected.Count;')
    $boundaryText=$boundaryText.Replace(' }catch{[pscustomobject]@{Healthy=$false;Code=''effective-rules-unverified'';Reason=$_.Exception.Message;',' }catch{$script:SetupBoundaryProof=[pscustomobject]@{Healthy=$false;Code=''effective-rules-unverified'';Reason=$_.Exception.Message;EntryRuleQueries=@($script:SetupEntryRuleQueries)};[pscustomobject]@{Healthy=$false;Code=''effective-rules-unverified'';Reason=$_.Exception.Message;')
    [IO.File]::WriteAllText($boundaryCopy,$boundaryText,(New-Object Text.UTF8Encoding($true)))
    $entryCopy=Join-Path $setupProject 'src\core\GuardEntryQuery.ps1'
    $entryText=[IO.File]::ReadAllText($entryCopy,[Text.Encoding]::UTF8)
    $entryText=$entryText.Replace('function Test-ClaudeEntryRule($Rule,[string]$Program){','function Test-ClaudeEntryRule($Rule,[string]$Program){$script:SetupEntryRuleQueries=@($script:SetupEntryRuleQueries)+[string]$Program')
    [IO.File]::WriteAllText($entryCopy,$entryText,(New-Object Text.UTF8Encoding($true)))
    $copyMapPath=Join-Path $setupProject 'config\source-map.json'
    $copyMap=Get-Content -LiteralPath $copyMapPath -Raw -Encoding UTF8|ConvertFrom-Json
    foreach($row in $copyMap.RuntimeFiles){$row.Sha256=(Get-FileHash -LiteralPath (Join-Path $setupProject $row.Source) -Algorithm SHA256).Hash}
    $copyJson=$copyMap|ConvertTo-Json -Depth 12
    $copyJson=$copyJson.Replace([string][char]34+':  ',[string][char]34+': ')
    $copyLines=$copyJson -split "`r?`n"
    for($i=0;$i -lt $copyLines.Count;$i++){$indent=$copyLines[$i].Length-$copyLines[$i].TrimStart().Length;if($indent -gt 0){$copyLines[$i]=(' '*([math]::Floor($indent/2)))+$copyLines[$i].TrimStart()}}
    [IO.File]::WriteAllText($copyMapPath,($copyLines -join [Environment]::NewLine),(New-Object Text.UTF8Encoding($false)))
    $fresh=Join-Path $d09 'fresh';$legacy=Join-Path $d09 'legacy'
    New-Item -ItemType Directory -Path (Join-Path $legacy 'trust') -Force|Out-Null
    [IO.File]::WriteAllText((Join-Path $legacy 'trust\guard-settings.json'),'{"Schema":1}',(New-Object Text.UTF8Encoding($false)))
    $driver=Join-Path $d09 'driver.ps1'
    $driverBody=@'
$ErrorActionPreference='Stop'
$env:ProgramFiles='__FAKEPF__'; ${env:ProgramFiles(x86)}='__FAKEPF__'
$env:APPDATA='__FAKEAPP__'; $env:LOCALAPPDATA='__FAKELOC__'; $env:PATH='__FAKECLI__;' + $env:PATH
function Get-AppxPackage{param([string]$Name) [pscustomobject]@{Name='Claude';PackageFamilyName='Claude_pzs8sxrjxfjjc';Publisher='CN=Test';PublisherId='pzs8sxrjxfjjc';SignatureKind=3;Status=0;InstallLocation='__FAKEDESKTOP__'}}
function Get-Service{param([string]$Name) throw 'no svc'}
function Get-AuthenticodeSignature{param([string]$LiteralPath) $subject=if($LiteralPath -like '*firefox.exe'){'CN=Mozilla Corporation'}else{'CN=Test'};[pscustomobject]@{Status='Valid';SignerCertificate=[pscustomobject]@{Subject=$subject}}}
function New-SetupFirewallRule([string]$Name,[string]$Program){
 $scope=[pscustomobject]@{Enabled='True';Action='Block';Direction='Outbound';Profile='Any';Program=$Program;Package='Any';Protocol='Any';LocalPort='Any';RemotePort='Any';LocalAddress=@('Any');RemoteAddress=@('0.0.0.0-126.255.255.255','128.0.0.0-255.255.255.255','::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff');InterfaceType='Any';InterfaceAlias=@('Any');Service='Any';Authentication='NotRequired';LocalUser='Any';RemoteUser='Any';RemoteMachine='Any'}
 $rule=[pscustomobject]@{Name=$Name;Owner='';RemoteDynamicKeywordAddresses=@();PrimaryStatus='OK';EnforcementStatus=@('Enforced')}
 [pscustomobject]@{Rule=$rule;Scope=$scope}
}
$results=@()
foreach($case in @(@{Name='fresh';Root='__FRESH__';Force=$false},@{Name='legacy';Root='__LEGACY__';Force=$true})){
 $prepare=@(
 '$script:SetupEntryRuleQueries=@()',
 '$manifest=Get-Content -LiteralPath (Join-Path $roots.TrustRoot ''protected-claude.json'') -Raw -Encoding UTF8|ConvertFrom-Json',
 '$firefox=Get-Content -LiteralPath (Join-Path $roots.TrustRoot ''protected-firefox.json'') -Raw -Encoding UTF8|ConvertFrom-Json',
 '$script:SetupFirewallRules=@($manifest.Programs|ForEach-Object {New-SetupFirewallRule $_.RuleName $_.Path})+@($firefox.Rules|Where-Object Role -eq Browser|ForEach-Object {New-SetupFirewallRule $_.Name $_.Program})'
 ) -join [Environment]::NewLine
 New-Item -ItemType Directory -Path $case.Root -Force|Out-Null
 [IO.File]::WriteAllText((Join-Path $case.Root 'prepare-boundary.ps1'),$prepare,(New-Object Text.UTF8Encoding($true)))
 $r=& '__SETUPCOPY__' -InstallRoot $case.Root -Execute -SkipTask -Force:$case.Force
 $proof=Get-Content -LiteralPath (Join-Path $case.Root 'state\composition-proof.json') -Raw -Encoding UTF8|ConvertFrom-Json
 $boundary=Get-Content -LiteralPath (Join-Path $case.Root 'state\boundary-proof.json') -Raw -Encoding UTF8|ConvertFrom-Json
 $results+=[pscustomobject]@{Name=$case.Name;Installed=$r.Installed;Kind=[string]$proof.Composition.Kind;CodeRoot=[string]$proof.Composition.CodeRoot;ExpectedCodeRoot=[IO.Path]::GetFullPath((Join-Path $case.Root 'code'));Hash=[string]$proof.Composition.ModuleHash;ExpectedHash=(Get-FileHash -LiteralPath (Join-Path $case.Root 'code\GuardMaintenanceQuery.ps1')).Hash;SettingsHash=[string]$proof.Settings.GuardMaintenanceQueryModuleHash;BoundaryHealthy=$boundary.Healthy;BoundaryCount=$boundary.Count;EntryRuleQueries=@($boundary.EntryRuleQueries).Count}
}
[IO.File]::WriteAllText('__PROOF__',($results|ConvertTo-Json -Compress),(New-Object Text.UTF8Encoding($false)))
'@
    $proofPath=Join-Path $d09 'proof.json'
    $driverBody=$driverBody.Replace('__FAKEPF__',$fakePf).Replace('__FAKEAPP__',$fakeApp).Replace('__FAKELOC__',$fakeLoc).Replace('__FAKECLI__',$fakeCli).Replace('__FAKEDESKTOP__',$fakeDesktop).Replace('__FRESH__',$fresh).Replace('__LEGACY__',$legacy).Replace('__SETUPCOPY__',$setupCopy).Replace('__PROOF__',$proofPath)
    [IO.File]::WriteAllText($driver,$driverBody,(New-Object Text.UTF8Encoding($true)))
    $r09=Run-PsChild @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',$driver)
    Assert ($r09.ExitCode -eq 0) ('Setup isolated composition driver failed: '+$r09.Stderr+' '+$r09.Stdout)
    Assert (Test-Path -LiteralPath $proofPath -PathType Leaf) ('Setup did not write its composition proof: '+$r09.Stdout)
    $proofObject=Get-Content -LiteralPath $proofPath -Raw -Encoding UTF8|ConvertFrom-Json
    $proofs=@($proofObject)
    Assert ($proofs.Count -eq 2) ('Setup did not return fresh and legacy proofs: '+$r09.Stdout)
    foreach($proof in $proofs){Assert ($proof.Installed -and $proof.Kind -ceq 'SwitcherHealth' -and $proof.CodeRoot -ceq $proof.ExpectedCodeRoot -and $proof.Hash -ceq $proof.ExpectedHash -and $proof.SettingsHash -ceq $proof.ExpectedHash -and $proof.BoundaryHealthy -and $proof.BoundaryCount -eq 3 -and $proof.EntryRuleQueries -eq 6) ('Setup composition or real boundary verification failed: '+($proof|ConvertTo-Json -Compress))}
}

Complete-CGRegression -Tag $Tag -OutputRoot $OutputRoot -Rows $rows.ToArray() -Metadata ([ordered]@{ProductionActions=0;PublicRequests=0}) -Depth 8
