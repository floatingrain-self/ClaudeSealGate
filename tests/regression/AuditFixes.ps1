param([Parameter(Mandatory=$true)][string]$Source,[Parameter(Mandatory=$true)][string]$OutputRoot,[string]$Tag='auditfixes',[string]$SnapshotPath='')
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot '..\..\scripts\Project.ps1')
$OutputRoot=Initialize-CGRegressionOutput $OutputRoot $Tag $Source

$projRoot=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
$native=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$work=Join-Path $OutputRoot 'work'
New-Item -ItemType Directory -Path $work -Force|Out-Null

. (Join-Path $PSScriptRoot '..\Regression.ps1')
$rows=New-Object Collections.Generic.List[object]
function New-IsoDir([string]$Name){$p=Join-Path $work $Name;New-Item -ItemType Directory -Path $p -Force|Out-Null;$p}
function Get-Sha([string]$Path){(Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash}
function Write-JsonNoBom([string]$Path,$Obj){[IO.File]::WriteAllText($Path,($Obj|ConvertTo-Json -Depth 12),(New-Object Text.UTF8Encoding($false)))}
function Run-PsChild([string[]]$ArgList){
    $psi=New-Object Diagnostics.ProcessStartInfo
    $psi.FileName=$native
    $psi.Arguments=(@($ArgList|ForEach-Object {'"'+(([string]$_ -replace '(\\*)"','$1$1\"') -replace '(\\+)$','$1$1')+'"'}) -join ' ')
    $psi.UseShellExecute=$false; $psi.RedirectStandardOutput=$true; $psi.RedirectStandardError=$true; $psi.CreateNoWindow=$true
    $psi.StandardOutputEncoding=[Text.Encoding]::UTF8; $psi.StandardErrorEncoding=[Text.Encoding]::UTF8
    $p=[Diagnostics.Process]::Start($psi)
    try{
        $so=$p.StandardOutput.ReadToEndAsync(); $se=$p.StandardError.ReadToEndAsync()
        if(-not $p.WaitForExit(30000)){try{$p.Kill()}catch{};throw 'Child PS timed out'}
        [pscustomobject]@{ExitCode=$p.ExitCode;Stdout=$so.Result;Stderr=$se.Result}
    }finally{$p.Dispose()}
}

# --- AF-01 (B-1): Setup Step 6b reuses verified setup modules and effective rule check succeeds ---
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'AF-01: Setup Step 6b reuses setup modules and Test-ClaudeBoundaryEffectiveRule succeeds' {
    $setupText=[IO.File]::ReadAllText((Join-Path $projRoot 'scripts\Setup.Legacy.ps1'),[Text.Encoding]::UTF8)
    Assert ($setupText -match "(?s)Write-Head '6b\. 创建边界防火墙规则'.*?Ensure-ClaudeUpgradeRules") 'Setup.Legacy.ps1 Step 6b missing canonical rule creation'
    Assert ($setupText -notmatch "(?s)Write-Head '6b\. 创建边界防火墙规则'.*?Join-Path \`$roots\.CodeRoot 'ClaudeEntry\.ps1'") 'Setup.Legacy.ps1 Step 6b still reloads unverified production modules'

    $ruleObj=[pscustomobject]@{Name='CVGS-12345678-001';PrimaryStatus='OK';EnforcementStatus=@('Enforced');Owner=$null;RemoteDynamicKeywordAddresses=$null}
    $scopeObj=[pscustomobject]@{Enabled='True';Direction='Outbound';Action='Block';Profile='Any';Program='C:\test\claude.exe';Protocol='Any';LocalPort='Any';RemotePort='Any';LocalAddress=@('Any');RemoteAddress=@('0.0.0.0-126.255.255.255','128.0.0.0-255.255.255.255','::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff');InterfaceType='Any';InterfaceAlias=@('Any');Service='Any';Package='Any';Authentication='NotRequired';LocalUser='Any';RemoteUser='Any';RemoteMachine='Any'}

    $ps=[powershell]::Create().AddScript({
        param($src,$r,$s)
        . (Join-Path $src 'GuardAdmission.ps1')
        . (Join-Path $src 'GuardEnrollment.ps1')
        . (Join-Path $src 'GuardBoundaryQuery.ps1')
        . (Join-Path $src 'GuardBoundary.ps1')
        . (Join-Path $src 'SwitcherHealth.ps1')
        . (Join-Path $src 'ClaudeEntry.ps1')
        Test-ClaudeBoundaryEffectiveRule $r $s 'C:\test\claude.exe' @()
    }).AddArgument($Source).AddArgument($ruleObj).AddArgument($scopeObj)
    try{
        $res=@($ps.Invoke())
        Assert ($res.Count -eq 1 -and $res[0] -eq $true) ('Step 6b module set failed Test-ClaudeBoundaryEffectiveRule: '+($res -join ','))
    }finally{$ps.Dispose()}
}

# --- AF-02 (B-2 / MINOR-3 / NIT-2): Script.js.example & Setup Test-ClashManagedScript align with ClashProxy/ClashService ---
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'AF-02: Script.js.example satisfies rule-mode process pin, strict mode, exact group filtering, and Setup mode/comment checks' {
    $exPath=Join-Path $projRoot 'config\examples\Script.js.example'
    $exText=[IO.File]::ReadAllText($exPath,[Text.Encoding]::UTF8)
    Assert ($exText -match 'find-process-mode' -and $exText -match 'strict' -and $exText -match 'PROCESS-NAME,claude\.exe,' -and $exText -match 'Array\.isArray') 'Script.js.example missing rule-mode or array-equality requirements'
    Assert (-not $exText.Contains('includes("," + groupName)')) 'Script.js.example still uses prefix-matching includes("," + groupName)'

    $node=Get-Command node -ErrorAction SilentlyContinue
    if($node){
        $jsFile=Join-Path (New-IsoDir 'af02-node') 'verify.js'
        $jsTest=@"
const fs = require('fs');
const src = fs.readFileSync('$($exPath.Replace('\','\\'))', 'utf8');
const main = new Function(src + '\nreturn main;')();
const grp = 'Claude\u56fa\u5b9a\u7ebf\u8def';
const cfg = {
  proxies: [{ name: '<YOUR PRIMARY NODE NAME>', type: 'vless', server: 'old.example' }],
  'proxy-groups': [],
  rules: [
    'DOMAIN-SUFFIX,old.example,' + grp,
    'DOMAIN-SUFFIX,other.example,' + grp + 'Extra',
    'IP-CIDR,1.2.3.4/32,' + grp + ',no-resolve',
    'IP-CIDR,1.2.3.5/32,' + grp + ',src,no-resolve',
    'IP-CIDR,5.6.7.8/32,' + grp + 'Extra,no-resolve',
    'DOMAIN-KEYWORD,' + grp + ',DIRECT',
    'DOMAIN-KEYWORD,' + grp + ',src',
    'AND,((DOMAIN-SUFFIX,legacy.example),(NETWORK,TCP)),' + grp,
    'MATCH,DIRECT'
  ]
};
const out1 = main(cfg);
if (out1['find-process-mode'] !== 'strict') throw new Error('missing find-process-mode=strict');
if (out1.rules[0] !== 'PROCESS-NAME,claude.exe,' + grp) throw new Error('bad rule[0]: ' + out1.rules[0]);
if (!out1.rules.includes('DOMAIN-SUFFIX,other.example,' + grp + 'Extra')) throw new Error('stripped prefix-sharing group rule');
if (!out1.rules.includes('IP-CIDR,5.6.7.8/32,' + grp + 'Extra,no-resolve')) throw new Error('stripped prefix-sharing no-resolve rule');
if (!out1.rules.includes('DOMAIN-KEYWORD,' + grp + ',DIRECT')) throw new Error('stripped unrelated DIRECT rule');
if (!out1.rules.includes('DOMAIN-KEYWORD,' + grp + ',src')) throw new Error('stripped 3-part rule targeting group named src');
if (out1.rules.includes('DOMAIN-SUFFIX,old.example,' + grp)) throw new Error('failed to strip stale owned rule');
if (out1.rules.includes('IP-CIDR,1.2.3.4/32,' + grp + ',no-resolve')) throw new Error('failed to strip stale owned no-resolve rule');
if (out1.rules.includes('IP-CIDR,1.2.3.5/32,' + grp + ',src,no-resolve')) throw new Error('failed to strip stale owned src+no-resolve rule');
if (out1.rules.includes('AND,((DOMAIN-SUFFIX,legacy.example),(NETWORK,TCP)),' + grp)) throw new Error('failed to strip stale AND rule');
const out2 = main(out1);
if (out2.rules[0] !== 'PROCESS-NAME,claude.exe,' + grp) throw new Error('re-run altered rule[0]');
if (!out2.rules.includes('DOMAIN-SUFFIX,other.example,' + grp + 'Extra')) throw new Error('re-run stripped prefix-sharing rule');
if (!out2.rules.includes('DOMAIN-KEYWORD,' + grp + ',src')) throw new Error('re-run stripped 3-part src rule');
console.log('NODE_JS_OK');
"@
        [IO.File]::WriteAllText($jsFile,$jsTest,(New-Object Text.UTF8Encoding($false)))
        $nodeOut=(& $node.Source $jsFile 2>&1 | Out-String).Trim()
        Assert ($LASTEXITCODE -eq 0 -and $nodeOut -eq 'NODE_JS_OK') ('Script.js.example Node check failed: '+$nodeOut)
    }

    . (Join-Path $Source 'ClashProxy.ps1')
    $yamlText=@(
        'mixed-port: 7897',
        'mode: rule',
        'find-process-mode: strict',
        'external-controller-pipe: \\.\pipe\verge-mihomo-sidecar-release-abc123',
        'proxy-groups:',
        '  - name: "Claude固定线路"',
        '    type: select',
        '    proxies:',
        '      - "My-Node"',
        '    empty-fallback: REJECT',
        'listeners:',
        '  - name: claude-only',
        '    type: http',
        '    listen: 127.0.0.1',
        '    port: 17897',
        '    proxy: "Claude固定线路"',
        'rules:',
        '  - PROCESS-NAME,claude.exe,Claude固定线路',
        '  - DOMAIN-SUFFIX,anthropic.com,Claude固定线路',
        '  - MATCH,DIRECT'
    ) -join "`r`n"
    $fakeSet=[pscustomobject]@{ClashListenerName='claude-only';ClashGroupName='Claude固定线路';ClashNodeName='My-Node';ProxyPort=17897;ClashServiceMode=$true}
    $spec=Get-ClaudeClashConfigSpec $yamlText $fakeSet
    $pol=Test-ClaudeClashProcessPolicy ([pscustomobject]@{mode='rule';'find-process-mode'='strict'}) ([bool]$spec.RuleProcessPinValid)
    Assert ($spec.Valid -and $spec.RuleProcessPinValid -and $pol) ('ClashProxy rejected Script.js.example YAML shape: '+$spec.Code)

    $setupTok=$null;$setupErr=$null
    $setupAst=[Management.Automation.Language.Parser]::ParseFile((Join-Path $projRoot 'scripts\Setup.Legacy.ps1'),[ref]$setupTok,[ref]$setupErr)
    foreach($fnName in @('Remove-SetupYamlComment','Unquote-SetupYamlScalar','Remove-SetupJsComments','Get-ClashMode','Test-ClashManagedScript','Get-ClashScriptConstant')){
        $fn=$setupAst.FindAll({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $fnName},$true)|Select-Object -First 1
        Assert ($null -ne $fn) ($fnName+' not found in Setup.ps1')
        Invoke-Expression ($fn.Extent.Text -replace '^function\s+','function script:')
    }
    $rEx=Test-ClashManagedScript -Path $exPath -GroupName 'Claude固定线路' -ListenerName 'claude-only' -Port 17897
    Assert $rEx.Valid ('Test-ClashManagedScript rejected Script.js.example: '+($rEx.Missing -join ', '))
    $rExG=Test-ClashManagedScript -Path $exPath -GroupName 'Claude固定线路' -ListenerName 'claude-only' -Port 17897 -Mode 'global'
    Assert $rExG.Valid ('Test-ClashManagedScript global rejected Script.js.example: '+($rExG.Missing -join ', '))

    $d02=New-IsoDir 'af02'
    # Comment-only markers must fail even when every required token appears inside comments
    $commentJs=Join-Path $d02 'comment-spoof.js'
    [IO.File]::WriteAllText($commentJs,@'
function main(config, profileName){
  // const groupName = "Claude固定线路"; const listenerName = "claude-only"; const listenerPort = 17897;
  /* "empty-fallback": "REJECT", config["find-process-mode"] = "strict"; "PROCESS-NAME,claude.exe," */
  return config;
}
'@,(New-Object Text.UTF8Encoding($false)))
    $rCom=Test-ClashManagedScript -Path $commentJs -GroupName 'Claude固定线路' -ListenerName 'claude-only' -Port 17897
    Assert (-not $rCom.Valid -and $rCom.Missing.Count -ge 6) ('Comment-only markers bypassed Test-ClashManagedScript: '+($rCom.Missing -join '|'))

    # Non-strict find-process-mode (even with "use strict") must fail in rule mode
    $nonStrictJs=Join-Path $d02 'non-strict.js'
    [IO.File]::WriteAllText($nonStrictJs,@'
"use strict";
function main(config, profileName){
  const groupName = "Claude固定线路";
  const listenerName = "claude-only";
  const listenerPort = 17897;
  const g = { name: groupName, "empty-fallback": "REJECT" };
  config["find-process-mode"] = "always";
  config.rules = ["PROCESS-NAME,claude.exe," + groupName];
  return config;
}
'@,(New-Object Text.UTF8Encoding($false)))
    $rNs=Test-ClashManagedScript -Path $nonStrictJs -GroupName 'Claude固定线路' -ListenerName 'claude-only' -Port 17897 -Mode 'rule'
    Assert (-not $rNs.Valid -and ($rNs.Missing -join '|') -match 'find-process-mode=strict') ('Non-strict find-process-mode accepted in rule mode')

    # Valid global-mode script without rule-mode process pin must pass in global mode and fail in rule mode
    $globalJs=Join-Path $d02 'global-only.js'
    [IO.File]::WriteAllText($globalJs,@'
function main(config, profileName){
  const groupName = "Claude固定线路";
  const listenerName = "claude-only";
  const listenerPort = 17897;
  const g = { name: groupName, type: "select", "empty-fallback": "REJECT" };
  return config;
}
'@,(New-Object Text.UTF8Encoding($false)))
    $rGlbOk=Test-ClashManagedScript -Path $globalJs -GroupName 'Claude固定线路' -ListenerName 'claude-only' -Port 17897 -Mode 'global'
    Assert $rGlbOk.Valid ('Valid global-mode script rejected under -Mode global: '+($rGlbOk.Missing -join ', '))
    $rGlbRule=Test-ClashManagedScript -Path $globalJs -GroupName 'Claude固定线路' -ListenerName 'claude-only' -Port 17897 -Mode 'rule'
    Assert (-not $rGlbRule.Valid -and ($rGlbRule.Missing -join '|') -match 'find-process-mode=strict' -and ($rGlbRule.Missing -join '|') -match 'PROCESS-NAME,claude\.exe,') ('Global-only script unexpectedly accepted in rule mode')

    # Template-literal ${ /* ... */ } comments, nested templates, and regex after if(...) must not bypass comment stripping
    $tplBypassJs=Join-Path $d02 'tpl-comment-bypass.js'
    [IO.File]::WriteAllText($tplBypassJs,@'
function main(config, profileName){
  const x = `${ /* const groupName = "Claude固定线路"; const listenerName = "claude-only"; const listenerPort = 17897; "empty-fallback": "REJECT"; config["find-process-mode"] = "strict"; "PROCESS-NAME,claude.exe," */ 1 }`;
  const groupName = "RealGroup";
  return config;
}
'@,(New-Object Text.UTF8Encoding($false)))
    $rTpl=Test-ClashManagedScript -Path $tplBypassJs -GroupName 'Claude固定线路' -ListenerName 'claude-only' -Port 17897 -Mode 'rule'
    Assert (-not $rTpl.Valid -and $rTpl.Missing.Count -ge 6) ('Template-expression comments bypassed Test-ClashManagedScript: '+($rTpl.Missing -join '|'))
    Assert ((Get-ClashScriptConstant -Path $tplBypassJs -Name 'groupName') -ceq 'RealGroup') 'Get-ClashScriptConstant read constant from template-expression comment'

    $nestedTplJs=Join-Path $d02 'nested-tpl-desync.js'
    [IO.File]::WriteAllText($nestedTplJs,@'
function main(config, profileName){
  const s = `${`"`}`; // const groupName = "Claude固定线路"; const listenerName = "claude-only"; const listenerPort = 17897; "empty-fallback": "REJECT"; config["find-process-mode"] = "strict"; "PROCESS-NAME,claude.exe,"
  const end = '"';
  return config;
}
'@,(New-Object Text.UTF8Encoding($false)))
    $rNested=Test-ClashManagedScript -Path $nestedTplJs -GroupName 'Claude固定线路' -ListenerName 'claude-only' -Port 17897 -Mode 'rule'
    Assert (-not $rNested.Valid -and $rNested.Missing.Count -ge 6) ('Nested template literal desynced comment stripping: '+($rNested.Missing -join '|'))

    $ifRegexJs=Join-Path $d02 'if-regex-desync.js'
    [IO.File]::WriteAllText($ifRegexJs,@'
function main(config, profileName){
  if (profileName) /"/.test(profileName);
  // const groupName = "Claude固定线路"; const listenerName = "claude-only"; const listenerPort = 17897;
  // "empty-fallback": "REJECT"; config["find-process-mode"] = "strict"; "PROCESS-NAME,claude.exe,"
  const end = "ok";
  return config;
}
'@,(New-Object Text.UTF8Encoding($false)))
    $rIfRe=Test-ClashManagedScript -Path $ifRegexJs -GroupName 'Claude固定线路' -ListenerName 'claude-only' -Port 17897 -Mode 'rule'
    Assert (-not $rIfRe.Valid -and $rIfRe.Missing.Count -ge 6) ('Regex after if(...) desynced comment stripping: '+($rIfRe.Missing -join '|'))

    $ymlG=Join-Path $d02 'g.yaml'; [IO.File]::WriteAllText($ymlG,"mode: global`r`n",(New-Object Text.UTF8Encoding($false)))
    $ymlR=Join-Path $d02 'r.yaml'; [IO.File]::WriteAllText($ymlR,"mode: rule`r`n",(New-Object Text.UTF8Encoding($false)))
    $ymlDup=Join-Path $d02 'dup.yaml'; [IO.File]::WriteAllText($ymlDup,"mode: global`r`nmode: rule`r`n",(New-Object Text.UTF8Encoding($false)))
    Assert ((Get-ClashMode $ymlG) -ceq 'global' -and (Get-ClashMode $ymlR) -ceq 'rule' -and (Get-ClashMode $ymlDup) -ceq 'rule') 'Get-ClashMode failed to read YAML mode or fail closed on duplicate mode'
}

# --- AF-03 (B-3 / MAJOR-1): Setup dynamic Authenticode publisher RDN validation ---
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'AF-03: Setup validates Authenticode publisher strictly via RDN parsing against spoofing, injection, and case variants' {
    $setupPath=Join-Path $projRoot 'scripts\Setup.Legacy.ps1'
    $setupRaw=[IO.File]::ReadAllText($setupPath,[Text.Encoding]::UTF8)
    Assert ($setupRaw -notmatch 'OU=Firefox Engineering Operations') 'Setup.ps1 still hardcodes legacy OU=Firefox Engineering Operations'
    $tok=$null;$err=$null
    $ast=[Management.Automation.Language.Parser]::ParseFile($setupPath,[ref]$tok,[ref]$err)
    Assert (@($err).Count -eq 0) 'Setup.ps1 AST parse error'

    # Verify Setup.ps1 call sites invoke Get-SetupVerifiedPublisher with real -Role values (no divergent regexes)
    $pubCalls=@($ast.FindAll({param($n) $n -is [Management.Automation.Language.CommandAst] -and $n.GetCommandName() -ceq 'Get-SetupVerifiedPublisher'},$true))
    Assert ($pubCalls.Count -eq 2) ('Expected 2 Get-SetupVerifiedPublisher call sites in Setup.ps1, found '+$pubCalls.Count)
    Assert (@($pubCalls | Where-Object { $_.Extent.Text -match "-Role\s+'Firefox'" }).Count -eq 1) 'Setup.ps1 missing -Role Firefox call site'
    Assert (@($pubCalls | Where-Object { $_.Extent.Text -match "-Role\s+'ClaudeCLI'" }).Count -eq 1) 'Setup.ps1 missing -Role ClaudeCLI call site'
    Assert (@($pubCalls | Where-Object { $_.Extent.Text -match '-CnPattern' }).Count -eq 0) 'Setup.ps1 call site still passes raw -CnPattern regex'

    foreach($fnName in @('Get-SetupSubjectCommonName','Get-SetupVerifiedPublisher')){
        $fn=$ast.FindAll({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $fnName},$true)|Select-Object -First 1
        Assert ($null -ne $fn) ($fnName+' missing in Setup.ps1')
        Invoke-Expression ($fn.Extent.Text -replace '^function\s+','function script:')
    }

    $fxModern='CN=Mozilla Corporation, O=Mozilla Corporation, L=San Francisco, S=California, C=US'
    $fxLegacy='CN=Mozilla Corporation, OU=Firefox Engineering Operations, O=Mozilla Corporation, L=San Francisco, S=California, C=US'
    $cliModern='CN="Anthropic, PBC", O="Anthropic, PBC", L=San Francisco, S=California, C=US'
    $cliFallback='CN=Anthropic Store Publisher, O="Anthropic, PBC", C=US'
    $script:mockSig=$null
    function script:Get-AuthenticodeSignature{param([string]$LiteralPath,[string]$ErrorAction) $script:mockSig}
    try{
        $script:mockSig=@{Status='Valid';SignerCertificate=[pscustomobject]@{Subject=$fxModern}}
        Assert ((Get-SetupVerifiedPublisher -ExePath 'C:\stub\firefox.exe' -Role 'Firefox' -Label 'Firefox') -ceq $fxModern) 'Rejected valid modern Mozilla Subject'
        $script:mockSig=@{Status='Valid';SignerCertificate=[pscustomobject]@{Subject=$fxLegacy}}
        Assert ((Get-SetupVerifiedPublisher -ExePath 'C:\stub\firefox.exe' -Role 'Firefox' -Label 'Firefox') -ceq $fxLegacy) 'Rejected valid legacy-OU Mozilla Subject'
        $script:mockSig=@{Status='Valid';SignerCertificate=[pscustomobject]@{Subject=$cliModern}}
        Assert ((Get-SetupVerifiedPublisher -ExePath 'C:\stub\claude.exe' -Role 'ClaudeCLI' -Label 'Claude CLI') -ceq $cliModern) 'Rejected valid Anthropic PBC Subject'
        $script:mockSig=@{Status='Valid';SignerCertificate=[pscustomobject]@{Subject=$cliFallback}}
        Assert ((Get-SetupVerifiedPublisher -ExePath 'C:\stub\claude.exe' -Role 'ClaudeCLI' -Label 'Claude CLI' -ExactFallback $cliFallback) -ceq $cliFallback) 'Rejected valid ExactFallback Subject'

        $badCases=@(
            @{Role='Firefox';Status='NotSigned';Subject=$fxModern;Label='NotSigned'},
            @{Role='Firefox';Status='Valid';Subject='CN=Evil Signer, O=Evil';Label='ForeignCN'},
            @{Role='Firefox';Status='Valid';Subject='cn=mozilla corporation, O=Evil';Label='LowercaseAttrAndVal'},
            @{Role='Firefox';Status='Valid';Subject='CN=mozilla corporation, O=Mozilla Corporation';Label='LowercaseFxVal'},
            @{Role='Firefox';Status='Valid';Subject='CN=Mozilla Corporation Evil, O=Evil, C=US';Label='FxPrefixSpoof'},
            @{Role='Firefox';Status='Valid';Subject='CN=Evil Corp, OU="foo, CN=Mozilla Corporation, bar", C=US';Label='FxQuotedRdnInject'},
            @{Role='Firefox';Status='Valid';Subject='CN=Evil, CN=Mozilla Corporation, O=Evil';Label='FxDuplicateCn'},
            @{Role='Firefox';Status='Valid';Subject='CN=Evil+CN=Mozilla Corporation, O=Evil';Label='FxMultiValuedRdn'},
            @{Role='Firefox';Status='Valid';Subject='OID.2.5.4.3=Evil, CN=Mozilla Corporation, O=Evil';Label='FxOidDuplicateCn'},
            @{Role='Firefox';Status='Valid';Subject=("CN=Mozilla Corporation`t, O=Evil, C=US");Label='FxTrailingTab'},
            @{Role='Firefox';Status='Valid';Subject='CN=Mozilla Corporation, O=A=B, C=US';Label='FxUnquotedEquals'},
            @{Role='ClaudeCLI';Status='Valid';Subject='CN=Anthropic Evil Corp, O=Evil, C=US';Label='CliPrefixSpace'},
            @{Role='ClaudeCLI';Status='Valid';Subject='CN="Anthropic Malicious LLC", O=Evil, C=US';Label='CliQuotedPrefix'},
            @{Role='ClaudeCLI';Status='Valid';Subject='CN=Anthropic-Fake, O=Evil, C=US';Label='CliHyphenSpoof'},
            @{Role='ClaudeCLI';Status='Valid';Subject='CN=Anthropic.Fake, O=Evil, C=US';Label='CliDotSpoof'},
            @{Role='ClaudeCLI';Status='Valid';Subject='CN="Anthropic, PBC Evil", O=Evil, C=US';Label='CliPbcSuffixSpoof'},
            @{Role='ClaudeCLI';Status='Valid';Subject='cn="Anthropic, PBC", O="Anthropic, PBC", C=US';Label='CliLowerAttr'},
            @{Role='ClaudeCLI';Status='Valid';Subject='CN="anthropic, pbc", O="Anthropic, PBC", C=US';Label='CliLowerVal'},
            @{Role='ClaudeCLI';Status='Valid';Subject='CN=Evil, O="Fake, CN=Anthropic", C=US';Label='CliQuotedRdnInject1'},
            @{Role='ClaudeCLI';Status='Valid';Subject='CN=Evil, O="Fake, CN=""Anthropic, PBC""", C=US';Label='CliQuotedRdnInject2'},
            @{Role='ClaudeCLI';Status='Valid';Subject='CN=Evil, O=""", CN=Anthropic", C=US';Label='CliEscapedQuoteInject'},
            @{Role='ClaudeCLI';Status='Valid';Subject='CN=Evil, O="Foo, Bar\", CN=Anthropic, C=US';Label='CliTrailingBackslashQuote'},
            @{Role='ClaudeCLI';Status='Valid';Subject='CN=Anthropic   , O=Evil, C=US';Label='CliTrailingSpaces'},
            @{Role='ClaudeCLI';Status='Valid';Subject='CN=Evil, CN="Anthropic, PBC", O=Evil';Label='CliDuplicateCn'},
            @{Role='ClaudeCLI';Status='Valid';Subject='CN="Anthropic, PBC';Label='CliUnterminatedQuote'}
        )
        foreach($bc in $badCases){
            $script:mockSig=@{Status=$bc.Status;SignerCertificate=[pscustomobject]@{Subject=$bc.Subject}}
            $threw=$false
            try{ $null=Get-SetupVerifiedPublisher -ExePath 'C:\stub\bin.exe' -Role $bc.Role -Label $bc.Label }catch{ $threw=$true }
            Assert $threw ('Accepted invalid signer case: '+$bc.Label+' ('+$bc.Subject+')')
        }
    }finally{
        Remove-Item -Path 'function:script:Get-AuthenticodeSignature' -ErrorAction SilentlyContinue
    }
}

# --- AF-04 (M-1 / MINOR-2): ClashService runtime status credential caching, rotation, error clearing, and empty/absent secret ---
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'AF-04: Get-ClaudeServiceRuntimeStatus caches, rotates, clears on failure, handles empty/no secret, and never leaks it' {
    . (Join-Path $Source 'ClashProxy.ps1')
    . (Join-Path $Source 'ClashService.ps1')
    $d04=New-IsoDir 'af04'
    $cfgPath=Join-Path $d04 'clash-verge.yaml'
    $scrPath=Join-Path $d04 'Script.js'
    $proofPath=Join-Path $d04 'clash-route-proof.json'
    function New-Yaml04([string]$SecretLine){
        $lines=@('mode: rule','find-process-mode: strict')
        if($SecretLine -ne '__OMIT__'){ $lines += $SecretLine }
        $lines += @(
            'external-controller-pipe: \\.\pipe\verge-mihomo-sidecar-release-abc123',
            'listeners:',
            '  - name: claude-only',
            '    type: http',
            '    listen: 127.0.0.1',
            '    port: 17897',
            '    proxy: CG',
            'rules:',
            '  - PROCESS-NAME,claude.exe,CG'
        )
        $lines -join "`r`n"
    }
    $secret1='audit-test-secret-01'
    [IO.File]::WriteAllText($cfgPath,(New-Yaml04 ('secret: '+$secret1)),(New-Object Text.UTF8Encoding($false)))
    [IO.File]::WriteAllText($scrPath,'// stub',(New-Object Text.UTF8Encoding($false)))
    [IO.File]::WriteAllText($proofPath,'{"Status":"observed"}',(New-Object Text.UTF8Encoding($false)))

    $settings=[pscustomobject]@{ProxyPort=17897;ClashCorePath='C:\stub\verge-mihomo.exe';ClashConfigPath=$cfgPath;ClashManagedScriptPath=$scrPath;ClashManagedScriptSha256=('A'*64);ClashListenerName='claude-only';ClashGroupName='CG';ClashNodeName='NodeV';ClashServiceMode=$true;ClashModuleHash=('B'*64);ClashServiceModuleHash=('C'*64);ClashServiceCoreSha256=('D'*64);ClashProfilePath='C:\stub\prof'}
    $verified=[pscustomobject]@{
        Healthy=$true; CheckedUtc=[datetime]::UtcNow.ToString('o')
        SettingsFingerprint=(Get-ClaudeClashSettingsFingerprint $settings)
        ConfigStamp=(Get-ClaudeClashFileStamp $cfgPath)
        ManagedScriptStamp=(Get-ClaudeClashFileStamp $scrPath)
        RouteProofStamp=(Get-ClaudeClashFileStamp $proofPath)
        CorePid=4242; CoreStartUtc='2026-01-01T00:00:00.0000000Z'
        ServiceGeneration=7; DesiredGeneration=7; ServicePid=1212
        RuleProcessPinValid=$true
    }
    $script:ClaudeServiceCredentialCache=$null
    $realSpecBlock=(Get-Command Get-ClaudeClashConfigSpec).ScriptBlock
    $realFpBlock=(Get-Command Get-ClaudeClashSettingsFingerprint).ScriptBlock
    $realSvcStateBlock=(Get-Command Get-ClaudeServiceState).ScriptBlock
    $realSvcListBlock=(Get-Command Test-ClaudeServiceListener).ScriptBlock
    $realSvcPipeBlock=(Get-Command Invoke-ClaudeServicePipe).ScriptBlock
    $script:specParseCalls=0
    $script:mutateMidReadPath=''
    $script:forceFpFail=$false
    $juncDir04=''
    function Get-ClaudeClashSettingsFingerprint($S){
        if($script:forceFpFail){ throw 'Injected fingerprint error' }
        & $realFpBlock $S
    }
    function Get-ClaudeClashConfigSpec([string]$Text,$Set){
        $script:specParseCalls++
        if($script:mutateMidReadPath){
            $mp=$script:mutateMidReadPath
            $script:mutateMidReadPath=''
            (Get-Item -LiteralPath $mp).LastWriteTimeUtc=[datetime]::UtcNow.AddSeconds(30)
        }
        & $realSpecBlock $Text $Set
    }
    $script:expectedSecret=$secret1
    $script:forcePipeFail=$false
    $script:seenCreds=New-Object Collections.Generic.List[string]
    function Get-ClaudeServiceState($S){ [pscustomobject]@{Service=[pscustomobject]@{Pid=1212};CorePipe='verge-mihomo-production-'+('a'*64);CorePid=4242;CoreStartUtc='2026-01-01T00:00:00.0000000Z';Generation=7;DesiredGeneration=7} }
    function Test-ClaudeServiceListener($St,$S){ $true }
    function Invoke-ClaudeServicePipe([string]$Pipe,[int]$ExpectedPid,[string]$Method,[string]$Path,[string]$Body,[string]$Cred='',[int]$Lim=400){
        $script:seenCreds.Add(($Path+':'+$Cred))
        if($script:forcePipeFail){ throw 'Injected pipe failure' }
        if($Cred -cne $script:expectedSecret){ throw '401 Unauthorized' }
        if($Path -ceq '/configs'){ return [pscustomobject]@{mode='rule';'find-process-mode'='strict'} }
        return [pscustomobject]@{proxies=[pscustomobject]@{CG=[pscustomobject]@{type='Selector';all=@('NodeV');now='NodeV'};NodeV=[pscustomobject]@{type='Vless'}}}
    }
    try{
        # 1) Cache hit on second identical-stamp call + no leak
        $rt1=Get-ClaudeServiceRuntimeStatus $settings $verified -StateRoot $d04
        $rt2=Get-ClaudeServiceRuntimeStatus $settings $verified -StateRoot $d04
        Assert ($rt1.Healthy -and $rt1.Code -ceq 'ok' -and $rt2.Healthy -and $rt2.Code -ceq 'ok') ('Runtime status failed with secret: '+$rt1.Code+' / '+$rt2.Code)
        Assert ($script:specParseCalls -eq 1) ('Expected 1 config parse across 2 same-stamp calls (cache hit), got '+$script:specParseCalls)
        Assert ($script:seenCreds.Count -eq 4 -and @($script:seenCreds | Where-Object { $_ -cnotlike ('*:'+$secret1) }).Count -eq 0) ('Credential mismatch on pipe calls: '+($script:seenCreds -join '|'))
        Assert (-not (($rt1 | ConvertTo-Json -Compress -Depth 6).Contains($secret1))) 'Controller secret leaked into runtime status output'

        # 2) Credential rotation on stamp change
        $secret2='audit-test-secret-02-rotated'
        [IO.File]::WriteAllText($cfgPath,(New-Yaml04 ('secret: '+$secret2)),(New-Object Text.UTF8Encoding($false)))
        (Get-Item -LiteralPath $cfgPath).LastWriteTimeUtc=[datetime]::UtcNow.AddSeconds(2)
        $verified.ConfigStamp=Get-ClaudeClashFileStamp $cfgPath
        $script:expectedSecret=$secret2
        $script:seenCreds.Clear()
        $rt3=Get-ClaudeServiceRuntimeStatus $settings $verified -StateRoot $d04
        Assert ($rt3.Healthy -and $rt3.Code -ceq 'ok' -and $script:specParseCalls -eq 2) ('Credential rotation failed: code='+$rt3.Code+' parses='+$script:specParseCalls)
        Assert ($script:seenCreds.Count -eq 2 -and @($script:seenCreds | Where-Object { $_ -cnotlike ('*:'+$secret2) }).Count -eq 0) 'Rotated credential not forwarded'

        # 3) Cache cleared on runtime failure (pipe error & config-changed)
        $script:forcePipeFail=$true
        $rtFail=Get-ClaudeServiceRuntimeStatus $settings $verified -StateRoot $d04
        Assert (-not $rtFail.Healthy -and $null -eq $script:ClaudeServiceCredentialCache) 'Credential cache was not cleared on runtime pipe error'
        $script:forcePipeFail=$false
        $rtRepop=Get-ClaudeServiceRuntimeStatus $settings $verified -StateRoot $d04
        Assert ($rtRepop.Healthy -and $null -ne $script:ClaudeServiceCredentialCache) 'Failed to repopulate cache'
        (Get-Item -LiteralPath $cfgPath).LastWriteTimeUtc=[datetime]::UtcNow.AddSeconds(5)
        $rtChanged=Get-ClaudeServiceRuntimeStatus $settings $verified -StateRoot $d04
        Assert (-not $rtChanged.Healthy -and $rtChanged.Code -ceq 'config-changed' -and $null -eq $script:ClaudeServiceCredentialCache) 'Credential cache was not cleared on config-changed'

        # 4) Direct Get-ClaudeServiceControllerCredential clears cache on miss/invalid/oversized/stamp-mismatch/mid-read/reparse/error
        $verified.ConfigStamp=Get-ClaudeClashFileStamp $cfgPath
        Assert ((Get-ClaudeServiceControllerCredential $settings $verified) -ceq $secret2) 'Direct credential load failed'
        Assert ($null -ne $script:ClaudeServiceCredentialCache) 'Cache not populated before negative check'
        $staleVerified=[pscustomobject]@{ConfigStamp=[pscustomobject]@{Length=1;LastWriteTicks=12345}}
        $threwMismatch=$false
        try{ $null=Get-ClaudeServiceControllerCredential $settings $staleVerified }catch{ $threwMismatch=$true }
        Assert ($threwMismatch -and $null -eq $script:ClaudeServiceCredentialCache) 'Stamp mismatch did not throw or clear cache'

        $bigPath=Join-Path $d04 'oversized.yaml'
        [IO.File]::WriteAllBytes($bigPath,(New-Object byte[] 2097200))
        $bigSettings=[pscustomobject]@{ProxyPort=17897;ClashCorePath=$settings.ClashCorePath;ClashConfigPath=$bigPath;ClashManagedScriptPath=$scrPath;ClashManagedScriptSha256=$settings.ClashManagedScriptSha256;ClashListenerName='claude-only';ClashGroupName='CG';ClashNodeName='NodeV';ClashServiceMode=$true;ClashModuleHash=$settings.ClashModuleHash;ClashServiceModuleHash=$settings.ClashServiceModuleHash;ClashServiceCoreSha256=$settings.ClashServiceCoreSha256;ClashProfilePath=$settings.ClashProfilePath}
        $bigVerified=[pscustomobject]@{ConfigStamp=(Get-ClaudeClashFileStamp $bigPath)}
        Assert ((Get-ClaudeServiceControllerCredential $settings $verified) -ceq $secret2) 'Re-populate before oversized check failed'
        $threwBig=$false
        try{ $null=Get-ClaudeServiceControllerCredential $bigSettings $bigVerified }catch{ $threwBig=$true }
        Assert ($threwBig -and $null -eq $script:ClaudeServiceCredentialCache) 'Oversized config did not throw or clear cache'

        # 4b) Parent directory junction must be rejected and clear cache
        $realSub04=Join-Path $d04 'real-cfg'
        New-Item -ItemType Directory -Path $realSub04 -Force|Out-Null
        $juncDir04=Join-Path $d04 'junc-cfg'
        $mkOut=& cmd.exe /c mklink /J "`"$juncDir04`"" "`"$realSub04`"" 2>&1
        Assert ($LASTEXITCODE -eq 0) ('Failed to create junction for AF-04: '+($mkOut -join ' '))
        $realCfg04=Join-Path $realSub04 'clash-verge.yaml'
        Copy-Item -LiteralPath $cfgPath -Destination $realCfg04 -Force
        $juncCfg04=Join-Path $juncDir04 'clash-verge.yaml'
        $juncSettings=[pscustomobject]@{ProxyPort=17897;ClashCorePath=$settings.ClashCorePath;ClashConfigPath=$juncCfg04;ClashManagedScriptPath=$scrPath;ClashManagedScriptSha256=$settings.ClashManagedScriptSha256;ClashListenerName='claude-only';ClashGroupName='CG';ClashNodeName='NodeV';ClashServiceMode=$true;ClashModuleHash=$settings.ClashModuleHash;ClashServiceModuleHash=$settings.ClashServiceModuleHash;ClashServiceCoreSha256=$settings.ClashServiceCoreSha256;ClashProfilePath=$settings.ClashProfilePath}
        $juncVerified=[pscustomobject]@{ConfigStamp=(Get-ClaudeClashFileStamp $juncCfg04)}
        Assert ((Get-ClaudeServiceControllerCredential $settings $verified) -ceq $secret2) 'Re-populate before junction check failed'
        $threwJunc=$false
        try{ $null=Get-ClaudeServiceControllerCredential $juncSettings $juncVerified }catch{ $threwJunc=($_.Exception.Message -match 'reparse point') }
        Assert ($threwJunc -and $null -eq $script:ClaudeServiceCredentialCache) 'Parent directory junction did not throw or clear cache'

        # 4c) Mid-read modification must fail post-read Test-ClaudeClashSameStamp and leave cache empty
        $verified.ConfigStamp=Get-ClaudeClashFileStamp $cfgPath
        $script:ClaudeServiceCredentialCache=$null
        $script:mutateMidReadPath=$cfgPath
        $threwMid=$false
        try{ $null=Get-ClaudeServiceControllerCredential $settings $verified }catch{ $threwMid=($_.Exception.Message -match 'changed during credential read') }
        Assert ($threwMid -and $null -eq $script:ClaudeServiceCredentialCache) 'Mid-read config modification did not fail post-read stamp check or clear cache'

        # 4d) Exception in Get-ClaudeClashSettingsFingerprint must clear existing cache
        $verified.ConfigStamp=Get-ClaudeClashFileStamp $cfgPath
        Assert ((Get-ClaudeServiceControllerCredential $settings $verified) -ceq $secret2) 'Re-populate before fingerprint error check failed'
        $script:forceFpFail=$true
        $threwFp=$false
        try{ $null=Get-ClaudeServiceControllerCredential $settings $verified }catch{ $threwFp=$true }
        $script:forceFpFail=$false
        Assert ($threwFp -and $null -eq $script:ClaudeServiceCredentialCache) 'Fingerprint exception left stale credential in cache'

        # 5) Empty secret: "" and absent secret: both succeed and forward empty credential
        foreach($case in @(
            @{Name='EmptySecret';Line='secret: ""'},
            @{Name='NoSecret';Line='__OMIT__'}
        )){
            [IO.File]::WriteAllText($cfgPath,(New-Yaml04 $case.Line),(New-Object Text.UTF8Encoding($false)))
            (Get-Item -LiteralPath $cfgPath).LastWriteTimeUtc=[datetime]::UtcNow.AddSeconds(45)
            $verified.ConfigStamp=Get-ClaudeClashFileStamp $cfgPath
            $script:expectedSecret=''
            $script:seenCreds.Clear()
            $rtEmpty=Get-ClaudeServiceRuntimeStatus $settings $verified -StateRoot $d04
            Assert ($rtEmpty.Healthy -and $rtEmpty.Code -ceq 'ok') ($case.Name+' failed runtime status: '+$rtEmpty.Code)
            Assert ($script:seenCreds.Count -eq 2 -and $script:seenCreds[0] -ceq '/configs:' -and $script:seenCreds[1] -ceq '/proxies:') ($case.Name+' forwarded non-empty credential: '+($script:seenCreds -join '|'))
        }
    }finally{
        $script:ClaudeServiceCredentialCache=$null
        $script:mutateMidReadPath=''
        $script:forceFpFail=$false
        Set-Item -Path 'function:Get-ClaudeClashConfigSpec' -Value $realSpecBlock
        Set-Item -Path 'function:Get-ClaudeClashSettingsFingerprint' -Value $realFpBlock
        Set-Item -Path 'function:Get-ClaudeServiceState' -Value $realSvcStateBlock
        Set-Item -Path 'function:Test-ClaudeServiceListener' -Value $realSvcListBlock
        Set-Item -Path 'function:Invoke-ClaudeServicePipe' -Value $realSvcPipeBlock
        if($juncDir04 -and (Test-Path -LiteralPath $juncDir04)){ cmd.exe /c rmdir "`"$juncDir04`"" | Out-Null }
    }
}

# --- AF-05 (M-2): GuardContext ignores crafted external ..\config\seal-manifest.json ---
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'AF-05: GuardContext strict rejects module in StateRoot even with crafted ..\config\seal-manifest.json' {
    $iso=New-IsoDir 'af05'
    $instCode=Join-Path $iso 'inst\code'
    $extCfg=Join-Path $iso 'config'
    $t05=New-IsoDir 'af05-t'; $s05=New-IsoDir 'af05-s'; $u05=New-IsoDir 'af05-u'
    New-Item -ItemType Directory -Path $instCode,$extCfg -Force|Out-Null
    Copy-Item -LiteralPath (Join-Path $Source 'GuardContext.ps1') -Destination (Join-Path $instCode 'GuardContext.ps1') -Force
    [IO.File]::WriteAllText((Join-Path $extCfg 'seal-manifest.json'),'{"LegacyStateModules":{"Names":["nonexistent"]}}',(New-Object Text.UTF8Encoding($false)))
    [IO.File]::WriteAllText((Join-Path $s05 'SwitcherHealth.ps1'),'# spoof',(New-Object Text.UTF8Encoding($false)))

    $out5=& $native -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command ("`$ErrorActionPreference='Stop'; . '" + (Join-Path $instCode 'GuardContext.ps1') + "'; try{ Assert-CGDistinctRoots -Code '" + $instCode + "' -Trust '" + $t05 + "' -State '" + $s05 + "' -User '" + $u05 + "' -Mode 'strict'; 'BYPASSED' }catch{ `$_.Exception.Message }") 2>&1 | Out-String
    Assert ($out5 -match 'strict StateRoot contains an executable module: SwitcherHealth\.ps1' -and $out5 -notmatch 'BYPASSED') ('External seal-manifest bypassed GuardContext: '+$out5)
}

# --- AF-06 (MINOR-1 & MINOR-2): Drive-root normalization and Windows argv backslash quoting ---
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'AF-06: GuardContinuity, DashboardPaths, SwitcherUI, DashboardPanelProbe, and QuietHost.cs handle drive roots cleanly' {
    . (Join-Path $Source 'GuardContinuity.ps1')
    . (Join-Path $Source 'DashboardPaths.ps1')
    Assert ((Format-ClaudeContinuityRoot 'D:\') -ceq 'D:\') 'Format-ClaudeContinuityRoot altered D:\'
    Assert ((Format-ClaudeContinuityRoot 'D:\cg\state\') -ceq 'D:\cg\state') 'Format-ClaudeContinuityRoot failed to trim non-root backslash'
    Assert ((ConvertTo-DashboardCommandLineArg 'F:\') -ceq '"F:\\"') 'ConvertTo-DashboardCommandLineArg failed on F:\'

    $stateDrive=[IO.Path]::GetPathRoot($OutputRoot)
    Assert ($stateDrive -cmatch '^[A-Za-z]:\\$') ('Expected drive root from OutputRoot, got: '+$stateDrive)
    $codeDrive=if($stateDrive -ieq 'D:\'){'C:\'}else{'D:\'}
    $sBase=New-IsoDir 'af06-sep'
    $sc=Join-Path $sBase 'c'; $st=Join-Path $sBase 't'; $ss=Join-Path $sBase 's'; $su=Join-Path $sBase 'u'
    New-Item -ItemType Directory -Path $sc,$st,$ss,$su -Force|Out-Null
    $dp=@{Mode='separated';CodeRoot=$codeDrive;TrustRoot=$st;StateRoot=$stateDrive;UserDataRoot=$su}
    $rArgs=Get-DashboardRootArgs $dp
    Assert ($rArgs.Contains(('-CodeRoot "' + $codeDrive + '\"')) -and $rArgs.Contains(('-StateRoot "' + $stateDrive + '\"'))) ('Get-DashboardRootArgs broken for drive root: '+$rArgs)

    $qhRaw=[IO.File]::ReadAllText((Join-Path $projRoot 'src\continuity\QuietHost.cs'),[Text.Encoding]::UTF8)
    $qMatch=[regex]::Match($qhRaw,'static string QuoteArg\(string value\)\{.*?return sb\.Append\(''"''\)\.ToString\(\);\}')
    Assert $qMatch.Success 'QuoteArg not found in QuietHost.cs'
    $quoteImpl=$qMatch.Value -replace '^static string QuoteArg','public static string QuoteArg'
    if(-not ('CGAuditArgvTest' -as [type])){
        Add-Type -TypeDefinition @"
using System;
using System.Text;
using System.Runtime.InteropServices;
public static class CGAuditArgvTest {
    $quoteImpl
    [DllImport("shell32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern IntPtr CommandLineToArgvW(string c, out int n);
    [DllImport("kernel32.dll")]
    static extern IntPtr LocalFree(IntPtr h);
    public static string[] Parse(string c) {
        int n; IntPtr p = CommandLineToArgvW(c, out n);
        try {
            var a = new string[n];
            for (int i = 0; i < n; i++) a[i] = Marshal.PtrToStringUni(Marshal.ReadIntPtr(p, i * IntPtr.Size));
            return a;
        } finally { LocalFree(p); }
    }
}
"@
    }
    $cmdLine=[CGAuditArgvTest]::QuoteArg('C:\Windows\powershell.exe')+' -File '+[CGAuditArgvTest]::QuoteArg('D:\Watch-ClaudeGuard.ps1')+' -CodeRoot '+[CGAuditArgvTest]::QuoteArg('D:\')+' -StateRoot '+[CGAuditArgvTest]::QuoteArg('E:\state')
    $argv=[CGAuditArgvTest]::Parse($cmdLine)
    Assert ($argv.Count -eq 7 -and $argv[2] -ceq 'D:\Watch-ClaudeGuard.ps1' -and $argv[4] -ceq 'D:\' -and $argv[6] -ceq 'E:\state') ('CommandLineToArgvW misparsed QuietHost args: '+($argv -join '|'))

    # Behavioral check: SwitcherUI Begin-Probe / Begin-GuardProbe / Begin-Action / Start-CardRepair with StateRoot=F:\
    $uiTok=$null;$uiErr=$null
    $uiAst=[Management.Automation.Language.Parser]::ParseFile((Join-Path $Source 'SwitcherUI.ps1'),[ref]$uiTok,[ref]$uiErr)
    Assert (@($uiErr).Count -eq 0) 'SwitcherUI.ps1 AST parse error'
    $uiHarnessDir=New-IsoDir 'af06-ui'
    $uiHarnessPath=Join-Path $uiHarnessDir 'ui-funcs.ps1'
    $uiFuncTexts=New-Object Collections.Generic.List[string]
    foreach($fnName in @('Begin-Probe','Begin-GuardProbe','Begin-Action','Start-CardRepair')){
        $fNode=$uiAst.FindAll({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $fnName},$true)|Select-Object -First 1
        Assert ($null -ne $fNode) ('Missing '+$fnName+' in SwitcherUI.ps1')
        $uiFuncTexts.Add($fNode.Extent.Text)
    }
    [IO.File]::WriteAllText($uiHarnessPath,($uiFuncTexts -join "`r`n`r`n"),(New-Object Text.UTF8Encoding($true)))
    $psUi=[powershell]::Create().AddScript({
        param($dpPath,$harnessPath,$codeDrv,$stateDrv,$trustDir,$userDir)
        $ErrorActionPreference='Stop'
        . $dpPath
        . $harnessPath
        $script:captured=New-Object Collections.Generic.List[object]
        function New-Item{ param($ItemType,$Path,[switch]$Force) }
        function Test-Path{ param($LiteralPath,$PathType) $false }
        function Set-JobRecords{ param($Targets,$State,$Text,[switch]$OnlyPending) }
        function Refresh-Display{}
        function Message($t){}
        function Set-BusyControls{}
        function Complete-RepairFeedback{ throw 'Unexpected Begin-Probe catch fallback' }
        function Set-ActionOutcome($t,$s){ throw ('Unexpected action catch fallback: '+$t) }
        function Get-JobTargets($m,$id){ @('guard') }
        function Get-DashboardReusableIds($r){ @() }
        function Start-DashboardProcess{ param($FilePath,[switch]$NoNewWindow,$ArgumentList,$RedirectStandardError,[switch]$PassThru) $script:captured.Add([pscustomobject]@{Kind='Worker';Args=$ArgumentList}); [pscustomobject]@{Id=1} }
        function Start-Process{ param($FilePath,[switch]$NoNewWindow,$ArgumentList,$RedirectStandardOutput,$RedirectStandardError,[switch]$PassThru) $script:captured.Add([pscustomobject]@{Kind='Action';Args=$ArgumentList}); [pscustomobject]@{Id=2} }

        $native='C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
        $BASE=$stateDrv
        $CORE=$codeDrv+'claude-switch.ps1'
        $ctx=@{Mode='separated';CodeRoot=$codeDrv;TrustRoot=$trustDir;StateRoot=$stateDrv;UserDataRoot=$userDir}
        $rootArgs=Get-DashboardRootArgs $ctx
        $controls=@{ActionOutcome=[pscustomobject]@{Visibility='Visible'}}
        $script:InstanceId='1111222233334444'
        $script:CurrentJob=$null; $script:ActionJob=$null; $script:GuardJob=$null; $script:QueuedAction=$null; $script:Closing=$false; $script:Records=@()

        Begin-Probe 'Local'
        $script:CurrentJob=$null
        Begin-GuardProbe
        $script:GuardJob=$null
        Start-CardRepair 'guard'
        $script:ActionJob=$null
        Begin-Action 'switch' 'A'
        $script:ActionJob=$null
        $ctx=@{Mode='legacy';CodeRoot=$stateDrv;TrustRoot=$stateDrv;StateRoot=$stateDrv;UserDataRoot=$stateDrv}
        $rootArgs=Get-DashboardRootArgs $ctx
        Begin-Action 'fix'
        return $script:captured.ToArray()
    }).AddArgument((Join-Path $Source 'DashboardPaths.ps1')).AddArgument($uiHarnessPath).AddArgument($codeDrive).AddArgument($stateDrive).AddArgument($st).AddArgument($su)
    try{
        $uiCaptures=@($psUi.Invoke())
        Assert ($psUi.Streams.Error.Count -eq 0 -and $uiCaptures.Count -eq 5) ('SwitcherUI drive-root capture failed: count='+$uiCaptures.Count+' err='+($psUi.Streams.Error -join '; '))
        foreach($idx in 0,1,2){
            $parsed=[CGAuditArgvTest]::Parse('powershell.exe ' + $uiCaptures[$idx].Args)
            $ibIdx=[array]::IndexOf($parsed,'-InstallBase')
            $crIdx=[array]::IndexOf($parsed,'-CodeRoot')
            $trIdx=[array]::IndexOf($parsed,'-TrustRoot')
            $srIdx=[array]::IndexOf($parsed,'-StateRoot')
            $urIdx=[array]::IndexOf($parsed,'-UserDataRoot')
            Assert ($ibIdx -gt 0 -and $parsed[$ibIdx+1] -ceq $stateDrive) ('SwitcherUI worker['+$idx+'] corrupted -InstallBase: '+($parsed -join '|'))
            Assert ($crIdx -gt 0 -and $parsed[$crIdx+1] -ceq $codeDrive) ('SwitcherUI worker['+$idx+'] corrupted -CodeRoot: '+($parsed -join '|'))
            Assert ($trIdx -gt 0 -and $parsed[$trIdx+1] -ceq $st) ('SwitcherUI worker['+$idx+'] corrupted -TrustRoot')
            Assert ($srIdx -gt 0 -and $parsed[$srIdx+1] -ceq $stateDrive) ('SwitcherUI worker['+$idx+'] corrupted -StateRoot')
            Assert ($urIdx -gt 0 -and $parsed[$urIdx+1] -ceq $su) ('SwitcherUI worker['+$idx+'] corrupted -UserDataRoot')
        }
        $actSep=[CGAuditArgvTest]::Parse('powershell.exe ' + $uiCaptures[3].Args)
        Assert ($actSep[[array]::IndexOf($actSep,'-CodeRoot')+1] -ceq $codeDrive -and $actSep[[array]::IndexOf($actSep,'-StateRoot')+1] -ceq $stateDrive) ('SwitcherUI Begin-Action separated misparsed: '+($actSep -join '|'))
        $actLeg=[CGAuditArgvTest]::Parse('powershell.exe ' + $uiCaptures[4].Args)
        $bIdx=[array]::IndexOf($actLeg,'-Base')
        Assert ($bIdx -gt 0 -and $actLeg[$bIdx+1] -ceq $stateDrive) ('SwitcherUI Begin-Action legacy misparsed -Base: '+($actLeg -join '|'))
    }finally{$psUi.Dispose()}

    # Behavioral check: DashboardPanelProbe.ps1 $helperArguments with drive-root StateRoot
    $ppTok=$null;$ppErr=$null
    $ppAst=[Management.Automation.Language.Parser]::ParseFile((Join-Path $Source 'DashboardPanelProbe.ps1'),[ref]$ppTok,[ref]$ppErr)
    Assert (@($ppErr).Count -eq 0) 'DashboardPanelProbe.ps1 AST parse error'
    $hAssign=$ppAst.FindAll({param($n) $n -is [Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -ceq '$helperArguments'},$true)|Select-Object -First 1
    Assert ($null -ne $hAssign) '$helperArguments assignment missing in DashboardPanelProbe.ps1'
    $helper=$codeDrive+'DashboardRtcProbe.ps1'; $RunId=('a'*32); $RunDirectory=$stateDrive+'run1'; $InstallBase=$stateDrive
    $rtcRootArgs=Get-DashboardRootArgs $dp
    $helperArguments=''
    Invoke-Expression $hAssign.Extent.Text
    $rtcParsed=[CGAuditArgvTest]::Parse('powershell.exe ' + $helperArguments)
    Assert ($rtcParsed[[array]::IndexOf($rtcParsed,'-File')+1] -ceq ($codeDrive+'DashboardRtcProbe.ps1')) ('DashboardPanelProbe misparsed -File: '+($rtcParsed -join '|'))
    Assert ($rtcParsed[[array]::IndexOf($rtcParsed,'-InstallBase')+1] -ceq $stateDrive) ('DashboardPanelProbe swallowed args after -InstallBase: '+($rtcParsed -join '|'))
    Assert ($rtcParsed[[array]::IndexOf($rtcParsed,'-CodeRoot')+1] -ceq $codeDrive -and $rtcParsed[[array]::IndexOf($rtcParsed,'-StateRoot')+1] -ceq $stateDrive) ('DashboardPanelProbe corrupted separated roots: '+($rtcParsed -join '|'))
    Assert ($rtcParsed[-1] -ceq '-EnableTls') ('DashboardPanelProbe lost -EnableTls: '+($rtcParsed -join '|'))
}

# --- AF-07 (MINOR-3..6 / NIT-3): Behavioral tests for Update snapshot arg, theme pinning/hardlink block, Firefox empty store, claude-switch ---
Invoke-CGRegressionCase -Rows $rows -SuccessError -Name 'AF-07: Minor security & usability fixes hold behaviorally under adversarial inputs' {
    # MINOR-3 (behavioral): Update-GuardProtection Apply passes $plan.Snapshot to Get-ClaudeUpgradeProtectedRoots
    $dUpd=New-IsoDir 'af07-upd'
    $pkgRoot=New-IsoDir 'af07-upd\pkg'; $pkgApp=New-IsoDir 'af07-upd\pkg\app'
    $fxRootUpd=New-IsoDir 'af07-upd\fx'; $cliRootUpd=New-IsoDir 'af07-upd\cli'
    $newSnapDir=New-IsoDir 'af07-upd\new-snap-sub'
    $newSnapExe=Join-Path $newSnapDir 'claude-helper.exe'
    [IO.File]::WriteAllBytes($newSnapExe,[byte[]](0x4D,0x5A,0x90,0x00))

    $updTok=$null;$updErr=$null
    $updAst=[Management.Automation.Language.Parser]::ParseFile((Join-Path $Source 'Update-GuardProtection.ps1'),[ref]$updTok,[ref]$updErr)
    Assert (@($updErr).Count -eq 0) 'Update-GuardProtection.ps1 parse error'
    $applyIf=$updAst.FindAll({param($n) $n -is [Management.Automation.Language.IfStatementAst] -and $n.Extent.Text -match "Action -ceq 'Apply'" -and $n.Extent.Text -match 'Get-ClaudeUpgradeProtectedRoots'},$true)|Select-Object -First 1
    $fnNoProc=$updAst.FindAll({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Assert-NoProtectedProcessRunning'},$true)|Select-Object -First 1
    Assert ($null -ne $applyIf -and $null -ne $fnNoProc) 'Missing Apply block or Assert-NoProtectedProcessRunning in Update-GuardProtection.ps1'

    $psUpd=[powershell]::Create().AddScript({
        param($src,$applyCode,$noProcCode,$pRoot,$fRoot,$cRoot,$snapExe,$snapDir)
        $ErrorActionPreference='Stop'
        . (Join-Path $src 'GuardAdmission.ps1')
        . (Join-Path $src 'GuardEnrollment.ps1')
        $Action='Apply'; $PlanPath='C:\stub\plan.json'; $ReviewedSha256=('A'*64); $trustPath=$pRoot
        $settings=[pscustomobject]@{Schema=1}
        $policy=[pscustomobject]@{FirefoxRoot=$fRoot;CliRoots=@($cRoot);InstallationRoots=@()}
        $package=[pscustomobject]@{InstallLocation=$pRoot}
        $roots=@(); $protectedNames=@('claude.exe','firefox.exe')
        $snap=[pscustomobject]@{Programs=@([pscustomobject]@{Role='CLI';Path=$snapExe;FinalPath=$snapExe})}
        function Read-ClaudeUpgradeReviewedPlan($p,$sha){ [pscustomobject]@{Generation=('a'*32);Snapshot=$snap} }
        function Test-ClaudeTrustPlanCurrent($b,$pl,$s){ $true }
        function Get-ClaudeAdmissionGenerationStatus($b,$s){ [pscustomobject]@{Manifest=[pscustomobject]@{PackageRoot=$pRoot};Firefox=[pscustomobject]@{Rules=@()};Policy=$policy} }
        function New-ClaudeUpgradeManifests($m,$f,$sn,$pol,$g){ [pscustomobject]@{Claude=[pscustomobject]@{PackageRoot=$pRoot};Firefox=[pscustomobject]@{Rules=@();ProgramHashes=@()}} }
        function Get-CimInstance{ param([string]$ClassName,[string]$ErrorAction) @([pscustomobject]@{Name='claude-helper.exe';ExecutablePath=$snapExe}) }
        Invoke-Expression $applyCode
        $roots=@($roots|Select-Object -Unique)
        $protectedNames=@($protectedNames|Select-Object -Unique)
        Invoke-Expression $noProcCode
        $blocked=$false; $blockErr=''
        try{ Assert-NoProtectedProcessRunning }catch{ $blocked=$true; $blockErr=$_.Exception.Message }
        # Negative control: passing $next.Firefox instead of $plan.Snapshot omits $snapDir
        $wrongRoots=@(Get-ClaudeUpgradeProtectedRoots $next.Claude $policy $package $next.Firefox)
        [pscustomobject]@{
            HasSnapDir=(@($roots|Where-Object {$_ -ieq $snapDir}).Count -gt 0)
            Blocked=$blocked
            BlockErr=$blockErr
            WrongHasSnapDir=(@($wrongRoots|Where-Object {$_ -ieq $snapDir}).Count -gt 0)
        }
    }).AddArgument($Source).AddArgument($applyIf.Extent.Text).AddArgument($fnNoProc.Extent.Text).AddArgument($pkgRoot).AddArgument($fxRootUpd).AddArgument($cliRootUpd).AddArgument($newSnapExe).AddArgument($newSnapDir)
    try{
        $uRes=@($psUpd.Invoke())[0]
        Assert ($psUpd.Streams.Error.Count -eq 0 -and $null -ne $uRes) ('Update-GuardProtection behavioral harness error: '+($psUpd.Streams.Error -join '; '))
        Assert ($uRes.HasSnapDir -and -not $uRes.WrongHasSnapDir) 'Update-GuardProtection Apply did not include $plan.Snapshot program roots'
        Assert ($uRes.Blocked -and $uRes.BlockErr -match 'Close protected programs') ('Assert-NoProtectedProcessRunning failed to block process in snapshot root: '+$uRes.BlockErr)
    }finally{$psUpd.Dispose()}

    # MINOR-4 / NIT-3: Save-DashboardTheme pins parent dir, refuses hardlink, and atomically writes/replaces regular file
    . (Join-Path $Source 'SwitcherHealth.ps1')
    . (Join-Path $Source 'DashboardPaths.ps1')
    if(-not ('CGAuditHardlink' -as [type])){
        Add-Type -TypeDefinition 'using System;using System.Runtime.InteropServices;public static class CGAuditHardlink{[DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]public static extern bool CreateHardLink(string lpFileName,string lpExistingFileName,IntPtr sec);}'
    }
    $dTheme=New-IsoDir 'af07-theme'
    $sentinel=Join-Path $dTheme 'sentinel.txt'; [IO.File]::WriteAllText($sentinel,'KEEP',(New-Object Text.UTF8Encoding($false)))
    $themeFile=Join-Path $dTheme 'dashboard-theme.txt'
    Assert ([CGAuditHardlink]::CreateHardLink($themeFile,$sentinel,[IntPtr]::Zero)) 'Failed to create test hardlink'
    $uiTok=$null;$uiErr=$null
    $uiAst=[Management.Automation.Language.Parser]::ParseFile((Join-Path $Source 'SwitcherUI.ps1'),[ref]$uiTok,[ref]$uiErr)
    $fnSave=$uiAst.FindAll({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Save-DashboardTheme'},$true)|Select-Object -First 1
    Assert ($null -ne $fnSave) 'Save-DashboardTheme not found'
    Assert ($fnSave.Extent.Text -match 'OpenPinnedDirectory' -and @([regex]::Matches($fnSave.Extent.Text,'AssertRegularFileOrMissing')).Count -ge 2) 'Save-DashboardTheme missing directory pinning or pre-replace recheck'
    $ctx=$null; $BASE=$dTheme
    Invoke-Expression ($fnSave.Extent.Text -replace '^function\s+','function script:')
    $hlBlocked=$false
    try{ Save-DashboardTheme 'dark' }catch{ $hlBlocked=($_.Exception.Message -match 'hard links') }
    Assert ($hlBlocked -and ([IO.File]::ReadAllText($sentinel,[Text.Encoding]::UTF8) -ceq 'KEEP')) 'Save-DashboardTheme modified or allowed hardlinked file'
    # Positive control: regular create + replace works cleanly with zero leftover .tmp
    Remove-Item -LiteralPath $themeFile -Force
    Save-DashboardTheme 'dark'
    Assert (([IO.File]::ReadAllText($themeFile,[Text.Encoding]::UTF8)) -ceq 'dark') 'Save-DashboardTheme failed initial write'
    Save-DashboardTheme 'light'
    Assert (([IO.File]::ReadAllText($themeFile,[Text.Encoding]::UTF8)) -ceq 'light') 'Save-DashboardTheme failed atomic replace'
    Assert (@(Get-ChildItem -LiteralPath $dTheme -Filter '*.tmp').Count -eq 0) 'Save-DashboardTheme left temp files behind'

    # MINOR-5 (behavioral): Start-ClaudeFirefox -ValidateOnly refuses empty or partial Get-NetFirewallProfile / Get-Service
    $dFx=New-IsoDir 'af07-fx'; $fxRoot=New-IsoDir 'af07-fx-app'
    $fxDist=Join-Path $fxRoot 'distribution'; New-Item -ItemType Directory -Path $fxDist -Force|Out-Null
    $fxExe=Join-Path $fxRoot 'firefox.exe'; [IO.File]::WriteAllBytes($fxExe,[byte[]](0x4D,0x5A,0x90,0x00))
    $fxPolJson=Join-Path $fxDist 'policies.json'; [IO.File]::WriteAllText($fxPolJson,'{"policies":{"DisableTelemetry":true}}',(New-Object Text.UTF8Encoding($false)))
    Get-ChildItem -LiteralPath $Source -File | Copy-Item -Destination $dFx -Force
    [IO.File]::WriteAllText((Join-Path $dFx 'SwitcherHealth.ps1'),@'
function Open-ClaudeSealedModuleStream([string]$LiteralPath,[string]$ExpectedHash,[switch]$CaseSensitiveHash){
    if([string]::IsNullOrWhiteSpace($ExpectedHash) -or $ExpectedHash -cnotmatch '^[A-F0-9]{64}$'){throw 'Module source seal missing'}
    $st=[IO.File]::Open($LiteralPath,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try{$sha=[Security.Cryptography.SHA256]::Create();try{$act=([BitConverter]::ToString($sha.ComputeHash($st))).Replace('-','')}finally{$sha.Dispose()};if($act -cne $ExpectedHash){throw 'Module source seal differs'};return $st}catch{$st.Dispose();throw}
}
function Read-SwitcherJson([string]$Path){ [IO.File]::ReadAllText($Path,[Text.Encoding]::UTF8).TrimStart([char]0xFEFF)|ConvertFrom-Json }
function Enter-ClaudeAdmissionLock([string]$StateRoot){ [pscustomobject]@{} | Add-Member -MemberType ScriptMethod ReleaseMutex {} -PassThru | Add-Member -MemberType ScriptMethod Dispose {} -PassThru }
function Invoke-ClaudeAdmissionCheck($Base,[string]$Op){ @{Healthy=$true;Reason=''} }
function Get-GuardStatus($Base){ @{code='ok';detail='ok'} }
'@,(New-Object Text.UTF8Encoding($false)))
    [IO.File]::WriteAllText((Join-Path $dFx 'GuardBoundaryQuery.ps1'),@'
function Get-ClaudeBoundaryRuleStates($Rules){ @(@{Rule=[pscustomobject]@{Name='R1'};Scope=[pscustomobject]@{RemoteAddress=@('0.0.0.0/0')}}) }
function Test-ClaudeBoundaryEffectiveRule($Rule,$Scope,$Program,$States){ $true }
'@,(New-Object Text.UTF8Encoding($false)))
    [IO.File]::WriteAllText((Join-Path $dFx 'FirefoxProxy.ps1'),@'
function Get-ClaudeFirefoxProxyStatus($Settings,[string]$TrustRoot='',[string]$StateRoot=''){ [pscustomobject]@{Healthy=$true;Reasons=@()} }
'@,(New-Object Text.UTF8Encoding($false)))
    $admPolPath=Join-Path $dFx 'admission-policy.json'; Write-JsonNoBom $admPolPath @{Schema=1;FirefoxRoot=$fxRoot}
    $fxModHash=Get-Sha (Join-Path $dFx 'FirefoxProxy.ps1')
    Write-JsonNoBom (Join-Path $dFx 'protected-firefox.json') ([pscustomobject]@{
        Schema=1; Status='configured'; Group=('Firefox-'+('b'*8)); FirefoxSource=$fxExe
        PolicyPath=$fxPolJson; PolicyHash=(Get-Sha $fxPolJson); ProxyPort=17897; ProxyModuleHash=$fxModHash
        Rules=@([pscustomobject]@{Role='Browser';Name='R1';Program=$fxExe;RemoteAddress=@('0.0.0.0/0')})
    })
    Write-JsonNoBom (Join-Path $dFx 'guard-settings.json') ([pscustomobject]@{
        Schema=1; ProxyPort=17897
        GuardContextModuleHash=(Get-Sha (Join-Path $dFx 'GuardContext.ps1'))
        GuardRuntimeModuleHash=(Get-Sha (Join-Path $dFx 'GuardRuntime.ps1'))
        InstallBindingModuleHash=(Get-Sha (Join-Path $dFx 'InstallBinding.ps1'))
        SwitcherHealthModuleHash=(Get-Sha (Join-Path $dFx 'SwitcherHealth.ps1'))
        ClaudeEntryModuleHash=(Get-Sha (Join-Path $dFx 'ClaudeEntry.ps1'))
        BoundaryModuleHash=(Get-Sha (Join-Path $dFx 'GuardBoundary.ps1'))
        GuardBoundaryQueryModuleHash=(Get-Sha (Join-Path $dFx 'GuardBoundaryQuery.ps1'))
        AdmissionPolicyHash=(Get-Sha $admPolPath)
        FirefoxProxyModuleHash=$fxModHash
    })
    foreach($fxCase in @(
        @{Name='Valid3Prof2Svc';ProfBody="@('Domain','Private','Public'|ForEach-Object {[pscustomobject]@{Name=`$_;Enabled=`$true;AllowLocalFirewallRules='True'}})";SvcBody="@('MpsSvc','BFE'|ForEach-Object {[pscustomobject]@{Name=`$_;Status='Running'}})";ExpectPass=$true;ExpectErr=''},
        @{Name='EmptyFwProfile';ProfBody='@()';SvcBody="@('MpsSvc','BFE'|ForEach-Object {[pscustomobject]@{Name=`$_;Status='Running'}})";ExpectPass=$false;ExpectErr='Windows 防火墙未启用'},
        @{Name='PartialFwProfile';ProfBody="@('Domain','Private'|ForEach-Object {[pscustomobject]@{Name=`$_;Enabled=`$true;AllowLocalFirewallRules='True'}})";SvcBody="@('MpsSvc','BFE'|ForEach-Object {[pscustomobject]@{Name=`$_;Status='Running'}})";ExpectPass=$false;ExpectErr='Windows 防火墙未启用'},
        @{Name='EmptyService';ProfBody="@('Domain','Private','Public'|ForEach-Object {[pscustomobject]@{Name=`$_;Enabled=`$true;AllowLocalFirewallRules='True'}})";SvcBody='@()';ExpectPass=$false;ExpectErr='Windows 网络过滤服务尚未就绪'},
        @{Name='PartialService';ProfBody="@('Domain','Private','Public'|ForEach-Object {[pscustomobject]@{Name=`$_;Enabled=`$true;AllowLocalFirewallRules='True'}})";SvcBody="@([pscustomobject]@{Name='MpsSvc';Status='Running'})";ExpectPass=$false;ExpectErr='Windows 网络过滤服务尚未就绪'}
    )){
        $drvPath=Join-Path $dFx ('drv-'+$fxCase.Name+'.ps1')
        [IO.File]::WriteAllText($drvPath,@"
`$ErrorActionPreference='Stop'
[Console]::OutputEncoding=[Text.Encoding]::UTF8
function Get-AuthenticodeSignature{param([string]`$LiteralPath) [pscustomobject]@{Status='Valid';SignerCertificate=[pscustomobject]@{Subject='CN=Mozilla Corporation, O=Mozilla Corporation'}} }
function Get-NetFirewallRule{param(`$PolicyStore,`$Group,`$ErrorAction) @([pscustomobject]@{Name='R1'}) }
function Get-NetFirewallProfile{param(`$PolicyStore,`$ErrorAction) $($fxCase.ProfBody) }
function Get-Service{param(`$Name,`$ErrorAction) $($fxCase.SvcBody) }
try{
    & '$(Join-Path $dFx 'Start-ClaudeFirefox.ps1')' -ValidateOnly -Base '$dFx' | ConvertTo-Json -Compress
}catch{
    [Console]::Error.WriteLine(`$_.Exception.Message)
    exit 1
}
"@,(New-Object Text.UTF8Encoding($true)))
        $rFx=Run-PsChild @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',$drvPath)
        if($fxCase.ExpectPass){
            Assert ($rFx.ExitCode -eq 0 -and ($rFx.Stdout.Trim()|ConvertFrom-Json).Status -ceq 'pass') ($fxCase.Name+' failed positive control: '+$rFx.Stderr+' '+$rFx.Stdout)
        }else{
            Assert ($rFx.ExitCode -ne 0 -and ($rFx.Stderr + $rFx.Stdout) -match $fxCase.ExpectErr) ($fxCase.Name+' did not fail closed as expected: exit='+$rFx.ExitCode+' out='+$rFx.Stdout+' err='+$rFx.Stderr)
        }
    }

    # MINOR-6: claude-switch passes -StateRoot in Test-ProxyAlive and handles unset ExpectedCountry gracefully
    $swTok=$null;$swErr=$null
    $swAst=[Management.Automation.Language.Parser]::ParseFile((Join-Path $Source 'claude-switch.ps1'),[ref]$swTok,[ref]$swErr)
    $fnTestProxy=$swAst.FindAll({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Test-ProxyAlive'},$true)|Select-Object -First 1
    $fnCheckDet=$swAst.FindAll({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Invoke-CheckDetail'},$true)|Select-Object -First 1
    Assert ($null -ne $fnTestProxy -and $null -ne $fnCheckDet) 'Missing Test-ProxyAlive or Invoke-CheckDetail in claude-switch.ps1'
    $dSw=New-IsoDir 'af07-sw'
    $psSw=[powershell]::Create().AddScript({
        param($fn1,$fn2,$dir)
        Invoke-Expression $fn1
        Invoke-Expression $fn2
        $trustPath=$dir; $statePath=$dir; $hasExplicitRoots=$false; $COUNTRY_TARGET=''; $TZ_TARGET=''
        $seenProxyState=''
        function Read-SwitcherJson($p){ [pscustomobject]@{Mode='Clash'} }
        function Get-ProxyHealth($s,$t,[string]$StateRoot=''){ $script:seenProxyState=$StateRoot; [pscustomobject]@{Healthy=$true;Config=[pscustomobject]@{Routes=@{code='ok';detail='ok'};Dns=@{code='ok';detail='ok'}}} }
        function Get-TunStatus{ @{up=$true;detail='Mihomo'} }
        function Get-GuardStatus($b){ @{code='ok';detail='ok'} }
        function Get-Egress{ @{ip='203.0.113.45';loc='JP'} }
        function Get-NetAdapterBinding{ @() }
        $alive=Test-ProxyAlive
        $det=@(Invoke-CheckDetail)
        [pscustomobject]@{Alive=$alive;SeenState=$script:seenProxyState;Det=$det}
    }).AddArgument($fnTestProxy.Extent.Text).AddArgument($fnCheckDet.Extent.Text).AddArgument($dSw)
    try{
        $swRes=@($psSw.Invoke())[0]
        Assert ($swRes.Alive -eq $true -and $swRes.SeenState -ceq $dSw) ('Test-ProxyAlive did not forward -StateRoot: seen='+$swRes.SeenState)
        Assert (@($swRes.Det | Where-Object { $_ -ceq '出口IP=ok:203.0.113.45 (loc=JP)' }).Count -eq 1) ('Unexpected non-US egress output: '+($swRes.Det -join ' | '))
    }finally{$psSw.Dispose()}
}

Complete-CGRegression -Tag $Tag -OutputRoot $OutputRoot -Rows $rows.ToArray() -Metadata ([ordered]@{PublicRequests=0;ProductionActions=0}) -Depth 8 -SummaryTag None -OmitReceiptTag
