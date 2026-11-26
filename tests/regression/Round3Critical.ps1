param([Parameter(Mandatory=$true)][string]$Source,[Parameter(Mandatory=$true)][string]$OutputRoot,[string]$Tag='round3crit',[string]$SnapshotPath='')
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot '..\..\scripts\Project.ps1')
$OutputRoot=Initialize-CGRegressionOutput $OutputRoot $Tag $Source

$work=Join-Path $OutputRoot 'work'
New-Item -ItemType Directory -Path $work -Force|Out-Null
$native=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'

$rows=New-Object Collections.Generic.List[object]
function Assert($Ok,$Message){if(-not $Ok){throw $Message}}
function Check($Name,[scriptblock]$Body){try{& $Body;$rows.Add([pscustomobject]@{Name=$Name;Passed=$true;Error=''})}catch{$rows.Add([pscustomobject]@{Name=$Name;Passed=$false;Error=$_.Exception.Message})}}
function New-IsoDir([string]$Name){$p=Join-Path $work $Name;New-Item -ItemType Directory -Path $p -Force|Out-Null;$p}
function Get-Sha([string]$Path){(Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash}
function Run-PsChild([string[]]$ArgList){
    $tmpOut=Join-Path $work ('out-'+[guid]::NewGuid().ToString('N')+'.txt')
    $tmpErr=Join-Path $work ('err-'+[guid]::NewGuid().ToString('N')+'.txt')
    $quoted=@($ArgList|ForEach-Object {if($_ -match '[\s"]'){'"'+($_ -replace '"','\"')+'"'}else{$_}}) -join ' '
    $p=Start-Process -FilePath $native -ArgumentList $quoted -NoNewWindow -Wait -PassThru -RedirectStandardOutput $tmpOut -RedirectStandardError $tmpErr
    try{
        $stdout=if(Test-Path -LiteralPath $tmpOut){[IO.File]::ReadAllText($tmpOut,[Text.Encoding]::UTF8)}else{''}
        $stderr=if(Test-Path -LiteralPath $tmpErr){[IO.File]::ReadAllText($tmpErr,[Text.Encoding]::UTF8)}else{''}
        [pscustomobject]@{ExitCode=$p.ExitCode;Stdout=$stdout;Stderr=$stderr}
    }finally{
        Remove-Item -LiteralPath $tmpOut,$tmpErr -Force -ErrorAction SilentlyContinue
    }
}

# --- R3-CRIT-01: route recovery worker envelope carries Nonce/ModuleHash/ContextKey ---
Check 'R3-CRIT-01: Start-ClaudeRouteRecoveryJob envelope carries Nonce, ModuleHash and ContextKey' {
    $file=Join-Path $Source 'GuardRouteRecovery.ps1'
    $tokens=$null;$errors=$null
    $ast=[Management.Automation.Language.Parser]::ParseFile($file,[ref]$tokens,[ref]$errors)
    Assert ($errors.Count -eq 0) 'GuardRouteRecovery parse error'

    $sb=@($ast.FindAll({param($n) $n -is [Management.Automation.Language.ScriptBlockExpressionAst]},$true)) |
        Where-Object { $_.Extent.Text -match '\$envelope=\[ordered\]@\{' } | Select-Object -First 1
    Assert ($null -ne $sb) 'Worker envelope initialiser not found in Start-ClaudeRouteRecoveryJob'
    $text=$sb.Extent.Text
    foreach($field in @('Nonce=$nonce','ModuleHash=$moduleHash','ContextKey=$key')){
        Assert ($text.Contains($field)) ('Worker envelope is missing '+$field)
    }

    . $file
    $started=[datetime]::UtcNow.AddSeconds(-2)
    $now=[datetime]::UtcNow
    $nonce='a'*32; $mod='B'*64; $key='c'*64
    $proof=[pscustomobject]@{Status='observed';CorePid=1;CoreStartUtc='x';ServicePid=2;ServiceGeneration=3;DesiredGeneration=3}
    $good=[pscustomobject]@{
        Status='candidate';Code='candidate-ready';Nonce=$nonce;ModuleHash=$mod;ContextKey=$key
        Proof=$proof;PriorProofHash='';StartedUtc=$started.ToString('o');CompletedUtc=$now.ToString('o')
    }
    Assert (Test-ClaudeRouteRecoveryResult $good $nonce $mod $key $started $now 45) 'Well-formed candidate envelope was rejected'

    foreach($missing in @('Nonce','ModuleHash','ContextKey')){
        $bad=$good.PSObject.Copy()
        $bad.PSObject.Properties.Remove($missing)
        Assert (-not (Test-ClaudeRouteRecoveryResult $bad $nonce $mod $key $started $now 45)) ('Envelope without '+$missing+' was accepted')
    }
}

# --- R3-CRIT-02: Write-CurrentAccount replaces an existing current.txt under PS 5.1 ---
Check 'R3-CRIT-02: claude-switch Write-CurrentAccount replaces existing current.txt (PS 5.1 File.Replace)' {
    $file=Join-Path $Source 'claude-switch.ps1'
    $text=[IO.File]::ReadAllText($file)
    Assert ($text -notmatch '\[IO\.File\]::Replace\([^\r\n]*,\s*\$null\s*\)') 'claude-switch still passes bare $null to File.Replace'

    $iso=New-IsoDir 'r3c02'
    $state=Join-Path $iso 'state'
    New-Item -ItemType Directory -Path $state -Force|Out-Null
    [IO.File]::WriteAllText((Join-Path $state 'current.txt'),'A',(New-Object Text.UTF8Encoding($false)))

    $fnStart=$text.IndexOf('function Write-CurrentAccount')
    Assert ($fnStart -ge 0) 'Write-CurrentAccount not found'
    $fnEnd=$text.IndexOf("`n}",$fnStart)
    Assert ($fnEnd -gt $fnStart) 'Write-CurrentAccount body not delimited'
    $fn=$text.Substring($fnStart,$fnEnd-$fnStart+2)

    $probe=Join-Path $iso 'probe.ps1'
    $probeBody=@"
`$ErrorActionPreference='Stop'
`$CURRENT_FILE=Join-Path '$($state -replace "'","''")' 'current.txt'
$fn
Write-CurrentAccount 'B'
`$afterB=[IO.File]::ReadAllText(`$CURRENT_FILE)
Write-CurrentAccount 'A'
`$afterA=[IO.File]::ReadAllText(`$CURRENT_FILE)
[pscustomobject]@{AfterB=`$afterB;AfterA=`$afterA}|ConvertTo-Json -Compress
"@
    [IO.File]::WriteAllText($probe,$probeBody,(New-Object Text.UTF8Encoding($true)))
    $res=Run-PsChild @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',$probe)
    Assert ($res.ExitCode -eq 0) ('Write-CurrentAccount failed on existing current.txt: '+$res.Stderr.Trim()+' '+$res.Stdout.Trim())
    $parsed=$res.Stdout.Trim()|ConvertFrom-Json
    Assert ($parsed.AfterB -ceq 'B') ('current.txt did not become B, got ['+$parsed.AfterB+']')
    Assert ($parsed.AfterA -ceq 'A') ('current.txt did not return to A, got ['+$parsed.AfterA+']')
    Assert (@(Get-ChildItem -LiteralPath $state -Filter '*.tmp').Count -eq 0) 'Write-CurrentAccount left a temp file behind'
}

# --- R3-CRIT-03: RTC context stays non-strict when all four roots are the same ---
Check 'R3-CRIT-03: New-DashboardRtcContext does not force strict mode for identical roots' {
    $file=Join-Path $Source 'DashboardRtcProbe.ps1'
    $tokens=$null;$errors=$null
    $ast=[Management.Automation.Language.Parser]::ParseFile($file,[ref]$tokens,[ref]$errors)
    Assert ($errors.Count -eq 0) 'DashboardRtcProbe parse error'

    $text=[IO.File]::ReadAllText($file)
    Assert ($text -notmatch '\$script:RtcSeparated=\[bool\]\(\$isRoots\s*-or') 'RtcSeparated still keyed on the parameter set instead of the actual roots'

    $sb=@($ast.FindAll({param($n) $n -is [Management.Automation.Language.ScriptBlockExpressionAst]},$true)) |
        Where-Object { $_.Extent.Text -match '\$script:RtcSeparated=' } | Select-Object -First 1
    Assert ($null -ne $sb) 'RtcSeparated assignment not found'
    # 取完整代码块：$norm 定义 + 四个规范化变量 + RtcSeparated 赋值，缺任一行都无法求值。
    $blockLines=@($sb.Extent.Text -split '\r?\n')
    $normIdx=-1; $sepIdx=-1
    for($i=0;$i -lt $blockLines.Count;$i++){
        if($blockLines[$i] -match '\$norm\s*=\s*\{'){$normIdx=$i}
        if($blockLines[$i] -match '\$script:RtcSeparated='){$sepIdx=$i;break}
    }
    Assert ($normIdx -ge 0 -and $sepIdx -gt $normIdx) 'RtcSeparated block not delimited'
    $assign=($blockLines[$normIdx..$sepIdx] -join "`n")

    $same=New-IsoDir 'r3c03-same'
    $script:RtcSeparated=$null
    $codePath=$same;$trustPath=$same;$statePath=$same;$userPath=$same
    . ([scriptblock]::Create($assign))
    Assert ($script:RtcSeparated -eq $false) 'Identical four roots were treated as separated'

    $other=New-IsoDir 'r3c03-other'
    $script:RtcSeparated=$null
    $codePath=$same;$trustPath=$other;$statePath=$same;$userPath=$same
    . ([scriptblock]::Create($assign))
    Assert ($script:RtcSeparated -eq $true) 'Distinct roots were not treated as separated'

    $script:RtcSeparated=$null
    $codePath=$same;$trustPath=($same+'\');$statePath=$same;$userPath=$same
    . ([scriptblock]::Create($assign))
    Assert ($script:RtcSeparated -eq $false) 'Trailing separator created a phantom separated context'
}

# --- R3-CRIT-04: explicit-proxy mode keeps launch enabled and does not mislabel the TUN card ---
Check 'R3-CRIT-04: explicit proxy (TunRequired=false) keeps CanLaunch true and TUN card actionable' {
    . (Join-Path $Source 'DashboardPanelModel.ps1')
    . (Join-Path $Source 'DashboardModel.ps1')

    $defs=Get-DashboardDefinitions
    function New-Row([string]$Id,[string]$State){
        [pscustomobject]@{Id=$Id;State=$State;Value='v';Summary='s';Evidence=@();Kind='local';CheckedUtc=[datetime]::UtcNow.ToString('o')}
    }
    $base=@(foreach($d in $defs){
        $state=if($d.Id -in @('core','guard','routes')){'pass'}elseif($d.Id -eq 'tun'){'info'}else{'pass'}
        New-Row $d.Id $state
    })

    $summary=Get-DashboardSummary $base
    Assert ($summary.CanLaunch -eq $true) 'CanLaunch stayed false while TUN was merely info (explicit proxy)'

    $broken=@(foreach($row in $base){if($row.Id -eq 'tun'){New-Row 'tun' 'fail'}else{$row}})
    Assert ((Get-DashboardSummary $broken).CanLaunch -eq $false) 'A failed TUN still allowed launch'

    $brokenCore=@(foreach($row in $base){if($row.Id -eq 'core'){New-Row 'core' 'fail'}else{$row}})
    Assert ((Get-DashboardSummary $brokenCore).CanLaunch -eq $false) 'A failed core still allowed launch'

    $pendingTun=@(foreach($row in $base){if($row.Id -eq 'tun'){New-Row 'tun' 'pending'}else{$row}})
    Assert ((Get-DashboardSummary $pendingTun).CanLaunch -eq $false) 'A pending TUN still allowed launch'

    $infoAction=Get-DashboardCardAction 'tun' 'info'
    Assert ($infoAction.Kind -ceq 'Probe') ('TUN info state offered '+$infoAction.Kind+' instead of a re-probe')
    Assert ($infoAction.Label -cne '打开代理设置') 'TUN info state still told the user to open proxy settings'
    $failAction=Get-DashboardCardAction 'tun' 'fail'
    Assert ($failAction.Kind -ceq 'OpenProxy') 'TUN failure no longer offers the proxy settings action'
}

$result=@{Passed=(@($rows|Where-Object {-not $_.Passed}).Count -eq 0);Assertions=$rows.ToArray();PublicRequests=0;ProductionActions=0}
$result|ConvertTo-Json -Depth 8|Set-Content -LiteralPath (Join-Path $OutputRoot ($Tag+'.json')) -Encoding UTF8
$result|Select-Object Passed,@{n='Count';e={$rows.Count}}|ConvertTo-Json -Compress
if(-not $result.Passed){$rows|Where-Object {-not $_.Passed}|ForEach-Object {Write-Output ($_.Name+': '+$_.Error)};exit 1}