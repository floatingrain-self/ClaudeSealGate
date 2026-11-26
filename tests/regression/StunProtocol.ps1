param([Parameter(Mandatory=$true)][string]$Source,[Parameter(Mandatory=$true)][string]$OutputRoot,[string]$Tag='test',[string]$SnapshotPath='')
# Artifact-bound test entry: validate all paths before the first write.
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot '..\..\scripts\Project.ps1')
$OutputRoot=Initialize-CGRegressionOutput $OutputRoot $Tag $Source

$ErrorActionPreference='Stop';$rows=New-Object Collections.Generic.List[object]
function Assert($Condition,$Message){if(-not $Condition){throw $Message}}
function Check($Name,[scriptblock]$Body){try{& $Body;$rows.Add(@{Name=$Name;Passed=$true})}catch{$rows.Add(@{Name=$Name;Passed=$false;Error=$_.Exception.Message})}}
function Reject([scriptblock]$Body){Assert ([bool]('DashboardStun' -as [type])) 'Parser unavailable';$bad=$false;try{&$Body|Out-Null}catch{$bad=$true};Assert $bad 'Invalid frame accepted'}
$helper=Join-Path $Source 'DashboardRtcProbe.ps1';if(Test-Path -LiteralPath $helper){. $helper;Initialize-DashboardRtcNative}
$nonce=[byte[]](0..11);$valid=[byte[]](@(1,1,0,12,33,18,164,66)+@(0..11)+@(0,32,0,8,0,1,44,132,124,170,115,76))
Check 'Binding request is20 bytes with nonce and RFC cookie' {$request=[DashboardStun]::NewRequest($nonce);Assert ($request.Length -eq 20 -and $request[0] -eq 0 -and $request[1] -eq 1 -and $request[4] -eq 33 -and $request[19] -eq 11) 'Request format differs'}
Check 'Valid XOR IPv4 mapping decoded' {$r=[DashboardStun]::Parse($valid,$nonce);Assert ($r.Code -eq 'ok' -and $r.Address -eq '93.184.215.14' -and $r.Port -eq 3478) 'Mapping differs'}
Check 'Wrong transaction rejected' {$bad=[byte[]]$valid.Clone();$bad[8]=99;Reject {[DashboardStun]::Parse($bad,$nonce)}}
Check 'Wrong cookie rejected' {$bad=[byte[]]$valid.Clone();$bad[4]=0;Reject {[DashboardStun]::Parse($bad,$nonce)}}
Check 'Wrong message method rejected' {$bad=[byte[]]$valid.Clone();$bad[1]=2;Reject {[DashboardStun]::Parse($bad,$nonce)}}
Check 'Truncated body rejected' {Reject {[DashboardStun]::Parse([byte[]]$valid[0..30],$nonce)}}
Check 'Declared length mismatch rejected' {$bad=[byte[]]$valid.Clone();$bad[3]=8;Reject {[DashboardStun]::Parse($bad,$nonce)}}
Check 'Misaligned length rejected' {$bad=[byte[]]$valid.Clone();$bad[3]=11;Reject {[DashboardStun]::Parse($bad,$nonce)}}
Check 'Oversized frame rejected' {Reject {[DashboardStun]::Parse((New-Object byte[] 2048),$nonce)}}
Check 'Missing mapped attribute rejected' {$bad=[byte[]]$valid.Clone();$bad[21]=34;Reject {[DashboardStun]::Parse($bad,$nonce)}}
Check 'Malformed XOR attribute rejected' {$bad=[byte[]]$valid.Clone();$bad[23]=7;Reject {[DashboardStun]::Parse($bad,$nonce)}}
Check 'Duplicate mapped attribute rejected' {$bad=[byte[]](@(1,1,0,24,33,18,164,66)+@(0..11)+@($valid[20..31])+@($valid[20..31]));Reject {[DashboardStun]::Parse($bad,$nonce)}}
Check 'STUN error stays distinct from success' {$errorPacket=[byte[]](@(1,17,0,8,33,18,164,66)+@(0..11)+@(0,9,0,4,0,0,4,1));$r=[DashboardStun]::Parse($errorPacket,$nonce);Assert ($r.Code -eq 'stun-error-401' -and -not $r.Address) 'Error interpreted as success'}
$result=[pscustomobject]@{Tag=$Tag;Passed=@($rows|Where-Object {-not $_.Passed}).Count -eq 0;Assertions=$rows.ToArray();NetworkPackets=0};$result|ConvertTo-Json -Depth 6|Set-Content -LiteralPath (Join-Path $OutputRoot ($Tag+'.json')) -Encoding UTF8;$result|Select-Object Tag,Passed,@{n='Count';e={$rows.Count}}|ConvertTo-Json -Compress;if(-not $result.Passed){$rows|Where-Object {-not $_.Passed}|Select-Object -First 3|ForEach-Object {Write-Output ($_.Name+': '+$_.Error)};exit 1}
