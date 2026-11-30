param([Parameter(Mandatory=$true)][string]$Source,[Parameter(Mandatory=$true)][string]$OutputRoot,[string]$Tag='test',[string]$SnapshotPath='')
# Artifact-bound test entry: validate all paths before the first write.
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot '..\..\scripts\Project.ps1')
$OutputRoot=Initialize-CGRegressionOutput $OutputRoot $Tag $Source

$ErrorActionPreference='Stop';. (Join-Path $PSScriptRoot '..\Regression.ps1');$rows=New-Object Collections.Generic.List[object]
function Assert-StunFrameRejected([byte[]]$Frame,[byte[]]$Transaction){
 Assert ([bool]('DashboardStun' -as [type])) 'Parser unavailable'
 try{[void][DashboardStun]::Parse($Frame,$Transaction)}catch [IO.InvalidDataException]{return}
 throw [InvalidOperationException]::new('Invalid frame accepted')
}
$helper=Join-Path $Source 'DashboardRtcProbe.ps1';if(Test-Path -LiteralPath $helper){. $helper;Initialize-DashboardRtcNative}
$nonce=[byte[]](0..11);$valid=[byte[]](@(1,1,0,12,33,18,164,66)+@(0..11)+@(0,32,0,8,0,1,44,132,124,170,115,76))
Invoke-CGRegressionCase -Rows $rows -Name 'Binding request is20 bytes with nonce and RFC cookie' {$request=[DashboardStun]::NewRequest($nonce);Assert ($request.Length -eq 20 -and $request[0] -eq 0 -and $request[1] -eq 1 -and $request[4] -eq 33 -and $request[19] -eq 11) 'Request format differs'}
Invoke-CGRegressionCase -Rows $rows -Name 'Valid XOR IPv4 mapping decoded' {$r=[DashboardStun]::Parse($valid,$nonce);Assert ($r.Code -eq 'ok' -and $r.Address -eq '93.184.215.14' -and $r.Port -eq 3478) 'Mapping differs'}
Invoke-CGRegressionCase -Rows $rows -Name 'Wrong transaction rejected' {$bad=[byte[]]$valid.Clone();$bad[8]=99;Assert-StunFrameRejected $bad $nonce}
Invoke-CGRegressionCase -Rows $rows -Name 'Wrong cookie rejected' {$bad=[byte[]]$valid.Clone();$bad[4]=0;Assert-StunFrameRejected $bad $nonce}
Invoke-CGRegressionCase -Rows $rows -Name 'Wrong message method rejected' {$bad=[byte[]]$valid.Clone();$bad[1]=2;Assert-StunFrameRejected $bad $nonce}
Invoke-CGRegressionCase -Rows $rows -Name 'Truncated body rejected' {Assert-StunFrameRejected ([byte[]]$valid[0..30]) $nonce}
Invoke-CGRegressionCase -Rows $rows -Name 'Declared length mismatch rejected' {$bad=[byte[]]$valid.Clone();$bad[3]=8;Assert-StunFrameRejected $bad $nonce}
Invoke-CGRegressionCase -Rows $rows -Name 'Misaligned length rejected' {$bad=[byte[]]$valid.Clone();$bad[3]=11;Assert-StunFrameRejected $bad $nonce}
Invoke-CGRegressionCase -Rows $rows -Name 'Oversized frame rejected' {Assert-StunFrameRejected (New-Object byte[] 2048) $nonce}
Invoke-CGRegressionCase -Rows $rows -Name 'Missing mapped attribute rejected' {$bad=[byte[]]$valid.Clone();$bad[21]=34;Assert-StunFrameRejected $bad $nonce}
Invoke-CGRegressionCase -Rows $rows -Name 'Malformed XOR attribute rejected' {$bad=[byte[]]$valid.Clone();$bad[23]=7;Assert-StunFrameRejected $bad $nonce}
Invoke-CGRegressionCase -Rows $rows -Name 'Duplicate mapped attribute rejected' {$bad=[byte[]](@(1,1,0,24,33,18,164,66)+@(0..11)+@($valid[20..31])+@($valid[20..31]));Assert-StunFrameRejected $bad $nonce}
Invoke-CGRegressionCase -Rows $rows -Name 'STUN error stays distinct from success' {$errorPacket=[byte[]](@(1,17,0,8,33,18,164,66)+@(0..11)+@(0,9,0,4,0,0,4,1));$r=[DashboardStun]::Parse($errorPacket,$nonce);Assert ($r.Code -eq 'stun-error-401' -and -not $r.Address) 'Error interpreted as success'}
Complete-CGRegression -Tag $Tag -OutputRoot $OutputRoot -Rows $rows.ToArray() -Metadata @{NetworkPackets=0}
