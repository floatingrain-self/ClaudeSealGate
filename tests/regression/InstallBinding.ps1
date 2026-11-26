param([Parameter(Mandatory=$true)][string]$Source,[Parameter(Mandatory=$true)][string]$OutputRoot,[string]$Tag='test',[string]$SnapshotPath='')
# Artifact-bound test entry: validate all paths before the first write.
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot '..\..\scripts\Project.ps1')
$OutputRoot=Initialize-CGRegressionOutput $OutputRoot $Tag $Source

$ErrorActionPreference='Stop'
. (Join-Path $Source 'InstallBinding.ps1')
$rows=New-Object Collections.Generic.List[object]
function Assert($Ok,$Message){if(-not $Ok){throw $Message}}
function Check($Name,[scriptblock]$Body){try{& $Body;$rows.Add(@{Name=$Name;Passed=$true})}catch{$rows.Add(@{Name=$Name;Passed=$false;Error=$_.Exception.Message})}}

$work=Join-Path $OutputRoot 'roots'
if(-not(Test-Path -LiteralPath $work)){[void][IO.Directory]::CreateDirectory($work)}
function New-Root($Name){$p=Join-Path $work $Name;if(-not(Test-Path -LiteralPath $p)){[void][IO.Directory]::CreateDirectory($p)};return $p}

$c1=New-Root 'code';$t1=New-Root 'trust';$s1=New-Root 'state';$u1=New-Root 'user'
$pkg='a'*32

# --- 正例：合法绑定 ---
$b=$null
Check 'Valid binding is created' {$script:b=New-CGInstallBinding -CodeRoot $c1 -TrustRoot $t1 -StateRoot $s1 -UserDataRoot $u1 -PackageId $pkg -ReleaseId 'rel-1';Assert ($null -ne $script:b) 'binding null'}
Check 'Valid binding passes verification' {$r=Test-CGInstallBinding -Binding $script:b;Assert ($r.Valid -and $r.Code -ceq 'ok') ('code='+$r.Code+' '+$r.Reason)}
Check 'InstallId is 32 hex' {Assert ($script:b.InstallId -cmatch '^[a-f0-9]{32}$') 'InstallId malformed'}
Check 'Generation is 64 hex' {Assert ($script:b.Generation -cmatch '^[a-f0-9]{64}$') 'Generation malformed'}
Check 'BindingDigest is 64 hex' {Assert ($script:b.BindingDigest -cmatch '^[A-F0-9]{64}$') 'Digest malformed'}
Check 'InstallId is stable for same roots' {$b2=New-CGInstallBinding -CodeRoot $c1 -TrustRoot $t1 -StateRoot $s1 -UserDataRoot $u1 -PackageId $pkg -ReleaseId 'rel-1';Assert ($b2.InstallId -ceq $script:b.InstallId) 'InstallId not stable'}

# --- 反例：四根重合 ---
Check 'Identical roots are rejected' {$bad=$false;try{New-CGInstallBinding -CodeRoot $c1 -TrustRoot $c1 -StateRoot $s1 -UserDataRoot $u1 -PackageId $pkg -ReleaseId 'r'|Out-Null}catch{$bad=$true};Assert $bad 'Identical roots accepted'}
Check 'All four roots identical is rejected' {$bad=$false;try{New-CGInstallBinding -CodeRoot $c1 -TrustRoot $c1 -StateRoot $c1 -UserDataRoot $c1 -PackageId $pkg -ReleaseId 'r'|Out-Null}catch{$bad=$true};Assert $bad 'All-identical accepted'}

# --- 反例：格式 ---
Check 'Malformed PackageId is rejected' {$bad=$false;try{New-CGInstallBinding -CodeRoot $c1 -TrustRoot $t1 -StateRoot $s1 -UserDataRoot $u1 -PackageId 'XYZ' -ReleaseId 'r'|Out-Null}catch{$bad=$true};Assert $bad 'Bad PackageId accepted'}
Check 'Malformed ReleaseId is rejected' {$bad=$false;try{New-CGInstallBinding -CodeRoot $c1 -TrustRoot $t1 -StateRoot $s1 -UserDataRoot $u1 -PackageId $pkg -ReleaseId 'bad/rel'|Out-Null}catch{$bad=$true};Assert $bad 'Bad ReleaseId accepted'}

# --- 反例：篡改 ---
Check 'Tampered CodeRoot is detected' {$x=$script:b.PSObject.Copy();$x.CodeRoot='D:\evil';$r=Test-CGInstallBinding -Binding $x;Assert (-not $r.Valid -and $r.Code -ceq 'binding-tampered') ('code='+$r.Code)}
Check 'Tampered InstallId is detected' {$x=$script:b.PSObject.Copy();$x.InstallId=('b'*32);$r=Test-CGInstallBinding -Binding $x;Assert (-not $r.Valid -and $r.Code -ceq 'binding-tampered') ('code='+$r.Code)}
Check 'Tampered Generation is detected' {$x=$script:b.PSObject.Copy();$x.Generation=('c'*64);$r=Test-CGInstallBinding -Binding $x;Assert (-not $r.Valid -and $r.Code -ceq 'binding-tampered') ('code='+$r.Code)}
Check 'Tampered PackageId is detected' {$x=$script:b.PSObject.Copy();$x.PackageId=('d'*32);$r=Test-CGInstallBinding -Binding $x;Assert (-not $r.Valid -and $r.Code -ceq 'binding-tampered') ('code='+$r.Code)}

# --- 反例：缺字段 ---
Check 'Missing field is rejected' {$x=[pscustomobject]@{Schema=1;InstallId=$script:b.InstallId;OwnerSid=$script:b.OwnerSid;ReleaseId='r';Generation=$script:b.Generation;PackageId=$pkg;CodeRoot=$c1;TrustRoot=$t1;StateRoot=$s1;BindingDigest=$script:b.BindingDigest};$r=Test-CGInstallBinding -Binding $x;Assert (-not $r.Valid -and $r.Code -ceq 'binding-incomplete') ('code='+$r.Code)}
Check 'Null binding is rejected' {$r=Test-CGInstallBinding -Binding $null;Assert (-not $r.Valid -and $r.Code -ceq 'binding-missing') ('code='+$r.Code)}
Check 'Wrong schema is rejected' {$x=$script:b.PSObject.Copy();$x.Schema=99;$r=Test-CGInstallBinding -Binding $x;Assert (-not $r.Valid -and $r.Code -ceq 'binding-schema') ('code='+$r.Code)}

# --- 包/用户不匹配 ---
Check 'Package mismatch is rejected' {$r=Test-CGInstallBinding -Binding $script:b -ExpectedPackageId ('f'*32);Assert (-not $r.Valid -and $r.Code -ceq 'binding-package-mismatch') ('code='+$r.Code)}
Check 'Owner mismatch is rejected' {$r=Test-CGInstallBinding -Binding $script:b -ExpectedOwnerSid ('S-1-' + '5-21-' + '999-999-999-999');Assert (-not $r.Valid -and $r.Code -ceq 'binding-owner-mismatch') ('code='+$r.Code)}

# --- 文件读写 ---
Check 'Binding writes and reads back' {$p=Write-CGInstallBinding -StateRoot $s1 -Binding $script:b;Assert (Test-Path -LiteralPath $p) 'file missing';$r=Read-CGInstallBinding -StateRoot $s1;$r2=Read-CGInstallBinding -StateRoot $s1 -ExpectedPackageId $pkg;Assert ($r.Valid -and $r2.Valid) ('read code='+$r.Code)}
Check 'Missing binding file reports missing' {$empty=New-Root 'empty';$r=Read-CGInstallBinding -StateRoot $empty;Assert (-not $r.Valid -and $r.Code -ceq 'binding-missing') ('code='+$r.Code)}
Check 'Refuses to write invalid binding' {$x=$script:b.PSObject.Copy();$x.CodeRoot='D:\evil';$bad=$false;try{Write-CGInstallBinding -StateRoot $s1 -Binding $x|Out-Null}catch{$bad=$true};Assert $bad 'Invalid binding written'}
Check 'Read rejects tampered file' {$s2=New-Root 'tamper';$p=Write-CGInstallBinding -StateRoot $s2 -Binding $script:b;$j=Get-Content -LiteralPath $p -Raw -Encoding UTF8|ConvertFrom-Json;$j.CodeRoot='D:\evil';$j|ConvertTo-Json -Depth 8|Set-Content -LiteralPath $p -Encoding UTF8;$r=Read-CGInstallBinding -StateRoot $s2;Assert (-not $r.Valid -and $r.Code -ceq 'binding-tampered') ('code='+$r.Code)}
Check 'Read rejects oversized file' {$s3=New-Root 'big';$p=Join-Path $s3 'install-binding.json';('x'*70000)|Set-Content -LiteralPath $p -NoNewline -Encoding UTF8;$r=Read-CGInstallBinding -StateRoot $s3;Assert (-not $r.Valid -and $r.Code -ceq 'binding-oversized') ('code='+$r.Code)}

$result=@{Passed=(@($rows|Where-Object {-not $_.Passed}).Count -eq 0);Assertions=$rows.ToArray();ProductionActions=0;PublicRequests=0}
$result|ConvertTo-Json -Depth 8|Set-Content -LiteralPath (Join-Path $OutputRoot ($Tag+'.json')) -Encoding UTF8
$result|Select-Object Passed,@{n='Count';e={$rows.Count}}|ConvertTo-Json -Compress
if(-not $result.Passed){$rows|Where-Object {-not $_.Passed}|ForEach-Object {Write-Output ($_.Name+': '+$_.Error)};exit 1}