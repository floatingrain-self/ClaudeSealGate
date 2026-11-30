# Shared build-time validation. This file never imports a guard entrypoint.
$script:CGProjectRoot=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
function Assert-CGPlainPath([string]$Path){
 $full=[IO.Path]::GetFullPath($Path);$cursor=$full
 while($cursor){
  if(Test-Path -LiteralPath $cursor){$item=Get-Item -LiteralPath $cursor -Force -ErrorAction Stop;if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'Linked path refused'}}
  $parent=[IO.Path]::GetDirectoryName($cursor.TrimEnd('\'));if($parent -ceq $cursor){break};$cursor=$parent
 }
 $full
}
function Resolve-CGChild([string]$Root,[string]$Relative){
 if([IO.Path]::IsPathRooted($Relative) -or $Relative -match '(^|[\\/])\.\.?([\\/]|$)|:'){throw 'Relative path escapes scope'}
 $base=[IO.Path]::GetFullPath($Root).TrimEnd('\')
 $full=[IO.Path]::GetFullPath((Join-Path $base $Relative))
 if(-not $full.StartsWith($base+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'Child outside scope'}
 Assert-CGPlainPath $full
}
function New-CGDirectory([string]$Path){
 $plain=Assert-CGPlainPath $Path
 New-Item -ItemType Directory -Path $plain -Force|Out-Null
 Assert-CGPlainPath $plain
}
function New-CGExclusiveDirectory([string]$Path){
 $plain=Assert-CGPlainPath $Path
 if(-not $plain.StartsWith($script:CGProjectRoot+'\.artifacts\',[StringComparison]::OrdinalIgnoreCase)){throw 'Output outside project artifacts'}
 New-CGDirectory ([IO.Path]::GetDirectoryName($plain))|Out-Null
 if(-not ('CGDirectoryClaim' -as [type])){Add-Type -TypeDefinition @'
using System;using System.Runtime.InteropServices;
public static class CGDirectoryClaim {
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true,EntryPoint="CreateDirectoryW")]
 public static extern bool Create(string path,IntPtr security);
}
'@}
 if(-not [CGDirectoryClaim]::Create($plain,[IntPtr]::Zero)){throw ('Exclusive output allocation failed: '+[Runtime.InteropServices.Marshal]::GetLastWin32Error())}
 Assert-CGPlainPath $plain
}
function Get-CGHash([string]$Path){(Microsoft.PowerShell.Utility\Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash}
function Read-CGJson([string]$Path){
 $plain=Assert-CGPlainPath $Path;$file=Get-Item -LiteralPath $plain -ErrorAction Stop
 if($file.PSIsContainer -or $file.Length -gt 1048576){throw 'Invalid manifest size'}
 Get-Content -LiteralPath $plain -Raw -Encoding UTF8|ConvertFrom-Json
}
function Write-CGJson([string]$Path,$Value){
 $plain=Assert-CGPlainPath $Path
 $json=$Value|ConvertTo-Json -Depth 12
 $stream=[IO.File]::Open($plain,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read)
 try{$encoding=New-Object Text.UTF8Encoding $true;$bytes=$encoding.GetBytes($json);$bom=$encoding.GetPreamble();$stream.Write($bom,0,$bom.Length);$stream.Write($bytes,0,$bytes.Length);$stream.Flush($true)}finally{$stream.Dispose()}
}
function Get-CGPlainFiles([string]$Directory){
 $pending=New-Object Collections.Generic.Stack[string];$pending.Push((Assert-CGPlainPath $Directory))
 $result=New-Object Collections.Generic.List[object];$dirs=0
 while($pending.Count){
  if(++$dirs -gt 64){throw 'Source directory count exceeded'}
  foreach($item in @(Get-ChildItem -LiteralPath $pending.Pop() -Force -ErrorAction Stop)){
   Assert-CGPlainPath $item.FullName|Out-Null
   # 编辑器/代理工作目录含本机绝对路径且会被自动重建；必须在遍历阶段显式拒绝。
   # .gitignore 只约束 git，不约束文件系统。
   if($item.PSIsContainer -and $item.Name -eq '.perch'){continue}
   if($item.PSIsContainer){$pending.Push($item.FullName)}else{$result.Add($item);if($result.Count -gt 256){throw 'Source file count exceeded'}}
  }
 }
 $result.ToArray()
}
function Get-CGPublicFiles{
 $dirs=@('src','scripts','tests','config','docs');$roots=@('README.md','AGENTS.md','CHANGELOG.md','LICENSE','NOTICE','.gitignore','.gitattributes')
 foreach($item in @(Get-ChildItem -LiteralPath $script:CGProjectRoot -Force)){
  Assert-CGPlainPath $item.FullName|Out-Null
  if($item.Name -in @('.artifacts','dist','local','.git','.perch')){continue}
  if($item.PSIsContainer){if($item.Name -notin $dirs){throw ('Unexpected public root directory: '+$item.Name)};Get-CGPlainFiles $item.FullName}
  else{if($item.Name -notin $roots){throw ('Unexpected public root file: '+$item.Name)};$item}
 }
}
function Test-CGJsonValueEqual {
    <#
    严格 JSON 值语义比较：布尔/数值/字符串/null 互不相等。
    PowerShell 的 -eq 会把 true 和 1 视为相等，不能用于 schema 常量/枚举判定。
    #>
    param($Left,$Right)
    $ln = ($null -eq $Left)
    $rn = ($null -eq $Right)
    if ($ln -or $rn) { return ($ln -and $rn) }
    $lb = ($Left -is [bool]); $rb = ($Right -is [bool])
    if ($lb -or $rb) { return ($lb -and $rb -and ([bool]$Left -eq [bool]$Right)) }
    $ls = ($Left -is [string]); $rs = ($Right -is [string])
    if ($ls -or $rs) {
        # 字符串区分大小写；字符串与数值不相等。
        return ($ls -and $rs -and [string]::Equals([string]$Left,[string]$Right,[StringComparison]::Ordinal))
    }
    $lnum = ($Left -is [int] -or $Left -is [long] -or $Left -is [double] -or $Left -is [decimal] -or $Left -is [int64])
    $rnum = ($Right -is [int] -or $Right -is [long] -or $Right -is [double] -or $Right -is [decimal] -or $Right -is [int64])
    if ($lnum -and $rnum) {
        $ld = [double]$Left; $rd = [double]$Right
        if ([double]::IsNaN($ld) -or [double]::IsNaN($rd)) { return $false }
        if (-not [double]::IsInfinity($ld) -and -not [double]::IsInfinity($rd) -and [math]::Abs($ld) -le 7.9e28 -and [math]::Abs($rd) -le 7.9e28) {
            try { return ([decimal]$Left -eq [decimal]$Right) } catch {}
        }
        return ($ld -eq $rd)
    }
    return $false
}

function Assert-CGSchemaValue {
    <#
    按已声明的 JSON schema 子集校验一个值：type / const / enum / pattern /
    required / minItems / maxItems / properties / items。
    只实现本项目 schema 实际用到的关键字，不引入外部依赖。
    #>
    param($Value,$Schema,[string]$Path='$')

    if ($null -eq $Schema) { return }

    # const：严格 JSON 值语义。布尔/数值/字符串/null 互不相等，
    # 不能用 PowerShell 的宽松 -ne（true -eq 1 为真）。
    if ($Schema.PSObject.Properties['const']) {
        if (-not (Test-CGJsonValueEqual -Left $Value -Right $Schema.const)) {
            throw ('Schema const mismatch at ' + $Path)
        }
    }

    # type
    if ($Schema.PSObject.Properties['type']) {
        $t = [string]$Schema.type
        $ok = switch ($t) {
            'object' { $Value -is [pscustomobject] -or $Value -is [System.Collections.IDictionary] }
            'array'  { $Value -is [array] -or $Value -is [System.Collections.IList] }
            'string' { $Value -is [string] }
            'integer' { ($Value -is [int] -or $Value -is [long] -or $Value -is [int64]) }
            'number' { $Value -is [int] -or $Value -is [long] -or $Value -is [double] -or $Value -is [decimal] }
            'boolean' { $Value -is [bool] }
            default { throw ('Unsupported schema type: ' + $t) }
        }
        if (-not $ok) { throw ('Schema type mismatch at ' + $Path + ' (expected ' + $t + ')') }
    }

    # enum：逐项按 JSON 值语义比较；字符串区分大小写。
    if ($Schema.PSObject.Properties['enum']) {
        $matched = $false
        foreach ($candidate in @($Schema.enum)) {
            if (Test-CGJsonValueEqual -Left $Value -Right $candidate) { $matched = $true; break }
        }
        if (-not $matched) { throw ('Schema enum mismatch at ' + $Path) }
    }

    # pattern：把非字符类中的未转义 $ 转为 \z，避免 .NET 正则放行末尾单个 \n。
    if ($Schema.PSObject.Properties['pattern'] -and $Value -is [string]) {
        $rawPat = [string]$Schema.pattern
        $sb = New-Object Text.StringBuilder
        $esc = $false; $inClass = $false; $classFirst = $false
        for ($pi = 0; $pi -lt $rawPat.Length; $pi++) {
            $ch = $rawPat[$pi]
            if ($esc) { [void]$sb.Append($ch); $esc = $false; $classFirst = $false; continue }
            if ($ch -eq '\') { [void]$sb.Append($ch); $esc = $true; $classFirst = $false; continue }
            if ($ch -eq '[' -and -not $inClass) { $inClass = $true; $classFirst = $true; [void]$sb.Append($ch); continue }
            if ($ch -eq ']' -and $inClass -and -not $classFirst) { $inClass = $false; [void]$sb.Append($ch); continue }
            if ($ch -eq '^' -and $inClass -and $classFirst) { [void]$sb.Append($ch); continue }
            $classFirst = $false
            if ($ch -eq '$' -and -not $inClass) { [void]$sb.Append('\z'); continue }
            [void]$sb.Append($ch)
        }
        if ($Value -cnotmatch $sb.ToString()) { throw ('Schema pattern mismatch at ' + $Path) }
    }

    # array bounds + items
    if ($Schema.PSObject.Properties['minItems'] -and $Value -is [System.Collections.IList]) {
        if ($Value.Count -lt [int]$Schema.minItems) { throw ('Schema minItems violated at ' + $Path) }
    }
    if ($Schema.PSObject.Properties['maxItems'] -and $Value -is [System.Collections.IList]) {
        if ($Value.Count -gt [int]$Schema.maxItems) { throw ('Schema maxItems violated at ' + $Path) }
    }
    if ($Schema.PSObject.Properties['items'] -and $Value -is [System.Collections.IList]) {
        for ($i = 0; $i -lt $Value.Count; $i++) {
            Assert-CGSchemaValue -Value $Value[$i] -Schema $Schema.items -Path ($Path + '[' + $i + ']')
        }
    }

    # object required + properties
    if ($Schema.PSObject.Properties['required']) {
        if ($null -eq $Value) { throw ('Schema object expected at ' + $Path + ', got null') }
        foreach ($name in @($Schema.required)) {
            $has = if ($Value -is [System.Collections.IDictionary]) { $Value.Contains($name) }
                   else { $null -ne $Value.PSObject.Properties[$name] }
            if (-not $has) { throw ('Schema required field missing at ' + $Path + ': ' + $name) }
        }
    }
    if ($Schema.PSObject.Properties['properties']) {
        if ($null -eq $Value) { throw ('Schema object expected at ' + $Path + ', got null') }
        foreach ($prop in $Schema.properties.PSObject.Properties) {
            # 先判存在性再读取 .Value，避免 StrictMode 2.0 在可选字段缺失时直接崩溃；
            # 区分「属性缺失」与「值为 null」：present-null 仍会进入递归由 type/enum 拒绝。
            if ($Value -is [System.Collections.IDictionary]) {
                if ($Value.Contains($prop.Name)) {
                    Assert-CGSchemaValue -Value $Value[$prop.Name] -Schema $prop.Value -Path ($Path + '.' + $prop.Name)
                }
            } else {
                $pObj = $Value.PSObject.Properties[$prop.Name]
                if ($null -ne $pObj) {
                    Assert-CGSchemaValue -Value $pObj.Value -Schema $prop.Value -Path ($Path + '.' + $prop.Name)
                }
            }
        }
    }
}

function Get-CGSourceMap([string]$Root=$script:CGProjectRoot){
 $Root=Assert-CGPlainPath $Root;$map=Read-CGJson (Resolve-CGChild $Root 'config/source-map.json')
 # 按已声明 schema 做实际校验（type/const/enum/pattern/required/bounds），
 # 不只是解析 JSON 或比较数量。
 $schemaPath=Resolve-CGChild $Root 'config/schema/source-map.schema.json'
 if(Test-Path -LiteralPath $schemaPath){
  $schema=Read-CGJson $schemaPath
  Assert-CGSchemaValue -Value $map -Schema $schema -Path 'source-map'
 }
 if($map.Schema -ne 1 -or $map.RuntimeLayout -cne 'flat-neighbors' -or @($map.RuntimeFiles).Count -lt 1){throw 'Unsupported source map'}
 $runtime=@{};$sources=@{}
 foreach($row in @($map.RuntimeFiles)){
  if($row.Source -cnotmatch '^(src|scripts)/[A-Za-z0-9_/-]+\.(ps1|xaml)$' -or $row.Runtime -cnotmatch '^[A-Za-z0-9_-]+\.(ps1|xaml)$' -or $runtime.ContainsKey([string]$row.Runtime) -or $sources.ContainsKey([string]$row.Source)){throw 'Invalid or duplicate source member'}
  if([IO.Path]::GetFileName([string]$row.Source) -cne $row.Runtime -or $row.Sha256 -cnotmatch '^[A-F0-9]{64}$' -or $row.OriginalSha256 -cnotmatch '^[A-F0-9]{64}$'){throw 'Invalid source identity'}
  $path=Resolve-CGChild $Root $row.Source
  if(-not(Test-Path -LiteralPath $path -PathType Leaf) -or (Get-CGHash $path) -cne $row.Sha256){throw 'Source missing or changed'}
  $runtime[$row.Runtime]=$true;$sources[$row.Source.Replace('/','\')]=$true
 }
 if(@($map.RuntimeFiles|Where-Object Runtime -clike '*.ps1').Count -lt 1 -or @($map.RuntimeFiles|Where-Object Runtime -ceq 'Dashboard.xaml').Count -ne 1){throw 'Runtime coverage differs'}
 $hostSpec=$map.Host
 if($hostSpec.Source -cne 'src/continuity/QuietHost.cs' -or $hostSpec.Runtime -cne 'ClaudeGuardWatchdogHost.exe' -or $hostSpec.Sha256 -cnotmatch '^[A-F0-9]{64}$' -or $hostSpec.BudgetMs -isnot [int] -or $hostSpec.BudgetMs -ne 44000 -or $hostSpec.GeneratedBindings -isnot [bool] -or $hostSpec.GeneratedBindings -ne $true){throw 'Unsupported host definition'}
 if((Get-CGHash (Resolve-CGChild $Root $hostSpec.Source)) -cne $hostSpec.Sha256){throw 'Host source changed'}
 $sources[$hostSpec.Source.Replace('/','\')]=$true
 $actual=@(Get-CGPlainFiles (Resolve-CGChild $Root 'src'))
 $toolSource=Resolve-CGChild $Root 'scripts/Get-DependencyEvidence.ps1'
 if(-not(Test-Path -LiteralPath $toolSource -PathType Leaf)){throw 'Unmapped source file'}
 $actual+=Get-Item -LiteralPath $toolSource
 foreach($item in $actual){Assert-CGPlainPath $item.FullName|Out-Null;if(-not $item.PSIsContainer){$rel=$item.FullName.Substring($Root.TrimEnd('\').Length+1);if(-not $sources.ContainsKey($rel)){throw 'Unmapped source file'}}}
 if(@($actual|Where-Object {-not $_.PSIsContainer}).Count -ne $sources.Count){throw 'Source set differs'}
 $map
}
function Get-CGPackage([string]$PackagePath){
 $packages=Resolve-CGChild $script:CGProjectRoot '.artifacts/packages'
 $full=[IO.Path]::GetFullPath($PackagePath)
 if($full -cnotmatch '^[A-Za-z]:\\$'){$full=$full.TrimEnd('\')}
 if([IO.Path]::GetDirectoryName($full) -ine $packages -or [IO.Path]::GetFileName($full) -cnotmatch '^[a-f0-9]{32}$'){throw 'Only project-owned packages accepted'}
 Assert-CGPlainPath $full|Out-Null
 $manifest=Read-CGJson (Resolve-CGChild $full 'package.json')
 if($manifest.Schema -ne 1 -or $manifest.PackageId -cne [IO.Path]::GetFileName($full) -or $manifest.ProductionActions -ne 0 -or @($manifest.Files).Count -lt 2){throw 'Invalid package'}
 $map=Get-CGSourceMap
 if($manifest.SourceMapSha256 -cne (Get-CGHash (Join-Path $script:CGProjectRoot 'config\source-map.json')) -or $manifest.HostSourceSha256 -cne $map.Host.Sha256){throw 'Package source metadata changed'}
 if($manifest.RuntimeRoot -cnotmatch '^[A-Za-z]:\\' -or $manifest.RuntimeRoot -match '[\r\n\x00]' -or [IO.Path]::GetFullPath($manifest.RuntimeRoot) -cne $manifest.RuntimeRoot){throw 'Invalid runtime binding'}
 $binding=Resolve-CGChild $full 'build/Bindings.cs'
 if($manifest.BindingsSha256 -cne (Get-CGHash $binding)){throw 'Package binding metadata changed'}
 $expected=@{};foreach($row in $map.RuntimeFiles){$expected[$row.Runtime]=[string]$row.Sha256};$expected[$map.Host.Runtime]='host'
 $seen=@{};$runtime=Resolve-CGChild $full 'runtime'
 foreach($file in $manifest.Files){
  if(-not $expected.ContainsKey([string]$file.Name) -or $seen.ContainsKey([string]$file.Name) -or $file.Sha256 -cnotmatch '^[A-F0-9]{64}$'){throw 'Invalid package member'}
  if($expected[$file.Name] -cne 'host' -and $file.Sha256 -cne $expected[$file.Name]){throw 'Package source pin differs'}
  if((Get-CGHash (Resolve-CGChild $runtime $file.Name)) -cne $file.Sha256){throw 'Package bytes changed'}
  $seen[$file.Name]=$true
 }
 $items=@(Get-ChildItem -LiteralPath $runtime -Force)
 if($items.Count -ne (@($map.RuntimeFiles).Count+1) -or @($items|Where-Object PSIsContainer).Count -ne 0){throw 'Unexpected runtime members'}
 $hostPath=Join-Path $runtime $map.Host.Runtime
 if(-not(Test-CGGuiHost $hostPath)){throw 'Host is not a Windows GUI executable'}
 # Reflection-only metadata reads do not run Main or type initializers.
 # Cache by actual content hash: CLR cannot load the same reflection-only
 # identity from repeated byte arrays. Each built package has a unique identity.
 if(-not ('CGHostMetadata' -as [type])){Add-Type -TypeDefinition @'
using System;using System.Collections.Generic;using System.Reflection;using System.Security.Cryptography;
public static class CGHostMetadata {
 static readonly Dictionary<string,string[]> Cache=new Dictionary<string,string[]>();
 public static string[] Read(byte[] bytes,string expectedHash){
  string hash;using(var sha=SHA256.Create()){hash=BitConverter.ToString(sha.ComputeHash(bytes)).Replace("-","");}
  if(hash!=expectedHash)throw new InvalidOperationException("Host bytes changed during verification");
  lock(Cache){
   string[] result;if(Cache.TryGetValue(hash,out result))return (string[])result.Clone();
   if(Cache.Count>=128)throw new InvalidOperationException("Metadata read budget reached; use a fresh PowerShell process");
   var type=Assembly.ReflectionOnlyLoad(bytes).GetType("Bindings",true);var flags=BindingFlags.NonPublic|BindingFlags.Static;
    var code=type.GetField("CodeRoot",flags);var state=type.GetField("StateRoot",flags);var watch=type.GetField("ScriptSha256",flags);var budget=type.GetField("BudgetMs",flags);
    if(code==null||state==null||watch==null||budget==null||!code.IsLiteral||!state.IsLiteral||!watch.IsLiteral||!budget.IsLiteral)throw new InvalidOperationException("Host constants missing");
    result=new string[]{(string)code.GetRawConstantValue(),(string)state.GetRawConstantValue(),(string)watch.GetRawConstantValue(),Convert.ToString(budget.GetRawConstantValue(),System.Globalization.CultureInfo.InvariantCulture)};
   Cache.Add(hash,result);return (string[])result.Clone();
  }
 }
}
'@}
 $expectedHostHash=($manifest.Files|Where-Object Name -ceq $map.Host.Runtime).Sha256
 $actual=@([CGHostMetadata]::Read([IO.File]::ReadAllBytes($hostPath),$expectedHostHash))
  $actualCode=$actual[0];$actualState=$actual[1];$actualWatch=$actual[2];$actualBudget=$actual[3]
 $watchHash=Get-CGHash (Join-Path $runtime 'Watch-ClaudeGuard.ps1')
  # RuntimeRoot 是回执中的历史字段：单根构建时必须等于 CodeRoot。
  # 篡改它会破坏「发布包与安装关系可分别核验」的前提。
  if([string]$manifest.RuntimeRoot -cne [string]$manifest.CodeRoot){throw 'Receipt RuntimeRoot differs from CodeRoot'}
  if([string]$manifest.CodeRoot -cnotmatch '^[A-Za-z]:\\' -or [string]$manifest.StateRoot -cnotmatch '^[A-Za-z]:\\'){throw 'Receipt roots are not local absolute paths'}
  if($actualCode -cne $manifest.CodeRoot -or $actualState -cne $manifest.StateRoot -or $actualWatch -cne $watchHash -or $actualBudget -ne $map.Host.BudgetMs){throw 'Compiled host binding differs'}
$expectedBinding='internal static class Bindings { internal const string CodeRoot=@"'+$manifest.CodeRoot.Replace('"','""')+'"; internal const string StateRoot=@"'+$manifest.StateRoot.Replace('"','""')+'"; internal const string ScriptSha256="'+$watchHash+'"; internal const int BudgetMs='+$map.Host.BudgetMs+'; }'
 if(([IO.File]::ReadAllText($binding,(New-Object Text.UTF8Encoding $true))) -cne $expectedBinding){throw 'Generated binding source differs'}
 [pscustomobject]@{Path=$full;Runtime=$runtime;Manifest=$manifest;ManifestHash=(Get-CGHash (Join-Path $full 'package.json'))}
}
function Initialize-CGRegressionOutput([string]$OutputRoot,[string]$Tag,[string]$Source){
 if($Tag -cnotmatch '^[a-z0-9-]{1,80}$'){throw 'Invalid test tag'}
 $out=[IO.Path]::GetFullPath($OutputRoot);if($out -cnotmatch '^[A-Za-z]:\\$'){$out=$out.TrimEnd('\')};$base=$script:CGProjectRoot+'\.artifacts\'
 if(-not $out.StartsWith($base,[StringComparison]::OrdinalIgnoreCase) -or $out.Substring($base.Length) -cnotmatch '^(suites|tests)\\[a-z0-9-]+(\\[A-Za-z0-9_-]+)*$'){throw 'Test output outside project artifact boundary'}
 Assert-CGPlainPath $out|Out-Null
 $sourceFull=[IO.Path]::GetFullPath($Source);if($sourceFull -cnotmatch '^[A-Za-z]:\\$'){$sourceFull=$sourceFull.TrimEnd('\')};$package=Get-CGPackage ([IO.Path]::GetDirectoryName($sourceFull))
 if($sourceFull -ine $package.Runtime){throw 'Test source is not a validated runtime'}
 if(Test-Path -LiteralPath (Join-Path $out ($Tag+'.json'))){throw 'Preserve existing test receipt'}
 if(-not(Test-Path -LiteralPath $out)){New-CGExclusiveDirectory $out|Out-Null}
 $out
}
function Assert-CGStage([string]$Stage,$Package,[string]$StageId){
 $marker=Read-CGJson (Resolve-CGChild $Stage '.claude-guard-stage.json')
 if($marker.Schema -ne 1 -or $marker.StageId -cne $StageId -or $marker.PackageId -cne $Package.Manifest.PackageId -or $marker.PackageManifestSha256 -cne $Package.ManifestHash -or ($marker.Files|ConvertTo-Json -Compress) -cne ($Package.Manifest.Files|ConvertTo-Json -Compress)){throw 'Stage source changed'}
 $items=@(Get-ChildItem -LiteralPath $Stage -Force)
 if($items.Count -ne (@($Package.Manifest.Files).Count+1) -or @($items|Where-Object PSIsContainer).Count -ne 0){throw 'Unexpected stage content'}
 foreach($row in $marker.Files){if((Get-CGHash (Resolve-CGChild $Stage $row.Name)) -cne $row.Sha256){throw 'Stage concurrently modified'}}
}
function Test-CGGuiHost([string]$Path){
 $bytes=[IO.File]::ReadAllBytes($Path)
 if($bytes.Length -lt 256 -or $bytes[0] -ne 77 -or $bytes[1] -ne 90){return $false}
 $pe=[BitConverter]::ToInt32($bytes,60)
 if($pe -lt 64 -or $pe+94 -gt $bytes.Length -or [BitConverter]::ToUInt32($bytes,$pe) -ne 17744){return $false}
 return ([BitConverter]::ToUInt16($bytes,$pe+92) -eq 2)
}
