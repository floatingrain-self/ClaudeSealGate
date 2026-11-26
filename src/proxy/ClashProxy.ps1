# Windows PowerShell 5.1. Full checks run at most once per 30 seconds; the heartbeat uses the cached runtime check.
# No controller mutations or public network requests. Never emit config text, controller credentials, or all proxies.
function Get-ClaudeClashSettingsFingerprint($Settings){
 $values=@([string]$Settings.ProxyPort,[string]$Settings.ClashCorePath,[string]$Settings.ClashConfigPath,[string]$Settings.ClashManagedScriptPath,[string]$Settings.ClashManagedScriptSha256,[string]$Settings.ClashListenerName,[string]$Settings.ClashGroupName,[string]$Settings.ClashNodeName,[string]$Settings.ClashServiceMode,[string]$Settings.ClashModuleHash,[string]$Settings.ClashServiceModuleHash,[string]$Settings.ClashServiceCoreSha256,[string]$Settings.ClashProfilePath)
 $sha=[Security.Cryptography.SHA256]::Create()
 try{return ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes(($values|ConvertTo-Json -Compress)))).Replace('-',''))}finally{$sha.Dispose()}
}
function ConvertFrom-ClaudeClashScalar([string]$Text){
 $value=$Text.Trim()
 if($value.StartsWith('"')){$decoded=$value|ConvertFrom-Json -ErrorAction Stop;if($decoded -isnot [string]){throw 'Unsupported YAML scalar'};return $decoded}
 if($value.StartsWith("'")){if(-not $value.EndsWith("'") -or $value.Length -lt 2){throw 'Invalid quoted scalar'};return $value.Substring(1,$value.Length-2).Replace("''","'")}
 if($value -match '[#{}\[\]&*!|>%@\r\n]' -or $value -match ':\s'){throw 'Unsupported YAML scalar'}
 return $value
}
function Test-ClaudeClashRuleProcessPin([string]$Text,[string]$Group){
 try{
  # Only the canonical generated single-document mapping is supported here.
  # Refuse quoted root keys, YAML directives/merges and document boundaries rather
  # than interpreting a different mapping from the core's YAML decoder.
  $lines=$Text -split '\r?\n'
  if(@($lines|Where-Object {$_ -match '^(?:---|\.\.\.|%|<<|["''])'}).Count){return $false}
  $headers=@(0..($lines.Length-1)|Where-Object {$lines[$_] -cmatch '^rules\s*:'})
  if($headers.Count -ne 1 -or $lines[$headers[0]] -cnotmatch '^rules:\s*$' -or [string]::IsNullOrWhiteSpace($Group)){return $false}
  $allowedReject='AND,((NETWORK,udp),(DST-PORT,443)),REJECT';$seenReject=$false
  for($i=$headers[0]+1;$i -lt $lines.Length;$i++){
   $line=$lines[$i]
   if($line -match '^\s*(#.*)?$'){continue}
   if($line -match '^[A-Za-z_][\w-]*\s*:'){return $false}
   if($line -notmatch '^(?:  )?-\s+(.+)$'){return $false}
   $rule=ConvertFrom-ClaudeClashScalar $Matches[1]
   if($rule -ceq ('PROCESS-NAME,claude.exe,'+$Group)){return $true}
   if(-not $seenReject -and $rule -ceq $allowedReject){$seenReject=$true;continue}
   return $false
  }
 }catch{}
 return $false
}
function Test-ClaudeClashProcessPolicy($General,[bool]$RuleProcessPinValid){
 try{return ($General.mode -ceq 'global' -or ($General.mode -ceq 'rule' -and $RuleProcessPinValid -and $General.'find-process-mode' -ceq 'strict'))}catch{return $false}
}
function Get-ClaudeClashConfigSpec([string]$Text,$Settings){
 # This is a fail-closed reader for the small block our extension owns, not a general YAML parser.
 # The generated whole config must separately pass the core's normal configuration validation during deployment.
 try{
   if($Text.Length -gt 2097152 -or $Text.Contains("`t")){throw 'Config outside supported bounds'}
   # 与 Test-ClaudeClashRuleProcessPin 保持同等防护：拒绝文档边界、YAML 指令/合并、
   # 引号根键与键后空格重复键。否则核心的 YAML 解码器可能读到与本解析器不同的映射，
   # 让"受管监听器"检查通过而实际生效的是另一份配置。
   $lines=$Text -split '\r?\n'
   if(@($lines|Where-Object {$_ -match '^(?:---|\.\.\.|%|<<|["''])'}).Count){throw 'Unsupported YAML document form'}
   # 只统计第 0 列起头的键：缩进键属于块内成员，不是根键。
   # 根键按 YAML 语义区分大小写：Port: 与 port: 是两个不同键，不能误判为重复。
   $rootKeys=New-Object 'System.Collections.Generic.Dictionary[string,bool]' ([StringComparer]::Ordinal)
   foreach($l in $lines){
    if($l -match '^([A-Za-z_][\w-]*)\s*:'){ $k=$Matches[1]; if($rootKeys.ContainsKey($k)){throw 'Duplicate root key'}; $rootKeys[$k]=$true }
   }
   $headers=@();$mode=@();$pipe=@();$secret=@()
  for($i=0;$i -lt $lines.Length;$i++){
   if($lines[$i] -cmatch '^listeners:\s*$'){$headers+=@($i)}
   if($lines[$i] -cmatch '^mode:\s*(.*)$'){$mode+=@(ConvertFrom-ClaudeClashScalar $Matches[1])}
   if($lines[$i] -cmatch '^external-controller-pipe:\s*(.*)$'){$pipe+=@(ConvertFrom-ClaudeClashScalar $Matches[1])}
   if($lines[$i] -cmatch '^secret:\s*(.*)$'){$secret+=@(ConvertFrom-ClaudeClashScalar $Matches[1])}
  }
  if($headers.Count -ne 1 -or $mode.Count -ne 1 -or $mode[0] -cnotin @('rule','global') -or ($mode[0] -ceq 'global' -and $Settings.ClashServiceMode -ne $true) -or $pipe.Count -ne 1 -or $secret.Count -gt 1){throw 'Ambiguous controlled configuration'}
  if($pipe[0] -notmatch '^\\\\\.\\pipe\\(verge-mihomo-sidecar-release-[a-z0-9]+)$'){throw 'Unexpected controller pipe'}
  $pipeName=$Matches[1]
  $credential=if($secret.Count){[string]$secret[0]}else{''}
  if($credential.Length -gt 256 -or $credential -match '[\r\n]'){throw 'Unsupported controller credential'}
  $entries=New-Object Collections.Generic.List[object];$entry=$null;$indent=-1;$lastKeyEmpty=$false
  for($i=$headers[0]+1;$i -lt $lines.Length;$i++){
   $line=$lines[$i]
   if($line -match '^\s*(#.*)?$'){continue}
   if($line -match '^(?:---|\.\.\.)(?:\s*(?:#.*)?)?$'){break}
   if($line -match '^[A-Za-z_][\w-]*\s*:'){break}
   if($line -cmatch '^(\s*)-\s+([a-z-]+):\s*(.*)$'){
    $itemIndent=$Matches[1].Length
    if($indent -lt 0 -or $itemIndent -eq $indent){
     if($null -ne $entry){$entries.Add($entry)}
     $indent=$itemIndent
     if($indent -notin @(0,2)){throw 'Unsupported listener indentation'}
     $entry=@{Extra=$false};$lastKeyEmpty=$false
     $k=$Matches[2];$r=$Matches[3]
     if($k -ceq 'users' -and $r.Trim() -eq '[]'){$entry[$k]='[]'}
     else{
      $rc=($r -replace '\s+#.*$','').Trim()
      $lastKeyEmpty=([string]::IsNullOrWhiteSpace($rc))
      $entry[$k]=ConvertFrom-ClaudeClashScalar $r
     }
     continue
    }
    if($itemIndent -lt $indent){throw 'Unsupported listener indentation'}
   }elseif($line -match '^(\s*)-\s*(?:#.*)?$'){
    $itemIndent=$Matches[1].Length
    if($indent -lt 0 -or $itemIndent -eq $indent){
     if($null -ne $entry){$entries.Add($entry)}
     $indent=$itemIndent
     if($indent -notin @(0,2)){throw 'Unsupported listener indentation'}
     $entry=@{Extra=$false};$lastKeyEmpty=$false
     continue
    }
    if($itemIndent -lt $indent){throw 'Unsupported listener indentation'}
   }elseif($line -match '^(\s*)-\s+'){
    if($indent -lt 0 -or $Matches[1].Length -le $indent){throw 'Unsupported listener item format'}
   }
   if($null -eq $entry){throw 'Unsupported listener item'}
   $lineIndent=($line -replace '^(\s*).*$','$1').Length
   # 键名区分大小写：YAML 键是大小写敏感的，`Proxy:` 与 `proxy:` 是两个不同键。
   # 用 -match 会让大写键被当作受管监听器字段，而核心的 YAML 解码器看不到它。
   $pattern='^\s{'+($indent+2)+'}([a-z-]+):\s*(.*)$'
   if($line -cnotmatch $pattern){
    if($lineIndent -gt ($indent+2) -or ($lastKeyEmpty -and $lineIndent -ge ($indent+2))){$entry.Extra=$true;continue}
    throw 'Unsupported listener property'
   }
   $key=$Matches[1];$raw=$Matches[2]
   if($entry.ContainsKey($key)){throw 'Duplicate listener key'}
   if($key -ceq 'users' -and $raw.Trim() -eq '[]'){$entry[$key]='[]';$lastKeyEmpty=$false}
   else{
    $rc=($raw -replace '\s+#.*$','').Trim()
    $lastKeyEmpty=([string]::IsNullOrWhiteSpace($rc))
    $entry[$key]=ConvertFrom-ClaudeClashScalar $raw
   }
  }
  if($null -ne $entry){$entries.Add($entry)}
  $owned=@($entries.ToArray()|Where-Object {$_.ContainsKey('name') -and $_['name'] -ceq [string]$Settings.ClashListenerName})
  if($owned.Count -ne 1){throw 'Dedicated listener missing or duplicated'}
  $e=$owned[0]
  if($e.Extra -or @($e.Keys|Where-Object {$_ -cnotin @('name','type','listen','port','proxy','users','Extra')}).Count -gt 0 -or -not $e.ContainsKey('type') -or $e['type'] -cne 'http' -or -not $e.ContainsKey('listen') -or $e['listen'] -cne '127.0.0.1' -or -not $e.ContainsKey('port') -or [string]$e['port'] -cne [string]$Settings.ProxyPort -or -not $e.ContainsKey('proxy') -or $e['proxy'] -cne [string]$Settings.ClashGroupName){throw 'Dedicated listener differs'}
  # Another listener on this port is ambiguous even if a different address would sometimes allow both binds.
  foreach($le in @($entries.ToArray())){
   if(-not $le.ContainsKey('port')){throw 'Listener missing port'}
   $pv=[string]$le['port']
   if($pv -cnotmatch '^[1-9][0-9]{0,4}$' -or [int]$pv -gt 65535){throw 'Listener port must be canonical decimal'}
  }
  if(@($entries.ToArray()|Where-Object {[int]$_['port'] -eq [int]$Settings.ProxyPort}).Count -ne 1){throw 'Dedicated port duplicated'}
  return [pscustomobject]@{Valid=$true;PipeName=$pipeName;Credential=$credential;RuleProcessPinValid=(Test-ClaudeClashRuleProcessPin $Text $Settings.ClashGroupName)}
 }catch{return [pscustomobject]@{Valid=$false;Code='dedicated-config-unverified'}}
}
function Get-ClaudeClashExactProperty($Object,[string]$Name){
 if($null -eq $Object){return $null}
 foreach($p in $Object.PSObject.Properties){if($p.Name -ceq $Name){return $p}}
 return $null
}
function Test-ClaudeClashRuntimeGroup($Data,$Settings){
 try{
  $groupProperty=Get-ClaudeClashExactProperty $Data.proxies ([string]$Settings.ClashGroupName)
  $nodeProperty=Get-ClaudeClashExactProperty $Data.proxies ([string]$Settings.ClashNodeName)
  if(-not $groupProperty -or -not $nodeProperty){return $false}
  $g=$groupProperty.Value;$n=$nodeProperty.Value;$members=@($g.all)
  $leafNoNow = (-not $n.PSObject.Properties['now']) -or -not $n.now
  $leafNoAll = (-not $n.PSObject.Properties['all']) -or -not $n.all
  return ($g.type -ceq 'Selector' -and $members.Count -eq 1 -and [string]$members[0] -ceq [string]$Settings.ClashNodeName -and [string]$g.now -ceq [string]$Settings.ClashNodeName -and $n.type -ceq 'Vless' -and $leafNoNow -and $leafNoAll -and [string]$Settings.ClashNodeName -cne 'DIRECT')
 }catch{return $false}
}
function Test-ClaudeClashModePolicy([string]$Mode,$Inventory,$Settings){
 # Rule keeps its existing fixed-group boundary. Global accepts only the
 # approved Vless node directly or through that same single-member group.
 $valid=$false;$code='mode-unverified';$chain=@()
 try{
  if(-not(Test-ClaudeClashRuntimeGroup $Inventory $Settings)){throw 'Fixed group differs'}
  if($Mode -ceq 'rule'){$valid=$true;$code='rule-approved'}
  elseif($Mode -ceq 'global'){
   $g=Get-ClaudeClashExactProperty $Inventory.proxies 'GLOBAL'
   if(-not $g -or $g.Value.type -cne 'Selector' -or $g.Value.now -isnot [string]){throw 'Global selection is ambiguous'}
   $selected=[string]$g.Value.now
   if(@($g.Value.all).Count -lt 1 -or @($g.Value.all|Where-Object {$_ -is [string] -and $_ -ceq $selected}).Count -ne 1){throw 'Global selection and inventory disagree'}
   if($selected -ceq [string]$Settings.ClashNodeName){$chain=@('GLOBAL',[string]$Settings.ClashNodeName)}
   elseif($selected -ceq [string]$Settings.ClashGroupName){$chain=@('GLOBAL',[string]$Settings.ClashGroupName,[string]$Settings.ClashNodeName)}
   else{throw 'Global selected an unapproved route'}
   $valid=$true;$code='global-approved'
  }else{throw 'Unsupported runtime mode'}
 }catch{$valid=$false;$code='mode-or-global-route-rejected';$chain=@()}
 [pscustomobject]@{Valid=$valid;Code=$code;Mode=$Mode;GlobalChain=$chain}
}
function Test-ClaudeClashLaunchArgs([string[]]$Arguments,[string]$ConfigPath){
 $configs=@()
 for($i=0;$i -lt $Arguments.Length;$i++){
  if($Arguments[$i] -in @('-f','--config')){if($i+1 -ge $Arguments.Length){return $false};$configs+=@($Arguments[$i+1]);$i++}
  elseif($Arguments[$i] -match '^(?:-f|--config)='){$configs+=@(($Arguments[$i] -replace '^(?:-f|--config)=',''))}
 }
 return ($configs.Count -eq 1 -and [string]::Equals([string]$configs[0],$ConfigPath,[StringComparison]::OrdinalIgnoreCase))
}
function Test-ClaudeClashListenerOwner($Snapshot,$Settings){
 try{
  $listeners=@($Snapshot.Listeners)
  return ($listeners.Count -eq 1 -and $listeners[0].LocalAddress -ceq '127.0.0.1' -and [int]$listeners[0].LocalPort -eq [int]$Settings.ProxyPort -and [int]$listeners[0].OwningProcess -eq [int]$Snapshot.CorePid -and [int]$Snapshot.CorePid -gt 0 -and $Snapshot.CoreStartUtc -and [string]::Equals([string]$Snapshot.CorePath,[string]$Settings.ClashCorePath,[StringComparison]::OrdinalIgnoreCase))
 }catch{return $false}
}
function Get-ClaudeClashListenerSnapshot($Settings){
 $listeners=@(Get-ClaudeClashListenerRows ([int]$Settings.ProxyPort))
 if($listeners.Count -ne 1){throw 'Expected one dedicated listener'}
 $p=Get-Process -Id $listeners[0].OwningProcess -ErrorAction Stop
 [pscustomobject]@{Listeners=$listeners;CorePid=$p.Id;CorePath=$p.Path;CoreStartUtc=$p.StartTime.ToUniversalTime().ToString('o')}
}
function Get-ClaudeClashListenerRows([int]$Port){
 Initialize-ClaudeClashNative
 [ClaudeClashNative]::Listeners($Port)
}
function Get-ClaudeClashFileStamp([string]$Path){
 $file=Get-Item -LiteralPath $Path -ErrorAction Stop
 if($file.PSIsContainer){throw 'Expected a file'}
 [pscustomobject]@{Length=$file.Length;LastWriteTicks=$file.LastWriteTimeUtc.Ticks}
}
function Test-ClaudeClashSameStamp($A,$B){return ($null -ne $A -and $null -ne $B -and $A.Length -eq $B.Length -and $A.LastWriteTicks -eq $B.LastWriteTicks)}
function Initialize-ClaudeClashNative(){
 if('ClaudeClashNative' -as [type]){return}
 Add-Type -ErrorAction Stop -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Collections.Generic;
using System.ComponentModel;
using System.Net;
public static class ClaudeClashNative {
 [DllImport("iphlpapi.dll")]static extern uint GetExtendedTcpTable(IntPtr table,ref uint size,bool order,uint family,int tableClass,uint reserved);
 public sealed class Listener {public string LocalAddress;public int LocalPort,OwningProcess;}
 static void ReadListeners(uint family,int rowSize,int portOffset,int stateOffset,int pidOffset,int port,List<Listener> rows){
  uint size=0;uint rc=GetExtendedTcpTable(IntPtr.Zero,ref size,false,family,3,0);
  if(rc!=122)throw new Win32Exception((int)rc,"Listener table size unavailable");
  for(int attempt=0;attempt<3;attempt++){
   if(size<4||size>4194304)throw new InvalidOperationException("Listener table outside bounds");
   int capacity=(int)size;IntPtr memory=Marshal.AllocHGlobal(capacity);
   try{
    rc=GetExtendedTcpTable(memory,ref size,false,family,3,0);
    if(rc==122)continue;
    if(rc!=0)throw new Win32Exception((int)rc);
    if(size>capacity||size<4)throw new InvalidOperationException("Listener table length invalid");
    int count=Marshal.ReadInt32(memory);
    if(count<0||count>((int)size-4)/rowSize)throw new InvalidOperationException("Listener table count invalid");
    for(int i=0;i<count;i++){
     IntPtr row=IntPtr.Add(memory,4+i*rowSize);uint raw=unchecked((uint)Marshal.ReadInt32(row,portOffset));int localPort=(int)(((raw&255)<<8)|((raw>>8)&255));
     if(localPort!=port)continue;
     if(Marshal.ReadInt32(row,stateOffset)!=2)throw new InvalidOperationException("Non-listener row returned");
     byte[] address=new byte[family==2?4:16];Marshal.Copy(IntPtr.Add(row,family==2?4:0),address,0,address.Length);
     rows.Add(new Listener{LocalAddress=new IPAddress(address).ToString(),LocalPort=localPort,OwningProcess=Marshal.ReadInt32(row,pidOffset)});
    }
    return;
   }finally{Marshal.FreeHGlobal(memory);}
  }
  throw new InvalidOperationException("Listener table changed during bounded retries");
 }
 public static Listener[] Listeners(int port){
  if(port<1||port>65535)throw new ArgumentOutOfRangeException("port");
  var rows=new List<Listener>();ReadListeners(2,24,8,0,20,port,rows);ReadListeners(23,56,20,48,52,port,rows);return rows.ToArray();
 }
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool GetNamedPipeServerProcessId(IntPtr pipe,out uint pid);
 [DllImport("shell32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern IntPtr CommandLineToArgvW(string command,out int argc);
 [DllImport("kernel32.dll")] static extern IntPtr LocalFree(IntPtr value);
 public static uint PipeOwner(IntPtr handle){uint pid;if(!GetNamedPipeServerProcessId(handle,out pid))throw new InvalidOperationException("Pipe owner could not be verified");return pid;}
 public static string[] Args(string command){int count;IntPtr ptr=CommandLineToArgvW(command,out count);if(ptr==IntPtr.Zero)throw new InvalidOperationException("Command line could not be decoded");try{var args=new string[count];for(int i=0;i<count;i++)args[i]=Marshal.PtrToStringUni(Marshal.ReadIntPtr(ptr,i*IntPtr.Size));return args;}finally{LocalFree(ptr);}}
}
'@
}
function ConvertFrom-ClaudeClashHttp([byte[]]$Bytes,[switch]$Envelope){
 if($Bytes.Length -gt 2097152){throw 'Controller response too large'}
 $latin=[Text.Encoding]::GetEncoding(28591);$wire=$latin.GetString($Bytes);$split=$wire.IndexOf("`r`n`r`n")
 if($split -lt 0 -or $split -gt 65536){throw 'Invalid controller headers'}
 $headers=$wire.Substring(0,$split);$body=$wire.Substring($split+4)
 if($headers -notmatch '^HTTP/1\.[01] (200|204) '){throw 'Controller refused bounded request'}
 $status=[int]$Matches[1]
 $chunked=($headers -match '(?im)^Transfer-Encoding:\s*chunked\s*$')
 $lengths=[regex]::Matches($headers,'(?im)^Content-Length:\s*(\d+)\s*$')
 if($headers -match '(?im)^Content-Encoding:\s*(?!identity\s*$)\S+'){throw 'Unsupported controller content encoding'}
 if(-not $chunked -and $headers -match '(?im)^Transfer-Encoding:'){throw 'Unsupported transfer encoding'}
 if($lengths.Count -gt 1 -or ($chunked -and $lengths.Count)){throw 'Ambiguous controller framing'}
 if($status -eq 204){
  if($body.Length -ne 0 -or $chunked -or ($lengths.Count -and [long]$lengths[0].Groups[1].Value -ne 0)){throw 'Unexpected no-content body'}
  if($Envelope){return [pscustomobject]@{StatusCode=204;Data=$null}}
  throw 'Expected a JSON response'
 }
 if($chunked){
  $decoded=New-Object Text.StringBuilder;$position=0;$finished=$false
  while($position -lt $body.Length){
   $end=$body.IndexOf("`r`n",$position);if($end -lt 0){throw 'Missing chunk header'}
   $sizeText=($body.Substring($position,$end-$position) -split ';')[0]
   if($sizeText -notmatch '^[a-fA-F0-9]{1,7}$'){throw 'Invalid chunk length'}
   $size=[Convert]::ToInt32($sizeText,16);$position=$end+2
   if($size -eq 0){if($body.Substring($position) -cne "`r`n"){throw 'Incomplete chunk terminator'};$finished=$true;break}
   if($size -gt 2097152 -or $position+$size+2 -gt $body.Length -or $body.Substring($position+$size,2) -cne "`r`n"){throw 'Incomplete chunk'}
   $null=$decoded.Append($body.Substring($position,$size));$position+=$size+2
  }
  if(-not $finished){throw 'Incomplete chunked body'};$body=$decoded.ToString()
 }elseif($lengths.Count -eq 1){if([long]$lengths[0].Groups[1].Value -ne $body.Length){throw 'Incomplete content-length body'}}
 elseif($headers -match '(?im)^Transfer-Encoding:'){throw 'Unsupported transfer encoding'}
 $strictUtf8=New-Object Text.UTF8Encoding($false,$true)
 $json=$strictUtf8.GetString($latin.GetBytes($body))
 $data=$json|ConvertFrom-Json -ErrorAction Stop
 if($Envelope){return [pscustomobject]@{StatusCode=200;Data=$data}}
 return $data
}
function Test-ClaudeClashReloadBody([string]$BodyJson){
 try{
  if($BodyJson.Length -gt 4096){return $false}
  $body=$BodyJson|ConvertFrom-Json -ErrorAction Stop
  return ($body -is [pscustomobject] -and @($body.PSObject.Properties).Count -eq 1 -and $body.path -is [string] -and [IO.Path]::IsPathRooted($body.path) -and $body.path -notmatch '[\r\n]')
 }catch{return $false}
}
function Invoke-ClaudeClashControllerRequest([string]$PipeName,[string]$Credential,[int]$ExpectedPid,[ValidateSet('GET','PUT')][string]$Method='GET',[ValidateSet('/proxies','/configs?force=true')][string]$Path='/proxies',[string]$BodyJson=''){
 if($PipeName -notmatch '^verge-mihomo-sidecar-release-[a-z0-9]+$' -or $Credential.Length -gt 256 -or $Credential -match '[^\x20-\x7e]'){throw 'Invalid pipe request'}
 if(($Method -eq 'GET' -and ($Path -cne '/proxies' -or $BodyJson)) -or ($Method -eq 'PUT' -and $Path -cne '/configs?force=true')){throw 'Unsupported controller operation'}
 if($Method -eq 'PUT'){
  if(-not (Test-ClaudeClashReloadBody $BodyJson)){throw 'Reload requires one absolute config path'}
 }
 Initialize-ClaudeClashNative
 $clock=[Diagnostics.Stopwatch]::StartNew();$budget=5000
 $pipe=New-Object IO.Pipes.NamedPipeClientStream('.',$PipeName,[IO.Pipes.PipeDirection]::InOut,[IO.Pipes.PipeOptions]::Asynchronous)
 $memory=New-Object IO.MemoryStream
 try{
  $pipe.Connect([int]($budget-$clock.ElapsedMilliseconds))
  if([ClaudeClashNative]::PipeOwner($pipe.SafePipeHandle.DangerousGetHandle()) -ne $ExpectedPid){throw 'Controller owner differs from proxy owner'}
  $auth=if($Credential){'Authorization: Bearer '+$Credential+"`r`n"}else{''}
  $bodyBytes=[Text.Encoding]::UTF8.GetBytes($BodyJson)
  $content=if($Method -eq 'PUT'){"Content-Type: application/json`r`nContent-Length: "+$bodyBytes.Length+"`r`n"}else{''}
  $head=[Text.Encoding]::ASCII.GetBytes($Method+' '+$Path+" HTTP/1.1`r`nHost: localhost`r`n"+$auth+$content+"Connection: close`r`n`r`n")
  $request=New-Object byte[] ($head.Length+$bodyBytes.Length);[Array]::Copy($head,0,$request,0,$head.Length);if($bodyBytes.Length){[Array]::Copy($bodyBytes,0,$request,$head.Length,$bodyBytes.Length)}
  $remaining=[int]($budget-$clock.ElapsedMilliseconds);if($remaining -le 0 -or -not $pipe.WriteAsync($request,0,$request.Length).Wait($remaining)){throw 'Controller request deadline exceeded'}
  $buffer=New-Object byte[] 16384
  do{
   $remaining=[int]($budget-$clock.ElapsedMilliseconds);if($remaining -le 0){throw 'Controller read deadline exceeded'}
   $read=$pipe.ReadAsync($buffer,0,$buffer.Length);if(-not $read.Wait($remaining)){throw 'Controller read deadline exceeded'}
   $n=$read.Result;if($n -gt 0){$memory.Write($buffer,0,$n)}
   if($memory.Length -gt 2097152){throw 'Controller response too large'}
  }while($n -gt 0)
  if([ClaudeClashNative]::PipeOwner($pipe.SafePipeHandle.DangerousGetHandle()) -ne $ExpectedPid){throw 'Controller owner changed'}
  return (ConvertFrom-ClaudeClashHttp $memory.ToArray() -Envelope)
 }finally{$pipe.Dispose();$memory.Dispose();$clock.Stop()}
}
function Read-ClaudeClashController([string]$PipeName,[string]$Credential,[int]$ExpectedPid){
 $response=Invoke-ClaudeClashControllerRequest -PipeName $PipeName -Credential $Credential -ExpectedPid $ExpectedPid -Method GET -Path '/proxies'
 if($response.StatusCode -ne 200){throw 'Expected proxy inventory JSON'}
 return $response.Data
}
function Get-ClaudeClashRuntimeStatus($Settings,$VerifiedState,[string]$StateRoot=''){
 if($Settings.ClashServiceMode){return (Invoke-ClaudeClashServiceBridge $Settings 'Runtime' $VerifiedState -StateRoot $StateRoot)}
 $clock=[Diagnostics.Stopwatch]::StartNew();$code='runtime-unverified';$healthy=$false
 try{
  if(-not $VerifiedState -or -not $VerifiedState.Healthy -or $VerifiedState.SettingsFingerprint -cne (Get-ClaudeClashSettingsFingerprint $Settings)){throw 'Full check required'}
  $age=([datetime]::UtcNow-([datetime]$VerifiedState.CheckedUtc).ToUniversalTime()).TotalSeconds
  if($age -lt 0 -or $age -gt 35){$code='full-check-expired';throw 'Full check expired'}
  if(-not (Test-ClaudeClashSameStamp $VerifiedState.ConfigStamp (Get-ClaudeClashFileStamp $Settings.ClashConfigPath)) -or -not (Test-ClaudeClashSameStamp $VerifiedState.ManagedScriptStamp (Get-ClaudeClashFileStamp $Settings.ClashManagedScriptPath))){$code='config-changed';throw 'Config changed'}
  $snapshot=Get-ClaudeClashListenerSnapshot $Settings
  if(-not (Test-ClaudeClashListenerOwner $snapshot $Settings) -or $snapshot.CorePid -ne $VerifiedState.CorePid -or $snapshot.CoreStartUtc -cne $VerifiedState.CoreStartUtc){$code='listener-owner-changed';throw 'Proxy owner changed'}
  if($clock.ElapsedMilliseconds -gt 2000){$code='runtime-budget-exceeded';throw 'Runtime check budget exceeded'}
  $healthy=$true;$code='ok'
 }catch{}
 [pscustomobject]@{Healthy=$healthy;Code=$code;Reasons=$(if($healthy){@()}else{@('Clash专用代理运行状态未确认：'+$code)});CheckedUtc=[datetime]::UtcNow.ToString('o');ElapsedMs=$clock.ElapsedMilliseconds;TunRequired=$false}
}
function Get-ClaudeClashProxyStatus($Settings,[string]$TrustRoot='',[string]$StateRoot=''){
 if($Settings.PSObject.Properties['ClashServiceMode'] -and $Settings.ClashServiceMode){return (Invoke-ClaudeClashServiceBridge $Settings 'Full' $null -TrustRoot $TrustRoot -StateRoot $StateRoot)}
 $clock=[Diagnostics.Stopwatch]::StartNew();$code='full-check-unverified'
 $result=[ordered]@{Healthy=$false;Code=$code;Reasons=@();CheckedUtc=[datetime]::UtcNow.ToString('o');ElapsedMs=0;TunRequired=$false;Scope='固定本机HTTP入口、精确内核归属、配置及实际单节点策略；不代表Cowork VM或所有工具已验收'}
 try{
  if([int]$Settings.ProxyPort -lt 1 -or [int]$Settings.ProxyPort -gt 65535 -or $Settings.ClashManagedScriptSha256 -notmatch '^[a-fA-F0-9]{64}$' -or -not $Settings.ClashListenerName -or -not $Settings.ClashGroupName -or -not $Settings.ClashNodeName){$code='settings-invalid';throw 'Missing pinned settings'}
  $scriptBefore=Get-ClaudeClashFileStamp $Settings.ClashManagedScriptPath
  if((Get-FileHash -LiteralPath $Settings.ClashManagedScriptPath -Algorithm SHA256 -ErrorAction Stop).Hash -cne $Settings.ClashManagedScriptSha256.ToUpperInvariant()){$code='managed-script-changed';throw 'Owned extension changed'}
  $before=Get-ClaudeClashFileStamp $Settings.ClashConfigPath
  if($before.Length -gt 2097152){throw 'Generated config too large'}
  $text=[IO.File]::ReadAllText($Settings.ClashConfigPath)
  $spec=Get-ClaudeClashConfigSpec $text $Settings
  if(-not $spec.Valid){$code='dedicated-config-unverified';throw 'Dedicated listener not verified'}
  $snapshot=Get-ClaudeClashListenerSnapshot $Settings
  if(-not (Test-ClaudeClashListenerOwner $snapshot $Settings)){$code='listener-owner-unverified';throw 'Proxy owner not verified'}
  Initialize-ClaudeClashNative
  $process=Get-CimInstance Win32_Process -Filter ('ProcessId='+[int]$snapshot.CorePid) -ErrorAction Stop
  $arguments=[ClaudeClashNative]::Args([string]$process.CommandLine)
  if(-not (Test-ClaudeClashLaunchArgs $arguments ([string]$Settings.ClashConfigPath))){$code='running-config-unverified';throw 'Running core config path differs'}
  $data=Read-ClaudeClashController $spec.PipeName $spec.Credential $snapshot.CorePid
  if(-not (Test-ClaudeClashRuntimeGroup $data $Settings)){$code='runtime-group-unverified';throw 'Fixed runtime group differs'}
  $configHash=(Get-FileHash -LiteralPath $Settings.ClashConfigPath -Algorithm SHA256 -ErrorAction Stop).Hash
  if(-not (Test-ClaudeClashSameStamp $before (Get-ClaudeClashFileStamp $Settings.ClashConfigPath)) -or -not (Test-ClaudeClashSameStamp $scriptBefore (Get-ClaudeClashFileStamp $Settings.ClashManagedScriptPath))){$code='config-changed-during-check';throw 'Configuration changed while checking'}
  $last=Get-ClaudeClashListenerSnapshot $Settings
  if(-not (Test-ClaudeClashListenerOwner $last $Settings) -or $last.CorePid -ne $snapshot.CorePid -or $last.CoreStartUtc -cne $snapshot.CoreStartUtc){$code='listener-changed-during-check';throw 'Listener changed while checking'}
  if($clock.ElapsedMilliseconds -gt 30000){$code='full-check-budget-exceeded';throw 'Full check budget exceeded'}
  $result.Healthy=$true;$code='ok'
  $result.SettingsFingerprint=Get-ClaudeClashSettingsFingerprint $Settings
  $result.CorePid=$snapshot.CorePid;$result.CoreStartUtc=$snapshot.CoreStartUtc
  $result.ConfigSha256=$configHash;$result.ConfigStamp=$before;$result.ManagedScriptStamp=$scriptBefore
  $result.ClashGroupName=[string]$Settings.ClashGroupName;$result.ClashNodeName=[string]$Settings.ClashNodeName
 }catch{}
 $result.Code=$code;$result.ElapsedMs=$clock.ElapsedMilliseconds;$result.CheckedUtc=[datetime]::UtcNow.ToString('o')
 if(-not $result.Healthy){$result.Reasons=@('Clash专用代理完整核对未通过：'+$code)}
 [pscustomobject]$result
}
function Invoke-ClaudeClashServiceBridge($Settings,[ValidateSet('Full','Runtime','Probe')][string]$Operation,$VerifiedState,[string]$TrustRoot='',[string]$StateRoot=''){
 try{
  $path=Join-Path $PSScriptRoot 'ClashService.ps1'
   if($Operation -ceq 'Runtime' -and (Get-Command Get-ClaudeVerifiedModuleBlock -CommandType Function -ErrorAction SilentlyContinue)){
    . (Get-ClaudeVerifiedModuleBlock $path ([string]$Settings.ClashServiceModuleHash) -CaseSensitiveHash)
   }elseif(Get-Command Open-ClaudeSealedModuleStream -CommandType Function -ErrorAction SilentlyContinue){
    $svcSt=Open-ClaudeSealedModuleStream $path ([string]$Settings.ClashServiceModuleHash) -CaseSensitiveHash
    try{. $path}finally{$svcSt.Dispose()}
   }else{
    $expSvc=[string]$Settings.ClashServiceModuleHash
    if($expSvc -cnotmatch '^[A-F0-9]{64}$'){throw 'Service adapter hash missing'}
    $svcSt=[IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try{
     $sha=[Security.Cryptography.SHA256]::Create();try{$act=([BitConverter]::ToString($sha.ComputeHash($svcSt))).Replace('-','')}finally{$sha.Dispose()}
     if($act -cne $expSvc){throw 'Service adapter hash changed'}
     . $path
    }finally{$svcSt.Dispose()}
   }
  if($Operation -eq 'Probe'){return (Invoke-ClaudeServiceRouteProbe $Settings -StateRoot $StateRoot)}
   if($Operation -eq 'Full'){return (Get-ClaudeServiceLaunchFullStatus $Settings -TrustRoot $TrustRoot -StateRoot $StateRoot)}
  return (Get-ClaudeServiceRuntimeStatus $Settings $VerifiedState -StateRoot $StateRoot)
 }catch{return [pscustomobject]@{Healthy=$false;Code='service-adapter-unverified';Reasons=@('Clash service adapter identity or execution unverified');CheckedUtc=[datetime]::UtcNow.ToString('o');TunRequired=$false;ElapsedMs=0}}
}
