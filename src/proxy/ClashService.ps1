# Read-only adapter for Clash Verge Service IPC v2.7.6 / protocol 2.5.
# Owner tokens and core controller credentials stay in memory and never enter results/logs.
function Test-ClaudeServiceIdentity($Service,[int]$PipePid){
 try{return ($Service.Pid -gt 0 -and [int]$Service.Pid -eq $PipePid -and [int]$Service.State -eq 4 -and $Service.Account -in @('LocalSystem','NT AUTHORITY\SYSTEM') -and ([string]$Service.Image).Trim('"') -ieq 'C:\ProgramData\clash-verge-service\bin\clash-verge-service.exe')}catch{return $false}
}
function Test-ClaudeServiceStatus($State){
 # Official desired.rs maintains these as independent session and per-owner intent counters.
 try{return ($State.is_active -eq $true -and $State.service_state -ceq 'Running' -and [int]$State.core_pid -gt 0 -and [long]$State.core_started_at -gt 0 -and [long]$State.active_generation -gt 0 -and $State.desired_core_should_be_running -eq $true -and [long]$State.desired_generation -gt 0)}catch{return $false}
}
function ConvertTo-ClaudeServiceCoreStartUtc([long]$Seconds){
 [DateTimeOffset]::FromUnixTimeSeconds($Seconds).UtcDateTime.ToString('o',[Globalization.CultureInfo]::InvariantCulture)
}
function Test-ClaudeServiceInstallation($Data){
 try{return ($Data.protocol.protocol.epoch -eq 2 -and $Data.protocol.protocol.revision -ge 5 -and $Data.protocol.min_client_revision -le 5 -and @($Data.cores).Count -eq 1 -and $Data.cores[0].name -ceq 'verge-mihomo.exe' -and $Data.cores[0].availability.state -ceq 'ready')}catch{return $false}
}
function New-ClaudeServiceRequest([ValidateSet('Status','Installation','Version')][string]$Operation,[string]$Sid,[string]$Profile,[string]$Token,[string]$CoreHash){
 switch($Operation){
  'Status'{
   if($Sid -notmatch '^S-1-5-21-(?:\d+-){2}\d+-\d+$' -or -not [IO.Path]::IsPathRooted($Profile) -or $Token -notmatch '^[a-f0-9]{64}$'){throw 'Owner credential shape is invalid'}
   $body=@{credentials=@{identity=@{Windows=@{sid=$Sid}};app_data_dir=$Profile;token=$Token};payload=$null}|ConvertTo-Json -Compress -Depth 5
   return [pscustomobject]@{Method='GET';Path='/status';Body=$body}
  }
  'Installation'{if($CoreHash -notmatch '^[a-fA-F0-9]{64}$'){throw 'Core digest missing'};return [pscustomobject]@{Method='POST';Path='/installation';Body=('[{"name":"verge-mihomo.exe","sha256":"'+$CoreHash.ToLowerInvariant()+'"}]')}}
  'Version'{return [pscustomobject]@{Method='GET';Path='/version';Body=''}}
 }
}
function Initialize-ClaudeServiceNative {
 if('ClaudeServiceReadNative' -as [type]){return}
 Add-Type -TypeDefinition @'
using System;using System.ComponentModel;using System.Runtime.InteropServices;using System.IO;using System.IO.Pipes;using System.Threading.Tasks;using System.Diagnostics;using System.Text;using System.Text.RegularExpressions;using System.Globalization;
public static class ClaudeServiceReadNative {
 [StructLayout(LayoutKind.Sequential,CharSet=CharSet.Unicode)]struct Config{public uint Type,Start,Error;public string Image,Group;public uint Tag;public string Dependencies,Account,Display;}
 [StructLayout(LayoutKind.Sequential)]struct Status{public uint Type,State,Controls,WinError,SpecificError,Checkpoint,WaitHint,Pid,Flags;}
 public sealed class ServiceInfo{public int Pid,State;public string Account,Image;}
 [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)]static extern IntPtr OpenSCManager(string machine,string database,uint access);
 [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)]static extern IntPtr OpenService(IntPtr scm,string name,uint access);
 [DllImport("advapi32.dll",SetLastError=true)]static extern bool QueryServiceStatusEx(IntPtr svc,int level,out Status status,int size,out int needed);
 [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)]static extern bool QueryServiceConfig(IntPtr svc,IntPtr data,int size,out int needed);
 [DllImport("advapi32.dll")]static extern bool CloseServiceHandle(IntPtr h);
 [DllImport("kernel32.dll",SetLastError=true)]static extern bool GetNamedPipeServerProcessId(IntPtr h,out uint pid);
 public static ServiceInfo Service(){IntPtr scm=OpenSCManager(null,null,1);if(scm==IntPtr.Zero)throw new Win32Exception();try{IntPtr svc=OpenService(scm,"clash_verge_service",5);if(svc==IntPtr.Zero)throw new Win32Exception();try{Status state;int n;if(!QueryServiceStatusEx(svc,0,out state,Marshal.SizeOf(typeof(Status)),out n))throw new Win32Exception();QueryServiceConfig(svc,IntPtr.Zero,0,out n);if(n<=0||n>65536)throw new InvalidOperationException("Service configuration size invalid");IntPtr memory=Marshal.AllocHGlobal(n);try{if(!QueryServiceConfig(svc,memory,n,out n))throw new Win32Exception();var c=(Config)Marshal.PtrToStructure(memory,typeof(Config));return new ServiceInfo{Pid=(int)state.Pid,State=(int)state.State,Account=c.Account,Image=c.Image};}finally{Marshal.FreeHGlobal(memory);}}finally{CloseServiceHandle(svc);}}finally{CloseServiceHandle(scm);}}
 public static bool Complete(byte[] bytes){if(bytes.Length>2097152)throw new InvalidOperationException("Response size limit");string wire=Encoding.GetEncoding(28591).GetString(bytes);int end=wire.IndexOf("\r\n\r\n",StringComparison.Ordinal);if(end<0)return false;if(end>65536)throw new InvalidOperationException("Header size limit");string head=wire.Substring(0,end);var len=Regex.Matches(head,@"(?im)^Content-Length:\s*(\d+)\s*$");bool chunk=Regex.IsMatch(head,@"(?im)^Transfer-Encoding:\s*chunked\s*$");if(len.Count>1||len.Count>0&&chunk)throw new InvalidOperationException("Ambiguous frame");if(len.Count==1){long n=long.Parse(len[0].Groups[1].Value,CultureInfo.InvariantCulture);if(n>2097152)throw new InvalidOperationException("Body size limit");return bytes.LongLength>=end+4+n;}if(!chunk)return false;int pos=end+4;while(pos<wire.Length){int e=wire.IndexOf("\r\n",pos,StringComparison.Ordinal);if(e<0)return false;string raw=wire.Substring(pos,e-pos).Split(';')[0];int n;if(!int.TryParse(raw,NumberStyles.HexNumber,CultureInfo.InvariantCulture,out n)||n<0||n>2097152)throw new InvalidOperationException("Bad chunk");pos=e+2;if(n==0)return wire.Length>=pos+2&&wire.Substring(pos,2)=="\r\n";if(wire.Length<pos+n+2)return false;if(wire.Substring(pos+n,2)!="\r\n")throw new InvalidOperationException("Bad chunk frame");pos+=n+2;}return false;}
 public static byte[] ReadPipe(string name,int expected,byte[] request,int limit){var timer=Stopwatch.StartNew();using(var pipe=new NamedPipeClientStream(".",name,PipeDirection.InOut,PipeOptions.Asynchronous)){try{pipe.Connect(limit);}catch(TimeoutException){throw new TimeoutException("Connect timeout");}uint pid;if(!GetNamedPipeServerProcessId(pipe.SafePipeHandle.DangerousGetHandle(),out pid)||pid!=expected)throw new InvalidOperationException("Named pipe identity mismatch");int left=limit-(int)timer.ElapsedMilliseconds;if(left<=0||!pipe.WriteAsync(request,0,request.Length).Wait(left))throw new TimeoutException();using(var memory=new MemoryStream()){var buffer=new byte[16384];while(true){left=limit-(int)timer.ElapsedMilliseconds;if(left<=0)throw new TimeoutException();var read=pipe.ReadAsync(buffer,0,buffer.Length);if(!read.Wait(left))throw new TimeoutException("Read timeout bytes="+memory.Length);int n=read.Result;if(n==0)break;memory.Write(buffer,0,n);if(Complete(memory.ToArray()))break;}if(!GetNamedPipeServerProcessId(pipe.SafePipeHandle.DangerousGetHandle(),out pid)||pid!=expected)throw new InvalidOperationException("Named pipe identity changed");return memory.ToArray();}}}
}
'@ -ErrorAction Stop
}
function Get-ClaudeServiceIdentity {Initialize-ClaudeServiceNative;[ClaudeServiceReadNative]::Service()}
function Invoke-ClaudeServicePipe([string]$PipeName,[int]$ExpectedPid,[string]$Method,[string]$Path,[string]$Body,[string]$Credential='', [int]$Limit=1800){
 if($ExpectedPid -le 0 -or $PipeName -notmatch '^(?:clash-verge-service|verge-mihomo-production-[a-f0-9]{64})$'){throw 'Unrecognized read-only pipe'}
 $service=($PipeName -ceq 'clash-verge-service')
 if($service){if(-not (($Method -ceq 'GET' -and $Path -in @('/status','/version')) -or ($Method -ceq 'POST' -and $Path -ceq '/installation'))){throw 'Only service inspection routes are permitted'}}
 elseif($Method -cne 'GET' -or $Path -notin @('/proxies','/configs','/connections') -or $Body){throw 'Only core status reads are permitted'}
 if($Credential -match '[^\x20-\x7e]' -or $Credential.Length -gt 256){throw 'Invalid controller credential'}
 Initialize-ClaudeServiceNative
 $payload=[Text.Encoding]::UTF8.GetBytes($Body)
 $headers=if($service){"X-Clash-Verge-Service-Protocol: 2.5`r`nX-IPC-Magic: A thing of beauty is a joy for ever. Its loveliness increases; it will never pass into nothingness.`r`n"}elseif($Credential){'Authorization: Bearer '+$Credential+"`r`n"}else{''}
 $head=[Text.Encoding]::ASCII.GetBytes($Method+' '+$Path+" HTTP/1.1`r`nHost: localhost`r`n"+$headers+"Content-Type: application/json`r`nContent-Length: "+$payload.Length+"`r`nConnection: close`r`n`r`n")
 $wire=New-Object byte[] ($head.Length+$payload.Length);[Array]::Copy($head,0,$wire,0,$head.Length);if($payload.Length){[Array]::Copy($payload,0,$wire,$head.Length,$payload.Length)}
 $response=ConvertFrom-ClaudeClashHttp ([ClaudeServiceReadNative]::ReadPipe($PipeName,$ExpectedPid,$wire,$Limit)) -Envelope
 if($response.StatusCode -ne 200){throw 'Inspection response rejected'}
 $response.Data
}
function Get-ClaudeServiceUserFolder([ValidateSet('UserProfile','ApplicationData')][string]$Folder){
 $kind=if($Folder -ceq 'UserProfile'){[Environment+SpecialFolder]::UserProfile}else{[Environment+SpecialFolder]::ApplicationData}
 $known=[Environment]::GetFolderPath($kind)
 $claimed=if($Folder -ceq 'UserProfile'){$env:USERPROFILE}else{$env:APPDATA}
 if($known -cnotmatch '^[A-Za-z]:\\' -or -not [string]::Equals($claimed,$known,[StringComparison]::OrdinalIgnoreCase)){throw 'current-user-folder-unverified'}
 $known
}
function Get-ClaudeServiceCredentials($Settings){
 $profile=(Join-Path (Get-ClaudeServiceUserFolder 'ApplicationData') 'io.github.clash-verge-rev.clash-verge-rev')
 if($Settings.ClashProfilePath -cne $profile -or $Settings.ClashServiceCoreSha256 -cnotmatch '^[A-F0-9]{64}$'){throw 'Service owner settings not pinned'}
 $path=Join-Path $profile '.clash-verge-service-owner-token';$item=Get-Item -LiteralPath $path -Force -ErrorAction Stop
 if($item.PSIsContainer -or $item.Length -ne 32 -or ([int]$item.Attributes -band [int][IO.FileAttributes]::ReparsePoint)){throw 'Owner credential file invalid'}
 $sid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
 $acl=Get-Acl -LiteralPath $path -ErrorAction Stop
 if($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -cne $sid -or -not $acl.AreAccessRulesProtected){throw 'Owner credential security differs'}
 $allowed=@($sid,'S-1-5-18','S-1-5-32-544');$aces=@($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]))
 if($aces.Count -ne 3 -or @($aces|Where-Object {$_.IdentityReference.Value -notin $allowed -or $_.AccessControlType -ne 'Allow' -or $_.IsInherited -or ([int]$_.FileSystemRights -band [int][Security.AccessControl.FileSystemRights]::FullControl) -ne [int][Security.AccessControl.FileSystemRights]::FullControl}).Count){throw 'Owner credential permissions changed'}
 $token=([BitConverter]::ToString([IO.File]::ReadAllBytes($path))).Replace('-','').ToLowerInvariant()
 $sha=[Security.Cryptography.SHA256]::Create();try{$key=([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($sid)))).Replace('-','').ToLowerInvariant()}finally{$sha.Dispose()}
 [pscustomobject]@{Sid=$sid;Profile=$profile;Token=$token;OwnerKey=$key}
}
function Get-ClaudeServiceState($Settings,[ValidateRange(100,5000)][int]$Limit=1800){
 $identity=Get-ClaudeServiceIdentity
 if(-not (Test-ClaudeServiceIdentity $identity $identity.Pid)){throw 'Registered service is not the expected LocalSystem service'}
 $credentials=Get-ClaudeServiceCredentials $Settings
 $request=New-ClaudeServiceRequest 'Status' $credentials.Sid $credentials.Profile $credentials.Token ''
 $response=Invoke-ClaudeServicePipe 'clash-verge-service' $identity.Pid $request.Method $request.Path $request.Body '' $Limit
 if($response.code -ne 0 -or -not (Test-ClaudeServiceStatus $response.data)){throw 'Owner service core is not ready'}
 [pscustomobject]@{Service=$identity;State=$response.data;CorePipe=('verge-mihomo-production-'+$credentials.OwnerKey);CorePid=[int]$response.data.core_pid;CoreStartUtc=(ConvertTo-ClaudeServiceCoreStartUtc ([long]$response.data.core_started_at));Generation=[long]$response.data.active_generation;DesiredGeneration=[long]$response.data.desired_generation}
}
function Test-ClaudeServiceSameState($A,$B){return ($A -and $B -and $A.Service.Pid -eq $B.Service.Pid -and $A.CorePid -eq $B.CorePid -and $A.CoreStartUtc -ceq $B.CoreStartUtc -and $A.Generation -eq $B.Generation -and $A.DesiredGeneration -eq $B.DesiredGeneration -and $A.CorePipe -ceq $B.CorePipe)}
function Test-ClaudeServiceListener($State,$Settings){
 try{
  $ls=@(Get-ClaudeClashListenerRows ([int]$Settings.ProxyPort))
  return ($State.CorePid -gt 0 -and $ls.Count -eq 1 -and $ls[0].LocalAddress -ceq '127.0.0.1' -and [int]$ls[0].LocalPort -eq [int]$Settings.ProxyPort -and [int]$ls[0].OwningProcess -eq $State.CorePid)
 }catch{return $false}
}
function Get-ClaudeServiceProofPath([string]$StateRoot=''){if(-not [string]::IsNullOrWhiteSpace($StateRoot)){return (Join-Path $StateRoot 'clash-route-proof.json')};(Join-Path (Get-ClaudeServiceUserFolder 'UserProfile') '.claude-switcher\clash-route-proof.json')}
function Test-ClaudeServiceRouteProof($Proof,$Settings,$State,[string]$ConfigHash,[string]$ScriptHash,$Stamp){
 try{
  if(-not $Proof -or $Proof.Status -cne 'observed' -or $Proof.SettingsFingerprint -cne (Get-ClaudeClashSettingsFingerprint $Settings) -or $Proof.ConfigSha256 -cne $ConfigHash -or $Proof.ScriptSha256 -cne $ScriptHash -or $Proof.ConfigStamp.Length -ne $Stamp.Length -or $Proof.ConfigStamp.LastWriteTicks -ne $Stamp.LastWriteTicks){return $false}
  if($Proof.ServicePid -ne $State.Service.Pid -or $Proof.CorePid -ne $State.CorePid -or $Proof.CoreStartUtc -cne $State.CoreStartUtc -or $Proof.ServiceGeneration -ne $State.Generation -or $Proof.DesiredGeneration -ne $State.DesiredGeneration){return $false}
  $c=$Proof.Connection;$chains=@($c.Chains)
  if(-not $c.Id -or $c.SourceIP -cne '127.0.0.1' -or [int]$c.SourcePort -ne [int]$Proof.ProbeSourcePort -or [int]$c.SourcePort -lt 1 -or $c.Host -cne 'api.ipify.org' -or [string]$c.DestinationPort -cne '443' -or [int]$c.InboundPort -ne [int]$Settings.ProxyPort -or $c.InboundName -cne $Settings.ClashListenerName){return $false}
  if($c.SpecialProxy -and $c.SpecialProxy -cne $Settings.ClashGroupName){return $false}
  if($chains.Count -ne 2 -or (Compare-Object -CaseSensitive @($Settings.ClashNodeName,$Settings.ClashGroupName) $chains) -or 'DIRECT' -cin $chains){return $false}
  $start=([datetime]$Proof.ProbeStartedUtc).ToUniversalTime();$observed=([datetime]$Proof.ObservedUtc).ToUniversalTime();$tracked=([datetime]$c.Start).ToUniversalTime()
  return ($tracked -ge $start.AddSeconds(-2) -and $tracked -le $observed.AddSeconds(1) -and $observed -ge $start -and ($observed-$start).TotalSeconds -le 30)
 }catch{return $false}
}
function Save-ClaudeServiceRouteProof($Proof,[string]$PriorHash,[string]$StateRoot=''){
 $path=Get-ClaudeServiceProofPath $StateRoot
 $sha=[Security.Cryptography.SHA256]::Create();try{$key=([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($path.ToLowerInvariant())))).Replace('-','').Substring(0,20)}finally{$sha.Dispose()}
 $lock=New-Object Threading.Mutex($false,('Local\ClaudeRouteProof-'+$key));$held=$false;$temp=''
 try{
  try{$held=$lock.WaitOne(0)}catch [Threading.AbandonedMutexException]{$held=$true}
  if(-not $held){throw 'Another proof writer is active'}
  $current=if(Test-Path -LiteralPath $path){(Get-FileHash -LiteralPath $path).Hash}else{''}
  if($current -cne $PriorHash){throw 'Route proof changed independently; preserve it'}
  $dir=Split-Path -Parent $path;$cursor=$dir;$guard=0;while($cursor -and $guard -lt 64){$guard++;if(Test-Path -LiteralPath $cursor){if(((Get-Item -LiteralPath $cursor -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw ('Refusing reparse point in proof directory: '+$cursor)}};$parent=Split-Path -Parent $cursor;if(-not $parent -or $parent -ceq $cursor){break};$cursor=$parent};if(-not (Test-Path -LiteralPath $dir -PathType Container)){[void][IO.Directory]::CreateDirectory($dir)};foreach($chk in @($path,($path+'.previous'))){if(Test-Path -LiteralPath $chk){$ci=Get-Item -LiteralPath $chk -Force;if($ci.PSIsContainer -or ($ci.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw ('Refusing linked or directory proof target: '+$chk)}}};$temp=$path+'.'+$PID+'.'+[guid]::NewGuid().ToString('N')+'.tmp';$bytes=(New-Object Text.UTF8Encoding($true)).GetBytes(($Proof|ConvertTo-Json -Depth 8));$fs=[IO.File]::Open($temp,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None);try{$fs.Write($bytes,0,$bytes.Length);$fs.Flush()}finally{$fs.Dispose()}
  if($PriorHash){Copy-Item -LiteralPath $path -Destination ($path+'.previous') -Force;[IO.File]::Replace($temp,$path,[Management.Automation.Language.NullString]::Value)}else{[IO.File]::Move($temp,$path)}
 }finally{if($temp -and (Test-Path -LiteralPath $temp)){Remove-Item -LiteralPath $temp -Force};if($held){$lock.ReleaseMutex()};$lock.Dispose()}
}
function Invoke-ClaudeServiceRouteProbe($Settings,[switch]$NoPublish,[string]$ExpectedContextKey='',[string]$StateRoot=''){
 # Full/runtime reads never probe. Bounded recovery workers request a candidate only;
 # the owning guard alone can commit it after nonce, boundary and deadline checks.
 $socket=$null;$tls=$null;$start=[datetime]::UtcNow;$code='probe-preflight';$priorHash='';$path=Get-ClaudeServiceProofPath $StateRoot
 try{
  if($NoPublish){
   $preflight=Get-ClaudeServiceFullStatus $Settings -StateRoot $StateRoot
   if($preflight.Healthy -or $preflight.Code -cne 'listener-binding-unverified' -or -not $ExpectedContextKey -or (Get-ClaudeRouteRecoveryContextKey $preflight.RecoveryPrerequisites) -cne $ExpectedContextKey){throw 'Automatic candidate prerequisites changed'}
   if(-not (Get-ClaudeBoundaryTunStatus $Settings $preflight.RecoveryPrerequisites.LiveTun).Healthy){throw 'Strict TUN not verified before automatic probe'}
  }
  $code='probe-owner';$initial=Get-ClaudeServiceState $Settings;$code='probe-inputs';$stamp=Get-ClaudeClashFileStamp $Settings.ClashConfigPath
  $configHash=(Get-FileHash -LiteralPath $Settings.ClashConfigPath).Hash;$scriptHash=(Get-FileHash -LiteralPath $Settings.ClashManagedScriptPath).Hash
  if($scriptHash -cne $Settings.ClashManagedScriptSha256){throw 'Pinned inputs unverified'}
  $code='probe-listener';if(-not (Test-ClaudeServiceListener $initial $Settings)){throw 'Listener unverified'}
  $code='probe-intent';$spec=Get-ClaudeClashConfigSpec ([IO.File]::ReadAllText($Settings.ClashConfigPath)) $Settings;if(-not $spec.Valid){throw 'Listener intent invalid'}
  if(Test-Path -LiteralPath $path){$priorHash=(Get-FileHash -LiteralPath $path).Hash}
  $code='probe-connect';$socket=New-Object Net.Sockets.TcpClient
  if(-not $socket.ConnectAsync('127.0.0.1',[int]$Settings.ProxyPort).Wait(3000)){throw 'Local proxy connect deadline'}
  $sourcePort=([Net.IPEndPoint]$socket.Client.LocalEndPoint).Port;$stream=$socket.GetStream();$stream.ReadTimeout=6000;$stream.WriteTimeout=3000
  $request=[Text.Encoding]::ASCII.GetBytes("CONNECT api.ipify.org:443 HTTP/1.1`r`nHost: api.ipify.org:443`r`n`r`n");$stream.Write($request,0,$request.Length)
  $head=New-Object IO.MemoryStream
  try{while($head.Length -lt 8192){$b=$stream.ReadByte();if($b -lt 0){throw 'Proxy closed'};$head.WriteByte([byte]$b);$h=[Text.Encoding]::ASCII.GetString($head.ToArray());if($h.EndsWith("`r`n`r`n")){break}};if(-not $h.EndsWith("`r`n`r`n") -or $h -notmatch '^HTTP/1\.[01] 200 '){throw 'Proxy CONNECT was not accepted'}}finally{$head.Dispose()}
  $code='probe-tls';$tls=New-Object Net.Security.SslStream($stream,$false)
  $certificates=New-Object Security.Cryptography.X509Certificates.X509CertificateCollection
  if(-not $tls.AuthenticateAsClientAsync('api.ipify.org',$certificates,[Security.Authentication.SslProtocols]::Tls12,$false).Wait(8000)){throw 'TLS verification deadline'}
  $code='probe-route';$inventory=Invoke-ClaudeServicePipe $initial.CorePipe $initial.CorePid 'GET' '/connections' '' $spec.Credential
  $rows=@($inventory.connections|Where-Object {[string]$_.metadata.sourcePort -ceq [string]$sourcePort -and $_.metadata.sourceIP -ceq '127.0.0.1' -and $_.metadata.host -ceq 'api.ipify.org' -and [string]$_.metadata.destinationPort -ceq '443' -and ([datetime]$_.start).ToUniversalTime() -ge $start.AddSeconds(-2)})
  if($rows.Count -ne 1){throw 'Owned live connection was missing or ambiguous'}
  $row=$rows[0];$m=$row.metadata
  $proof=@{Schema=1;Status='observed';ProbeId=[guid]::NewGuid().ToString('N');ProbeStartedUtc=$start.ToString('o');ObservedUtc=[datetime]::UtcNow.ToString('o');ProbeSourcePort=$sourcePort;SettingsFingerprint=(Get-ClaudeClashSettingsFingerprint $Settings);ConfigSha256=$configHash;ScriptSha256=$scriptHash;ConfigStamp=$stamp;ServicePid=$initial.Service.Pid;CorePid=$initial.CorePid;CoreStartUtc=$initial.CoreStartUtc;ServiceGeneration=$initial.Generation;Connection=@{Id=[string]$row.id;Start=[string]$row.start;SourceIP=[string]$m.sourceIP;SourcePort=[string]$m.sourcePort;Host=[string]$m.host;DestinationPort=[string]$m.destinationPort;InboundPort=[string]$m.inboundPort;InboundName=[string]$m.inboundName;SpecialProxy=[string]$m.specialProxy;Chains=@($row.chains)};Scope='one owned TLS connection observed through the live custom listener; historical observation invalidated by recorded input/identity changes; not persistent routing attestation'}
  $proof.DesiredGeneration=$initial.DesiredGeneration
  $last=Get-ClaudeServiceState $Settings
  if(-not (Test-ClaudeServiceSameState $initial $last) -or (Get-FileHash -LiteralPath $Settings.ClashConfigPath).Hash -cne $configHash -or (Get-FileHash -LiteralPath $Settings.ClashManagedScriptPath).Hash -cne $scriptHash -or -not (Test-ClaudeServiceRouteProof $proof $Settings $last $configHash $scriptHash (Get-ClaudeClashFileStamp $Settings.ClashConfigPath))){throw 'Owned live route or its identity did not verify'}
  if($NoPublish){$proof.ExpectedPriorProofSha256=$priorHash;return [pscustomobject]$proof}
  Save-ClaudeServiceRouteProof $proof $priorHash -StateRoot $StateRoot
  return [pscustomobject]$proof
 }catch{return [pscustomobject]@{Status='unverified';Code=$code;ObservedUtc=[datetime]::UtcNow.ToString('o');ErrorType=$_.Exception.GetBaseException().GetType().FullName;TlsDetail=$(if($code -eq 'probe-tls'){$_.Exception.GetBaseException().Message}else{''})}}
 finally{if($tls){$tls.Dispose()};if($socket){$socket.Close()}}
}
function Get-ClaudeServiceDiagnosticCpuMs {
 $diagnosticProcess=$null
 try{$diagnosticProcess=[Diagnostics.Process]::GetCurrentProcess();return $diagnosticProcess.TotalProcessorTime.TotalMilliseconds}catch{return $null}
 finally{if($diagnosticProcess){$diagnosticProcess.Dispose()}}
}
function New-ClaudeServiceFullTiming($TimingWatch,[string]$TimingStartedUtc){
 @{Clock=$TimingWatch;StartedUtc=$TimingStartedUtc;CheckId=[guid]::NewGuid().ToString('N');CpuStart=(Get-ClaudeServiceDiagnosticCpuMs);Phases=(New-Object 'Collections.Generic.List[object]');PhaseName='initialization';PhaseStart=0.0}
}
function Set-ClaudeServiceFullTimingPhase($TimingContext,[string]$TimingNextPhase){
 if(-not $TimingContext){return}
 $timingEnd=$TimingContext.Clock.Elapsed.TotalMilliseconds
 if($TimingContext.PhaseName){$TimingContext.Phases.Add([pscustomobject]@{Name=$TimingContext.PhaseName;StartMs=$TimingContext.PhaseStart;ElapsedMs=($timingEnd-$TimingContext.PhaseStart)})}
 $TimingContext.PhaseName=$TimingNextPhase;$TimingContext.PhaseStart=$timingEnd
}
function Complete-ClaudeServiceFullTiming($TimingContext,$TimingResult){
 if(-not $TimingContext){return $null}
 $timingCpuEnd=Get-ClaudeServiceDiagnosticCpuMs
 Set-ClaudeServiceFullTimingPhase $TimingContext ''
 $timingCpu=$null;if($null -ne $TimingContext.CpuStart -and $null -ne $timingCpuEnd){$timingCpu=[math]::Max(0,($timingCpuEnd-$TimingContext.CpuStart))}
 [pscustomobject]@{Schema=1;CheckId=$TimingContext.CheckId;StartedUtc=$TimingContext.StartedUtc;CompletedUtc=[datetime]::UtcNow.ToString('o');TotalMs=$TimingContext.PhaseStart;MainProcessCpuMs=$timingCpu;Healthy=[bool]$TimingResult.Healthy;Code=[string]$TimingResult.Code;Phases=@($TimingContext.Phases.ToArray())}
}
function Get-ClaudeServiceFullStatus($Settings,[string]$StateRoot=''){
 $clock=[Diagnostics.Stopwatch]::StartNew();$code='service-unverified'
 $result=[ordered]@{Healthy=$false;Code=$code;Reasons=@();CheckedUtc=[datetime]::UtcNow.ToString('o');ElapsedMs=0;TunRequired=$false;Scope='authenticated service identity and fixed group; one prior owned listener-route observation with input and identity invalidation; no perpetual route attestation; VM and external tools unverified'}
 $fullTiming=$null;try{$fullTiming=New-ClaudeServiceFullTiming $clock $result.CheckedUtc}catch{}
 try{
  try{Set-ClaudeServiceFullTimingPhase $fullTiming 'core-source'}catch{}
  $code='service-settings-invalid'
  if(-not $Settings.ClashCorePath -or -not (Test-Path -LiteralPath $Settings.ClashCorePath -PathType Leaf) -or (Get-FileHash -LiteralPath $Settings.ClashCorePath).Hash -cne $Settings.ClashServiceCoreSha256){throw 'Pinned core source differs'}
  try{Set-ClaudeServiceFullTimingPhase $fullTiming 'managed-script'}catch{}
  $code='managed-script-changed';$scriptStamp=Get-ClaudeClashFileStamp $Settings.ClashManagedScriptPath
  if((Get-FileHash -LiteralPath $Settings.ClashManagedScriptPath).Hash -cne $Settings.ClashManagedScriptSha256){throw 'Managed extension changed'}
  try{Set-ClaudeServiceFullTimingPhase $fullTiming 'config-parse'}catch{}
  $stamp=Get-ClaudeClashFileStamp $Settings.ClashConfigPath;$code='dedicated-config-unverified'
  $spec=Get-ClaudeClashConfigSpec ([IO.File]::ReadAllText($Settings.ClashConfigPath)) $Settings
  if(-not $spec.Valid){throw 'Dedicated configuration intent invalid'}
  try{Set-ClaudeServiceFullTimingPhase $fullTiming 'service-owner'}catch{}
  $code='service-owner-unverified';$first=Get-ClaudeServiceState $Settings
  try{Set-ClaudeServiceFullTimingPhase $fullTiming 'installation-digest'}catch{}
  $code='service-core-digest-unverified';$request=New-ClaudeServiceRequest 'Installation' '' '' '' $Settings.ClashServiceCoreSha256
  $installation=Invoke-ClaudeServicePipe 'clash-verge-service' $first.Service.Pid $request.Method $request.Path $request.Body '' 5000
  if($installation.code -ne 0 -or -not (Test-ClaudeServiceInstallation $installation.data)){throw 'Approved core digest not verified'}
  try{Set-ClaudeServiceFullTimingPhase $fullTiming 'listener-owner'}catch{}
  $code='listener-owner-unverified';if(-not (Test-ClaudeServiceListener $first $Settings)){throw 'Listener not owned by current owner core'}
  try{Set-ClaudeServiceFullTimingPhase $fullTiming 'runtime-group'}catch{}
  $code='runtime-group-unverified';$inventory=Invoke-ClaudeServicePipe $first.CorePipe $first.CorePid 'GET' '/proxies' '' $spec.Credential
  if(-not (Test-ClaudeClashRuntimeGroup $inventory $Settings)){throw 'Actual fixed single-node group differs'}
  try{Set-ClaudeServiceFullTimingPhase $fullTiming 'runtime-config'}catch{}
  $code='runtime-config-unverified';$general=Invoke-ClaudeServicePipe $first.CorePipe $first.CorePid 'GET' '/configs' '' $spec.Credential
  $modePolicy=Test-ClaudeClashModePolicy $general.mode $inventory $Settings
  if(-not $modePolicy.Valid){throw 'Actual core mode or Global route differs'}
  try{Set-ClaudeServiceFullTimingPhase $fullTiming 'runtime-process-pin'}catch{}
  $code='runtime-process-pin-unverified'
  if(-not(Test-ClaudeClashProcessPolicy $general ([bool]$spec.RuleProcessPinValid))){throw 'Rule process pin or strict process discovery unverified'}
  try{Set-ClaudeServiceFullTimingPhase $fullTiming 'input-recheck'}catch{}
  $code='config-changed-during-check';$configHash=(Get-FileHash -LiteralPath $Settings.ClashConfigPath).Hash
  if(-not (Test-ClaudeClashSameStamp $stamp (Get-ClaudeClashFileStamp $Settings.ClashConfigPath)) -or -not (Test-ClaudeClashSameStamp $scriptStamp (Get-ClaudeClashFileStamp $Settings.ClashManagedScriptPath))){throw 'Config changed'}
  try{Set-ClaudeServiceFullTimingPhase $fullTiming 'service-recheck'}catch{}
  $code='service-changed-during-check';$last=Get-ClaudeServiceState $Settings
  if(-not (Test-ClaudeServiceSameState $first $last) -or -not (Test-ClaudeServiceListener $last $Settings)){throw 'Service or core changed during check'}
  try{Set-ClaudeServiceFullTimingPhase $fullTiming 'recovery-context'}catch{}
  $result.RecoveryPrerequisites=[pscustomobject]@{CorePid=$last.CorePid;CoreStartUtc=$last.CoreStartUtc;ServicePid=$last.Service.Pid;ServiceGeneration=$last.Generation;DesiredGeneration=$last.DesiredGeneration;ConfigSha256=$configHash;ScriptSha256=$Settings.ClashManagedScriptSha256;SettingsFingerprint=(Get-ClaudeClashSettingsFingerprint $Settings);ConfigStamp=$stamp;LiveTun=$general.tun}
  try{Set-ClaudeServiceFullTimingPhase $fullTiming 'route-proof'}catch{}
  $code='listener-binding-unverified';$proofPath=Get-ClaudeServiceProofPath $StateRoot
  $pItem=Get-Item -LiteralPath $proofPath -Force -ErrorAction Stop
  if($pItem.PSIsContainer -or (($pItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) -or $pItem.Length -gt 262144){throw 'Live-route observation file invalid'}
  $pStream=[IO.File]::Open($proofPath,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete)
  try{$pReader=New-Object IO.StreamReader($pStream,[Text.Encoding]::UTF8,$true);try{$proof=($pReader.ReadToEnd())|ConvertFrom-Json}finally{$pReader.Dispose()}}finally{$pStream.Dispose()}
  if(-not (Test-ClaudeServiceRouteProof $proof $Settings $last $configHash $Settings.ClashManagedScriptSha256 $stamp)){throw 'Live-route observation missing or no longer matches recorded inputs'}
  try{Set-ClaudeServiceFullTimingPhase $fullTiming 'budget-and-result'}catch{}
  if($clock.ElapsedMilliseconds -gt 30000){$code='full-check-budget-exceeded';throw 'Budget exceeded'}
  $result.Healthy=$true;$code='ok';$result.SettingsFingerprint=Get-ClaudeClashSettingsFingerprint $Settings
  $result.CorePid=$last.CorePid;$result.CoreStartUtc=$last.CoreStartUtc;$result.ServicePid=$last.Service.Pid;$result.ServiceGeneration=$last.Generation;$result.DesiredGeneration=$last.DesiredGeneration;$result.CorePipe=$last.CorePipe
  $result.ConfigSha256=$configHash;$result.ConfigStamp=$stamp;$result.ManagedScriptStamp=$scriptStamp;$result.LiveTun=$general.tun;$result.Provider='ClashService'
  $result.RouteObservedUtc=$proof.ObservedUtc;$result.RouteProofStamp=Get-ClaudeClashFileStamp $proofPath
  $result.CoreMode=$general.mode;$result.ModePolicy=$modePolicy;$result.RuleProcessPinValid=[bool]$spec.RuleProcessPinValid
  $result.ClashGroupName=$Settings.ClashGroupName;$result.ClashNodeName=$Settings.ClashNodeName
 }catch{$script:ClaudeServiceCredentialCache=$null}
 $result.Code=$code;$result.ElapsedMs=$clock.ElapsedMilliseconds;$result.CheckedUtc=[datetime]::UtcNow.ToString('o');if(-not $result.Healthy){$result.Reasons=@('Clash service verification: '+$code)}
 try{$result.Diagnostic=Complete-ClaudeServiceFullTiming $fullTiming $result}catch{}
 [pscustomobject]$result
}
function Test-ClaudeServiceNoReparsePath([string]$Path){
 $full=[IO.Path]::GetFullPath($Path)
 $cursor=if($full -cmatch '^[A-Za-z]:\\$'){$full}else{$full.TrimEnd('\')}
 $guard=0
 while($cursor -and $guard -lt 64){
  $guard++
  if(Test-Path -LiteralPath $cursor){
   $ci=Get-Item -LiteralPath $cursor -Force -ErrorAction Stop
   if(($ci.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw ('Dedicated configuration traverses a reparse point: '+$cursor)}
  }
  $up=[IO.Path]::GetDirectoryName($cursor)
  if(-not $up -or $up -ceq $cursor){break}
  $cursor=$up
 }
}
function Get-ClaudeServiceControllerCredential($Settings,$VerifiedState){
 if(-not(Get-Variable -Name ClaudeServiceCredentialCache -Scope Script -ErrorAction SilentlyContinue)){$script:ClaudeServiceCredentialCache=$null}
 try{
  if($null -eq $Settings -or $null -eq $VerifiedState){throw 'Dedicated configuration stamp missing'}
  $cfgPath=[string]$Settings.ClashConfigPath
  $stamp=$VerifiedState.ConfigStamp
  if([string]::IsNullOrWhiteSpace($cfgPath) -or $null -eq $stamp -or $null -eq $stamp.Length -or $null -eq $stamp.LastWriteTicks){throw 'Dedicated configuration stamp missing'}
  $fullCfgPath=[IO.Path]::GetFullPath($cfgPath)
  $fp=Get-ClaudeClashSettingsFingerprint $Settings
  if($script:ClaudeServiceCredentialCache -and $script:ClaudeServiceCredentialCache.Path -ieq $fullCfgPath -and $script:ClaudeServiceCredentialCache.Fingerprint -ceq $fp -and $script:ClaudeServiceCredentialCache.Length -eq $stamp.Length -and $script:ClaudeServiceCredentialCache.Ticks -eq $stamp.LastWriteTicks){
   return [string]$script:ClaudeServiceCredentialCache.Credential
  }
  $script:ClaudeServiceCredentialCache=$null
  Test-ClaudeServiceNoReparsePath $fullCfgPath
  $cfgItem=Get-Item -LiteralPath $fullCfgPath -Force -ErrorAction Stop
  if($cfgItem.PSIsContainer -or (($cfgItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) -or $cfgItem.Length -gt 2097152){throw 'Dedicated configuration file invalid'}
  $preStamp=[pscustomobject]@{Length=$cfgItem.Length;LastWriteTicks=$cfgItem.LastWriteTimeUtc.Ticks}
  if(-not (Test-ClaudeClashSameStamp $stamp $preStamp)){throw 'Dedicated configuration changed before credential read'}
  $cfgText=''
  $fs=[IO.File]::Open($fullCfgPath,[IO.FileMode]::Open,[IO.FileAccess]::Read,([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
  try{
   if($fs.Length -gt 2097152 -or $fs.Length -ne $stamp.Length){throw 'Dedicated configuration file invalid'}
   $ms=New-Object IO.MemoryStream
   try{
    $buf=New-Object byte[] 16384
    while(($n=$fs.Read($buf,0,$buf.Length)) -gt 0){
     if(($ms.Length + $n) -gt 2097152){throw 'Dedicated configuration file invalid'}
     $ms.Write($buf,0,$n)
    }
    if($ms.Length -ne $stamp.Length){throw 'Dedicated configuration changed during credential read'}
    $cfgText=(New-Object Text.UTF8Encoding($false)).GetString($ms.ToArray()).TrimStart([char]0xFEFF)
   }finally{$ms.Dispose()}
  }finally{$fs.Dispose()}
  $spec=Get-ClaudeClashConfigSpec $cfgText $Settings
  if(-not $spec.Valid){throw 'Dedicated configuration intent invalid'}
  Test-ClaudeServiceNoReparsePath $fullCfgPath
  $afterItem=Get-Item -LiteralPath $fullCfgPath -Force -ErrorAction Stop
  if($afterItem.PSIsContainer -or (($afterItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) -or $afterItem.Length -gt 2097152){throw 'Dedicated configuration file invalid'}
  $afterStamp=[pscustomobject]@{Length=$afterItem.Length;LastWriteTicks=$afterItem.LastWriteTimeUtc.Ticks}
  if(-not (Test-ClaudeClashSameStamp $stamp $afterStamp)){throw 'Dedicated configuration changed during credential read'}
  $cred=[string]$spec.Credential
  $script:ClaudeServiceCredentialCache=@{Path=$fullCfgPath;Fingerprint=$fp;Length=$stamp.Length;Ticks=$stamp.LastWriteTicks;Credential=$cred}
  return $cred
 }catch{
  $script:ClaudeServiceCredentialCache=$null
  throw
 }
}
function Get-ClaudeServiceRuntimeStatus($Settings,$VerifiedState,[string]$StateRoot=''){
 $watch=[Diagnostics.Stopwatch]::StartNew();$healthy=$false;$code='service-runtime-unverified'
 try{
  if(-not $VerifiedState.Healthy -or $VerifiedState.SettingsFingerprint -cne (Get-ClaudeClashSettingsFingerprint $Settings)){throw 'Full check required'}
  $age=([datetime]::UtcNow-([datetime]$VerifiedState.CheckedUtc).ToUniversalTime()).TotalSeconds
  if($age -lt 0 -or $age -gt 35){$code='full-check-expired';throw 'Full check stale'}
  if(-not (Test-ClaudeClashSameStamp $VerifiedState.ConfigStamp (Get-ClaudeClashFileStamp $Settings.ClashConfigPath)) -or -not (Test-ClaudeClashSameStamp $VerifiedState.ManagedScriptStamp (Get-ClaudeClashFileStamp $Settings.ClashManagedScriptPath))){$code='config-changed';throw 'Configuration changed'}
  if(-not (Test-ClaudeClashSameStamp $VerifiedState.RouteProofStamp (Get-ClaudeClashFileStamp (Get-ClaudeServiceProofPath $StateRoot)))){$code='route-proof-changed';throw 'Route proof changed'}
  $state=Get-ClaudeServiceState $Settings
  if($state.CorePid -ne $VerifiedState.CorePid -or $state.CoreStartUtc -cne $VerifiedState.CoreStartUtc -or $state.Generation -ne $VerifiedState.ServiceGeneration -or $state.DesiredGeneration -ne $VerifiedState.DesiredGeneration -or $state.Service.Pid -ne $VerifiedState.ServicePid -or -not (Test-ClaudeServiceListener $state $Settings)){$code='service-core-changed';throw 'Current owner core changed'}
  $credential=Get-ClaudeServiceControllerCredential $Settings $VerifiedState
  $code='runtime-mode-or-global-route-unverified'
  $live=Invoke-ClaudeServicePipe $state.CorePipe $state.CorePid 'GET' '/configs' '' $credential 400
  $inventory=Invoke-ClaudeServicePipe $state.CorePipe $state.CorePid 'GET' '/proxies' '' $credential 400
  $modePolicy=Test-ClaudeClashModePolicy $live.mode $inventory $Settings
  if(-not $modePolicy.Valid){throw 'Current mode or selected Global route differs'}
  $code='runtime-process-pin-unverified'
  if(-not(Test-ClaudeClashProcessPolicy $live ([bool]$VerifiedState.RuleProcessPinValid))){throw 'Current Rule process pin or discovery differs'}
  if($watch.ElapsedMilliseconds -gt 2000){$code='runtime-budget-exceeded';throw 'Runtime budget exceeded'}
  $healthy=$true;$code='ok'
 }catch{$script:ClaudeServiceCredentialCache=$null}
 [pscustomobject]@{Healthy=$healthy;Code=$code;Reasons=$(if($healthy){@()}else{@('Clash service runtime: '+$code)});CheckedUtc=[datetime]::UtcNow.ToString('o');ElapsedMs=$watch.ElapsedMilliseconds;TunRequired=$false}
}

# The unchanged Full producer runs in an owned process; the heartbeat never waits for it.
function Initialize-ClaudeServiceFullWorkerNative {
 if('ClaudeFullWorkerHandle' -as [type]){return}
 Add-Type -ReferencedAssemblies @([Management.Automation.Job].Assembly.Location,'System.dll','System.Core.dll') -TypeDefinition @'
using System;using System.Text;using System.Runtime.InteropServices;using System.ComponentModel;using System.Threading.Tasks;
public sealed class ClaudeFullWorkerHandle : IDisposable {
 IntPtr handle;
 [DllImport("kernel32.dll",SetLastError=true)]static extern IntPtr OpenProcess(uint access,bool inherit,int pid);
 [DllImport("kernel32.dll",SetLastError=true)]static extern bool GetProcessTimes(IntPtr h,out long created,out long exited,out long kernel,out long user);
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]static extern bool QueryFullProcessImageName(IntPtr h,int flags,StringBuilder image,ref int size);
 [DllImport("kernel32.dll",SetLastError=true)]static extern bool TerminateProcess(IntPtr h,uint code);
 [DllImport("kernel32.dll")]static extern uint WaitForSingleObject(IntPtr h,uint timeout);
 [DllImport("kernel32.dll")]static extern bool CloseHandle(IntPtr h);
 public ClaudeFullWorkerHandle(int pid,DateTime start,string expectedImage){
  handle=OpenProcess(0x101001,false,pid);if(handle==IntPtr.Zero)throw new Win32Exception();
  try{long c,e,k,u;var image=new StringBuilder(32768);int n=image.Capacity;
   if(!GetProcessTimes(handle,out c,out e,out k,out u)||!QueryFullProcessImageName(handle,0,image,ref n))throw new Win32Exception();
   if(DateTime.FromFileTimeUtc(c).Ticks!=start.ToUniversalTime().Ticks||!String.Equals(image.ToString(),expectedImage,StringComparison.OrdinalIgnoreCase))throw new InvalidOperationException("Worker identity differs");
  }catch{Dispose();throw;}
 }
 public bool Exited {get{return handle==IntPtr.Zero||WaitForSingleObject(handle,0)==0;}}
  public bool Kill(){if(Exited||TerminateProcess(handle,1))return true;return WaitForSingleObject(handle,50)==0;}
 public void Dispose(){if(handle!=IntPtr.Zero){CloseHandle(handle);handle=IntPtr.Zero;}}
 public static Task CancelJob(System.Management.Automation.Job job){return Task.Factory.StartNew(()=>job.StopJob());}
}
'@
}
function New-ClaudeServiceFullWorkerFailure([string]$Code){
 [pscustomobject]@{Healthy=$false;Code=$Code;Reasons=@('Clash service verification: '+$Code);CheckedUtc=[datetime]::UtcNow.ToString('o')}
}
function New-ClaudeServiceFullWorkerState([string]$Base,$Settings,[string]$CodeRoot='',[string]$TrustRoot='',[string]$StateRoot=''){
 # 新安装显式传入分离的 CodeRoot/TrustRoot；未传时退回旧的单根语义。
 if(-not $CodeRoot){$CodeRoot=$Base}
 if(-not $TrustRoot){$TrustRoot=$Base}
 [pscustomobject]@{Base=$Base;CodeRoot=$CodeRoot;TrustRoot=$TrustRoot;StateRoot=$StateRoot;Job=$null;Nonce='';Stamp='';StartedUtc=[datetime]::MinValue;Watch=$null;NextUtc=[datetime]::MinValue;Last=(New-ClaudeServiceFullWorkerFailure 'full-check-worker-pending');Cancelled=$false;CancelTask=$null;WorkerPid=0;WorkerStartUtc='';Handle=$null;ReadySeen=$false;ResultSeen=$false;Finalized=$false;Candidate=$null;LastPhase='';CheckId='';Status='pending';NewResult=$false;Event=$null;Files=@();SettingsHash='';SourceKey='';Initialized=$false}
}
function Initialize-ClaudeServiceFullWorker($State,$Settings){
 Initialize-ClaudeServiceFullWorkerNative
 $sealMap=@{'GuardMaintenanceQuery.ps1'='GuardMaintenanceQueryModuleHash';'SwitcherHealth.ps1'='SwitcherHealthModuleHash';'ClashProxy.ps1'='ClashModuleHash';'ClashService.ps1'='ClashServiceModuleHash'}
 $getSProp={param($Obj,[string]$Key) if($null -eq $Obj){return $null}; if($Obj -is [System.Collections.IDictionary]){if($Obj.Contains($Key)){return $Obj[$Key]};return $null}; $p=$Obj.PSObject.Properties[$Key]; if($p){return $p.Value}; return $null}
 $enforce=(($null -ne (& $getSProp $Settings 'Mode')) -or ($null -ne (& $getSProp $Settings 'GuardMaintenanceQueryModuleHash')) -or ($null -ne (& $getSProp $Settings 'SwitcherHealthModuleHash')) -or ($null -ne (& $getSProp $Settings 'ClashModuleHash')) -or ($null -ne (& $getSProp $Settings 'ClashServiceModuleHash')))
 $State.SettingsHash=(Get-FileHash -LiteralPath (Join-Path $State.TrustRoot 'guard-settings.json')).Hash
 $State.Files=@(foreach($name in @('GuardMaintenanceQuery.ps1','SwitcherHealth.ps1','ClashProxy.ps1','ClashService.ps1')){
  $digest=(Get-FileHash -LiteralPath (Join-Path $State.CodeRoot $name)).Hash
  if($enforce){
   $exp=[string](& $getSProp $Settings $sealMap[$name])
   if([string]::IsNullOrWhiteSpace($exp) -or $exp -cnotmatch '^[A-F0-9]{64}$' -or $digest -cne $exp){throw ('Full worker module seal differs: '+$name)}
  }
  [pscustomobject]@{Name=$name;Sha256=$digest}
 })
 $State.SourceKey=(@($State.Files|ForEach-Object {$_.Name+':'+$_.Sha256}) -join '|');$State.Initialized=$true
}
function Get-ClaudeServiceFullWorkerInputStamp($State,[string]$ProxyStamp){
 $parts=@($ProxyStamp)
 $tr=if($State.PSObject.Properties['TrustRoot'] -and $State.TrustRoot){[string]$State.TrustRoot}else{[string]$State.Base}; $cr=if($State.PSObject.Properties['CodeRoot'] -and $State.CodeRoot){[string]$State.CodeRoot}else{[string]$State.Base}; foreach($name in @('guard-settings.json','GuardMaintenanceQuery.ps1','SwitcherHealth.ps1','ClashProxy.ps1','ClashService.ps1')){$dir=if($name -ceq 'guard-settings.json'){$tr}else{$cr}; $item=Get-Item -LiteralPath (Join-Path $dir $name) -ErrorAction Stop;$parts+=($name+':'+$item.LastWriteTimeUtc.Ticks+':'+$item.Length)}
 $parts -join '|'
}
function Start-ClaudeServiceFullWorker($State,$Settings,[string]$Stamp){
 if($State.Job -or -not $State.Initialized){throw 'Full worker slot unavailable or uninitialized'}
 $State.Nonce=[guid]::NewGuid().ToString('N');$State.Stamp=$Stamp;$State.StartedUtc=[datetime]::UtcNow;$State.Watch=[Diagnostics.Stopwatch]::StartNew()
 $State.Cancelled=$false;$State.CancelTask=$null;$State.WorkerPid=0;$State.WorkerStartUtc='';$State.ReadySeen=$false;$State.ResultSeen=$false;$State.Finalized=$false;$State.Candidate=$null;$State.LastPhase='bootstrap';$State.CheckId='';$State.Status='running'
 $cr=if($State.PSObject.Properties['CodeRoot'] -and $State.CodeRoot){[string]$State.CodeRoot}else{[string]$State.Base}; $tr=if($State.PSObject.Properties['TrustRoot'] -and $State.TrustRoot){[string]$State.TrustRoot}else{[string]$State.Base}; $sr=if($State.PSObject.Properties['StateRoot'] -and $State.StateRoot){[string]$State.StateRoot}else{''}; $State.Job=Start-Job -ArgumentList @($cr,$tr,$State.Nonce,$State.StartedUtc.ToString('o'),@($State.Files),$State.SettingsHash,$State.SourceKey,$sr) -ScriptBlock {
  param($codeRoot,$trustRoot,$nonce,$started,$files,$settingsHash,$sourceKey,$stateRoot)
  $ErrorActionPreference='Stop';$workerStart=(Get-Process -Id $PID).StartTime.ToUniversalTime().ToString('o')
  [pscustomobject]@{Schema=1;Kind='Ready';Nonce=$nonce;WorkerPid=$PID;WorkerStartUtc=$workerStart}
  $value=$null
  try{
   $fileMap=@{};foreach($file in $files){$fileMap[[string]$file.Name]=[string]$file.Sha256;if((Microsoft.PowerShell.Utility\Get-FileHash -LiteralPath (Join-Path $codeRoot $file.Name)).Hash -cne $file.Sha256){throw 'Worker source differs'}}
   if((Microsoft.PowerShell.Utility\Get-FileHash -LiteralPath (Join-Path $trustRoot 'guard-settings.json')).Hash -cne $settingsHash){throw 'Worker settings differ'}
   $preSettings=[IO.File]::ReadAllText((Join-Path $trustRoot 'guard-settings.json'),[Text.Encoding]::UTF8).TrimStart([char]0xFEFF)|ConvertFrom-Json
   $GuardMaintenanceQueryModuleHash=[string]$preSettings.GuardMaintenanceQueryModuleHash
   $shPath=Join-Path $codeRoot 'SwitcherHealth.ps1';$shExp=if($fileMap.ContainsKey('SwitcherHealth.ps1')){$fileMap['SwitcherHealth.ps1']}else{''};if($shExp -cnotmatch '^[A-F0-9]{64}$'){throw 'Worker source differs'};$shSt=[IO.File]::Open($shPath,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read);try{$sha=[Security.Cryptography.SHA256]::Create();try{$act=([BitConverter]::ToString($sha.ComputeHash($shSt))).Replace('-','')}finally{$sha.Dispose()};if($act -cne $shExp){throw 'Worker source differs'};. $shPath -MaintenanceTrustRoot $trustRoot}finally{$shSt.Dispose()}
   foreach($name in @('ClashProxy.ps1','ClashService.ps1')){$p=Join-Path $codeRoot $name;$exp=if($fileMap.ContainsKey($name)){$fileMap[$name]}else{''};$st=Open-ClaudeSealedModuleStream $p $exp -CaseSensitiveHash;try{. $p}finally{$st.Dispose()}}
   $settings=Read-SwitcherJson (Join-Path $trustRoot 'guard-settings.json')
   # Progress has its own PSRP stream; never mix it with a Full result or private values.
   $timingOriginal=(Get-Command Set-ClaudeServiceFullTimingPhase).ScriptBlock
   function Set-ClaudeServiceFullTimingPhase($TimingContext,[string]$TimingNextPhase){
    try{if($TimingNextPhase){Write-Progress -Id 731 -Activity 'Full verification' -Status $TimingNextPhase -CurrentOperation ([string]$TimingContext.CheckId)}}catch{}
    & $timingOriginal $TimingContext $TimingNextPhase
   }
   $value=Get-ClaudeServiceFullStatus $settings -StateRoot $stateRoot
   foreach($file in $files){if((Microsoft.PowerShell.Utility\Get-FileHash -LiteralPath (Join-Path $codeRoot $file.Name)).Hash -cne $file.Sha256){throw 'Worker source changed'}}
   if((Microsoft.PowerShell.Utility\Get-FileHash -LiteralPath (Join-Path $trustRoot 'guard-settings.json')).Hash -cne $settingsHash){throw 'Worker settings changed'}
  }catch{$value=[pscustomobject]@{Healthy=$false;Code='full-check-worker-input-or-execution-failed';Reasons=@('Full worker inputs or execution unverified');CheckedUtc=[datetime]::UtcNow.ToString('o')}}
  [pscustomobject]@{Schema=1;Kind='Result';Nonce=$nonce;WorkerPid=$PID;WorkerStartUtc=$workerStart;StartedUtc=$started;CompletedUtc=[datetime]::UtcNow.ToString('o');SettingsHash=$settingsHash;SourceKey=$sourceKey;Result=$value}
 }
}
function Test-ClaudeServiceFullWorkerResult($Result,$State,[string]$Stamp){
 try{
  $now=[datetime]::UtcNow;$done=([datetime]$Result.CompletedUtc).ToUniversalTime();$began=([datetime]$Result.StartedUtc).ToUniversalTime();$checked=([datetime]$Result.Result.CheckedUtc).ToUniversalTime()
  return (-not $State.Cancelled -and $State.ReadySeen -and $Result.Schema -eq 1 -and $Result.Kind -ceq 'Result' -and $Result.Nonce -ceq $State.Nonce -and $Stamp -ceq $State.Stamp -and $Result.WorkerPid -eq $State.WorkerPid -and $Result.WorkerStartUtc -ceq $State.WorkerStartUtc -and $Result.SettingsHash -ceq $State.SettingsHash -and $Result.SourceKey -ceq $State.SourceKey -and $began.Ticks -eq $State.StartedUtc.Ticks -and $done -ge $began -and $done -le $now -and ($done-$began).TotalSeconds -le 30 -and ($now-$began).TotalSeconds -le 30 -and $checked -ge $began -and $checked -le $done -and $Result.Result.Healthy -is [bool] -and -not [string]::IsNullOrWhiteSpace($Result.Result.Code))
 }catch{return $false}
}
function Stop-ClaudeServiceFullWorker($State){
 $State.Cancelled=$true
 if($State.Handle){try{[void]$State.Handle.Kill()}catch{}}
 if($State.Job -and -not $State.CancelTask){try{$State.CancelTask=[ClaudeFullWorkerHandle]::CancelJob($State.Job)}catch{}}
}
function Set-ClaudeServiceFullWorkerRefusal($State,[string]$Code){
 $State.Last=New-ClaudeServiceFullWorkerFailure $Code;$State.Candidate=$null;$State.Status=$Code
 $State.Event=[pscustomobject]@{Schema=1;Code=$Code;Nonce=$State.Nonce;WorkerPid=$State.WorkerPid;ElapsedMs=$(if($State.Watch){$State.Watch.Elapsed.TotalMilliseconds}else{0});LastObservedPhase=$State.LastPhase;CheckId=$State.CheckId}
 Stop-ClaudeServiceFullWorker $State
}
function Update-ClaudeServiceFullWorker($State,$Settings,[string]$Stamp){
 $State.NewResult=$false;$State.Event=$null
 if($State.Stamp -and $Stamp -cne $State.Stamp){Set-ClaudeServiceFullWorkerRefusal $State 'full-check-worker-input-changed';$State.Stamp=$Stamp;$State.NextUtc=[datetime]::MinValue}
 if($State.Job){
  if(-not $State.Finalized -and -not $State.Cancelled -and $State.Watch.Elapsed.TotalSeconds -ge 30){Set-ClaudeServiceFullWorkerRefusal $State 'full-check-worker-deadline'}
  $terminalBeforeRead=($State.Job.State -in @('Completed','Failed','Stopped'))
  try{
   $records=@(Receive-Job -Job $State.Job -ErrorAction Stop)
   foreach($record in $records){
    if($record.Schema -ne 1 -or $record.Nonce -cne $State.Nonce){throw 'Worker envelope differs'}
    if($record.Kind -ceq 'Ready' -and -not $State.ReadySeen -and $record.WorkerPid -gt 0 -and $record.WorkerStartUtc){
     $State.WorkerPid=[int]$record.WorkerPid;$State.WorkerStartUtc=[string]$record.WorkerStartUtc;$State.ReadySeen=$true
     try{$State.Handle=New-Object ClaudeFullWorkerHandle($State.WorkerPid,([datetime]$State.WorkerStartUtc),(Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'))}catch{
      # A completed fast job may already have exited before this poll; no PID-only kill.
      if($State.Job.State -notin @('Completed','Failed','Stopped')){throw}
     }
     if($State.Cancelled){Stop-ClaudeServiceFullWorker $State}
    }elseif($record.Kind -ceq 'Result' -and -not $State.ResultSeen){
     $State.ResultSeen=$true
     if(-not $State.Cancelled){if(-not(Test-ClaudeServiceFullWorkerResult $record $State $Stamp)){throw 'Worker result differs'};$State.Candidate=$record.Result}
    }else{throw 'Unexpected worker envelope'}
   }
   $progress=@($State.Job.ChildJobs[0].Progress|Where-Object ActivityId -eq 731)
   if($progress.Count){$lastProgress=$progress[-1];if($lastProgress.StatusDescription -cin @('core-source','managed-script','config-parse','service-owner','installation-digest','listener-owner','runtime-group','runtime-config','runtime-process-pin','input-recheck','service-recheck','recovery-context','route-proof','budget-and-result')){$State.LastPhase=[string]$lastProgress.StatusDescription};if($lastProgress.CurrentOperation -match '^[a-f0-9]{32}$'){$State.CheckId=[string]$lastProgress.CurrentOperation}}
  }catch{if(-not $State.Cancelled){Set-ClaudeServiceFullWorkerRefusal $State 'full-check-worker-result-unverified'}}
  if($State.Job.State -in @('Completed','Failed','Stopped') -and ($terminalBeforeRead -or $State.ResultSeen) -and (-not $State.CancelTask -or $State.CancelTask.IsCompleted)){
   if(-not $State.Finalized){
    if(-not $State.Cancelled){
     if($State.Job.State -ceq 'Completed' -and $State.Candidate -and $State.ResultSeen){$State.Last=$State.Candidate;$State.NewResult=$true;$State.Status='completed'}else{Set-ClaudeServiceFullWorkerRefusal $State 'full-check-worker-failed'}
    }
    $State.Finalized=$true
    # Preserve the original30s refresh from actual Full completion; PSRP collection
    # delay must not consume the separate35s evidence lifetime.
    if($State.NextUtc -ne [datetime]::MinValue){$State.NextUtc=if($State.NewResult){([datetime]$State.Last.CheckedUtc).ToUniversalTime().AddSeconds(30)}else{[datetime]::UtcNow.AddSeconds(30)}}
   }
   if($State.Handle){
    try{if(-not $State.Handle.Kill()){Set-ClaudeServiceFullWorkerRefusal $State 'full-check-worker-termination-unverified'}}catch{Set-ClaudeServiceFullWorkerRefusal $State 'full-check-worker-termination-unverified'}
    # TerminateProcess is asynchronous, especially with pending I/O. Preserve the
    # sole slot and exact native handle until the kernel reports actual exit.
    if(-not $State.Handle.Exited){return $State}
    $State.Handle.Dispose();$State.Handle=$null
   }
   Remove-Job -Job $State.Job -Force -ErrorAction SilentlyContinue;$State.Job=$null;$State.Candidate=$null;$State.CancelTask=$null
  }
 }
 if(-not $State.Job -and [datetime]::UtcNow -ge $State.NextUtc){
  try{Start-ClaudeServiceFullWorker $State $Settings $Stamp;$State.NextUtc=[datetime]::UtcNow.AddSeconds(30)}catch{Set-ClaudeServiceFullWorkerRefusal $State 'full-check-worker-start-failed';$State.NextUtc=[datetime]::UtcNow.AddSeconds(30)}
 }
 $State
}
function Get-ClaudeServiceFullWorkerSummary($State){
 [pscustomobject]@{Mode='isolated-process';Pending=[bool]$State.Job;Status=$State.Status;WorkerPid=$State.WorkerPid;ElapsedMs=$(if($State.Job -and $State.Watch){$State.Watch.Elapsed.TotalMilliseconds}else{$null});LastObservedPhase=$State.LastPhase;CheckId=$State.CheckId;DeadlineSeconds=30;CachedFullLifetimeSeconds=35}
}

function Get-ClaudeServiceLaunchInputStamp($State,$Settings){
 $parts=@()
 $sr=if($State -and $State.PSObject.Properties['StateRoot']){[string]$State.StateRoot}else{''}
 $proofPath=Get-ClaudeServiceProofPath $sr; foreach($path in @($Settings.ClashConfigPath,$Settings.ClashManagedScriptPath,$proofPath)){
  if([string]::IsNullOrWhiteSpace($path)){throw 'Launch Full input path missing'}
  if($path -ceq $proofPath -and -not(Test-Path -LiteralPath $path)){$parts+='proof:missing';continue}
  $item=Get-Item -LiteralPath $path -ErrorAction Stop;$parts+=([string]$item.LastWriteTimeUtc.Ticks+':'+[string]$item.Length)
 }
 Get-ClaudeServiceFullWorkerInputStamp $State ($parts -join '|')
}

function Get-ClaudeServiceLaunchFullStatus($Settings,[string]$TrustRoot='',[string]$StateRoot=''){
 # Public launch still waits for a fresh Full result, but the expensive producer
 # has the same isolated30s deadline as the guard. Other launch operations and
 # synchronous initialization are outside this producer's execution bound.
 if(-not(Get-Variable -Name ClaudeServiceLaunchFullSlot -Scope Script -ErrorAction SilentlyContinue)){$script:ClaudeServiceLaunchFullSlot=$null}
 if($script:ClaudeServiceLaunchFullSlot){
  try{
   $old=$script:ClaudeServiceLaunchFullSlot;$old.NextUtc=[datetime]::MaxValue
   $script:ClaudeServiceLaunchFullSlot=Update-ClaudeServiceFullWorker $old $Settings $old.Stamp
   if($script:ClaudeServiceLaunchFullSlot.Job){return (New-ClaudeServiceFullWorkerFailure 'launch-full-cleanup-pending')}
   $script:ClaudeServiceLaunchFullSlot=$null
  }catch{return (New-ClaudeServiceFullWorkerFailure 'launch-full-cleanup-unverified')}
 }
 $result=$null;$state=$null
 try{
  $callerFingerprint=Get-ClaudeClashSettingsFingerprint $Settings
  $resolvedTrust=if($TrustRoot){$TrustRoot}else{$PSScriptRoot}; $state=New-ClaudeServiceFullWorkerState $PSScriptRoot $Settings $PSScriptRoot $resolvedTrust $StateRoot;$script:ClaudeServiceLaunchFullSlot=$state
  Initialize-ClaudeServiceFullWorker $state $Settings
  $timer=[Diagnostics.Stopwatch]::StartNew()
  while($timer.Elapsed.TotalSeconds -lt 30){
   $stamp=Get-ClaudeServiceLaunchInputStamp $state $Settings
   $state=Update-ClaudeServiceFullWorker $state $Settings $stamp;$script:ClaudeServiceLaunchFullSlot=$state
   if($state.NewResult -or $state.Cancelled){$result=$state.Last;break}
   Start-Sleep -Milliseconds 50
  }
  if(-not $result){Set-ClaudeServiceFullWorkerRefusal $state 'launch-full-deadline';$result=$state.Last}
  if($result.Healthy -and ($result.SettingsFingerprint -cne $callerFingerprint -or (Get-ClaudeClashSettingsFingerprint $Settings) -cne $callerFingerprint)){
   $result=New-ClaudeServiceFullWorkerFailure 'launch-full-settings-changed'
  }
 }catch{$result=New-ClaudeServiceFullWorkerFailure 'launch-full-execution-unverified'}
 finally{
  if($state){
   $state.NextUtc=[datetime]::MaxValue
   try{Stop-ClaudeServiceFullWorker $state}catch{}
   $cleanup=[Diagnostics.Stopwatch]::StartNew()
   while($state.Job -and $cleanup.Elapsed.TotalSeconds -lt 5){
    try{$state=Update-ClaudeServiceFullWorker $state $Settings $state.Stamp;$script:ClaudeServiceLaunchFullSlot=$state}catch{break}
    if($state.Job){Start-Sleep -Milliseconds 50}
   }
   if(-not $state.Job){$script:ClaudeServiceLaunchFullSlot=$null}
  }
 }
 if($script:ClaudeServiceLaunchFullSlot){return (New-ClaudeServiceFullWorkerFailure 'launch-full-cleanup-pending')}
 $result
}
