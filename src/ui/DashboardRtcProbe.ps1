param([string]$RunId='',[string]$RunDirectory='',[string]$InstallBase='',[string]$CodeRoot='',[string]$TrustRoot='',[string]$StateRoot='',[string]$UserDataRoot='',[string]$HttpIp='',[string]$StunAddress='',[switch]$EnableTls)
. (Join-Path $PSScriptRoot 'DashboardPaths.ps1')
Set-StrictMode -Off  # UI models rely on loose script-variable semantics
$ctx=New-DashboardPaths -InstallBase $InstallBase -CodeRoot $CodeRoot -TrustRoot $TrustRoot -StateRoot $StateRoot -UserDataRoot $UserDataRoot
$InstallBase=[string]$ctx['StateRoot']
function Initialize-DashboardRtcNative {
 if('DashboardStun' -as [type]){return}
 Add-Type -TypeDefinition @'
using System;using System.IO;using System.Net;using System.Net.Sockets;using System.Net.Security;using System.Security.Cryptography;using System.Diagnostics;using System.Text;using System.Threading;
public sealed class DashboardStunAnswer{public string Code,Address;public int Port;}
public static class DashboardStunRoute{
 [System.Runtime.InteropServices.DllImport("iphlpapi.dll")]static extern uint GetBestInterface(uint destination,out uint index);
 public static int Best(string address){IPAddress ip;if(!IPAddress.TryParse(address,out ip)||ip.AddressFamily!=AddressFamily.InterNetwork)throw new ArgumentException("Numeric IPv4 required");uint index;uint error=GetBestInterface(BitConverter.ToUInt32(ip.GetAddressBytes(),0),out index);if(error!=0)throw new IOException("Route unavailable");return (int)index;}
}
public static class DashboardStun{
 static int U16(byte[] b,int p){return (b[p]<<8)|b[p+1];}
 static void Bad(){throw new InvalidDataException("Invalid STUN response");}
 public static byte[] NewRequest(byte[] nonce){if(nonce==null||nonce.Length!=12)throw new ArgumentException("nonce");byte[] b=new byte[20];b[1]=1;b[4]=0x21;b[5]=0x12;b[6]=0xa4;b[7]=0x42;Array.Copy(nonce,0,b,8,12);return b;}
 public static DashboardStunAnswer Parse(byte[] b,byte[] nonce){
  if(b==null||b.Length<20||b.Length>1024||nonce==null||nonce.Length!=12)Bad();
  int kind=U16(b,0),length=U16(b,2);if((kind!=0x101&&kind!=0x111)||(length&3)!=0||length+20!=b.Length||b[4]!=0x21||b[5]!=0x12||b[6]!=0xa4||b[7]!=0x42)Bad();
  int difference=0;for(int i=0;i<12;i++)difference|=b[8+i]^nonce[i];if(difference!=0)Bad();
  string address=null;int port=0,error=0,mapped=0,errorCount=0;
  for(int p=20;p<b.Length;){
   if(p+4>b.Length)Bad();int type=U16(b,p),n=U16(b,p+2),q=p+4,end=q+n;if(end>b.Length)Bad();
   if(type==0x20){
    mapped++;if(mapped!=1||n<4||b[q]!=0)Bad();int family=b[q+1];int size=family==1?4:family==2?16:0;if(size==0||n!=size+4)Bad();
    port=U16(b,q+2)^0x2112;if(port==0)Bad();byte[] ip=new byte[size];for(int i=0;i<size;i++)ip[i]=(byte)(b[q+4+i]^b[4+i]);address=new IPAddress(ip).ToString();
   }else if(type==9){errorCount++;if(errorCount!=1||n<4||b[q]!=0||b[q+1]!=0||b[q+2]<3||b[q+2]>6||b[q+3]>99)Bad();error=b[q+2]*100+b[q+3];}
   else if(type==0x8028){if(n!=4||end!=b.Length)Bad();uint crc=0xffffffff;for(int i=0;i<p;i++){crc^=b[i];for(int j=0;j<8;j++)crc=(crc&1)!=0?(crc>>1)^0xedb88320:crc>>1;}crc=(~crc)^0x5354554e;uint given=((uint)b[q]<<24)|((uint)b[q+1]<<16)|((uint)b[q+2]<<8)|b[q+3];if(crc!=given)Bad();}
   else if(type<0x8000&&type!=1&&type!=0x14&&type!=0x15){Bad();}
   p=q+((n+3)&~3);if(p>b.Length)Bad();
  }
  if(kind==0x111){if(errorCount!=1||mapped!=0)Bad();return new DashboardStunAnswer{Code="stun-error-"+error,Address="",Port=0};}
  if(mapped!=1||errorCount!=0)Bad();return new DashboardStunAnswer{Code="ok",Address=address,Port=port};
 }
}
public sealed class DashboardUdpChannel:IDisposable{
 Socket socket;string peer="";public int InterfaceIndex{get;private set;}public string SourceAddress{get;private set;}public int Sent{get;private set;}
 public DashboardUdpChannel(string source,int index){
  IPAddress ip;if(index<=0||!IPAddress.TryParse(source,out ip)||ip.AddressFamily!=AddressFamily.InterNetwork||ip.Equals(IPAddress.Any))throw new ArgumentException("Explicit interface and source required");
  try{socket=new Socket(AddressFamily.InterNetwork,SocketType.Dgram,ProtocolType.Udp);socket.Bind(new IPEndPoint(ip,0));socket.SetSocketOption(SocketOptionLevel.IP,(SocketOptionName)31,IPAddress.HostToNetworkOrder(index));int actual=(int)socket.GetSocketOption(SocketOptionLevel.IP,(SocketOptionName)31);if(actual!=index)throw new IOException("Interface pin mismatch");InterfaceIndex=actual;SourceAddress=((IPEndPoint)socket.LocalEndPoint).Address.ToString();if(SourceAddress!=source)throw new IOException("Source pin mismatch");}catch{Dispose();throw;}
 }
 public DashboardStunAnswer Query(string remote,int port,byte[] nonce,string cancel,int limitMs){
  if(socket==null)throw new ObjectDisposedException("UDP");if(File.Exists(cancel))return new DashboardStunAnswer{Code="cancelled"};
  if(Sent>=2)throw new InvalidOperationException("Attempt budget consumed");IPAddress ip;if(!IPAddress.TryParse(remote,out ip)||ip.AddressFamily!=AddressFamily.InterNetwork||port<1||port>65535)throw new ArgumentException("Numeric peer required");
  string next=ip+":"+port;if(peer!=""&&peer!=next)throw new IOException("Peer change refused");var clock=Stopwatch.StartNew();limitMs=Math.Min(3000,Math.Max(1,limitMs));
  try{if(peer==""){socket.Connect(new IPEndPoint(ip,port));peer=next;}if(File.Exists(cancel))return new DashboardStunAnswer{Code="cancelled"};byte[] request=DashboardStun.NewRequest(nonce);socket.Send(request);Sent++;
   while(clock.ElapsedMilliseconds<limitMs){if(File.Exists(cancel))return new DashboardStunAnswer{Code="cancelled"};if(!socket.Poll(50000,SelectMode.SelectRead))continue;byte[] buffer=new byte[1025];int count=socket.Receive(buffer);Array.Resize(ref buffer,count);try{return DashboardStun.Parse(buffer,nonce);}catch(InvalidDataException){return new DashboardStunAnswer{Code="invalid-response"};}}
   return new DashboardStunAnswer{Code="timeout"};
  }catch(SocketException){return new DashboardStunAnswer{Code="transport-error"};}
 }
 public void Dispose(){if(socket!=null){socket.Dispose();socket=null;}}
}
public static class DashboardStunTransport{
 static void Wait(IAsyncResult pending,Stopwatch clock,string cancel,int stageLimit){long end=Math.Min(12000,clock.ElapsedMilliseconds+stageLimit);while(!pending.AsyncWaitHandle.WaitOne(50)){if(File.Exists(cancel))throw new OperationCanceledException();if(clock.ElapsedMilliseconds>=end)throw new TimeoutException();}if(File.Exists(cancel))throw new OperationCanceledException();if(clock.ElapsedMilliseconds>=12000)throw new TimeoutException();}
 static byte[] Read(Stream stream,int size,Stopwatch clock,string cancel){byte[] result=new byte[size];int offset=0;while(offset<size){var pending=stream.BeginRead(result,offset,size-offset,null,null);try{Wait(pending,clock,cancel,3000);int n=stream.EndRead(pending);if(n==0)throw new EndOfStreamException();offset+=n;}finally{pending.AsyncWaitHandle.Close();}}return result;}
 public static DashboardStunAnswer Tls(int proxyPort,string cancel){
  if(proxyPort<1||proxyPort>65535)throw new ArgumentException("proxyPort");if(File.Exists(cancel))return new DashboardStunAnswer{Code="cancelled"};var clock=Stopwatch.StartNew();string stage="proxy-connect";
  try{using(var client=new TcpClient(AddressFamily.InterNetwork)){var connect=client.BeginConnect(IPAddress.Loopback,proxyPort,null,null);try{Wait(connect,clock,cancel,2500);client.EndConnect(connect);}finally{connect.AsyncWaitHandle.Close();}
   using(var raw=client.GetStream()){stage="proxy-protocol";byte[] request=Encoding.ASCII.GetBytes("CONNECT turn.cloudflare.com:443 HTTP/1.1\r\nHost: turn.cloudflare.com:443\r\n\r\n");raw.WriteTimeout=1500;raw.Write(request,0,request.Length);var header=new StringBuilder();while(header.Length<8192){header.Append((char)Read(raw,1,clock,cancel)[0]);if(header.ToString().EndsWith("\r\n\r\n"))break;}string text=header.ToString();if(!text.EndsWith("\r\n\r\n"))return new DashboardStunAnswer{Code="proxy-header-limit"};string status=text.Split(new[]{"\r\n"},StringSplitOptions.None)[0];if(!System.Text.RegularExpressions.Regex.IsMatch(status,@"^HTTP/1\.[01] 200(?: |$)"))return new DashboardStunAnswer{Code="proxy-rejected"};
    stage="tls";using(var ssl=new SslStream(raw,false)){var auth=ssl.BeginAuthenticateAsClient("turn.cloudflare.com",null,null);try{Wait(auth,clock,cancel,3500);ssl.EndAuthenticateAsClient(auth);}finally{auth.AsyncWaitHandle.Close();}
     stage="stun";byte[] nonce=new byte[12];using(var random=RandomNumberGenerator.Create())random.GetBytes(nonce);byte[] binding=DashboardStun.NewRequest(nonce);ssl.WriteTimeout=1500;ssl.Write(binding,0,binding.Length);byte[] first=Read(ssl,20,clock,cancel);int n=(first[2]<<8)|first[3];if(n>1004||(n&3)!=0)return new DashboardStunAnswer{Code="invalid-response"};byte[] packet=new byte[20+n];Array.Copy(first,packet,20);if(n>0)Array.Copy(Read(ssl,n,clock,cancel),0,packet,20,n);try{return DashboardStun.Parse(packet,nonce);}catch(InvalidDataException){return new DashboardStunAnswer{Code="invalid-response"};}
    }
   }
  }}catch(OperationCanceledException){return new DashboardStunAnswer{Code="cancelled"};}catch(TimeoutException){return new DashboardStunAnswer{Code="timeout"};}catch{return new DashboardStunAnswer{Code=stage+"-error"};}
 }
}
public sealed class DashboardRtcPage:IDisposable{
 readonly TcpListener listener;readonly Thread worker;volatile bool stopped;string result="";public string Result{get{return result;}}public int Port{get;private set;}public string Token{get;private set;}public string Origin{get{return "http://127.0.0.1:"+Port;}}
 public DashboardRtcPage(){byte[] token=new byte[24];using(var r=RandomNumberGenerator.Create())r.GetBytes(token);Token=BitConverter.ToString(token).Replace("-","").ToLowerInvariant();listener=new TcpListener(IPAddress.Loopback,0);listener.Start();Port=((IPEndPoint)listener.LocalEndpoint).Port;worker=new Thread(Serve);worker.IsBackground=true;worker.Start();}
 string Html(){return @"<!doctype html><meta charset='utf-8'><title>Local ICE</title><script>
 (async()=>{let pc,done=false,candidates=[],errors=[];const finish=async()=>{if(done)return;done=true;const body={Completed:!!pc&&pc.iceGatheringState==='complete',GatheringState:pc?pc.iceGatheringState:'unavailable',Candidates:candidates,IceErrors:errors};try{if(pc)pc.close();await fetch(location.pathname+'/result',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});}catch(e){}};
 try{pc=new RTCPeerConnection({iceServers:[]});pc.onicecandidate=e=>{if(e.candidate&&candidates.length<64){const c=e.candidate;candidates.push({Type:c.type||'unknown',Protocol:c.protocol||'unknown',Address:c.address||'',Port:c.port||0});}if(!e.candidate)finish();};pc.onicegatheringstatechange=()=>{if(pc.iceGatheringState==='complete')finish();};pc.onicecandidateerror=e=>{if(errors.length<8)errors.push({Code:Number(e.errorCode)||0});};pc.createDataChannel('local');setTimeout(finish,5000);await pc.setLocalDescription(await pc.createOffer());}catch(e){errors.push({Code:0});finish();}
 })();</script>";}
 void Reply(Stream stream,int status,string body){byte[] content=Encoding.UTF8.GetBytes(body);byte[] head=Encoding.ASCII.GetBytes("HTTP/1.1 "+status+(status==200?" OK":" Rejected")+"\r\nConnection: close\r\nContent-Type: text/html; charset=utf-8\r\nCache-Control: no-store\r\nContent-Security-Policy: default-src 'none'; script-src 'unsafe-inline'; connect-src 'self'\r\nContent-Length: "+content.Length+"\r\n\r\n");stream.Write(head,0,head.Length);stream.Write(content,0,content.Length);}
 void Serve(){var clock=Stopwatch.StartNew();int count=0;while(!stopped&&clock.ElapsedMilliseconds<15000&&count<24){try{if(!listener.Pending()){Thread.Sleep(20);continue;}using(var client=listener.AcceptTcpClient())using(var stream=client.GetStream()){count++;stream.ReadTimeout=1000;stream.WriteTimeout=1000;var header=new StringBuilder();while(header.Length<8192){int b=stream.ReadByte();if(b<0)break;header.Append((char)b);if(header.ToString().EndsWith("\r\n\r\n"))break;}string text=header.ToString();if(!text.EndsWith("\r\n\r\n")){Reply(stream,413,"");continue;}string[] lines=text.Split(new[]{"\r\n"},StringSplitOptions.None);string host="",origin="";int length=-1;bool bad=false;for(int i=1;i<lines.Length;i++){int p=lines[i].IndexOf(':');if(p<0)continue;string name=lines[i].Substring(0,p).ToLowerInvariant(),value=lines[i].Substring(p+1).Trim();if(name=="host"){if(host!="")bad=true;host=value;}if(name=="origin"){if(origin!="")bad=true;origin=value;}if(name=="content-length"){if(length!=-1||!Int32.TryParse(value,out length)||length<0)bad=true;}if(name=="transfer-encoding")bad=true;}
 if(bad||host!="127.0.0.1:"+Port){Reply(stream,403,"");continue;}if(lines[0]=="GET /"+Token+" HTTP/1.1"){Reply(stream,200,Html());continue;}
 if(lines[0]!="POST /"+Token+"/result HTTP/1.1"||origin!=Origin||result!=""){Reply(stream,403,"");continue;}if(length<0||length>32768){Reply(stream,413,"");continue;}byte[] body=new byte[length];int offset=0;while(offset<length){int n=stream.Read(body,offset,length-offset);if(n==0)throw new EndOfStreamException();offset+=n;}result=new UTF8Encoding(false,true).GetString(body);Reply(stream,200,"");
 }}catch{if(stopped)break;}}}
 public void Dispose(){stopped=true;listener.Stop();worker.Join(1200);}
}
'@ -ErrorAction Stop
}

function Resolve-DashboardRtcChromePolicy([string[]]$Names,[bool]$Readable){
 $blocked=@($Names|Where-Object {$_ -match '^Proxy|^ExtensionInstallForcelist$|^ExtensionSettings$'})
 [pscustomobject]@{Allowed=($Readable -and $blocked.Count -eq 0);Code=$(if(-not $Readable){'browser-policy-unreadable'}elseif($blocked.Count){'browser-policy-blocked'}else{'ready'})}
}
function Test-DashboardRtcSameIdentity($Before,$After){
 if(-not $Before -or -not $After){return $false}
 foreach($key in @('GuardPid','GuardStart','AdmissionGeneration','CorePid','CoreStart','ServiceGeneration','DesiredGeneration','SettingsHash','ConfigHash','ScriptHash','CoreMode','TunGuid','TunIndex','TunAddress')){if([string]::IsNullOrEmpty([string]$Before.$key) -or [string]$Before.$key -cne [string]$After.$key){return $false}}
 return $true
}

function Read-DashboardRtcPolicies {
    <#>
    RTC 策略读取。两种形式：-Base（旧安装）或 -TrustRoot（新安装，清单在 TrustRoot）。
    #>
    [CmdletBinding(DefaultParameterSetName='Base')]
    param(
        [Parameter(ParameterSetName='Base',Position=0)][string]$Base,
        [Parameter(ParameterSetName='TrustRoot',Mandatory=$true)][string]$TrustRoot
    )
    $policyRoot = if ($PSCmdlet.ParameterSetName -eq 'TrustRoot') { $TrustRoot } else { $Base }
 $names=New-Object Collections.Generic.List[string];$readable=$true;$known=New-Object Collections.Generic.List[string]
 foreach($hive in @([Microsoft.Win32.RegistryHive]::CurrentUser,[Microsoft.Win32.RegistryHive]::LocalMachine)){
  foreach($view in @([Microsoft.Win32.RegistryView]::Registry64,[Microsoft.Win32.RegistryView]::Registry32)){
   $baseKey=$null;try{$baseKey=[Microsoft.Win32.RegistryKey]::OpenBaseKey($hive,$view)
    foreach($path in @('SOFTWARE\Policies\Google\Chrome','SOFTWARE\Policies\Google\Chrome\Recommended')){
     $key=$null;try{$key=$baseKey.OpenSubKey($path,$false);if($key){foreach($name in @($key.GetValueNames())+@($key.GetSubKeyNames())){if($names.Count -ge 256){$readable=$false;break};$names.Add($name);if($name -match '^Proxy|^ExtensionInstallForcelist$|^ExtensionSettings$|^WebRtc'){$known.Add($name+'=configured')}}}}finally{if($key){$key.Dispose()}}
    }
   }catch{$readable=$false}finally{if($baseKey){$baseKey.Dispose()}}
  }
 }
 $chrome=Resolve-DashboardRtcChromePolicy $names.ToArray() $readable;$firefoxDisabled=$false;$fxCode='not-verified'
 try{$manifest=Get-Content -LiteralPath (Join-Path $policyRoot 'protected-firefox.json') -Raw -Encoding UTF8|ConvertFrom-Json;if($manifest.PolicyHash -notmatch '^[A-Fa-f0-9]{64}$' -or (Get-FileHash -LiteralPath $manifest.PolicyPath).Hash -cne $manifest.PolicyHash){throw 'policy seal'};$policy=Get-Content -LiteralPath $manifest.PolicyPath -Raw -Encoding UTF8|ConvertFrom-Json;$pref=$policy.policies.Preferences.'media.peerconnection.enabled';$firefoxDisabled=($pref.Value -eq $false -and $pref.Status -ceq 'locked' -and $pref.Type -ceq 'boolean');$fxCode=if($firefoxDisabled){'configured-disabled'}else{'configured-other'}}catch{}
 [pscustomobject]@{ChromeAllowed=$chrome.Allowed;ChromeCode=$chrome.Code;ChromeReadable=$readable;ChromeObservations=@($known|Select-Object -Unique -First 12);FirefoxDisabled=$firefoxDisabled;FirefoxCode=$fxCode}
}

function New-DashboardRtcContext {
    <#>
    RTC 模块上下文。两种形式：-Base（旧安装）或 -CodeRoot/-TrustRoot（新安装）。
    设置来自 TrustRoot，模块来自 CodeRoot。
    #>
    [CmdletBinding(DefaultParameterSetName='Base')]
    param(
        [Parameter(ParameterSetName='Base',Position=0)][string]$Base,
        [Parameter(ParameterSetName='Roots',Mandatory=$true)][string]$CodeRoot,
        [Parameter(ParameterSetName='Roots',Mandatory=$true)][string]$TrustRoot,
        [Parameter(ParameterSetName='Roots',Mandatory=$true)][string]$StateRoot,
        [Parameter(ParameterSetName='Roots',Mandatory=$true)][string]$UserDataRoot
    )
    $isRoots = ($PSCmdlet.ParameterSetName -eq 'Roots')
    if ($isRoots) { $codePath=$CodeRoot; $trustPath=$TrustRoot; $statePath=$StateRoot; $userPath=$UserDataRoot } else { $codePath=$Base; $trustPath=$Base; $statePath=$Base; $userPath=$Base }
    New-Module -ArgumentList $codePath,$trustPath,$statePath,$userPath,$isRoots -ScriptBlock {
        param($codePath,$trustPath,$statePath,$userPath,$isRoots)
  # RtcSeparated 只能由"四根实际不同"决定，不能由调用方用了 Roots 参数集决定：
  # 传统单根安装也会以显式四根（值相同）调用，若按参数集判定就会强制走 strict，
  # 去读并不存在的 install-binding.json，最终全部落入 rtc-collection-error。
  $norm = { param($p) if([string]::IsNullOrWhiteSpace($p)){return ''}; $f=[IO.Path]::GetFullPath($p); if($f -cmatch '^[A-Za-z]:\\$'){return $f}; return $f.TrimEnd('\') }
  $cN=& $norm $codePath; $tN=& $norm $trustPath; $sN=& $norm $statePath; $uN=& $norm $userPath
  $script:RtcSeparated=[bool]($cN -and $tN -and $sN -and $uN -and ($cN -ine $tN -or $cN -ine $sN -or $cN -ine $uN -or $tN -ine $sN -or $tN -ine $uN -or $sN -ine $uN))
  $script:RtcBase=$trustPath;$script:RtcTrust=$trustPath;$script:RtcCode=$codePath;$script:RtcState=$statePath;$script:RtcHandles=New-Object Collections.Generic.List[object];$script:RtcGuardContext=$null
  try{
   $script:RtcSettingsPath=Join-Path $trustPath 'guard-settings.json';$script:RtcSettingsHash=(Get-FileHash -LiteralPath $script:RtcSettingsPath).Hash
   $script:RtcSettings=Get-Content -LiteralPath $script:RtcSettingsPath -Raw -Encoding UTF8|ConvertFrom-Json
   if($script:RtcSettings.Mode -cne 'Clash' -or $script:RtcSettings.ClashServiceMode -ne $true -or [int]$script:RtcSettings.ProxyPort -lt 1 -or [int]$script:RtcSettings.ProxyPort -gt 65535){throw 'Only the admitted dedicated proxy is supported'}
   $healthPath=Join-Path $codePath 'SwitcherHealth.ps1'
   $healthHash=[string]$script:RtcSettings.SwitcherHealthModuleHash
   if($healthHash -cnotmatch '^[A-Fa-f0-9]{64}$'){throw 'A protection module seal differs'}
   $handle=[IO.File]::Open($healthPath,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read);$script:RtcHandles.Add($handle)
   $sha=[Security.Cryptography.SHA256]::Create();try{$actual=([BitConverter]::ToString($sha.ComputeHash($handle))).Replace('-','')}finally{$sha.Dispose()}
   if($actual -cne $healthHash){throw 'A protection module seal differs'}
   $handle.Position=0;$healthReader=New-Object IO.StreamReader($handle,[Text.Encoding]::UTF8,$true,$true);$healthText=$healthReader.ReadToEnd();$healthTokens=$null;$healthErrors=$null;$healthAst=[Management.Automation.Language.Parser]::ParseInput($healthText,$healthPath,[ref]$healthTokens,[ref]$healthErrors);if($healthErrors.Count){throw 'A protection module seal differs'}
   $GuardMaintenanceQueryModuleHash=[string]$script:RtcSettings.GuardMaintenanceQueryModuleHash
   . $healthAst.GetScriptBlock() -MaintenanceTrustRoot $trustPath
   foreach($entry in @(@('ClashProxy.ps1','ClashModuleHash'),@('ClashService.ps1','ClashServiceModuleHash'),@('GuardBoundary.ps1','BoundaryModuleHash'))){
    $path=Join-Path $codePath $entry[0]
    try{$pinned=Get-ClaudePinnedModuleBlock $path ([string]$script:RtcSettings.($entry[1])) -CaseSensitiveHash}catch{throw 'A protection module seal differs'}
    $script:RtcHandles.Add($pinned.Stream)
    . $pinned.Block
   }
   if($script:RtcSeparated){foreach($entry in @(@('GuardContext.ps1','GuardContextModuleHash'),@('GuardRuntime.ps1','GuardRuntimeModuleHash'),@('InstallBinding.ps1','InstallBindingModuleHash'))){$path=Join-Path $codePath $entry[0];$prop=$script:RtcSettings.PSObject.Properties[$entry[1]];$expected=if($prop){[string]$prop.Value}else{''};try{$pinned=Get-ClaudePinnedModuleBlock $path $expected -CaseSensitiveHash}catch{throw 'A context module seal differs'};$script:RtcHandles.Add($pinned.Stream);. $pinned.Block};$script:RtcGuardContext=(New-ClaudeGuardBootstrapContext -CodeRoot $codePath -TrustRoot $trustPath -StateRoot $statePath -UserDataRoot $userPath).Context}
  }catch{foreach($handle in $script:RtcHandles){$handle.Dispose()};throw}
  Export-ModuleMember -Function @()
 }
}
function Close-DashboardRtcContext($Context){if($Context){& $Context {foreach($handle in $script:RtcHandles){$handle.Dispose()};$script:RtcHandles.Clear()};Remove-Module -ModuleInfo $Context -Force -ErrorAction SilentlyContinue}}
function Read-DashboardRtcAdmission($Context){
 $raw=& $Context {
  $stage='guard-unverified'
  try{
   if((Get-FileHash -LiteralPath $script:RtcSettingsPath).Hash -cne $script:RtcSettingsHash){throw 'Settings changed'}
   $g=if($script:RtcSeparated){Get-GuardStatus -Context $script:RtcGuardContext}else{Get-GuardStatus $script:RtcBase};if($g.code -cne 'ok'){throw 'Guard gate refused'}
   $stage='proxy-unverified';$s=$script:RtcSettings;$full=Get-ClaudeServiceFullStatus $s -StateRoot $script:RtcState;if(-not $full.Healthy){throw 'Original full proxy gate refused'}
   $first=Get-ClaudeServiceState $s;$spec=Get-ClaudeClashConfigSpec ([IO.File]::ReadAllText($s.ClashConfigPath)) $s;if(-not $spec.Valid){throw 'Configuration differs'}
   $general=Invoke-ClaudeServicePipe $first.CorePipe $first.CorePid 'GET' '/configs' '' $spec.Credential
   $inventory=Invoke-ClaudeServicePipe $first.CorePipe $first.CorePid 'GET' '/proxies' '' $spec.Credential
   $policy=Test-ClaudeClashModePolicy $general.mode $inventory $s;$node=$inventory.proxies.PSObject.Properties[[string]$s.ClashNodeName].Value
   if(-not $policy.Valid -or -not(Test-ClaudeClashRuntimeGroup $inventory $s)){throw 'Runtime group differs'}
   $tun=Get-ClaudeBoundaryTunStatus $s $general.tun
   $nics=@([Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()|Where-Object {$_.Name -ceq [string]$s.TunName -and $_.OperationalStatus -eq 'Up'})
   $index=0;$guid='none';$address='none'
   if($nics.Count -eq 1){$index=$nics[0].GetIPProperties().GetIPv4Properties().Index;$guid=$nics[0].Id;$addresses=@($nics[0].GetIPProperties().UnicastAddresses|Where-Object {$_.Address.AddressFamily -eq 'InterNetwork'}|ForEach-Object {$_.Address.ToString()});if($addresses.Count -eq 1){$address=$addresses[0]}}
   $stage='identity-changed';$last=Get-ClaudeServiceState $s;$lastGuard=if($script:RtcSeparated){Get-GuardStatus -Context $script:RtcGuardContext}else{Get-GuardStatus $script:RtcBase}
   $stable=(Test-ClaudeServiceSameState $first $last) -and $last.CorePid -eq $full.CorePid -and $last.CoreStartUtc -ceq $full.CoreStartUtc -and $last.Generation -eq $full.ServiceGeneration -and $lastGuard.code -ceq 'ok' -and $g.Heartbeat.Pid -eq $lastGuard.Heartbeat.Pid -and $g.Heartbeat.ProcessStartUtc -ceq $lastGuard.Heartbeat.ProcessStartUtc -and $g.Heartbeat.AdmissionGeneration -ceq $lastGuard.Heartbeat.AdmissionGeneration
   if((Get-FileHash -LiteralPath $script:RtcSettingsPath).Hash -cne $script:RtcSettingsHash -or (Get-FileHash -LiteralPath $s.ClashConfigPath).Hash -cne $full.ConfigSha256 -or (Get-FileHash -LiteralPath $s.ClashManagedScriptPath).Hash -cne $s.ClashManagedScriptSha256){$stable=$false}
   [pscustomobject]@{Code='observed';ProxyPort=[int]$s.ProxyPort;Observed=[pscustomobject]@{Provider='Clash';GuardVerified=$true;ProxyVerified=$true;Stable=[bool]$stable;AdapterVerified=($tun.Healthy -and $tun.Verified -and $index -eq $tun.TunIndex -and $address -ne 'none');CoreMode=[string]$general.mode;GlobalPolicyValid=($policy.Valid -and $policy.Mode -ceq 'global');NodeUdp=($node.udp -eq $true);ManagedChromePolicySafe=$false};Identity=[pscustomobject]@{GuardPid=$g.Heartbeat.Pid;GuardStart=$g.Heartbeat.ProcessStartUtc;AdmissionGeneration=$g.Heartbeat.AdmissionGeneration;CorePid=$last.CorePid;CoreStart=$last.CoreStartUtc;ServiceGeneration=$last.Generation;DesiredGeneration=$last.DesiredGeneration;SettingsHash=$script:RtcSettingsHash;ConfigHash=$full.ConfigSha256;ScriptHash=$s.ClashManagedScriptSha256;CoreMode=[string]$general.mode;TunGuid=$guid;TunIndex=$index;TunAddress=$address}}
  }catch{[pscustomobject]@{Code=$stage;ProxyPort=0;Observed=[pscustomobject]@{Provider='unknown';Stable=$false};Identity=$null}}
 }
 $policyTrustRoot=& $Context {$script:RtcTrust}
 $policies=Read-DashboardRtcPolicies -TrustRoot $policyTrustRoot
 $raw.Observed|Add-Member NoteProperty ManagedChromePolicySafe $policies.ChromeAllowed -Force
 $raw|Add-Member NoteProperty Policy $policies
 $raw|Add-Member NoteProperty Admission (Resolve-DashboardRtcAdmission $raw.Observed)
 $raw
}
function New-DashboardRtcNonce {$bytes=New-Object byte[] 12;$rng=[Security.Cryptography.RandomNumberGenerator]::Create();try{$rng.GetBytes($bytes)}finally{$rng.Dispose()};,$bytes}
function Invoke-DashboardStunUdp($Initial,$Context,[string]$Server,[string]$Cancel){
 $channel=$null;$attempts=0
 try{
  if(-not $Initial.Admission.UdpAllowed){return @{Code=$Initial.Admission.UdpCode;Attempts=0}}
  if(-not(Test-DashboardRtcPublicV4 $Server)){return @{Code='stun-doh-unverified';Attempts=0}}
  $answer=$null
  for($i=0;$i -lt 2;$i++){
   if([IO.File]::Exists($Cancel)){return @{Code='cancelled';Attempts=$attempts}}
   $current=Read-DashboardRtcAdmission $Context
   if(-not $current.Admission.UdpAllowed -or -not(Test-DashboardRtcSameIdentity $Initial.Identity $current.Identity)){return @{Code='identity-changed';Attempts=$attempts}}
   $nics=@([Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()|Where-Object {$_.Id -ceq $Initial.Identity.TunGuid -and $_.OperationalStatus -eq 'Up' -and $_.GetIPProperties().GetIPv4Properties().Index -eq $Initial.Identity.TunIndex})
   if($nics.Count -ne 1 -or @($nics[0].GetIPProperties().UnicastAddresses|Where-Object {$_.Address.ToString() -ceq $Initial.Identity.TunAddress}).Count -ne 1 -or [DashboardStunRoute]::Best($Server) -ne $Initial.Identity.TunIndex){return @{Code='tun-unverified';Attempts=$attempts}}
   if(-not $channel){$channel=[DashboardUdpChannel]::new($Initial.Identity.TunAddress,[int]$Initial.Identity.TunIndex)}
   $answer=$channel.Query($Server,3478,(New-DashboardRtcNonce),$Cancel,2500);$attempts=$channel.Sent
   if($answer.Code -ne 'timeout'){break}
  }
  $last=Read-DashboardRtcAdmission $Context
  if(-not $last.Admission.UdpAllowed -or -not(Test-DashboardRtcSameIdentity $Initial.Identity $last.Identity)){return @{Code='identity-changed';Attempts=$attempts}}
  @{Code=$answer.Code;Address=$answer.Address;Port=$answer.Port;Attempts=$attempts}
 }catch{@{Code='udp-error';Attempts=$attempts}}finally{if($channel){$channel.Dispose()}}
}
function Invoke-DashboardStunTls($Initial,$Context,[string]$Cancel){
 if(-not $Initial.Admission.ProxyTlsAllowed){return @{Code=$Initial.Admission.TlsCode;Attempts=0}}
 if([IO.File]::Exists($Cancel)){return @{Code='cancelled';Attempts=0}}
 $current=Read-DashboardRtcAdmission $Context
 if(-not $current.Admission.ProxyTlsAllowed -or -not(Test-DashboardRtcSameIdentity $Initial.Identity $current.Identity)){return @{Code='identity-changed';Attempts=0}}
 $answer=[DashboardStunTransport]::Tls($Initial.ProxyPort,$Cancel)
 $last=Read-DashboardRtcAdmission $Context
 if(-not $last.Admission.ProxyTlsAllowed -or -not(Test-DashboardRtcSameIdentity $Initial.Identity $last.Identity)){return @{Code='identity-changed';Attempts=1}}
 @{Code=$answer.Code;Address=$answer.Address;Port=$answer.Port;Attempts=1}
}

function Test-DashboardRtcDirectory([string]$Directory){
 try{$item=Get-Item -LiteralPath $Directory -Force -ErrorAction Stop;if(-not $item.PSIsContainer){return $false};while($item){if($item.Attributes -band [IO.FileAttributes]::ReparsePoint){return $false};$item=$item.Parent};return $true}catch{return $false}
}
function Remove-DashboardRtcProfile([string]$Profile,[string]$Directory,[string]$SampleId){
 try{
  if($SampleId -cnotmatch '^[a-f0-9]{32}$' -or -not(Test-DashboardRtcDirectory $Directory)){return $false}
  $expected=[IO.Path]::GetFullPath((Join-Path $Directory ('rtc-profile-'+$SampleId)))
  if([IO.Path]::GetFullPath($Profile) -cne $expected -or -not(Test-DashboardRtcDirectory $expected)){return $false}
  if([IO.File]::ReadAllText((Join-Path $expected '.rtc-owner')) -cne $SampleId){return $false}
  $pending=New-Object Collections.Generic.Stack[string];$pending.Push($expected);$count=0
  while($pending.Count){foreach($entry in [IO.Directory]::EnumerateFileSystemEntries($pending.Pop())){$count++;if($count -gt 10000){return $false};$attr=[IO.File]::GetAttributes($entry);if($attr -band [IO.FileAttributes]::ReparsePoint){return $false};if($attr -band [IO.FileAttributes]::Directory){$pending.Push($entry)}}}
  Remove-Item -LiteralPath $expected -Recurse -Force -ErrorAction Stop
  return (-not [IO.Directory]::Exists($expected))
 }catch{return $false}
}
function Invoke-DashboardRtcBrowser($Initial,$Context,[string]$Directory,[string]$Cancel,[string]$SampleId){
 $result=[ordered]@{Code='browser-error';Scope='local-ice-only';Completed=$false;GatheringState='unavailable';Candidates=@();IceErrors=@();Policy=$Initial.Policy;Version='';Launched=$false;CleanupVerified=$false;ElapsedMs=0;CpuMs=0;PeakWorkingSetBytes=0}
 if(-not $Initial.Admission.BrowserAllowed){$result.Code=$Initial.Admission.BrowserCode;return [pscustomobject]$result}
 if([IO.File]::Exists($Cancel)){$result.Code='cancelled';return [pscustomobject]$result}
 $chrome=Join-Path ${env:ProgramFiles} 'Google\Chrome\Application\chrome.exe'
 if(-not [IO.File]::Exists($chrome)){$result.Code='browser-unavailable';return [pscustomobject]$result}
 $page=$null;$child=$null;$profile='';$clock=[Diagnostics.Stopwatch]::StartNew()
 try{
  if($SampleId -cnotmatch '^[a-f0-9]{32}$' -or -not(Test-DashboardRtcDirectory $Directory)){throw 'Invalid diagnostic directory'}
  $current=Read-DashboardRtcAdmission $Context
  if(-not $current.Admission.BrowserAllowed -or -not(Test-DashboardRtcSameIdentity $Initial.Identity $current.Identity)){$result.Code='identity-changed';throw 'Admission changed'}
  if([IO.File]::Exists($Cancel)){$result.Code='cancelled';throw 'Cancelled before browser launch'}
  $profile=Join-Path ([IO.Path]::GetFullPath($Directory)) ('rtc-profile-'+$SampleId)
  if(Test-Path -LiteralPath $profile){throw 'Diagnostic profile already exists'}
  [void][IO.Directory]::CreateDirectory($profile);[IO.File]::WriteAllText((Join-Path $profile '.rtc-owner'),$SampleId)
  $page=[DashboardRtcPage]::new();$result.Version=[Diagnostics.FileVersionInfo]::GetVersionInfo($chrome).FileVersion
  . (Join-Path $PSScriptRoot 'DashboardWorker.ps1')
  $proxyPort=[int]$Initial.ProxyPort;if($proxyPort -lt 1 -or $proxyPort -gt 65535){throw 'Invalid proxy port'}
  $arguments=@('--headless=new','--no-first-run','--no-default-browser-check','--disable-background-networking','--disable-component-update','--disable-sync','--disable-extensions','--disable-default-apps','--disable-quic','--metrics-recording-only','--disable-domain-reliability','--password-store=basic',('--proxy-server=http://127.0.0.1:'+$proxyPort),('--proxy-bypass-list=127.0.0.1:'+$page.Port),('--user-data-dir="'+$profile+'"'),($page.Origin+'/'+$page.Token)) -join ' '
  $launch=[Diagnostics.Stopwatch]::StartNew();$child=[DashboardProcess]::Start($chrome,$arguments,$Directory,'','');$result.Launched=$true
  while(-not $page.Result -and -not $child.HasExited -and $launch.ElapsedMilliseconds -lt 15000){if([IO.File]::Exists($Cancel)){$result.Code='cancelled';throw 'Cancelled'};Start-Sleep -Milliseconds 50}
  if(-not $page.Result){$result.Code='browser-timeout';throw 'Browser did not return'}
  $browser=$page.Result|ConvertFrom-Json -ErrorAction Stop
  if($browser.Completed -isnot [bool] -or $browser.GatheringState -cnotin @('new','gathering','complete','unavailable') -or -not(Test-DashboardCandidates @($browser.Candidates)) -or @($browser.IceErrors).Count -gt 8){throw 'Browser result shape invalid'}
  foreach($candidate in @($browser.Candidates)){if([int]$candidate.Port -lt 1 -or [int]$candidate.Port -gt 65535 -or $candidate.Type -cne 'host' -or $candidate.Protocol -cnotin @('udp','tcp')){throw 'Unexpected local candidate'}}
  $result.Candidates=@($browser.Candidates);$result.IceErrors=@($browser.IceErrors|ForEach-Object {@{Code=[int]$_.Code}});$result.Completed=[bool]$browser.Completed;$result.GatheringState=$browser.GatheringState
  $result.Code=if($result.Completed){'local-ice-complete'}else{'browser-incomplete'}
 }catch{}finally{
  $treeClosed=($null -eq $child)
  if($child){try{$child.Dispose();$treeClosed=$true;$result.CpuMs=$child.CpuMs;$result.PeakWorkingSetBytes=$child.PeakWorkingSetBytes}catch{$result.Code='browser-cleanup-unverified';$result.Completed=$false}}
  if($page){$page.Dispose()}
  if($profile){$result.CleanupVerified=($treeClosed -and (Remove-DashboardRtcProfile $profile $Directory $SampleId));if(-not $result.CleanupVerified){$result.Code='browser-cleanup-unverified';$result.Completed=$false}}
  $result.ElapsedMs=$clock.ElapsedMilliseconds
 }
 $last=Read-DashboardRtcAdmission $Context
 if($result.Code -in @('local-ice-complete','browser-incomplete') -and (-not $last.Admission.BrowserAllowed -or -not(Test-DashboardRtcSameIdentity $Initial.Identity $last.Identity))){$result.Code='identity-changed';$result.Completed=$false}
 [pscustomobject]$result
}

function Test-DashboardRtcPublicV4([string]$Address){
 $ip=$null;if($Address -notmatch '^(?:\d{1,3}\.){3}\d{1,3}$' -or -not [Net.IPAddress]::TryParse($Address,[ref]$ip) -or $ip.AddressFamily -ne 'InterNetwork' -or $ip.ToString() -cne $Address){return $false}
 $b=$ip.GetAddressBytes()
 if($b[0] -in @(0,10,127) -or $b[0] -ge 224 -or ($b[0] -eq 100 -and $b[1] -ge 64 -and $b[1] -le 127) -or ($b[0] -eq 169 -and $b[1] -eq 254) -or ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) -or ($b[0] -eq 192 -and ($b[1] -eq 168 -or ($b[1] -eq 0 -and $b[2] -in @(0,2)) -or ($b[1] -eq 88 -and $b[2] -eq 99))) -or ($b[0] -eq 198 -and ($b[1] -in @(18,19) -or ($b[1] -eq 51 -and $b[2] -eq 100))) -or ($b[0] -eq 203 -and $b[1] -eq 0 -and $b[2] -eq 113)){return $false}
 return $true
}
function Resolve-DashboardRtcDnsAnswer($Json){
 try{
  $question=@($Json.Question);$answers=@($Json.Answer)
  if($Json.Status -ne 0 -or $Json.TC -eq $true -or $question.Count -ne 1 -or $question[0].type -ne 1 -or ([string]$question[0].name).ToLowerInvariant().TrimEnd('.') -cne 'stun.cloudflare.com' -or $answers.Count -lt 1 -or $answers.Count -gt 16){return ''}
  foreach($a in $answers){if($a.type -ne 1 -or ([string]$a.name).ToLowerInvariant().TrimEnd('.') -cne 'stun.cloudflare.com' -or -not(Test-DashboardRtcPublicV4 ([string]$a.data))){return ''}}
  return [string]$answers[0].data
 }catch{return ''}
}
function Get-DashboardRtcStunAddress($Initial,$Context,[string]$Cancel){
 if(-not $Initial.Admission.UdpAllowed -or [IO.File]::Exists($Cancel)){return ''}
 $current=Read-DashboardRtcAdmission $Context
 if(-not $current.Admission.UdpAllowed -or -not(Test-DashboardRtcSameIdentity $Initial.Identity $current.Identity)){return ''}
 $response=$null
 try{
  $proxyPort=[int]$Initial.ProxyPort;if($proxyPort -lt 1 -or $proxyPort -gt 65535){return ''}
  $request=[Net.HttpWebRequest]::Create('https://cloudflare-dns.com/dns-query?name=stun.cloudflare.com&type=A');$request.Proxy=[Net.WebProxy]::new(('http://127.0.0.1:'+$proxyPort),$false);$request.Timeout=8000;$request.ReadWriteTimeout=8000;$request.AllowAutoRedirect=$false;$request.Accept='application/dns-json';$request.UserAgent='Claude-Local-Diagnostics/2.0'
  $response=$request.GetResponse();if([int]$response.StatusCode -ne 200 -or $response.ContentLength -gt 131072){return ''};$stream=$response.GetResponseStream();$memory=New-Object IO.MemoryStream
  try{$buffer=New-Object byte[] 4096;while(($n=$stream.Read($buffer,0,$buffer.Length)) -gt 0){if($memory.Length+$n -gt 131072){return ''};$memory.Write($buffer,0,$n)};$json=[Text.Encoding]::UTF8.GetString($memory.ToArray())|ConvertFrom-Json;return (Resolve-DashboardRtcDnsAnswer $json)}finally{$memory.Dispose();$stream.Dispose()}
 }catch{}finally{if($response){$response.Close()}}
 return ''
}

function Invoke-DashboardRtcOnce {
    <#>
    RTC 单次采集。两种形式：-Base（旧安装）或 -Paths（显式四根）。
    #>
    [CmdletBinding(DefaultParameterSetName='Base')]
    param(
        [Parameter(Mandatory=$true,Position=0)][string]$Id,
        [Parameter(Mandatory=$true,Position=1)][string]$Directory,
        [Parameter(ParameterSetName='Base',Position=2)][string]$Base,
        [Parameter(ParameterSetName='Paths',Mandatory=$true)]$Paths,
        [Parameter(Position=3)][bool]$WithTls
    )
    if ($PSCmdlet.ParameterSetName -eq 'Paths') {
        if (-not $Paths['CodeRoot'] -or -not $Paths['TrustRoot']) { throw 'Dashboard paths missing CodeRoot/TrustRoot' }
        $codePath  = [string]$Paths['CodeRoot']; $trustPath = [string]$Paths['TrustRoot']; $statePath = [string]$Paths['StateRoot']; $userPath = [string]$Paths['UserDataRoot']
        # StateRoot/UserDataRoot already bound above
    } else {
        $codePath = $Base; $trustPath = $Base; $statePath = $Base; $userPath = $Base
    }
 if($Id -cnotmatch '^[a-f0-9]{32}$' -or -not(Test-DashboardRtcDirectory $Directory)){throw 'Invalid RTC run identity'}
 $context=$null;$clock=[Diagnostics.Stopwatch]::StartNew();$cancel=Join-Path $Directory 'cancel'
 $result=[ordered]@{Schema=2;RunId=$Id;Scope='local-ice-and-separate-proxy-stun';Stage='admission';StartedUtc=[datetime]::UtcNow.ToString('o');CompletedUtc='';ElapsedMs=0;Browser=@{Code='pending';Completed=$false;Candidates=@()};Stun=@{Udp=@{Code='pending';Attempts=0};Tls=@{Code=$(if($WithTls){'pending'}else{'not-requested'});Attempts=0}};ErrorCode=''}
 function Publish-Rtc([string]$Stage){$result.Stage=$Stage;$result.ElapsedMs=$clock.ElapsedMilliseconds;Write-DashboardJson (Join-Path $Directory 'webrtc-result.json') $result}
 try{
  Publish-Rtc 'admission'
  Initialize-DashboardRtcNative;$context=New-DashboardRtcContext -CodeRoot $codePath -TrustRoot $trustPath -StateRoot $statePath -UserDataRoot $userPath;$initial=Read-DashboardRtcAdmission $context
  $result.Browser=Invoke-DashboardRtcBrowser $initial $context $Directory $cancel $Id;Publish-Rtc 'browser'
  if($clock.ElapsedMilliseconds -lt 65000){$server=Get-DashboardRtcStunAddress $initial $context $cancel;$result.Stun.Udp=Invoke-DashboardStunUdp $initial $context $server $cancel}else{$result.Stun.Udp=@{Code='feature-budget';Attempts=0}};Publish-Rtc 'udp'
  if($WithTls -and $clock.ElapsedMilliseconds -lt 75000){$result.Stun.Tls=Invoke-DashboardStunTls $initial $context $cancel}elseif($WithTls){$result.Stun.Tls=@{Code='feature-budget';Attempts=0}};Publish-Rtc 'tls'
 }catch{$result.ErrorCode='rtc-collection-error';foreach($layer in @($result.Browser,$result.Stun.Udp,$result.Stun.Tls)){if($layer.Code -eq 'pending'){$layer.Code='rtc-worker-error'}}}finally{Close-DashboardRtcContext $context;$result.ElapsedMs=$clock.ElapsedMilliseconds;$result.CompletedUtc=[datetime]::UtcNow.ToString('o');Publish-Rtc 'complete'}
 [pscustomobject]$result
}

if($RunId){
 $ErrorActionPreference='Stop';. (Join-Path $PSScriptRoot 'DashboardPanelModel.ps1')
 $result=Invoke-DashboardRtcOnce -Id $RunId -Directory $RunDirectory -Paths $ctx -WithTls ([bool]$EnableTls)
 $json=$result|ConvertTo-Json -Depth 12
 if([Text.Encoding]::UTF8.GetByteCount($json) -gt 32768){throw 'RTC result exceeds bound'}
 Write-DashboardJson (Join-Path $RunDirectory 'webrtc-result.json') $result
}
