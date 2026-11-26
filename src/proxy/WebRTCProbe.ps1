param([Parameter(Mandatory=$true)][string]$OutputFile,[Parameter(Mandatory=$true)][string]$RunDirectory,[string]$StunAddress='')
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'DashboardModel.ps1')
$listener=$null;$browser=$null;$ownsProfile=$false
$result=@{Schema=1;Completed=$false;TimedOut=$false;Candidates=@();Error='';Browser='隔离 Edge';GatheringState='unknown';EndedBy='unknown';ElapsedMs=0;IceErrors=@()}
$profile=Join-Path $RunDirectory 'edge-profile'
try {
    $stunUrl=''
    if($StunAddress){$parsed=$null;if(-not [Net.IPAddress]::TryParse($StunAddress,[ref]$parsed) -or $parsed.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork -or -not (Test-DashboardPublicAddress $StunAddress)){throw 'STUN address must be a validated public IPv4'};$stunUrl='stun:'+$parsed.ToString()+':3478'}
    $edge=@("${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe","$env:ProgramFiles\Microsoft\Edge\Application\msedge.exe")|Where-Object {Test-Path -LiteralPath $_}|Select-Object -First 1
    if(-not $edge){throw '未找到 Edge，浏览器 WebRTC 未执行'}
    if(Test-Path -LiteralPath $profile){throw '隔离浏览器目录已存在，未启动或清理该目录'}
    $token=[guid]::NewGuid().ToString('N')+[guid]::NewGuid().ToString('N')
    $listener=New-Object Net.Sockets.TcpListener([Net.IPAddress]::Loopback,0)
    $listener.Start();$port=$listener.LocalEndpoint.Port
    $origin="http://127.0.0.1:$port"
    $html=@'
<!doctype html><meta charset="utf-8"><title>本机 WebRTC 检测</title>
<style>body{background:#10131e;color:#eef1fb;font:16px system-ui;padding:48px;max-width:720px;margin:auto}small{color:#9daac3}h1{font-size:28px}#state{padding:20px;background:#202538;border-radius:14px;margin:24px 0}.dot{color:#b6a1ff}</style>
<small>CLAUDE · 本机检测中心</small><h1>浏览器 WebRTC 实测</h1><p>正在收集这次隔离浏览器的网络候选。无需摄像头、麦克风或登录。</p><div id="state"><span class="dot">●</span> 检测中…</div><small>公开 STUN 服务会收到本次连接；结果只回传本机。此窗口将在检测结束后关闭。</small>
<script>
(async()=>{
 const candidates=[],iceErrors=[];let peer=null,done=false;const started=performance.now();
 const finish=async(error='',endedBy='complete')=>{if(done)return;done=true;const gatheringState=peer?peer.iceGatheringState:'new';if(peer)peer.close();document.getElementById('state').textContent='检测完成，正在回传本机…';
  try{await fetch('/result/__TOKEN__',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({candidates,error,gatheringState,endedBy,elapsedMs:Math.round(performance.now()-started),iceErrors})});document.getElementById('state').textContent='结果已回传，可返回检测中心。';}catch(e){document.getElementById('state').textContent='本机接收器已关闭，请返回检测中心。';}};
 try{if(!window.RTCPeerConnection){await finish('unsupported');return;}
  peer=new RTCPeerConnection({iceServers:[{urls:['stun:stun.cloudflare.com:3478','stun:stun.l.google.com:19302']}],iceCandidatePoolSize:0});
  peer.onicecandidateerror=e=>{if(iceErrors.length<8)iceErrors.push({Code:e.errorCode,Url:e.url});};
  peer.createDataChannel('diagnostic');peer.onicecandidate=e=>{
   // W3C 允许用 candidate === "" 的空串事件表示收集结束（Edge 会这样发）。
   // 只判 !e.candidate 会把空串当有效候选追加进去，服务端校验直接拒成 HTTP 400。
   if(!e.candidate||!e.candidate.candidate||e.candidate.candidate===''){finish();return;}
   const c=e.candidate;const a=c.candidate.split(' ');const ti=a.indexOf('typ');
   const item={Type:c.type||(ti>=0?a[ti+1]:''),Address:c.address||a[4],Protocol:(c.protocol||a[2]||'').toLowerCase()};
   if(candidates.length<64&&!candidates.some(x=>x.Type===item.Type&&x.Address===item.Address&&x.Protocol===item.Protocol))candidates.push(item);};
  await peer.setLocalDescription(await peer.createOffer());setTimeout(()=>finish('','deadline'),20000);
 }catch(e){await finish('browser-probe-error','error');}
})();
</script>
'@
    $html=$html.Replace('__TOKEN__',$token)
    if($stunUrl){$html=$html.Replace("'stun:stun.cloudflare.com:3478','stun:stun.l.google.com:19302'",("'"+$stunUrl+"'"))}
    $browserArguments="--no-first-run --no-default-browser-check --disable-sync --disable-extensions --disable-background-networking --disable-background-mode --user-data-dir=`"$profile`" --app=`"$origin/probe/$token`""
    $ownsProfile=$true
    $browser=Start-Process -FilePath $edge -ArgumentList $browserArguments -PassThru
    $deadline=[datetime]::UtcNow.AddSeconds(40)
    while([datetime]::UtcNow -lt $deadline) {
        if(Test-Path -LiteralPath (Join-Path $RunDirectory 'cancel')){throw [OperationCanceledException]::new('检测已取消')}
        if(-not $listener.Pending()){
            if($browser){
                try{
                    $browser.Refresh()
                    if($browser.HasExited){
                        Start-Sleep -Milliseconds 150
                        if(-not $listener.Pending()){$result.Error='隔离浏览器提前退出，未返回结果';break}
                        continue
                    }
                }catch{}
            }
            Start-Sleep -Milliseconds 80;continue
        }
        $client=$listener.AcceptTcpClient()
        $postRejected=$false
        try {
            $stream=$client.GetStream();$stream.ReadTimeout=1000;$stream.WriteTimeout=1000
            $headerBytes=New-Object Collections.Generic.List[byte]
            while($headerBytes.Count -lt 8192 -and [datetime]::UtcNow -lt $deadline){
                $b=$stream.ReadByte();if($b -lt 0){break};$headerBytes.Add([byte]$b)
                if($headerBytes.Count -ge 4 -and [Text.Encoding]::ASCII.GetString($headerBytes.ToArray(),$headerBytes.Count-4,4) -eq "`r`n`r`n"){break}
            }
            $header=[Text.Encoding]::ASCII.GetString($headerBytes.ToArray())
            $lines=$header -split "`r`n";$first=$lines[0] -split ' ';$headers=@{}
            foreach($line in $lines|Select-Object -Skip 1){if($line.Contains(':')){$kv=$line -split ':',2;$headers[$kv[0].ToLowerInvariant()]=$kv[1].Trim()}}
            $status='404 Not Found';$body='Not found';$contentType='text/plain; charset=utf-8'
            if($headers['host'] -eq "127.0.0.1:$port" -and $first[0] -eq 'GET' -and $first[1] -ceq "/probe/$token"){$status='200 OK';$body=$html;$contentType='text/html; charset=utf-8'}
            elseif($headers['host'] -eq "127.0.0.1:$port" -and $first[0] -eq 'POST' -and $first[1] -ceq "/result/$token" -and $headers['origin'] -ceq $origin -and $headers['content-type'] -match '^application/json(?:;|$)') {
                try {
                    $length=0
                    if(-not [int]::TryParse($headers['content-length'],[ref]$length) -or $length -lt 2 -or $length -gt 32768){throw '本机浏览器结果长度无效'}
                    $buffer=New-Object byte[] $length;$offset=0
                    while($offset -lt $length -and [datetime]::UtcNow -lt $deadline){$n=$stream.Read($buffer,$offset,$length-$offset);if($n -le 0){break};$offset+=$n}
                    if($offset -ne $length){throw '浏览器结果不完整'}
                    $payload=[Text.Encoding]::UTF8.GetString($buffer)|ConvertFrom-Json
                    $candidates=@($payload.candidates)
                    if(-not (Test-DashboardCandidates $candidates)){throw '浏览器候选数据未通过校验'}
                    $result.Candidates=@($candidates|ForEach-Object {@{Type=[string]$_.Type;Address=[string]$_.Address;Protocol=[string]$_.Protocol}})
                    $result.Error=if($payload.error -in @('unsupported','browser-probe-error')){[string]$payload.error}else{''}
                    $result.Completed=$true;$status='200 OK';$body='{"accepted":true}'
                    if($payload.gatheringState -in @('new','gathering','complete')){$result.GatheringState=[string]$payload.gatheringState}
                    if($payload.endedBy -in @('complete','deadline','error')){$result.EndedBy=[string]$payload.endedBy}
                    $elapsed=0;if([int]::TryParse([string]$payload.elapsedMs,[ref]$elapsed) -and $elapsed -ge 0 -and $elapsed -le 40000){$result.ElapsedMs=$elapsed}
                    $result.IceErrors=@($payload.iceErrors|Select-Object -First 8|ForEach-Object {$errorCode=0;if([int]::TryParse([string]$_.Code,[ref]$errorCode) -and $errorCode -ge 100 -and $errorCode -le 999 -and (([string]$_.Url -match '^stun:(stun\.cloudflare\.com:3478|stun\.l\.google\.com:19302)$') -or ($stunUrl -and [string]$_.Url -ceq $stunUrl))){@{Code=$errorCode;Url=[string]$_.Url}}})
                } catch {
                    $result.Error=$_.Exception.Message
                    $status='400 Bad Request';$body='{"accepted":false}';$postRejected=$true
                }
            }
            $bytes=[Text.Encoding]::UTF8.GetBytes($body)
            $response=[Text.Encoding]::ASCII.GetBytes("HTTP/1.1 $status`r`nContent-Type: $contentType`r`nContent-Length: $($bytes.Length)`r`nCache-Control: no-store`r`nX-Content-Type-Options: nosniff`r`nConnection: close`r`n`r`n")
            $stream.Write($response,0,$response.Length);$stream.Write($bytes,0,$bytes.Length);$stream.Flush()
        }catch{if($_.Exception -is [OperationCanceledException]){throw}}
        finally{$client.Close()}
        if($result.Completed -or $postRejected){break}
    }
    if(-not $result.Completed -and -not $result.Error){$result.TimedOut=$true;$result.Error='浏览器未在限定时间返回；不能据此判定零暴露'}
}catch{$result.Error=$_.Exception.Message}
finally {
    if($listener){$listener.Stop()}
    if($browser){try{$browser.Refresh();if(-not $browser.HasExited){[void]$browser.CloseMainWindow();if(-not $browser.WaitForExit(1500)){$browser.Kill();$browser.WaitForExit(1500)|Out-Null}}}catch{}finally{try{$browser.Dispose()}catch{}}}
    # Only this run's dedicated profile is eligible for cleanup.
    $runFull=[IO.Path]::GetFullPath($RunDirectory).TrimEnd('\')
    $profileFull=[IO.Path]::GetFullPath($profile)
    if($ownsProfile -and $profileFull.StartsWith($runFull+'\',[StringComparison]::OrdinalIgnoreCase) -and [IO.Path]::GetFileName($profileFull) -eq 'edge-profile'){
        if(Test-Path -LiteralPath $profileFull){try{Remove-Item -LiteralPath $profileFull -Recurse -Force -ErrorAction Stop}catch{}}
    }
    Write-DashboardJson $OutputFile $result
}
