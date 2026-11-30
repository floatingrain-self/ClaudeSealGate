param([Parameter(Mandatory=$true)][int]$Port,[Parameter(Mandatory=$true)][ValidateSet('payload','large','redirect','retry','stalled-body')][string]$Mode)
$listener=New-Object Net.HttpListener
$listener.Prefixes.Add(('http://127.0.0.1:{0}/' -f $Port))
$listener.Start()
try {
    if($Mode -ceq 'retry') {
        $first=$listener.GetContext();$first.Response.StatusCode=503;$first.Response.Close()
    }
    $context=$listener.GetContext()
    if($Mode -ceq 'redirect') {
        $context.Response.StatusCode=302
        $context.Response.RedirectLocation='https://unapproved.invalid/payload'
    } elseif($Mode -ceq 'stalled-body') {
        $context.Response.StatusCode=200
        $context.Response.ContentLength64=1024
        $context.Response.OutputStream.Flush()
        Start-Sleep -Seconds 30
    } else {
        $bytes=if($Mode -ceq 'large'){New-Object byte[] 2048}else{[Text.Encoding]::UTF8.GetBytes('offline-synthetic-payload')}
        $context.Response.ContentLength64=$bytes.Length
        $context.Response.OutputStream.Write($bytes,0,$bytes.Length)
    }
    $context.Response.Close()
} finally {
    $listener.Stop()
    $listener.Close()
}
