# Decoupling phase 1: function bodies moved byte-for-byte from SwitcherHealth.ps1.
# No startup, recovery, update, or UI actions belong to this module.
function Open-ClaudeSealedModuleStream([string]$LiteralPath,[string]$ExpectedHash,[switch]$CaseSensitiveHash){
    $fullPath=[IO.Path]::GetFullPath($LiteralPath)
    if([string]::IsNullOrWhiteSpace($ExpectedHash) -or $ExpectedHash -cnotmatch '^[A-Fa-f0-9]{64}$'){throw 'Module source seal missing'}
    $stream=[IO.File]::Open($fullPath,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try{
        $sha=[Security.Cryptography.SHA256]::Create()
        try{$actual=([BitConverter]::ToString($sha.ComputeHash($stream))).Replace('-','')}finally{$sha.Dispose()}
        if(($CaseSensitiveHash -and $actual -cne $ExpectedHash) -or (-not $CaseSensitiveHash -and $actual -ne $ExpectedHash)){throw 'Module source seal differs'}
        return $stream
    }catch{$stream.Dispose();throw}
}
function Get-ClaudePinnedModuleBlockFromStream([System.IO.Stream]$Stream,[string]$SourcePath=''){
    # 从已经验封的流生成脚本块；流所有权仍归调用方，执行期间必须保持打开。
    if($null -eq $Stream -or -not $Stream.CanRead){throw 'Verified module stream unavailable'}
    $Stream.Position=0
    $reader=New-Object IO.StreamReader($Stream,[Text.Encoding]::UTF8,$true,$true)
    # 不在这里 Dispose reader：它会关闭底层流。所有权由调用方统一承担。
    $text=$reader.ReadToEnd()
    $tokens=$null;$errors=$null
    $ast=[Management.Automation.Language.Parser]::ParseInput($text,$SourcePath,[ref]$tokens,[ref]$errors)
    if($errors.Count){throw 'Verified module syntax invalid'}
    $ast.GetScriptBlock()
}
function Get-ClaudePinnedModuleBlock([string]$LiteralPath,[string]$ExpectedHash,[switch]$CaseSensitiveHash){
    # 返回脚本块及持有同一文件读取流的句柄；调用方必须在执行后 Dispose。
    # 适用于需要在持有防写句柄期间执行模块的边界，避免验封与执行之间的路径替换。
    $fullPath=[IO.Path]::GetFullPath($LiteralPath)
    $stream=Open-ClaudeSealedModuleStream $fullPath $ExpectedHash -CaseSensitiveHash:$CaseSensitiveHash
    try{
        $block=Get-ClaudePinnedModuleBlockFromStream $stream $fullPath
        [pscustomobject]@{Block=$block;Stream=$stream;Path=$fullPath}
    }catch{$stream.Dispose();throw}
}
function Get-ClaudeVerifiedModuleBlock([string]$LiteralPath,[string]$ExpectedHash,[switch]$CaseSensitiveHash){
    $fullPath=[IO.Path]::GetFullPath($LiteralPath)
    if(-not(Get-Variable -Name ClaudeVerifiedModuleBlocks -Scope Script -ErrorAction SilentlyContinue)){$script:ClaudeVerifiedModuleBlocks=@{}}
    try{
        if([string]::IsNullOrWhiteSpace($ExpectedHash) -or $ExpectedHash -cnotmatch '^[A-Fa-f0-9]{64}$'){throw 'Module source seal missing'}
        $stream=[IO.File]::Open($fullPath,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
        try{
            $memory=New-Object IO.MemoryStream
            try{$stream.CopyTo($memory);$bytes=$memory.ToArray()}finally{$memory.Dispose()}
        }finally{$stream.Dispose()}
        $sha=[Security.Cryptography.SHA256]::Create()
        try{$observed=([BitConverter]::ToString($sha.ComputeHash($bytes))).Replace('-','')}finally{$sha.Dispose()}
        if(($CaseSensitiveHash -and $observed -cne $ExpectedHash) -or (-not $CaseSensitiveHash -and $observed -ne $ExpectedHash)){throw 'Module source seal differs'}
        $cached=$script:ClaudeVerifiedModuleBlocks[$fullPath]
        if($cached -and $cached.Hash -ceq $observed){return $cached.Block}
        $utf8=New-Object Text.UTF8Encoding($false,$true);$text=$utf8.GetString($bytes)
        if($text.Length -and $text[0] -eq [char]0xFEFF){$text=$text.Substring(1)}
        $tokens=$null;$errors=$null
        $ast=[Management.Automation.Language.Parser]::ParseInput($text,$fullPath,[ref]$tokens,[ref]$errors)
        if($errors.Count){throw 'Verified module syntax invalid'}
        $block=$ast.GetScriptBlock()
        if(-not $script:ClaudeVerifiedModuleBlocks.ContainsKey($fullPath) -and $script:ClaudeVerifiedModuleBlocks.Count -ge 8){$script:ClaudeVerifiedModuleBlocks.Clear()}
        $script:ClaudeVerifiedModuleBlocks[$fullPath]=[pscustomobject]@{Hash=$observed;Block=$block}
        $block
    }catch{$script:ClaudeVerifiedModuleBlocks.Remove($fullPath);throw}
}
