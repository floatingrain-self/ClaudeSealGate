# Decoupling phase 1: function bodies moved byte-for-byte from SwitcherHealth.ps1.
# No startup, recovery, update, or UI actions belong to this module.
function Read-SwitcherJson([string]$Path) {
    for($attempt=0;$attempt -lt 5;$attempt++){
        $stream=$null;$reader=$null
        try{
            $stream=[IO.File]::Open($Path,[IO.FileMode]::Open,[IO.FileAccess]::Read,([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
            $reader=New-Object IO.StreamReader($stream,[Text.Encoding]::UTF8,$true)
            return ($reader.ReadToEnd()|ConvertFrom-Json -ErrorAction Stop)
        }catch{
            $failure=$_.Exception.GetBaseException();$code=$failure.HResult -band 65535
            if($failure -is [IO.IOException] -and $code -in @(32,33) -and $attempt -lt 4){Start-Sleep -Milliseconds 35;continue}
            throw
        }finally{if($reader){$reader.Dispose()}elseif($stream){$stream.Dispose()}}
    }
}
