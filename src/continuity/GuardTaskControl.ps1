# Narrow scheduled-task primitives. Callers retain all identity and recovery decisions.
function Get-ClaudeGuardTask([string]$TaskName){
 if($TaskName -cnotmatch '^(ClaudeBodyguard|ClaudeGuardFixture-[a-f0-9]{32})$'){throw 'Unsupported guard task identity'}
 Get-ScheduledTask -TaskName $TaskName -TaskPath '\' -ErrorAction Stop
}
function Export-ClaudeGuardTask([string]$TaskName){
 if($TaskName -cnotmatch '^(ClaudeBodyguard|ClaudeGuardFixture-[a-f0-9]{32})$'){throw 'Unsupported guard task identity'}
 Export-ScheduledTask -TaskName $TaskName -TaskPath '\' -ErrorAction Stop
}
function Disable-ClaudeGuardTask([string]$TaskName){
 if($TaskName -cnotmatch '^(ClaudeBodyguard|ClaudeGuardFixture-[a-f0-9]{32})$'){throw 'Unsupported guard task identity'}
 Disable-ScheduledTask -TaskName $TaskName -TaskPath '\' -ErrorAction Stop|Out-Null
}
function Enable-ClaudeGuardTask([string]$TaskName){
 if($TaskName -cnotmatch '^(ClaudeBodyguard|ClaudeGuardFixture-[a-f0-9]{32})$'){throw 'Unsupported guard task identity'}
 Enable-ScheduledTask -TaskName $TaskName -TaskPath '\' -ErrorAction Stop|Out-Null
}
function Start-ClaudeGuardTask([string]$TaskName){
 if($TaskName -cnotmatch '^(ClaudeBodyguard|ClaudeGuardFixture-[a-f0-9]{32})$'){throw 'Unsupported guard task identity'}
 Start-ScheduledTask -TaskName $TaskName -TaskPath '\' -ErrorAction Stop
}
function Stop-ClaudeGuardTask([string]$TaskName){
 if($TaskName -cnotmatch '^(ClaudeBodyguard|ClaudeGuardFixture-[a-f0-9]{32})$'){throw 'Unsupported guard task identity'}
 Stop-ScheduledTask -TaskName $TaskName -TaskPath '\' -ErrorAction Stop
}
function Stop-ClaudeGuardTaskInstance($Instance,[string]$ExpectedId){
 if(-not $Instance -or $ExpectedId -cnotmatch '^[0-9a-fA-F-]{36}$'){throw 'Confirmed task instance required'}
 if([string]$Instance.InstanceGuid -ine $ExpectedId){throw 'Task instance identity differs'}
 $Instance.Stop()
}
