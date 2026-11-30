# Trust publication facade. No UI, process launch, or automatic trust decisions.
function New-ClaudeTrustPlan([string]$TrustRoot,$Settings){
 if($TrustRoot -cnotmatch '^[A-Za-z]:\\' -or $null -eq $Settings){throw 'Verified trust root and settings required'}
 New-ClaudeUpgradePlan $TrustRoot $Settings -TrustRoot $TrustRoot
}
function Test-ClaudeTrustPlanCurrent([string]$TrustRoot,$Plan,$Settings){
 if($TrustRoot -cnotmatch '^[A-Za-z]:\\' -or $null -eq $Plan -or $null -eq $Settings){return $false}
 Test-ClaudeUpgradePlanCurrent $TrustRoot $Plan $Settings -TrustRoot $TrustRoot
}
function Publish-ClaudeTrustGeneration([string]$TrustRoot,$Next,$Programs,[string]$PolicyHash,$Expected,[string]$Generation){
 if($TrustRoot -cnotmatch '^[A-Za-z]:\\'){throw 'Verified trust root required'}
 Invoke-ClaudeAdmissionTransaction $TrustRoot $Next $Programs $PolicyHash $Expected $Generation -TrustRoot $TrustRoot
}
function Restore-ClaudeTrustGeneration([string]$TrustRoot,[string]$JournalPath){
 if($TrustRoot -cnotmatch '^[A-Za-z]:\\' -or [string]::IsNullOrWhiteSpace($JournalPath)){throw 'Verified trust root and journal required'}
 Restore-ClaudeAdmissionTransaction $TrustRoot $JournalPath -TrustRoot $TrustRoot
}
