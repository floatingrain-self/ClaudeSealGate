# Decoupling phase 1: function bodies moved byte-for-byte from SwitcherHealth.ps1.
# No startup, recovery, update, or UI actions belong to this module.
function Invoke-ClaudeAdmissionCheck {
    <#
    准入检查。两种调用形式：
      -Base <path>     旧安装：模块、设置、封印全部来自同一 Base
      -Context <ctx>   新安装：模块来自 CodeRoot，设置与封印来自 TrustRoot
    #>
    [CmdletBinding(DefaultParameterSetName='Base')]
    param(
        [Parameter(ParameterSetName='Base',Position=0)][string]$Base,
        [Parameter(ParameterSetName='Context',Mandatory=$true)]$Context,
        [Parameter(Position=1)][ValidateSet('Generation','RuntimeGeneration','Inventory','VerifyHashes')][string]$Operation='Generation'
    )

    if ($PSCmdlet.ParameterSetName -eq 'Context') {
        Assert-CGContext -Context $Context
        $codePath  = [string]$Context['CodeRoot']
        $trustPath = [string]$Context['TrustRoot']
        $cacheKeyRoot = ([string]$Context['InstallId']) + '|' + ([string]$Context['BindingDigest'])
    } else {
        $codePath  = $Base
        $trustPath = $Base
        $cacheKeyRoot = [IO.Path]::GetFullPath($Base).TrimEnd('\').ToUpperInvariant()
    }

    $admStream=$null
    try{
        $settings=Read-SwitcherJson (Join-Path $trustPath 'guard-settings.json');$module=Join-Path $codePath 'GuardAdmission.ps1'
        $expectedAdmissionHash=if($settings.PSObject.Properties['AdmissionModuleHash']){[string]$settings.AdmissionModuleHash}else{''}
        if($expectedAdmissionHash -cnotmatch '^[A-F0-9]{64}$'){throw 'Admission module seal missing or changed'}
        try{$admStream=Open-ClaudeSealedModuleStream $module $expectedAdmissionHash -CaseSensitiveHash}catch{throw 'Admission module seal missing or changed'}
        $moduleHash=$expectedAdmissionHash
        if($Operation -ceq 'RuntimeGeneration'){
            # Cache only validated scalars. Every hit keeps the original content
            # hashes and final gate/manifest rechecks; timestamps are not trust.
            if(-not(Get-Variable -Name ClaudeRuntimeGenerationCache -Scope Script -ErrorAction SilentlyContinue)){$script:ClaudeRuntimeGenerationCache=$null}
            $digests=@{}
            foreach($name in @('protection-admission.json','admission-policy.json','protected-claude.json','protected-firefox.json')){
                $digests[$name]=(Get-FileHash -LiteralPath (Join-Path $trustPath $name) -ErrorAction Stop).Hash
            }
            $key=$cacheKeyRoot+'|'+$moduleHash+'|'+[string]$settings.AdmissionPolicyHash
            foreach($name in @('protection-admission.json','admission-policy.json','protected-claude.json','protected-firefox.json')){$key+='|'+$digests[$name]}
            if($script:ClaudeRuntimeGenerationCache -and $script:ClaudeRuntimeGenerationCache.Key -ceq $key){
                $generation=$script:ClaudeRuntimeGenerationCache.Generation;$expectedCount=$script:ClaudeRuntimeGenerationCache.ExpectedCount
            }else{
                $script:ClaudeRuntimeGenerationCache=$null
                . $module
                $verified=Get-ClaudeAdmissionGenerationStatus $trustPath $settings
                if(-not $verified.Healthy){return $verified}
                # Bind the validated objects to the exact digest-keyed bytes.
                # A version that changes and changes back during cold validation
                # must never persist its other-version result under this key.
                foreach($pair in @(@('protection-admission.json','Gate'),@('admission-policy.json','Policy'),@('protected-claude.json','Manifest'),@('protected-firefox.json','Firefox'))){
                    $bytes=[IO.File]::ReadAllBytes((Join-Path $trustPath $pair[0]));$sha=[Security.Cryptography.SHA256]::Create()
                    try{$observed=([BitConverter]::ToString($sha.ComputeHash($bytes))).Replace('-','')}finally{$sha.Dispose()}
                    if($observed -cne $digests[$pair[0]]){throw 'Admission cold snapshot changed'}
                    $parsed=[Text.Encoding]::UTF8.GetString($bytes).TrimStart([char]0xFEFF)|ConvertFrom-Json
                    if(($parsed|ConvertTo-Json -Compress -Depth 32) -cne ($verified.($pair[1])|ConvertTo-Json -Compress -Depth 32)){throw 'Admission verified objects differ from digest-keyed inputs'}
                }
                if($verified.Generation -cne $verified.Gate.Generation -or $verified.ExpectedCount -ne $verified.Gate.ExpectedCount){throw 'Admission scalar differs from verified map'}
                $generation=[string]$verified.Generation;$expectedCount=[int]$verified.ExpectedCount
            }
            foreach($name in @('protection-admission.json','admission-policy.json','protected-claude.json','protected-firefox.json')){
                if((Get-FileHash -LiteralPath (Join-Path $trustPath $name) -ErrorAction Stop).Hash -cne $digests[$name]){throw 'Admission inputs changed during runtime read'}
            }
            $script:ClaudeRuntimeGenerationCache=[pscustomobject]@{Key=$key;Generation=$generation;ExpectedCount=$expectedCount}
            return [pscustomobject]@{Healthy=$true;Code='active';Generation=$generation;ExpectedCount=$expectedCount}
        }
        . $module
        if($Operation -ceq 'Generation'){return (Get-ClaudeAdmissionGenerationStatus $trustPath $settings)}
        Get-ClaudeAdmissionInventoryStatus $trustPath $settings ($Operation -ceq 'VerifyHashes')
    }catch{$script:ClaudeRuntimeGenerationCache=$null;[pscustomobject]@{Healthy=$false;Code='admission-unverified';ExpectedCount=0;Reason=$_.Exception.Message;NeedsRepair=$true;HashesVerified=$false}}
    finally{if($admStream){$admStream.Dispose()}}
}
