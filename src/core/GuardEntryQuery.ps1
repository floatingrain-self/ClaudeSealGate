# Read-only manifest, firewall, inventory, and target queries.
# This module never starts, stops, updates, or switches anything.
function Get-ClaudeEntryRemoteRange {
    @('0.0.0.0-126.255.255.255','128.0.0.0-255.255.255.255','::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff')
}
function Test-ClaudeEntryRule($Rule,[string]$Program){
    if(-not $Rule){return $false}
    foreach($pair in @(@('Enabled','True'),@('Action','Block'),@('Direction','Outbound'),@('Profile','Any'),@('Protocol','Any'),@('LocalPort','Any'),@('RemotePort','Any'),@('InterfaceType','Any'),@('Service','Any'),@('Authentication','NotRequired'),@('LocalUser','Any'),@('RemoteUser','Any'),@('RemoteMachine','Any'))){if([string]$Rule.($pair[0]) -ne $pair[1]){return $false}}
    if($Rule.Program -ne $Program -or [string]$Rule.Package -notin @('','Any')){return $false}
    foreach($field in @('LocalAddress','InterfaceAlias')){if(@($Rule.$field).Count -ne 1 -or [string]$Rule.$field -ne 'Any'){return $false}}
    if(@($Rule.RemoteAddress).Count -ne 3 -or (Compare-Object @(Get-ClaudeEntryRemoteRange) @($Rule.RemoteAddress))){return $false}
    return $true
}
function Test-ClaudeEntryInventory([string[]]$Approved,[string[]]$Current){
    return ($Approved.Count -gt 0 -and $Current.Count -gt 0 -and -not (Compare-Object @($Approved|Sort-Object) @($Current|Sort-Object)))
}
function Get-ClaudeGuardTargets([bool]$Healthy,[string[]]$Approved,$Processes){
    if($Healthy){return}
    foreach($p in @($Processes)){if($p.Path -and $p.Path -in $Approved){$p}}
}
function Get-ClaudeEntryEnvironment([string]$ProxyUrl){
    $u=$null
    if(-not [uri]::TryCreate($ProxyUrl,[UriKind]::Absolute,[ref]$u) -or $u.Scheme -ne 'http' -or $u.Host -ne '127.0.0.1' -or $u.Port -lt 1 -or $u.UserInfo){throw 'Only the fixed loopback HTTP proxy is supported'}
    $values=New-Object 'Collections.Generic.Dictionary[string,string]' ([StringComparer]::Ordinal)
    foreach($key in @('HTTPS_PROXY','https_proxy','HTTP_PROXY','http_proxy')){$values.Add($key,$ProxyUrl)}
    foreach($key in @('NO_PROXY','no_proxy','ALL_PROXY','all_proxy')){$values.Add($key,'')}
    $values
}
function Get-ClaudeEntryRuleState($Rule){
    $a=$Rule|Get-NetFirewallApplicationFilter;$d=$Rule|Get-NetFirewallAddressFilter;$p=$Rule|Get-NetFirewallPortFilter;$t=$Rule|Get-NetFirewallInterfaceTypeFilter;$i=$Rule|Get-NetFirewallInterfaceFilter;$s=$Rule|Get-NetFirewallServiceFilter;$z=$Rule|Get-NetFirewallSecurityFilter
    [pscustomobject]@{Name=$Rule.Name;Enabled=[string]$Rule.Enabled;Action=[string]$Rule.Action;Direction=[string]$Rule.Direction;Profile=[string]$Rule.Profile;Program=$a.Program;Package=[string]$a.Package;Protocol=[string]$p.Protocol;LocalPort=[string]$p.LocalPort;RemotePort=[string]$p.RemotePort;LocalAddress=@($d.LocalAddress);RemoteAddress=@($d.RemoteAddress);InterfaceType=[string]$t.InterfaceType;InterfaceAlias=@($i.InterfaceAlias);Service=[string]$s.Service;Authentication=[string]$z.Authentication;LocalUser=[string]$z.LocalUser;RemoteUser=[string]$z.RemoteUser;RemoteMachine=[string]$z.RemoteMachine}
}
function Get-ClaudeProtectedManifest {
    <#
    读受保护清单。两种形式：
      -Base <path>     旧安装：清单在 Base
      -Context <ctx>   新安装：清单在 TrustRoot
    #>
    [CmdletBinding(DefaultParameterSetName='Base')]
    param(
        [Parameter(ParameterSetName='Base',Position=0)][string]$Base,
        [Parameter(ParameterSetName='Context',Mandatory=$true)]$Context
    )
    $trustPath = if ($PSCmdlet.ParameterSetName -eq 'Context') { Assert-CGContext -Context $Context; [string]$Context['TrustRoot'] } else { $Base }
    $m=Read-SwitcherJson (Join-Path $trustPath 'protected-claude.json')
    if(-not $m -or $m.Schema -ne 1 -or $m.Status -ne 'configured' -or ($m.Group -ne 'ClaudeNoDirect-Entries-20261026' -and $m.Group -notmatch '^ClaudeNoDirect-[a-f0-9]{8}$')){throw 'Desktop/CLI protection has not been configured'}
    $m
}
