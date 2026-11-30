# 离线回归的最小公共契约：断言、用例执行、回执与进程退出。
# 只封装测试基础设施，不拥有业务 fixture；调用方保留自己的测试数据与断言。
function Assert($Condition, $Message) {
    if (-not $Condition) { throw [InvalidOperationException]::new([string]$Message) }
}

function Invoke-CGRegressionCase {
    param(
        [Parameter(Mandatory=$true)]$Rows,
        [Parameter(Mandatory=$true)][string]$Name,
        [Parameter(Mandatory=$true)][scriptblock]$Body,
        [switch]$SuccessError
    )
    try {
        & $Body
        $row=[ordered]@{Name=$Name;Passed=$true}
        if($SuccessError){$row.Error=''}
        $Rows.Add([pscustomobject]$row)
    } catch {
        $Rows.Add([pscustomobject]@{Name=$Name;Passed=$false;Error=$_.Exception.Message})
    }
}

function Complete-CGRegression {
    param(
        [Parameter(Mandatory=$true)][string]$Tag,
        [Parameter(Mandatory=$true)][string]$OutputRoot,
        [Parameter(Mandatory=$true)]$Rows,
        [hashtable]$Metadata = @{},
        [ValidateRange(1,15)][int]$Depth = 6,
        [ValidateSet('Tag','None')][string]$SummaryTag = 'Tag',
        [ValidateRange(1,20)][int]$FailureLimit = 3,
        [switch]$OmitReceiptTag
    )
    $failed = @($Rows | Where-Object { -not $_.Passed })
    $properties = [ordered]@{}
    if(-not $OmitReceiptTag){$properties.Tag=$Tag}
    $properties.Passed=($failed.Count -eq 0)
    $properties.Assertions=@($Rows)
    foreach ($key in $Metadata.Keys) { $properties[$key] = $Metadata[$key] }
    $result = [pscustomobject]$properties
    $receipt = Join-Path $OutputRoot ($Tag + '.json')
    $result | ConvertTo-Json -Depth $Depth | Set-Content -LiteralPath $receipt -Encoding UTF8
    $summary = [ordered]@{Passed=$result.Passed;Count=@($Rows).Count}
    if ($SummaryTag -eq 'Tag') { $summary = [ordered]@{Tag=$Tag;Passed=$result.Passed;Count=@($Rows).Count} }
    [pscustomobject]$summary | ConvertTo-Json -Compress
    if (-not $result.Passed) {
        $failed | Select-Object -First $FailureLimit | ForEach-Object { Write-Output ($_.Name + ': ' + $_.Error) }
        exit 1
    }
}
