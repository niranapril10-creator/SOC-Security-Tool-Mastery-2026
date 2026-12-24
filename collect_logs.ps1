# SOC Windows Security Log Collector

$OutputFile = Join-Path $PSScriptRoot "windows_security_logs.csv"
$StartTime = (Get-Date).AddDays(-7)

Write-Host "Collecting Windows Security Events..."

$Events = Get-WinEvent -FilterHashtable @{
    LogName = 'Security'
    ID = 4624, 4625
    StartTime = $StartTime
} -MaxEvents 200 -ErrorAction SilentlyContinue

$Results = foreach ($Event in $Events) {

    [xml]$XML = $Event.ToXml()

    $Data = @{}

    foreach ($Item in $XML.Event.EventData.Data) {
        $Data[$Item.Name] = $Item.'#text'
    }

    $IP = $Data['IpAddress']

    if ([string]::IsNullOrWhiteSpace($IP) -or $IP -eq '-') {
        $IP = "Unknown"
    }

    $Username = $Data['TargetUserName']

    if ([string]::IsNullOrWhiteSpace($Username)) {
        $Username = "Unknown"
    }

    if ($Event.Id -eq 4624) {
        $Status = "Success"
        $Severity = "Low"
    }
    else {
        $Status = "Failed"
        $Severity = "Medium"
    }

    [PSCustomObject]@{
        timestamp = $Event.TimeCreated.ToString("yyyy-MM-dd HH:mm:ss")
        event_type = "Login"
        source_ip = $IP
        username = $Username
        status = $Status
        severity = $Severity
        description = "Windows Security Event ID $($Event.Id)"
    }
}

$Results | Export-Csv -Path $OutputFile -NoTypeInformation

Write-Host "--------------------------------"
Write-Host "Collection Completed!"
Write-Host "Events Collected:" $Results.Count
Write-Host "Output File:" $OutputFile
Write-Host "--------------------------------"