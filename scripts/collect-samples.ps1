# Read-only. Collects Kaspersky event samples from this laptop with their full structure,
# so schema.py is based on real data instead of guesses. Changes nothing on the laptop.
#
# Run from an administrator PowerShell, in the folder where you want the output:
#   powershell -ExecutionPolicy Bypass -File .\collect-samples.ps1
#
# Output: .\soc-samples\  (usernames, computer name, domain, IPs, SIDs and server names are masked;
# still look through the files before sharing them)

$out  = Join-Path (Get-Location) 'soc-samples'
$logs = @('Kaspersky Endpoint Security', 'Kaspersky Event Log')
New-Item -ItemType Directory -Force -Path $out | Out-Null

# Names to mask, longest first, so a full name like "pc01.corp.example" is replaced before its parts.
$cs = Get-CimInstance Win32_ComputerSystem
$hostShort = [System.Net.Dns]::GetHostName()
$hostFull  = try { [System.Net.Dns]::GetHostEntry('').HostName } catch { $null }
$secrets = @(
    [pscustomobject]@{ From = $hostFull;                     To = 'HOST1.example.local' }
    [pscustomobject]@{ From = "$hostShort.$($cs.Domain)";    To = 'HOST1.example.local' }
    [pscustomobject]@{ From = $hostShort;                    To = 'HOST1' }
    [pscustomobject]@{ From = $env:COMPUTERNAME;             To = 'HOST1' }
    [pscustomobject]@{ From = $env:USERDNSDOMAIN;            To = 'example.local' }
    [pscustomobject]@{ From = $cs.Domain;                    To = 'example.local' }
    [pscustomobject]@{ From = $env:USERDOMAIN;               To = 'DOMAIN' }
    [pscustomobject]@{ From = $env:USERNAME;                 To = 'user1' }
) | Where-Object { $_.From -and $_.From.Length -ge 3 } | Sort-Object { $_.From.Length } -Descending

function Hide([string]$t) {
    if ([string]::IsNullOrEmpty($t)) { return $t }
    foreach ($s in $secrets) { $t = $t -replace [regex]::Escape($s.From), $s.To }
    $t = $t -replace 'S-1-5-21-[\d-]+', 'S-1-5-21-XXXX'
    $t = $t -replace "CN '[^']+'", "CN 'ksc-server.example.local'"
    # Only the KSC server's address (KSC ports), not every URL: threat URLs stay visible
    $t = $t -replace '(https?://)[^/:\s]+(?=:(?:13000|13291|13292|13299)\b)', '$1ksc-server.example.local'
    # IPv4 addresses, but not version numbers like "version '14.0.0.1'"
    $t = $t -replace '(?<![Vv]ersion:? ''?)\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b', '203.0.113.10'
    return $t
}

# Some events carry a second data field as raw bytes (UTF-16 text). Decode it so it is readable and masked.
function ValueText($v) {
    if ($v -is [byte[]]) { return [System.Text.Encoding]::Unicode.GetString($v).TrimEnd([char]0) }
    return [string]$v
}

function HideXml([string]$xml) {
    $xml = [regex]::Replace($xml, '<Binary>([0-9A-Fa-f]+)</Binary>', {
        param($m)
        $hex   = $m.Groups[1].Value
        $bytes = [byte[]]::new($hex.Length / 2)
        for ($k = 0; $k -lt $bytes.Length; $k++) { $bytes[$k] = [Convert]::ToByte($hex.Substring($k * 2, 2), 16) }
        $text = [System.Text.Encoding]::Unicode.GetString($bytes).TrimEnd([char]0)
        "<Binary decoded='utf-16'>" + [System.Security.SecurityElement]::Escape((Hide $text)) + "</Binary>"
    })
    return Hide $xml
}

# 1. Environment: time zone (to convert local times to UTC) and how each log stores events
$tz  = Get-TimeZone
$env_file = Join-Path $out 'environment.txt'
@(
    "Collected (UTC): $((Get-Date).ToUniversalTime().ToString('s'))Z"
    "Time zone:       $($tz.Id) (UTC offset $($tz.BaseUtcOffset))"
    "PowerShell:      $($PSVersionTable.PSVersion)"
    ""
    "== Log settings =="
) | Set-Content $env_file -Encoding UTF8
Get-WinEvent -ListLog $logs -ErrorAction SilentlyContinue |
    Select-Object LogName, IsEnabled, LogMode, RecordCount, FileSize, MaximumSizeInBytes, OldestRecordNumber |
    Format-List | Out-String | Add-Content $env_file -Encoding UTF8

foreach ($log in $logs) {
    $name   = ($log -replace '\s', '_').ToLower()
    $events = @(Get-WinEvent -LogName $log -ErrorAction SilentlyContinue)
    if ($events.Count -eq 0) {
        "== $log : no events or no access ==" | Add-Content $env_file -Encoding UTF8
        continue
    }

    # 2. Record numbers: are they unique and in order? (candidate key for "never store twice")
    $ids = $events | Select-Object -ExpandProperty RecordId | Sort-Object
    @(
        "== $log : record numbers =="
        "Events:          $($events.Count)"
        "Lowest RecordId: $($ids[0])"
        "Highest:         $($ids[-1])"
        "Unique:          $(@($ids | Select-Object -Unique).Count)"
        ""
    ) | Add-Content $env_file -Encoding UTF8

    # 3. Summary: every event ID and level, with counts, number of data fields, first/last time (UTC)
    $events | Group-Object Id, LevelDisplayName | ForEach-Object {
        [pscustomobject]@{
            EventId    = $_.Group[0].Id
            Level      = $_.Group[0].Level
            LevelName  = $_.Group[0].LevelDisplayName
            Provider   = $_.Group[0].ProviderName
            Count      = $_.Count
            DataFields = $_.Group[0].Properties.Count
            FirstUtc   = $_.Group[-1].TimeCreated.ToUniversalTime().ToString('s')
            LastUtc    = $_.Group[0].TimeCreated.ToUniversalTime().ToString('s')
        }
    } | Sort-Object Count -Descending |
        Export-Csv (Join-Path $out "${name}_summary.csv") -NoTypeInformation -Encoding UTF8

    # 4. Samples: up to 2 of each message shape (event ID + first line with numbers masked)
    $samples = $events |
        Group-Object { "$($_.Id)|" + ((($_.Message -split "`r?`n")[0]) -replace '\d+', '#') } |
        ForEach-Object { $_.Group | Select-Object -First 2 }

    # 4a. Readable view: every property Windows gives us, plus the message
    $samples | ForEach-Object {
        $e = $_
        $i = 0
        @(
            "RecordId   : $($e.RecordId)"
            "EventId    : $($e.Id)"
            "Level      : $($e.Level) ($($e.LevelDisplayName))"
            "Provider   : $($e.ProviderName)"
            "TimeLocal  : $($e.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss.fff'))"
            "TimeUtc    : $($e.TimeCreated.ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss.fff'))Z"
            "ProcessId  : $($e.ProcessId)"
            "UserSid    : $(Hide ([string]$e.UserId))"
            "Machine    : $(Hide $e.MachineName)"
            "Task       : $($e.Task)  Keywords: $($e.Keywords)"
            "DataFields : $($e.Properties.Count)"
        )
        @($e.Properties | ForEach-Object { "  [$i] $(Hide (ValueText $_.Value))"; $i++ })
        "Message    :"
        Hide $e.Message
        ('-' * 70)
    } | Set-Content (Join-Path $out "${name}_samples.txt") -Encoding UTF8

    # 4b. Raw XML of the same samples: the exact structure Windows stores
    $xmlPath = Join-Path $out "${name}_samples.xml"
    "<Samples log=`"$log`">" | Set-Content $xmlPath -Encoding UTF8
    foreach ($e in $samples) { HideXml $e.ToXml() | Add-Content $xmlPath -Encoding UTF8 }
    "</Samples>" | Add-Content $xmlPath -Encoding UTF8
}

Write-Host "Done. Files are in $out"
Write-Host "Look through them before sharing: masking catches common cases, not everything."
