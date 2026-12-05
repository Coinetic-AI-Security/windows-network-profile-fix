<#PSScriptInfo
.VERSION 1.0.0
.GUID f864aefa-0f60-489f-ba37-15adc5bddd83
.AUTHOR Coinetic AI Security - https://coinetic.io
.COMPANYNAME Coinetic AI Security
.COPYRIGHT (c) 2026 Coinetic AI Security - https://coinetic.io. MIT licence.
.TAGS Coinetic Windows WindowsServer NetworkProfile NetworkCategory EventLog Monitoring Public Private Domain
.LICENSEURI https://github.com/Coinetic-AI-Security/windows-network-profile-fix/blob/main/LICENSE
.PROJECTURI https://github.com/Coinetic-AI-Security/windows-network-profile-fix
.ICONURI https://coinetic.io/logo-192.png
.RELEASENOTES 1.0.0: history of network connections with their category from the NetworkProfile/Operational log (events 10000 / 10001), optional follow mode with a CSV log.
#>

<#
.SYNOPSIS
    Shows when Windows connected each network and which profile (Domain, Private or Public) it gave it - from the
    NetworkProfile event log. With -Follow it keeps watching and writes every change to a CSV file.

    Free tool by Coinetic AI Security - https://coinetic.io

.DESCRIPTION
    "It was Domain yesterday, today Remote Desktop does not answer" - this script answers when the network profile
    changed. Windows records every connection to a network in the event log
    Applications and Services Logs > Microsoft > Windows > NetworkProfile > Operational:

      Event 10000  network connected     - with the network name and the category Windows gave it
      Event 10001  network disconnected

    The category is read from the event's named data field "Category" (0 = Public, 1 = Private,
    2 = DomainAuthenticated), never from the translated message text, so it works on any Windows language.

    -Follow keeps running, prints each new connect / disconnect event as it arrives and also compares
    Get-NetConnectionProfile every -IntervalSeconds, so a category change without a reconnect (for example
    Set-NetConnectionProfile or a setup program) is reported too. With -LogPath every change goes to a CSV file.
    Stop it with Ctrl+C. To run it unattended, start it from a scheduled task.

    The script CHANGES NOTHING - it only reads and reports. Run it as administrator if the log cannot be read.

.PARAMETER Days
    How many days of history to show. Default 7.

.PARAMETER Follow
    Keep watching for new events and profile changes until Ctrl+C.

.PARAMETER IntervalSeconds
    With -Follow: how often to check. Default 15.

.PARAMETER LogPath
    With -Follow: append every change to this CSV file.

.PARAMETER Quiet
    Without -Follow: do not print the table; only return the objects.

.EXAMPLE
    .\Watch-NetworkProfile.ps1

.EXAMPLE
    .\Watch-NetworkProfile.ps1 -Days 30 | Where-Object Category -eq 'Public'

.EXAMPLE
    .\Watch-NetworkProfile.ps1 -Follow -LogPath C:\Logs\network-profile.csv

.LINK
    https://coinetic.io

.LINK
    https://coinetic.io/network-profile-public
#>
[CmdletBinding()]
param(
    [ValidateRange(1, 3650)][int]$Days = 7,
    [switch]$Follow,
    [ValidateRange(2, 3600)][int]$IntervalSeconds = 15,
    [string]$LogPath,
    [switch]$Quiet
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$logName = 'Microsoft-Windows-NetworkProfile/Operational'
$categoryNames = @{ '0' = 'Public'; '1' = 'Private'; '2' = 'DomainAuthenticated' }

function Get-EventField([System.Diagnostics.Eventing.Reader.EventRecord]$Record, [string]$Name) {
    $xml = [xml]$Record.ToXml()
    foreach ($d in @($xml.Event.EventData.Data)) {
        if ($d -and $d.Name -eq $Name) { return [string]$d.'#text' }
    }
    return ''
}

function ConvertTo-Row([System.Diagnostics.Eventing.Reader.EventRecord]$Record) {
    $cat = Get-EventField $Record 'Category'
    if ($categoryNames.ContainsKey($cat)) { $cat = $categoryNames[$cat] }
    [pscustomobject]@{
        Time        = $Record.TimeCreated
        Event       = if ($Record.Id -eq 10000) { 'Connected' } else { 'Disconnected' }
        NetworkName = Get-EventField $Record 'Name'
        Category    = $cat
        Source      = "Event $($Record.Id)"
        RecordId    = $Record.RecordId
    }
}

function Get-ProfileEvents([datetime]$Since, [long]$AfterRecordId = 0) {
    $filter = @{ LogName = $logName; Id = 10000, 10001; StartTime = $Since }
    $events = @()
    try { $events = @(Get-WinEvent -FilterHashtable $filter -ErrorAction Stop) }
    catch [System.Exception] {
        if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw }
    }
    @($events | Where-Object { $_.RecordId -gt $AfterRecordId } | Sort-Object RecordId | ForEach-Object { ConvertTo-Row $_ })
}

function Write-Change($Row) {
    $color = if ($Row.Category -eq 'Public') { 'Yellow' } else { 'Gray' }
    Write-Host ("{0:yyyy-MM-dd HH:mm:ss}  {1,-12}  {2,-20}  {3}  ({4})" -f $Row.Time, $Row.Event, $Row.Category, $Row.NetworkName, $Row.Source) -ForegroundColor $color
    if ($LogPath) { $Row | Select-Object Time, Event, NetworkName, Category, Source | Export-Csv -Path $LogPath -Append -NoTypeInformation -Encoding UTF8 }
}

if (-not (Get-WinEvent -ListLog $logName -ErrorAction SilentlyContinue)) {
    throw "The event log $logName was not found. It exists on Windows 7 / Windows Server 2008 R2 and later."
}

$history = @(Get-ProfileEvents -Since (Get-Date).AddDays(-$Days))

if (-not $Follow) {
    if ($Quiet) { return $history }
    $history | Format-Table Time, Event, Category, NetworkName -AutoSize | Out-Host
    Write-Host "$($history.Count) connect / disconnect events in the last $Days day(s)."
    Write-Host 'Current profiles:'
    Get-NetConnectionProfile -ErrorAction SilentlyContinue | Format-Table InterfaceAlias, Name, NetworkCategory -AutoSize | Out-Host
    Write-Host 'Guide: https://coinetic.io/network-profile-public'
    Write-Host 'Free tool by Coinetic AI Security - https://coinetic.io'
    return
}

# Follow mode
Write-Host "Watching network profiles every $IntervalSeconds s. Ctrl+C to stop." -ForegroundColor Cyan
if ($LogPath) { Write-Host "Changes are written to $LogPath" }
$lastRecord = 0
foreach ($h in $history) { if ($h.RecordId -gt $lastRecord) { $lastRecord = $h.RecordId } }

$known = @{}
foreach ($p in @(Get-NetConnectionProfile -ErrorAction SilentlyContinue)) {
    $known[[string]$p.InterfaceAlias] = [string]$p.NetworkCategory
    Write-Host ("now  {0}: {1} ({2})" -f $p.InterfaceAlias, $p.NetworkCategory, $p.Name)
}

while ($true) {
    Start-Sleep -Seconds $IntervalSeconds

    foreach ($row in @(Get-ProfileEvents -Since (Get-Date).AddMinutes(-60) -AfterRecordId $lastRecord)) {
        Write-Change $row
        if ($row.RecordId -gt $lastRecord) { $lastRecord = $row.RecordId }
    }

    $current = @{}
    foreach ($p in @(Get-NetConnectionProfile -ErrorAction SilentlyContinue)) {
        $alias = [string]$p.InterfaceAlias
        $cat = [string]$p.NetworkCategory
        $current[$alias] = $cat
        if ($known.ContainsKey($alias) -and $known[$alias] -ne $cat) {
            Write-Change ([pscustomobject]@{
                Time = Get-Date; Event = 'Changed'; NetworkName = "$($p.Name) [$alias]"; Category = $cat
                Source = "was $($known[$alias])"; RecordId = 0 })
        }
    }
    $known = $current
}
