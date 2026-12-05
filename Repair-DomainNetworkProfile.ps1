<#PSScriptInfo
.VERSION 1.0.0
.GUID da4cd3fa-56d4-4a69-86e8-5d951f8ecf7f
.AUTHOR Coinetic AI Security - https://coinetic.io
.COMPANYNAME Coinetic AI Security
.COPYRIGHT (c) 2026 Coinetic AI Security - https://coinetic.io. MIT licence.
.TAGS Coinetic Windows WindowsServer NetworkProfile DomainAuthenticated NlaSvc NLA DomainController DNS Firewall
.LICENSEURI https://github.com/Coinetic-AI-Security/windows-network-profile-fix/blob/main/LICENSE
.PROJECTURI https://github.com/Coinetic-AI-Security/windows-network-profile-fix
.ICONURI https://coinetic.io/logo-192.png
.RELEASENOTES 1.0.0: checks why a domain network is Public (DNS, domain controller, secure channel) and restarts Network Location Awareness, with -WhatIf.
#>

<#
.SYNOPSIS
    Gets a domain network back from Public (or Private) to Domain: checks DNS and domain controller reachability,
    then makes Windows detect the domain again by restarting Network Location Awareness (NlaSvc).

    Free tool by Coinetic AI Security - https://coinetic.io

.DESCRIPTION
    A domain member Server or PC should show DomainAuthenticated on its LAN connection. Windows grants that
    category only itself, after the Network Location Awareness service (NlaSvc) has reached a domain controller
    over the connection. If the network, DNS or the domain controller was not ready when the connection came up
    (typical after a restart, and on domain controllers themselves), the connection falls back to Public and the
    Windows Firewall applies the Public rules - Remote Desktop, file sharing and monitoring stop answering.
    Set-NetConnectionProfile cannot set Domain.

    The documented steps, in order:
      1. Is the computer a domain member, and which connections are not DomainAuthenticated?
      2. Does each connection use only DNS servers that can resolve the domain?
         (DNS SRV lookup _ldap._tcp.dc._msdcs.<domain>, the record Windows uses to find a domain controller)
      3. Can a domain controller be reached on LDAP (TCP 389)?
      4. Is the secure channel to the domain OK? (Test-ComputerSecureChannel, Windows PowerShell 5.1 only)
      5. Restart-Service NlaSvc -Force, then wait until the category is DomainAuthenticated (up to -WaitSeconds).

    Steps 1-4 change nothing. Step 5 restarts a Windows service (network connections stay up; the profile is
    re-detected, which takes a few seconds). Use -WhatIf to run the checks only; -CheckOnly does the same.

    Needs an elevated PowerShell (Run as administrator) for step 5.

.PARAMETER CheckOnly
    Run the checks, do not restart Network Location Awareness.

.PARAMETER WaitSeconds
    How long to wait for DomainAuthenticated after the restart. Default 30.

.EXAMPLE
    .\Repair-DomainNetworkProfile.ps1 -WhatIf

.EXAMPLE
    .\Repair-DomainNetworkProfile.ps1

.EXAMPLE
    .\Repair-DomainNetworkProfile.ps1 -CheckOnly

.LINK
    https://coinetic.io

.LINK
    https://coinetic.io/network-profile-public
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
param([switch]$CheckOnly, [ValidateRange(5, 300)][int]$WaitSeconds = 30)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

function Write-Step([string]$Text) { Write-Host ''; Write-Host $Text -ForegroundColor Cyan }
function Write-Ok([string]$Text) { Write-Host "  OK   $Text" -ForegroundColor Green }
function Write-Bad([string]$Text) { Write-Host "  FIX  $Text" -ForegroundColor Yellow }

function Test-TcpPort([string]$HostName, [int]$Port, [int]$TimeoutMs = 2000) {
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $ar = $client.BeginConnect($HostName, $Port, $null, $null)
        if ($ar.AsyncWaitHandle.WaitOne($TimeoutMs) -and $client.Connected) { $client.EndConnect($ar); return $true }
        return $false
    } catch { return $false } finally { $client.Close() }
}

# 1. Domain member?
Write-Step '1. Domain membership and network profiles'
$cs = Get-CimInstance -ClassName Win32_ComputerSystem
if (-not $cs.PartOfDomain) {
    Write-Host '  This computer is not a domain member (workgroup). The Domain profile does not apply here.'
    Write-Host '  To change Public to Private use Set-NetworkProfilePrivate.ps1.'
    return
}
$domain = [string]$cs.Domain
Write-Ok "Member of the domain $domain"

$profiles = @(Get-NetConnectionProfile -ErrorAction SilentlyContinue)
$profiles | Format-Table InterfaceAlias, InterfaceIndex, Name, NetworkCategory, IPv4Connectivity -AutoSize | Out-Host
$notDomain = @($profiles | Where-Object { [string]$_.NetworkCategory -ne 'DomainAuthenticated' })
if ($notDomain.Count -eq 0) {
    Write-Ok 'Every connected network is DomainAuthenticated. Nothing to repair.'
    return
}
$problems = 0

# 2. DNS
Write-Step '2. DNS servers can find a domain controller'
$srvName = "_ldap._tcp.dc._msdcs.$domain"
$dcNames = @()
foreach ($p in $notDomain) {
    $servers = @(Get-DnsClientServerAddress -InterfaceIndex $p.InterfaceIndex -ErrorAction SilentlyContinue |
                 ForEach-Object { $_.ServerAddresses } | Where-Object { $_ })
    if ($servers.Count -eq 0) { Write-Bad "$($p.InterfaceAlias): no DNS server set."; $problems++; continue }
    foreach ($s in $servers) {
        try {
            $srv = @(Resolve-DnsName -Name $srvName -Type SRV -Server $s -DnsOnly -QuickTimeout -ErrorAction Stop |
                     Where-Object { $_.PSObject.Properties['NameTarget'] -and $_.NameTarget })
            if ($srv.Count -gt 0) {
                Write-Ok "$($p.InterfaceAlias): DNS server $s finds $($srv.Count) domain controller record(s)."
                $dcNames += @($srv | ForEach-Object { [string]$_.NameTarget })
            } else {
                Write-Bad "$($p.InterfaceAlias): DNS server $s answers, but has no domain controller record for $domain."
                $problems++
            }
        } catch {
            Write-Bad "$($p.InterfaceAlias): DNS server $s cannot resolve $srvName. A domain member should use only the domain's DNS servers."
            $problems++
        }
    }
}
$dcNames = @($dcNames | Sort-Object -Unique)

# 3. Domain controller reachable
Write-Step '3. A domain controller answers on LDAP (TCP 389)'
$dcOk = $false
foreach ($dc in ($dcNames | Select-Object -First 5)) {
    if (Test-TcpPort $dc 389) { Write-Ok "$dc answers on TCP 389."; $dcOk = $true; break }
    else { Write-Bad "$dc does not answer on TCP 389 (route, firewall, or the domain controller is down)." }
}
if (-not $dcOk) {
    if ($dcNames.Count -eq 0) { Write-Bad 'No domain controller found through DNS - fix DNS first (step 2).' }
    $problems++
}

# 4. Secure channel
Write-Step '4. Secure channel to the domain'
if (Get-Command Test-ComputerSecureChannel -ErrorAction SilentlyContinue) {
    try {
        if (Test-ComputerSecureChannel) { Write-Ok 'The trust between this computer and the domain is OK.' }
        else { Write-Bad 'The secure channel is broken. Repair: Test-ComputerSecureChannel -Repair -Credential <domain admin>'; $problems++ }
    } catch { Write-Host "  Could not test the secure channel: $($_.Exception.Message)" }
} else {
    Write-Host '  Skipped: Test-ComputerSecureChannel is only in Windows PowerShell 5.1 (run powershell.exe instead of pwsh).'
}

# 5. Restart Network Location Awareness
Write-Step '5. Let Windows detect the domain network again (restart NlaSvc)'
if ($problems -gt 0) {
    Write-Host "  $problems problem(s) above. A restart of Network Location Awareness only helps once a domain controller"
    Write-Host '  is reachable; fix them first, then run this script again.'
}
if ($CheckOnly) {
    Write-Host '  -CheckOnly: Network Location Awareness not restarted.'
} elseif ($PSCmdlet.ShouldProcess('Network Location Awareness (NlaSvc)', 'Restart-Service -Force to re-detect the network profile')) {
    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $isAdmin) { throw 'Restarting NlaSvc needs an elevated PowerShell (Run as administrator).' }

    Restart-Service -Name NlaSvc -Force
    $deadline = (Get-Date).AddSeconds($WaitSeconds)
    $aliases = @($notDomain | ForEach-Object { [string]$_.InterfaceAlias })
    do {
        Start-Sleep -Seconds 2
        $now = @(Get-NetConnectionProfile -ErrorAction SilentlyContinue | Where-Object { $aliases -contains [string]$_.InterfaceAlias })
        $still = @($now | Where-Object { [string]$_.NetworkCategory -ne 'DomainAuthenticated' })
    } while ($still.Count -gt 0 -and (Get-Date) -lt $deadline)

    $now | Format-Table InterfaceAlias, Name, NetworkCategory -AutoSize | Out-Host
    if ($still.Count -eq 0) {
        Write-Ok 'Domain network detected again - the Domain firewall rules apply.'
    } else {
        Write-Bad ("Still not Domain: $(($still | ForEach-Object { $_.InterfaceAlias }) -join ', '). If that is not the domain " +
                   'network (Wi-Fi, a storage or backup network) this is expected. Otherwise fix the problems above.')
    }
}

Write-Host ''
Write-Host 'Guide: https://coinetic.io/network-profile-public'
Write-Host 'Free tool by Coinetic AI Security - https://coinetic.io'
