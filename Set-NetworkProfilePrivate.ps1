<#PSScriptInfo
.VERSION 1.0.0
.GUID 1182ffbb-226d-47af-8c51-d9bb47e682c0
.AUTHOR Coinetic AI Security - https://coinetic.io
.COMPANYNAME Coinetic AI Security
.COPYRIGHT (c) 2026 Coinetic AI Security - https://coinetic.io. MIT licence.
.TAGS Coinetic Windows WindowsServer NetworkProfile NetworkCategory Public Private Set-NetConnectionProfile Firewall
.LICENSEURI https://github.com/Coinetic-AI-Security/windows-network-profile-fix/blob/main/LICENSE
.PROJECTURI https://github.com/Coinetic-AI-Security/windows-network-profile-fix
.ICONURI https://coinetic.io/logo-192.png
.RELEASENOTES 1.0.0: safe change of a network connection from Public to Private (or back) with -WhatIf; never touches Domain connections.
#>

<#
.SYNOPSIS
    Changes a network connection from Public to Private (or back to Public) - safely, with -WhatIf, and never on a
    domain network.

    Free tool by Coinetic AI Security - https://coinetic.io

.DESCRIPTION
    The same as Settings > Network & internet > your connection > Network profile type, or
    Set-NetConnectionProfile -NetworkCategory Private, but with guard rails:

      - It shows the connections first and changes only the ones you name (or, with -AllPublic, every connection
        that is Public now).
      - It never touches a connection that is DomainAuthenticated.
      - It cannot set "Domain": Windows grants the Domain profile only after it has reached a domain controller
        over that connection. On a domain member it refuses to set Private on a connection that looks like the
        domain network (its DNS suffix is the domain) - Private there would hide the real problem and apply the
        wrong firewall rules. Use Repair-DomainNetworkProfile.ps1 instead, or -Force if you really mean it.
      - -WhatIf shows what would change; -Confirm asks for each connection.

    Choose Private only for networks you trust (home or office LAN). Hotel, cafe, airport and other shared Wi-Fi
    should stay Public.

    Needs an elevated PowerShell (Run as administrator).

.PARAMETER InterfaceAlias
    Name of the connection, as Get-NetConnectionProfile or Get-NetworkProfileReport.ps1 shows it (e.g. "Ethernet",
    "Wi-Fi"). Wildcards allowed.

.PARAMETER InterfaceIndex
    Interface index of the connection, instead of the name.

.PARAMETER AllPublic
    Every connection that is Public right now.

.PARAMETER NetworkCategory
    Private (default) or Public.

.PARAMETER Force
    On a domain member: also set Private on a connection that looks like the domain network.

.EXAMPLE
    .\Set-NetworkProfilePrivate.ps1 -InterfaceAlias Ethernet -WhatIf

.EXAMPLE
    .\Set-NetworkProfilePrivate.ps1 -InterfaceAlias Ethernet

.EXAMPLE
    .\Set-NetworkProfilePrivate.ps1 -AllPublic -Confirm

.EXAMPLE
    .\Set-NetworkProfilePrivate.ps1 -InterfaceAlias Wi-Fi -NetworkCategory Public

.LINK
    https://coinetic.io

.LINK
    https://coinetic.io/network-profile-public
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium', DefaultParameterSetName = 'Alias')]
param(
    [Parameter(ParameterSetName = 'Alias', Mandatory = $true, Position = 0)][string]$InterfaceAlias,
    [Parameter(ParameterSetName = 'Index', Mandatory = $true)][int]$InterfaceIndex,
    [Parameter(ParameterSetName = 'All', Mandatory = $true)][switch]$AllPublic,
    [ValidateSet('Private', 'Public')][string]$NetworkCategory = 'Private',
    [switch]$Force
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

if (-not (Get-Command Set-NetConnectionProfile -ErrorAction SilentlyContinue)) {
    throw 'Set-NetConnectionProfile is missing. It is built into Windows 8 / Windows Server 2012 and later.'
}
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin -and -not $WhatIfPreference) {
    throw 'Please run this in an elevated PowerShell (right-click PowerShell > Run as administrator).'
}

$cs = Get-CimInstance -ClassName Win32_ComputerSystem
$domain = if ($cs.PartOfDomain) { [string]$cs.Domain } else { '' }

$all = @(Get-NetConnectionProfile -ErrorAction SilentlyContinue)
switch ($PSCmdlet.ParameterSetName) {
    'Alias' { $targets = @($all | Where-Object { $_.InterfaceAlias -like $InterfaceAlias }) }
    'Index' { $targets = @($all | Where-Object { [int]$_.InterfaceIndex -eq $InterfaceIndex }) }
    'All'   { $targets = @($all | Where-Object { [string]$_.NetworkCategory -eq 'Public' }) }
}

Write-Host 'Network connections now:'
$all | Format-Table InterfaceAlias, InterfaceIndex, Name, NetworkCategory, IPv4Connectivity -AutoSize | Out-Host

if ($targets.Count -eq 0) {
    Write-Warning 'No matching connection. Use the InterfaceAlias or InterfaceIndex from the table above.'
    return
}

$changed = 0
foreach ($t in $targets) {
    $alias = [string]$t.InterfaceAlias
    $now = [string]$t.NetworkCategory

    if ($now -eq 'DomainAuthenticated') {
        Write-Host "$alias is DomainAuthenticated (Windows reached a domain controller) - left as it is." -ForegroundColor Green
        continue
    }
    if ($now -eq $NetworkCategory) {
        Write-Host "$alias is already $NetworkCategory."
        continue
    }
    if ($NetworkCategory -eq 'Private' -and $domain -and -not $Force) {
        $suffix = ''
        try { $suffix = [string](Get-DnsClient -InterfaceIndex $t.InterfaceIndex -ErrorAction Stop).ConnectionSpecificSuffix } catch { }
        if ($suffix -and ($suffix -ieq $domain -or $suffix.EndsWith('.' + $domain, [StringComparison]::OrdinalIgnoreCase))) {
            Write-Warning ("$alias looks like the network of the domain $domain (DNS suffix $suffix) but is $now. " +
                'It should be Domain, which Windows sets itself once it reaches a domain controller. ' +
                'Run Repair-DomainNetworkProfile.ps1 to fix the cause. Not changed (use -Force to set Private anyway).')
            continue
        }
    }

    if ($PSCmdlet.ShouldProcess("$alias (network '$($t.Name)')", "Change network profile from $now to $NetworkCategory")) {
        Set-NetConnectionProfile -InterfaceIndex $t.InterfaceIndex -NetworkCategory $NetworkCategory
        $after = [string](Get-NetConnectionProfile -InterfaceIndex $t.InterfaceIndex).NetworkCategory
        if ($after -eq $NetworkCategory) {
            Write-Host "$alias changed from $now to $after." -ForegroundColor Green
            $changed++
        } else {
            Write-Warning "$alias is still $after. A Group Policy (Network List Manager Policies) may fix the category for this network."
        }
    }
}

if ($changed -gt 0) {
    Write-Host ''
    Write-Host 'The Windows Firewall now applies the rules of the new profile to these connections.'
    Write-Host 'Windows may set the profile again after a restart or when the network changes (new router, new'
    Write-Host 'gateway, re-created virtual switch). Watch-NetworkProfile.ps1 shows when that happens.'
}
Write-Host 'Guide: https://coinetic.io/network-profile-public'
Write-Host 'Free tool by Coinetic AI Security - https://coinetic.io'
