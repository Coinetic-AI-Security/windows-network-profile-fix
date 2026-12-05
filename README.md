# Windows network profile fix: change network from Public to Private

**Free PowerShell tools to change a network from Public to Private on Windows 10, Windows 11 and Windows Server 2016-2025** - and to find out why Windows set it to Public in the first place: a domain network that shows as Public after a restart, a home network that is Public again, an "Unidentified network".

- **Built-in commands only.** `Get-NetConnectionProfile`, `Set-NetConnectionProfile`, the DNS client cmdlets and the NetworkProfile event log that come with Windows. Nothing to install.
- **Safe.** Only two scripts change anything, both support `-WhatIf` and `-Confirm`. Domain networks are never forced to Private.
- **Nothing leaves the machine.** No telemetry. The repair script only talks to your own DNS servers and domain controller.
- **Any Windows language.** No translated text is parsed.
- **Free**, MIT licence.

## Why the network profile matters

Windows gives every network connection a **network profile** (also called network location or network category): **Domain**, **Private** or **Public**. The Windows Firewall has separate rules for each profile. When a connection switches to Public, rules that are enabled only for Domain or Private silently stop applying - Remote Desktop stops answering, file shares disappear, monitoring goes quiet. Nothing was blocked on purpose; the rules simply no longer apply.

## The tools

| Script | What it does | Changes |
|---|---|---|
| [`Get-NetworkProfileReport.ps1`](Get-NetworkProfileReport.ps1) | Every connection with its category, IPv4/IPv6 connectivity, default gateway, DNS servers, DNS suffix, the matching firewall profile - and the likely reason it is Public (domain controller not reached, no gateway = unidentified network, public DNS servers on a domain member, new network). | nothing |
| [`Set-NetworkProfilePrivate.ps1`](Set-NetworkProfilePrivate.ps1) | Changes a connection from Public to Private (or back). Never touches DomainAuthenticated connections, and on a domain member refuses to set Private on what looks like the domain network - there the fix is the next script. | network category |
| [`Repair-DomainNetworkProfile.ps1`](Repair-DomainNetworkProfile.ps1) | For domain members whose domain network shows as Public: checks DNS (domain controller SRV records), LDAP reachability of a domain controller and the secure channel, then restarts Network Location Awareness (`NlaSvc`) so Windows detects the domain again. | restarts NlaSvc |
| [`Watch-NetworkProfile.ps1`](Watch-NetworkProfile.ps1) | When did it change? History of network connections and the category Windows gave them, from the NetworkProfile/Operational event log (events 10000 / 10001). `-Follow` keeps watching and logs every change to CSV. | nothing |

## Quick start

Download the repository (green **Code** button > **Download ZIP**) or a single script, then open **PowerShell as administrator** in that folder:

```powershell
Get-ChildItem *.ps1 | Unblock-File

.\Get-NetworkProfileReport.ps1                                # what is Public, and why
.\Set-NetworkProfilePrivate.ps1 -InterfaceAlias Ethernet -WhatIf
.\Set-NetworkProfilePrivate.ps1 -InterfaceAlias Ethernet      # Public -> Private
.\Repair-DomainNetworkProfile.ps1 -WhatIf                     # domain member: checks only
.\Repair-DomainNetworkProfile.ps1                             # checks + restart NlaSvc
.\Watch-NetworkProfile.ps1 -Days 30                           # when did it change?
.\Watch-NetworkProfile.ps1 -Follow -LogPath C:\Logs\network-profile.csv
```

If your execution policy blocks scripts: `powershell -ExecutionPolicy Bypass -File .\Get-NetworkProfileReport.ps1` (applies to this one run only).

For many Servers at once:

```powershell
Invoke-Command -ComputerName SRV1, SRV2 -FilePath .\Get-NetworkProfileReport.ps1
```

## Public, Private or Domain - which one?

| Profile | Use it for | Set by |
|---|---|---|
| **Domain** (`DomainAuthenticated`) | The LAN of a domain member Server or PC. | Windows only, after it has reached a domain controller over that connection. `Set-NetConnectionProfile` cannot set it. |
| **Private** | A network you trust: home or office LAN, a workgroup Server's LAN. | You, a setup program or Group Policy. |
| **Public** | Everything else: hotel, cafe, airport Wi-Fi, and every network Windows cannot identify. | Default for new and unidentified networks. |

Public is the strictest profile. Set a network to Private only if you trust everyone on it.

## Common causes of "Public" and the fix

- **Domain network shows as Public after a restart** - the domain controller or DNS was not reachable when the network came up (typical on domain controllers themselves). Run `Repair-DomainNetworkProfile.ps1`.
- **Domain member uses public DNS servers** (8.8.8.8, the router) - it may not find a domain controller. Use only the domain's DNS servers.
- **No default gateway** (storage, backup, cluster or direct-link networks) - Windows shows "Unidentified network" and makes it Public. Either give it a gateway if it really has one, or set *Network List Manager Policies > Unidentified Networks > Location type* in Local Security Policy (`secpol.msc`) or Group Policy.
- **New router, new gateway, re-created virtual switch** - Windows sees a new network, and new networks start as Public. Use `Set-NetworkProfilePrivate.ps1` if you trust it.
- **Rules that must work whatever the profile** (for example Remote Desktop from your admin network): enable them for all profiles and limit them by remote address. That is safer than relying on the profile being right. See *Windows Defender Firewall with Advanced Security* (Start, type *firewall*).

## Requirements

Windows 8 / Windows Server 2012 or later (Windows 10, 11, Server 2016, 2019, 2022, 2025), Windows PowerShell 5.1 or PowerShell 7. Administrator rights to change a profile or restart Network Location Awareness. `Test-ComputerSecureChannel` (one check of the repair script) exists in Windows PowerShell 5.1 only.

## Limits

- Windows decides the profile again at every restart and network change. These scripts fix it now; `Watch-NetworkProfile.ps1` tells you when it changes again, but does not set it back.
- A Group Policy (*Network List Manager Policies*) can fix the category of a network; then the scripts cannot change it.
- Restarting Network Location Awareness only helps once a domain controller is reachable - the repair script shows what to fix first.

## Learn more

- [Change network from Public to Private - Windows 10, 11 and Server 2016-2025](https://coinetic.io/network-profile-public) - the guide these tools belong to
- [How to manage Windows Firewall: rules, backup, reset and audit](https://coinetic.io/manage-windows-firewall) and the matching [Windows Firewall manager tools](https://github.com/Coinetic-AI-Security/windows-firewall-manager)
- [Windows Server hardening checklist](https://coinetic.io/windows-server-hardening-checklist) and the matching [hardening check script](https://github.com/Coinetic-AI-Security/windows-hardening-tools)

## Keep the profile locked automatically

These scripts fix the profile once. [Coinetic AI Security](https://coinetic.io) keeps it locked: lock the profile of each network adapter, and when Windows changes it, it is put back and you get an alert - so a Server never quietly runs with the wrong firewall rules. It works through the Windows Firewall that is already there, on Windows 7 to Server 2025.

---

Free tool by **Coinetic AI Security - https://coinetic.io** · MIT licence
