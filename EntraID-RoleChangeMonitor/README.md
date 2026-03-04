# Entra ID Role Assignment Change Monitor

A PowerShell script that queries the Microsoft Entra ID Audit Log via Microsoft Graph to surface privileged role assignment changes within a configurable lookback window. Designed for PAM engineers, security administrators, and IT professionals who need visibility into who gained or lost admin access and when.

## What It Does

Queries your Entra ID tenant's audit log and reports on:

- Who was **added to** or **removed from** a privileged role
- Which role was affected
- Who initiated the change (human or automated/app)
- Whether the action succeeded or failed
- Timestamped output for audit trail purposes

## Requirements

- PowerShell 7+
- Microsoft Graph PowerShell SDK
- A Microsoft Entra ID account with sufficient read permissions

### Install the Graph SDK

```powershell
Install-Module Microsoft.Graph -Scope CurrentUser
```

### Required Graph Scopes

The script will request the following permissions on first run:

- `Directory.Read.All`
- `AuditLog.Read.All`

## Usage

### Default — Last 7 Days, CLI Output Only

```powershell
./EntraID-RoleChangeMonitor.ps1
```

### Custom Lookback Window

```powershell
./EntraID-RoleChangeMonitor.ps1 -DaysBack 30
```

### Export Results to CSV

```powershell
./EntraID-RoleChangeMonitor.ps1 -ExportCSV
```

### Custom Window with CSV Export

```powershell
./EntraID-RoleChangeMonitor.ps1 -DaysBack 30 -ExportCSV
```

### Parameters

| Parameter | Type | Default | Description |
|---|---|---|---|
| `-DaysBack` | Int | 7 | How many days back to search the audit log |
| `-ExportCSV` | Switch | Off | Export results to a timestamped CSV file |

## Example Output

```
Connected as admin@contoso.com
========================================
   Entra ID Role Change Monitor
   Tenant: xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx
   Lookback: Last 7 day(s)
   Run Date: 2026-03-04 10:52:26
========================================

SECTION 1: Role Assignment Changes (Last 7 Days)
----------------------------------------------------------
Querying audit log...
Found 2 role change event(s):

[2026-03-04 15:16:19] REMOVED | User: brian@contoso.com | Role: Helpdesk Administrator | By: brian@contoso.com | Result: success
[2026-03-04 15:15:26] ADDED   | User: brian@contoso.com | Role: Helpdesk Administrator | By: brian@contoso.com | Result: success

CSV exported to: /Users/brian/Repos/Azure/EntraID-RoleChanges-20260304-105226.csv

========================================
   Monitor Complete
   2026-03-04 10:52:26
========================================
```

## Color Coding

| Color | Meaning |
|---|---|
| 🟡 Yellow | Role assignment ADDED — review for legitimacy |
| 🔴 Red | Role assignment REMOVED — verify it was intentional |
| ⚫ Gray | Timestamp |
| 🔵 Cyan | Informational / script status |

## CSV Output

When `-ExportCSV` is used, a timestamped CSV file is saved to the same directory as the script. The file contains the following columns:

| Column | Description |
|---|---|
| Timestamp | When the change occurred (UTC) |
| Action | ADDED or REMOVED |
| TargetUser | UPN or display name of the affected account |
| Role | Name of the role that was assigned or removed |
| InitiatedBy | UPN of the user or name of the app that made the change |
| Result | success or failure |

## How It Works

The script uses `Get-MgAuditLogDirectoryAudit` to query the Entra ID audit log, filtering server-side for two specific activity types:

- `Add member to role`
- `Remove member from role`

Role names are extracted from the `ModifiedProperties` array on each audit event. Graph stores the role name in `NewValue` for add events and `OldValue` for remove events — the script handles both cases automatically.

The `InitiatedBy` field distinguishes between human-initiated changes (a user's UPN) and automated changes such as PIM activations or service principal actions (app display name with an `(App)` suffix).

## Roadmap

- [ ] Filter by specific role names
- [ ] Alert on changes initiated outside business hours
- [ ] HTML report export
- [ ] Integration with the Entra ID PAM Risk Dashboard

## Related Scripts

- [Entra ID PAM Risk Dashboard](../EntraID-PAM-Dashboard/) — broader privileged access risk assessment across your tenant

## Author

Brian Nelson  
[bntechnical.io](https://bntechnical.io)

## License

MIT
