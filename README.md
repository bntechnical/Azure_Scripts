# Azure Identity & PAM Scripts

A collection of PowerShell scripts for auditing and monitoring privileged access in Microsoft Entra ID using the Microsoft Graph API. Designed for security engineers, IT administrators, and anyone building hands-on experience with Identity and Access Management (IAM) and Privileged Access Management (PAM) concepts.

## Scripts

| Script | Description |
|---|---|
| [EntraID-PAM-Dashboard](#entra-id-pam-risk-dashboard) | Broad privileged access risk assessment across five key areas |
| [EntraID-RoleChangeMonitor](#entra-id-role-assignment-change-monitor) | Audit log monitor for role assignment changes within a configurable lookback window |

## Requirements

All scripts share the following base requirements:

- PowerShell 7+
- Microsoft Graph PowerShell SDK
- A Microsoft Entra ID account with sufficient read permissions

### Install the Graph SDK

```powershell
Install-Module Microsoft.Graph -Scope CurrentUser
```

---

## Entra ID PAM Risk Dashboard

A point-in-time risk assessment that queries your Entra ID tenant and reports on five key risk areas.

### What It Does

| Section | Description |
|---|---|
| 1. Privileged Role Assignments | Users, guests, and service principals assigned to high-risk directory roles |
| 2. Accounts Without MFA | Accounts with no MFA method registered |
| 3. Guest Accounts with Elevated Access | External users in privileged roles and full guest inventory |
| 4. Service Principals with Privileged Roles | Application identities assigned to admin roles |
| 5. Conditional Access Policy Overview | Policy inventory with state and risk flagging |

### Required Graph Scopes

- `Directory.Read.All`
- `AuditLog.Read.All`
- `Policy.Read.All`
- `UserAuthenticationMethod.Read.All`

### Usage

**Standard — Personal or Small Tenant (Mac/Windows)**

Uses interactive browser-based authentication and checks MFA for all users:

```powershell
./EntraID-PAM-Dashboard.ps1
```

**Large or Work Tenant — Azure CLI / Headless Environment**

Uses device code authentication and limits MFA checks to privileged users only:

```powershell
./EntraID-PAM-Dashboard.ps1 -DeviceAuth -PrivilegedOnlyMFA
```

### Parameters

| Parameter | Type | Description |
|---|---|---|
| `-DeviceAuth` | Switch | Use device code authentication instead of interactive browser login |
| `-PrivilegedOnlyMFA` | Switch | Limit MFA checks to privileged users only (recommended for large tenants) |

### Example Output

```
Connected as admin@contoso.com
========================================
   Entra ID PAM Risk Dashboard
   Tenant: xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx
   Run Date: 2026-02-25 10:00:00
========================================

SECTION 1: Privileged Role Assignments
----------------------------------------
Found 2 privileged role assignment(s):

Role                      DisplayName   UPN                        ObjectType
----                      -----------   ---                        ----------
Global Administrator      John Smith    john@contoso.com           user
Security Administrator    Jane Doe      jane@contoso.com           user

SECTION 2: Accounts Without MFA Registered
--------------------------------------------
WARNING: Found 1 account(s) without MFA:

DisplayName   UPN                   AccountEnabled   UserType
-----------   ---                   --------------   --------
John Smith    john@contoso.com      True             Member

SECTION 5: Conditional Access Policy Overview
----------------------------------------------
Total conditional access policies found: 2

Policy: Require MFA for Admins
  State    : ENABLED
  Created  : 01/15/2026 09:00:00
  Modified : 01/20/2026 14:30:00

Policy: Block Legacy Authentication
  State    : REPORT ONLY
```

### Risk Indicators

- 🟢 **Green** — No issues found, policy enabled
- 🔴 **Red** — Risk identified, policy disabled, or WARNING condition
- 🟡 **Yellow** — Section headers, report-only policies
- ⚪ **White** — Informational output

### Customizing High-Risk Roles

The list of roles considered high-risk is defined near the top of the script:

```powershell
$highRiskRoles = @(
    "Global Administrator",
    "Privileged Role Administrator",
    "Security Administrator",
    "Exchange Administrator",
    "SharePoint Administrator",
    "Conditional Access Administrator",
    "Authentication Administrator",
    "Helpdesk Administrator",
    "User Administrator"
)
```

### Notes on Licensing

Some Microsoft Graph endpoints require an **Entra ID P1 or P2 license**. This script is designed to work without a premium license. If you encounter a `403 Forbidden` error referencing a premium license requirement, check the [Microsoft Graph permissions reference](https://learn.microsoft.com/en-us/graph/permissions-reference).

### Roadmap

- [ ] HTML report export
- [ ] Scheduled execution via launchd (Mac) or Task Scheduler (Windows)
- [ ] Azure Automation Runbook support
- [ ] Stale account detection (last sign-in based)
- [ ] CSV export option

---

## Entra ID Role Assignment Change Monitor

A time-based audit tool that queries the Entra ID Audit Log for privileged role assignment changes within a configurable lookback window.

### What It Does

- Who was **added to** or **removed from** a privileged role
- Which role was affected
- Who initiated the change (human or automated/app)
- Whether the action succeeded or failed
- Optional CSV export for audit trail purposes

### Required Graph Scopes

- `Directory.Read.All`
- `AuditLog.Read.All`

### Usage

**Default — Last 7 Days, CLI Output Only**

```powershell
./EntraID-RoleChangeMonitor.ps1
```

**Custom Lookback Window**

```powershell
./EntraID-RoleChangeMonitor.ps1 -DaysBack 30
```

**Export Results to CSV**

```powershell
./EntraID-RoleChangeMonitor.ps1 -ExportCSV
```

**Custom Window with CSV Export**

```powershell
./EntraID-RoleChangeMonitor.ps1 -DaysBack 30 -ExportCSV
```

### Parameters

| Parameter | Type | Default | Description |
|---|---|---|---|
| `-DaysBack` | Int | 7 | How many days back to search the audit log |
| `-ExportCSV` | Switch | Off | Export results to a timestamped CSV file |

### Example Output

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

### Color Coding

| Color | Meaning |
|---|---|
| 🟡 Yellow | Role assignment ADDED — review for legitimacy |
| 🔴 Red | Role assignment REMOVED — verify it was intentional |
| ⚫ Gray | Timestamp |
| 🔵 Cyan | Informational / script status |

### CSV Output

When `-ExportCSV` is used, a timestamped CSV is saved to the same directory as the script with the following columns:

| Column | Description |
|---|---|
| Timestamp | When the change occurred (UTC) |
| Action | ADDED or REMOVED |
| TargetUser | UPN or display name of the affected account |
| Role | Name of the role that was assigned or removed |
| InitiatedBy | UPN of the user or name of the app that made the change |
| Result | success or failure |

### Roadmap

- [ ] Filter by specific role names
- [ ] Alert on changes initiated outside business hours
- [ ] HTML report export
- [ ] Azure Automation Runbook support

---

## Author

Brian Nelson
[bntechnical.io](https://bntechnical.io)

## License

MIT
