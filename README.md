# Entra ID PAM Risk Dashboard

A PowerShell script that uses the Microsoft Graph API to surface privileged access risks in a Microsoft Entra ID tenant. Designed for security engineers, IT administrators, and anyone building hands-on experience with Identity and Access Management (IAM) concepts.

## What It Does

The dashboard queries your Entra ID tenant and reports on five key risk areas:

| Section | Description |
|---|---|
| 1. Privileged Role Assignments | Users, guests, and service principals assigned to high-risk directory roles |
| 2. Accounts Without MFA | Accounts with no MFA method registered |
| 3. Guest Accounts with Elevated Access | External users in privileged roles and full guest inventory |
| 4. Service Principals with Privileged Roles | Application identities assigned to admin roles |
| 5. Conditional Access Policy Overview | Policy inventory with state and risk flagging |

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
- `Policy.Read.All`
- `UserAuthenticationMethod.Read.All`

## Usage

### Standard — Personal or Small Tenant (Mac/Windows)

Uses interactive browser-based authentication and checks MFA for all users:

```powershell
./EntraID-PAM-Dashboard.ps1
```

### Large or Work Tenant — Azure CLI / Headless Environment

Uses device code authentication (no browser required) and limits MFA checks to privileged users only to avoid long execution times on large tenants:

```powershell
./EntraID-PAM-Dashboard.ps1 -DeviceAuth -PrivilegedOnlyMFA
```

### Parameters

| Parameter | Type | Description |
|---|---|---|
| `-DeviceAuth` | Switch | Use device code authentication instead of interactive browser login |
| `-PrivilegedOnlyMFA` | Switch | Limit MFA checks to privileged users only (recommended for large tenants) |

## Example Output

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
  ...
```

## Risk Indicators

The dashboard uses color-coded output to draw attention to findings:

- 🟢 **Green** — No issues found, policy enabled
- 🔴 **Red** — Risk identified, policy disabled, or WARNING condition
- 🟡 **Yellow** — Section headers, report-only policies (enforcing but not blocking)
- ⚪ **White** — Informational output

## Notes on Licensing

Some Microsoft Graph endpoints require an **Entra ID P1 or P2 license**. This script is designed to work without a premium license by using endpoints available in all Entra ID tiers. If you encounter a `403 Forbidden` error referencing a premium license requirement, check the [Microsoft Graph permissions reference](https://learn.microsoft.com/en-us/graph/permissions-reference) for the affected endpoint.

## Customizing High-Risk Roles

The list of roles considered high-risk is defined near the top of the script and can be adjusted to match your organization's requirements:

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

Add or remove roles from this list to adjust the scope of the assessment.

## Roadmap

- [ ] HTML report export
- [ ] Scheduled execution via launchd (Mac) or Task Scheduler (Windows)
- [ ] Azure Automation Runbook support
- [ ] Stale account detection (last sign-in based)
- [ ] CSV export option

## Author

Brian Nelson  
[bntechnical.io](https://bntechnical.io)

## License

MIT
