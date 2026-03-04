# ============================================================
# Entra ID PAM Risk Dashboard
# Author: Brian Nelson
# Version: 1.0
# Description: Queries Microsoft Graph API to surface privileged
#              access risks in a Microsoft Entra ID tenant.
#
# Sections:
#   1. Privileged Role Assignments
#   2. Accounts Without MFA Registered
#   3. Guest Accounts with Elevated Access
#   4. Service Principals with Privileged Roles
#   5. Conditional Access Policy Overview
#
# Usage:
#   # Standard (browser-based auth, all users MFA check)
#   ./EntraID-PAM-Dashboard.ps1
#
#   # Large/work tenant (device code auth, privileged users MFA check only)
#   ./EntraID-PAM-Dashboard.ps1 -DeviceAuth -PrivilegedOnlyMFA
#
# Requirements:
#   - PowerShell 7+
#   - Microsoft.Graph PowerShell SDK
#     Install-Module Microsoft.Graph -Scope CurrentUser
#   - Entra ID role with at least:
#     Directory.Read.All, AuditLog.Read.All,
#     Policy.Read.All, UserAuthenticationMethod.Read.All
# ============================================================

param (
    # Use device code authentication instead of interactive browser login.
    # Recommended for environments where a browser cannot be launched,
    # such as Azure CLI, SSH sessions, or headless environments.
    [switch]$DeviceAuth,

    # Limit MFA checks to privileged users only instead of all users.
    # Recommended for large tenants to avoid long execution times.
    [switch]$PrivilegedOnlyMFA
)

# ============================================================
# CONNECTION
# ============================================================

$requiredScopes = @(
    "Directory.Read.All",
    "AuditLog.Read.All",
    "Policy.Read.All",
    "UserAuthenticationMethod.Read.All"
)

$context = Get-MgContext

if (-not $context) {
    Write-Host "Connecting to Microsoft Graph..." -ForegroundColor Cyan

    if ($DeviceAuth) {
        Connect-MgGraph -Scopes $requiredScopes -UseDeviceAuthentication
    } else {
        Connect-MgGraph -Scopes $requiredScopes -NoWelcome
    }
}

# Re-read context after connection to ensure it is fully populated
$context = Get-MgContext

if (-not $context) {
    Write-Host "ERROR: Failed to connect to Microsoft Graph. Exiting." -ForegroundColor Red
    exit 1
}

Write-Host "Connected as $($context.Account)" -ForegroundColor Green
Write-Host ""
Write-Host "========================================" -ForegroundColor Cyan
Write-Host "   Entra ID PAM Risk Dashboard" -ForegroundColor Cyan
Write-Host "   Tenant: $($context.TenantId)" -ForegroundColor Cyan
Write-Host "   Run Date: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')" -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan
Write-Host ""

# ============================================================
# SECTION 1: PRIVILEGED ROLE ASSIGNMENTS
# Identifies users, guests, and service principals assigned
# to high-risk directory roles in the tenant.
# ============================================================

Write-Host "SECTION 1: Privileged Role Assignments" -ForegroundColor Yellow
Write-Host "----------------------------------------" -ForegroundColor Yellow

# Roles considered high risk for this assessment.
# Add or remove roles here to adjust scope.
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

$activeRoles = Get-MgDirectoryRole
$privilegedAssignments = @()

foreach ($role in $activeRoles) {
    if ($highRiskRoles -contains $role.DisplayName) {
        $members = Get-MgDirectoryRoleMember -DirectoryRoleId $role.Id
        foreach ($member in $members) {
            $privilegedAssignments += [PSCustomObject]@{
                Role        = $role.DisplayName
                DisplayName = $member.AdditionalProperties["displayName"]
                UPN         = $member.AdditionalProperties["userPrincipalName"]
                ObjectType  = $member.AdditionalProperties["@odata.type"] -replace "#microsoft.graph.", ""
                MemberId    = $member.Id
            }
        }
    }
}

if ($privilegedAssignments.Count -eq 0) {
    Write-Host "No privileged role assignments found." -ForegroundColor Green
} else {
    Write-Host "Found $($privilegedAssignments.Count) privileged role assignment(s):" -ForegroundColor White
    Write-Host ""
    $privilegedAssignments | Format-Table -AutoSize
}

Write-Host ""

# ============================================================
# SECTION 2: ACCOUNTS WITHOUT MFA REGISTERED
# Checks MFA registration status for accounts in the tenant.
# Use -PrivilegedOnlyMFA to limit checks to privileged users
# only, which is recommended for large tenants.
# ============================================================

Write-Host "SECTION 2: Accounts Without MFA Registered" -ForegroundColor Yellow
Write-Host "--------------------------------------------" -ForegroundColor Yellow

$noMFAUsers = @()

if ($PrivilegedOnlyMFA) {
    # Only check MFA for users found in privileged roles (faster for large tenants)
    Write-Host "Mode: Checking privileged users only (-PrivilegedOnlyMFA)" -ForegroundColor Gray
    Write-Host ""

    foreach ($assignment in $privilegedAssignments) {
        if ($assignment.ObjectType -eq "user") {
            $authMethods = Get-MgUserAuthenticationMethod -UserId $assignment.MemberId

            $mfaMethods = $authMethods | Where-Object {
                $_.AdditionalProperties["@odata.type"] -ne "#microsoft.graph.passwordAuthenticationMethod"
            }

            if (-not $mfaMethods) {
                $noMFAUsers += [PSCustomObject]@{
                    DisplayName = $assignment.DisplayName
                    UPN         = $assignment.UPN
                    Role        = $assignment.Role
                }
            }
        }
    }
} else {
    # Check all users in the tenant
    Write-Host "Mode: Checking all users in tenant" -ForegroundColor Gray
    Write-Host ""

    $allUsers = Get-MgUser -All -Property "Id,DisplayName,UserPrincipalName,AccountEnabled,UserType"

    foreach ($user in $allUsers) {
        $authMethods = Get-MgUserAuthenticationMethod -UserId $user.Id

        $mfaMethods = $authMethods | Where-Object {
            $_.AdditionalProperties["@odata.type"] -ne "#microsoft.graph.passwordAuthenticationMethod"
        }

        if (-not $mfaMethods) {
            $noMFAUsers += [PSCustomObject]@{
                DisplayName    = $user.DisplayName
                UPN            = $user.UserPrincipalName
                AccountEnabled = $user.AccountEnabled
                UserType       = if ($user.UserType) { $user.UserType } else { "Member" }
            }
        }
    }
}

if ($noMFAUsers.Count -eq 0) {
    Write-Host "All checked accounts have MFA registered." -ForegroundColor Green
} else {
    Write-Host "WARNING: Found $($noMFAUsers.Count) account(s) without MFA:" -ForegroundColor Red
    Write-Host ""
    $noMFAUsers | Format-Table -AutoSize
}

Write-Host ""

# ============================================================
# SECTION 3: GUEST ACCOUNTS WITH ELEVATED ACCESS
# Identifies external/guest users assigned to privileged roles
# and provides a full inventory of guest accounts in the tenant.
# ============================================================

Write-Host "SECTION 3: Guest Accounts with Elevated Access" -ForegroundColor Yellow
Write-Host "------------------------------------------------" -ForegroundColor Yellow

$guestPrivileged = $privilegedAssignments | Where-Object { $_.ObjectType -eq "guest" }

$allGuests = Get-MgUser -Filter "userType eq 'Guest'" -Property "Id,DisplayName,UserPrincipalName,AccountEnabled,CreatedDateTime"

Write-Host "Total guest accounts in tenant: $($allGuests.Count)" -ForegroundColor White
Write-Host ""

if ($guestPrivileged.Count -eq 0) {
    Write-Host "No guest accounts found in privileged roles." -ForegroundColor Green
} else {
    Write-Host "WARNING: Found $($guestPrivileged.Count) guest account(s) in privileged roles:" -ForegroundColor Red
    Write-Host ""
    $guestPrivileged | Format-Table -AutoSize
}

Write-Host ""

if ($allGuests.Count -gt 0) {
    Write-Host "All guest accounts in tenant:" -ForegroundColor White
    Write-Host ""
    $allGuests | Select-Object DisplayName, UserPrincipalName, AccountEnabled, CreatedDateTime | Format-Table -AutoSize
} else {
    Write-Host "No guest accounts found in tenant." -ForegroundColor Green
}

Write-Host ""

# ============================================================
# SECTION 4: SERVICE PRINCIPALS WITH PRIVILEGED ROLES
# Identifies application identities assigned to high-risk roles.
# Also provides a full inventory of service principals for awareness.
# ============================================================

Write-Host "SECTION 4: Service Principals with Privileged Roles" -ForegroundColor Yellow
Write-Host "----------------------------------------------------" -ForegroundColor Yellow

$spPrivileged = $privilegedAssignments | Where-Object { $_.ObjectType -eq "servicePrincipal" }

$allSPs = Get-MgServicePrincipal -All -Property "Id,DisplayName,AppId,AccountEnabled,ServicePrincipalType"

Write-Host "Total service principals in tenant: $($allSPs.Count)" -ForegroundColor White
Write-Host ""

if ($spPrivileged.Count -eq 0) {
    Write-Host "No service principals found in privileged roles." -ForegroundColor Green
} else {
    Write-Host "WARNING: Found $($spPrivileged.Count) service principal(s) in privileged roles:" -ForegroundColor Red
    Write-Host ""
    $spPrivileged | Format-Table -AutoSize
}

Write-Host ""
Write-Host "All service principals in tenant:" -ForegroundColor White
Write-Host ""
$allSPs | Select-Object DisplayName, AppId, AccountEnabled, ServicePrincipalType | Format-Table -AutoSize

Write-Host ""

# ============================================================
# SECTION 5: CONDITIONAL ACCESS POLICY OVERVIEW
# Reviews all conditional access policies and their states.
# Flags tenants with no policies as a significant risk.
# ============================================================

Write-Host "SECTION 5: Conditional Access Policy Overview" -ForegroundColor Yellow
Write-Host "----------------------------------------------" -ForegroundColor Yellow

$caPolicies = Get-MgIdentityConditionalAccessPolicy

Write-Host "Total conditional access policies found: $($caPolicies.Count)" -ForegroundColor White
Write-Host ""

if ($caPolicies.Count -eq 0) {
    Write-Host "WARNING: No conditional access policies found. This is a significant risk." -ForegroundColor Red
} else {
    foreach ($policy in $caPolicies) {
        $state = switch ($policy.State) {
            "enabled"                          { "ENABLED" }
            "disabled"                         { "DISABLED" }
            "enabledForReportingButNotEnforced" { "REPORT ONLY" }
            default                            { $policy.State }
        }

        $stateColor = switch ($policy.State) {
            "enabled"                          { "Green" }
            "disabled"                         { "Red" }
            "enabledForReportingButNotEnforced" { "Yellow" }
            default                            { "White" }
        }

        Write-Host "Policy: $($policy.DisplayName)" -ForegroundColor White
        Write-Host "  State    : " -NoNewline
        Write-Host $state -ForegroundColor $stateColor
        Write-Host "  Created  : $($policy.CreatedDateTime)"
        Write-Host "  Modified : $($policy.ModifiedDateTime)"
        Write-Host ""
    }
}

Write-Host ""
Write-Host "========================================" -ForegroundColor Cyan
Write-Host "   Dashboard Complete" -ForegroundColor Cyan
Write-Host "   $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')" -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan