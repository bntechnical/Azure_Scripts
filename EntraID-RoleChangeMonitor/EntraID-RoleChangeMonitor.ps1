# ============================================================
# Entra ID Role Assignment Change Monitor
# Author: Brian Nelson
# Version: 1.0
# Description: Queries the Entra ID Audit Log via Microsoft
#              Graph to surface privileged role assignment
#              changes within a configurable lookback window.
#
# Usage:
#   # Default - last 7 days, CLI output only
#   ./EntraID-RoleChangeMonitor.ps1
#
#   # Custom lookback window
#   ./EntraID-RoleChangeMonitor.ps1 -DaysBack 30
#
#   # Export results to CSV
#   ./EntraID-RoleChangeMonitor.ps1 -ExportCSV
#
#   # Custom window with CSV export
#   ./EntraID-RoleChangeMonitor.ps1 -DaysBack 30 -ExportCSV
#
# Requirements:
#   - PowerShell 7+
#   - Microsoft.Graph PowerShell SDK
#     Install-Module Microsoft.Graph -Scope CurrentUser
#   - Entra ID account with at least:
#     Directory.Read.All, AuditLog.Read.All
# ============================================================

param (
    # How many days back to search the audit log. Defaults to 7.
    [int]$DaysBack = 7,

    # Export results to a timestamped CSV file in the same
    # directory as the script.
    [switch]$ExportCSV
)

# ============================================================
# CONNECTION
# ============================================================

$requiredScopes = @(
    "Directory.Read.All",
    "AuditLog.Read.All"
)

$context = Get-MgContext

if (-not $context) {
    Write-Host "Connecting to Microsoft Graph..." -ForegroundColor Cyan
    Connect-MgGraph -Scopes $requiredScopes -NoWelcome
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
Write-Host "   Entra ID Role Change Monitor" -ForegroundColor Cyan
Write-Host "   Tenant: $($context.TenantId)" -ForegroundColor Cyan
Write-Host "   Lookback: Last $DaysBack day(s)" -ForegroundColor Cyan
Write-Host "   Run Date: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')" -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan
Write-Host ""

# ============================================================
# SECTION 1: ROLE ASSIGNMENT CHANGES
# Queries the Entra ID Audit Log for role assignments and
# removals within the lookback window. Extracts who was
# affected, which role changed, and who initiated the action.
#
# Note on role name extraction:
# Graph stores the role name in ModifiedProperties as a
# key/value pair. For ADD events the name is in NewValue;
# for REMOVE events it is in OldValue. Both are checked
# so the correct name is always returned.
# ============================================================

Write-Host "SECTION 1: Role Assignment Changes (Last $DaysBack Days)" -ForegroundColor Yellow
Write-Host "----------------------------------------------------------" -ForegroundColor Yellow
Write-Host "Querying audit log..." -ForegroundColor Gray
Write-Host ""

# Query the audit log server-side for role assignment operations only.
# The date filter is applied client-side after to handle timezone differences.
$auditEvents = Get-MgAuditLogDirectoryAudit `
    -Filter "activityDisplayName eq 'Add member to role' or activityDisplayName eq 'Remove member from role'" `
    -All | Where-Object {
        $_.ActivityDateTime -ge (Get-Date).AddDays(-$DaysBack)
    }

if ($auditEvents.Count -eq 0) {
    Write-Host "No role assignment changes found in the last $DaysBack day(s)." -ForegroundColor Green
} else {
    Write-Host "Found $($auditEvents.Count) role change event(s):" -ForegroundColor White
    Write-Host ""

    $roleChanges = foreach ($event in $auditEvents) {

        # Determine if this was an add or remove action
        $action = if ($event.ActivityDisplayName -eq "Add member to role") { "ADDED" } else { "REMOVED" }

        # Extract the affected user or service principal
        $targetUser = ($event.TargetResources | Where-Object {
            $_.Type -eq "User" -or $_.Type -eq "ServicePrincipal"
        } | Select-Object -First 1)

        # Extract role name from ModifiedProperties.
        # ADD events store the role name in NewValue.
        # REMOVE events store the role name in OldValue.
        $roleNameProperty = $event.TargetResources.ModifiedProperties | Where-Object {
            $_.DisplayName -eq "Role.DisplayName"
        } | Select-Object -First 1

        $roleName = if ($roleNameProperty.NewValue -and $roleNameProperty.NewValue -ne '""') {
            $roleNameProperty.NewValue -replace '"', ''
        } elseif ($roleNameProperty.OldValue -and $roleNameProperty.OldValue -ne '""') {
            $roleNameProperty.OldValue -replace '"', ''
        } else {
            "Unknown"
        }

        # Extract who initiated the change.
        # Could be a user (human action) or an app (automated/PIM action).
        $initiatedBy = if ($event.InitiatedBy.User.UserPrincipalName) {
            $event.InitiatedBy.User.UserPrincipalName
        } elseif ($event.InitiatedBy.App.DisplayName) {
            $event.InitiatedBy.App.DisplayName + " (App)"
        } else {
            "Unknown"
        }

        [PSCustomObject]@{
            Timestamp   = $event.ActivityDateTime.ToString("yyyy-MM-dd HH:mm:ss")
            Action      = $action
            TargetUser  = $targetUser.UserPrincipalName ?? $targetUser.DisplayName ?? "Unknown"
            Role        = $roleName
            InitiatedBy = $initiatedBy
            Result      = $event.Result
        }
    }

    # Display results in CLI with color coding per action type.
    # ADDED = Yellow (change worthy of attention)
    # REMOVED = Red (access revoked, verify it was intentional)
    foreach ($change in $roleChanges) {
        $actionColor = if ($change.Action -eq "ADDED") { "Yellow" } else { "Red" }
        Write-Host "[$($change.Timestamp)]" -NoNewline -ForegroundColor Gray
        Write-Host " $($change.Action)" -NoNewline -ForegroundColor $actionColor
        Write-Host " | User: $($change.TargetUser)" -NoNewline
        Write-Host " | Role: $($change.Role)" -NoNewline
        Write-Host " | By: $($change.InitiatedBy)" -NoNewline
        Write-Host " | Result: $($change.Result)"
    }

    Write-Host ""

    # CSV Export — timestamped file saved next to the script
    if ($ExportCSV) {
        $timestamp = Get-Date -Format "yyyyMMdd-HHmmss"
        $csvPath = "$PSScriptRoot/EntraID-RoleChanges-$timestamp.csv"
        $roleChanges | Export-Csv -Path $csvPath -NoTypeInformation
        Write-Host "CSV exported to: $csvPath" -ForegroundColor Cyan
    }
}

Write-Host ""
Write-Host "========================================" -ForegroundColor Cyan
Write-Host "   Monitor Complete" -ForegroundColor Cyan
Write-Host "   $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')" -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan
