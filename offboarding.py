"""
offboarding.py — Automated Leaver Workflow
============================================
Implements the "Leaver" phase of the Identity Lifecycle (Joiner-Mover-Leaver).

When an employee departs the organization, this module:
  1. Locates the user in the identity directory
  2. Disables their account (sets status to "disabled")
  3. Removes ALL group memberships
  4. Revokes ALL application access
  5. Logs every deprovisioning step for compliance
  6. Prints a confirmation summary

In production enterprise environments, this workflow is triggered by:
  - HR termination events from Workday/BambooHR
  - Okta Lifecycle Management "deactivate" actions
  - Azure AD user disable + license removal workflows
  - Google Workspace admin suspension

Security-critical aspects of offboarding:
  - Least Privilege Enforcement: ALL access is revoked — there is no
    partial deprovisioning. This prevents orphaned access.
  - Session Termination: In real IdPs, deactivation also revokes active
    SSO sessions and OAuth tokens (simulated here by status change).
  - Audit Trail: Every removed entitlement is logged individually for
    compliance evidence that access was properly revoked.
  - Timeliness: In regulated industries, offboarding must complete within
    hours of termination notification (often automated to be instant).
"""

from datetime import datetime, timezone

from models import load_users, save_users, find_user
from logger import log_action, log_separator


# ---------------------------------------------------------------------------
# Offboarding Workflow
# ---------------------------------------------------------------------------

def run_offboarding(identifier):
    """
    Execute the full offboarding workflow for a specific user.

    This is the most security-sensitive IAM workflow. Failing to
    properly offboard an employee creates orphaned accounts — one of
    the top causes of data breaches (per Verizon DBIR reports).

    Workflow steps:
      1. Look up the user by name, email, or user ID
      2. Validate the user exists and is currently active
      3. Disable the account (prevents authentication)
      4. Strip all group memberships (removes authorization)
      5. Revoke all application access (removes entitlements)
      6. Persist changes and log everything

    In Okta, this maps to:
      - User.deactivate() → suspends the Okta profile
      - Group membership removal → auto-deprovisioned from apps
      - App assignments cleared → SCIM deprovisioning sent to downstream apps

    Args:
        identifier (str): The user to offboard — can be a name, email,
                          or user_id. Flexible matching for CLI usability.
    """
    log_separator("OFFBOARDING WORKFLOW STARTED")

    print(f"\n{'=' * 60}")
    print(f"  OFFBOARDING WORKFLOW — Target: {identifier}")
    print(f"{'=' * 60}\n")

    # --- Step 1: Locate the user ---
    idx, user = find_user(identifier)

    if user is None:
        print(f"  [ERROR] User not found: '{identifier}'")
        print(f"  Verify the name, email, or user ID and try again.\n")
        log_action("OFFBOARDING_FAILED", identifier, "FAILURE",
                    "User not found in directory")
        return

    user_display = f"{user['first_name']} {user['last_name']} ({user['user_id']})"
    print(f"  Found user: {user_display}")
    print(f"  Email: {user['email']}")
    print(f"  Department: {user['department']}")
    print(f"  Current Status: {user['status']}")

    # --- Step 2: Validate user is active ---
    if user["status"] == "disabled":
        print(f"\n  [WARNING] User is already disabled. No action needed.\n")
        log_action("OFFBOARDING_SKIPPED", user["email"], "SUCCESS",
                    "User already disabled")
        return

    # --- Step 3: Disable the account ---
    # In real IdPs, this immediately terminates all active sessions.
    # The user can no longer authenticate via SSO, and any refresh
    # tokens are invalidated.
    user["status"] = "disabled"
    log_action("USER_DISABLED", user["email"], "SUCCESS",
                f"Account disabled for {user_display}")
    print(f"\n  [1/3] Account DISABLED")

    # --- Step 4: Remove all group memberships ---
    # Each group removal is logged individually. In Okta, removing a
    # user from a group triggers downstream deprovisioning rules.
    removed_groups = user.get("groups", [])
    for group in removed_groups:
        log_action("GROUP_REMOVED", user["email"], "SUCCESS",
                    f"Removed from group: {group}")
    user["groups"] = []
    print(f"  [2/3] Removed from {len(removed_groups)} group(s): "
          f"{', '.join(removed_groups) if removed_groups else 'none'}")

    # --- Step 5: Revoke all application access ---
    # Each app revocation is logged. In production, this triggers SCIM
    # deprovisioning calls to each downstream SaaS application, which
    # disables the user's account in that app as well.
    revoked_apps = user.get("applications", [])
    for app in revoked_apps:
        log_action("APP_REVOKED", user["email"], "SUCCESS",
                    f"Revoked access to: {app}")
    user["applications"] = []
    print(f"  [3/3] Revoked {len(revoked_apps)} application(s): "
          f"{', '.join(revoked_apps) if revoked_apps else 'none'}")

    # --- Step 6: Update timestamp and persist ---
    user["updated_at"] = datetime.now(timezone.utc).isoformat()

    # Write changes back to the identity directory
    users = load_users()
    users[idx] = user
    save_users(users)

    # --- Print confirmation summary ---
    print(f"\n  {'=' * 50}")
    print(f"  OFFBOARDING COMPLETE for {user_display}")
    print(f"  {'=' * 50}")
    print(f"  Status:       DISABLED")
    print(f"  Groups:       ALL REMOVED ({len(removed_groups)} revoked)")
    print(f"  Applications: ALL REVOKED ({len(revoked_apps)} revoked)")
    print(f"  Timestamp:    {user['updated_at']}")
    print(f"\n  Least privilege enforced — zero residual access.")
    print(f"  Full audit trail available in logs/audit.log\n")

    log_action("OFFBOARDING_COMPLETED", user["email"], "SUCCESS",
                f"All access revoked for {user_display}")
    log_separator("OFFBOARDING WORKFLOW COMPLETED")
