"""
onboarding.py — Automated Joiner Workflow
==========================================
Implements the "Joiner" phase of the Identity Lifecycle (Joiner-Mover-Leaver).

When a new employee joins the organization, this module:
  1. Reads their details from a CSV file (simulating HR system feed)
  2. Creates a user identity in the directory
  3. Assigns department-based role, groups, and application access via RBAC
  4. Logs every provisioning action for compliance
  5. Outputs a formatted summary of all access granted

In production enterprise environments, this workflow is triggered by:
  - HR systems (Workday, BambooHR) sending SCIM provisioning events
  - Okta Lifecycle Management rules firing on user profile creation
  - Azure AD dynamic group membership evaluating on attribute changes
  - Google Workspace auto-provisioning via Admin SDK

The principle of Least Privilege is enforced by granting ONLY the access
defined in the RBAC mapping for the employee's department — no more.
"""

import csv
import os

from models import create_user, load_users, save_users
from rbac import get_role_mapping, validate_department
from logger import log_action, log_separator

# ---------------------------------------------------------------------------
# Path Configuration
# ---------------------------------------------------------------------------
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
NEW_HIRES_FILE = os.path.join(BASE_DIR, "data", "new_hires.csv")


# ---------------------------------------------------------------------------
# Onboarding Workflow
# ---------------------------------------------------------------------------

def run_onboarding():
    """
    Execute the full onboarding workflow for all new hires in the CSV.

    Workflow steps (mirrors real IdP provisioning pipeline):
      1. Read new_hires.csv (simulates HR system data feed)
      2. For each new hire:
         a. Validate their department has an RBAC mapping
         b. Resolve the role, groups, and apps from RBAC policy
         c. Create the user record in the identity directory
         d. Log each provisioning action to the audit trail
      3. Save updated identity directory
      4. Print a formatted summary of all provisioned access

    In Okta, this entire flow happens automatically when a user is
    imported from an HR source (Workday integration) and group rules
    fire to assign the correct apps and groups.
    """
    log_separator("ONBOARDING WORKFLOW STARTED")

    # --- Step 1: Read the new hires CSV ---
    if not os.path.exists(NEW_HIRES_FILE):
        print(f"\n[ERROR] New hires file not found: {NEW_HIRES_FILE}")
        log_action("ONBOARDING_FAILED", "SYSTEM", "FAILURE",
                    "new_hires.csv not found")
        return

    new_hires = []
    with open(NEW_HIRES_FILE, "r") as f:
        reader = csv.DictReader(f)
        for row in reader:
            new_hires.append(row)

    if not new_hires:
        print("\n[INFO] No new hires found in CSV. Nothing to process.")
        log_action("ONBOARDING_SKIPPED", "SYSTEM", "SUCCESS",
                    "No new hires in CSV")
        return

    print(f"\n{'=' * 60}")
    print(f"  ONBOARDING WORKFLOW — Processing {len(new_hires)} new hire(s)")
    print(f"{'=' * 60}\n")

    # Load current identity directory
    users = load_users()
    onboarded = []

    # --- Step 2: Process each new hire ---
    for hire in new_hires:
        first_name = hire.get("first_name", "").strip()
        last_name = hire.get("last_name", "").strip()
        email = hire.get("email", "").strip()
        department = hire.get("department", "").strip()

        print(f"  Processing: {first_name} {last_name} ({email})")
        print(f"  Department: {department}")

        # --- Step 2a: Validate department RBAC mapping ---
        if not validate_department(department):
            print(f"  [WARNING] No RBAC mapping for department '{department}'. "
                  f"Skipping.\n")
            log_action("ONBOARDING_SKIPPED", email, "FAILURE",
                        f"No RBAC mapping for department '{department}'")
            continue

        # --- Step 2b: Resolve role, groups, and apps from RBAC ---
        # This is the core of RBAC-driven provisioning: the department
        # determines everything the user gets. No manual access requests
        # needed for baseline entitlements.
        role_mapping = get_role_mapping(department)
        role = role_mapping["role"]
        groups = role_mapping["groups"]
        applications = role_mapping["applications"]

        # --- Step 2c: Create the user record ---
        # Pass the in-memory users list so sequential IDs are generated
        # correctly within a single batch (without saving between each).
        user = create_user(
            first_name=first_name,
            last_name=last_name,
            email=email,
            department=department,
            role=role,
            groups=list(groups),          # Copy to avoid reference issues
            applications=list(applications),
            existing_users=users
        )
        users.append(user)
        onboarded.append(user)

        # --- Step 2d: Log every provisioning action ---
        # In a real SIEM, each of these would be a separate event for
        # granular audit trail and alerting capabilities.
        log_action("USER_CREATED", email, "SUCCESS",
                    f"User ID: {user['user_id']}, Department: {department}")

        log_action("ROLE_ASSIGNED", email, "SUCCESS",
                    f"Role: {role}")

        for group in groups:
            log_action("GROUP_ADDED", email, "SUCCESS",
                        f"Group: {group}")

        for app in applications:
            log_action("APP_PROVISIONED", email, "SUCCESS",
                        f"Application: {app}")

        print(f"  Status: PROVISIONED")
        print(f"  User ID: {user['user_id']}")
        print(f"  Role: {role}")
        print(f"  Groups: {', '.join(groups)}")
        print(f"  Applications: {', '.join(applications)}")
        print()

    # --- Step 3: Save updated identity directory ---
    save_users(users)

    # --- Step 4: Print summary ---
    _print_onboarding_summary(onboarded)

    log_separator("ONBOARDING WORKFLOW COMPLETED")


def _print_onboarding_summary(onboarded_users):
    """
    Print a formatted summary table of all newly provisioned access.

    This mirrors the provisioning report that IAM teams generate after
    a batch onboarding cycle for management sign-off.

    Args:
        onboarded_users (list[dict]): List of newly created user records.
    """
    if not onboarded_users:
        print("  No users were onboarded.\n")
        return

    print(f"\n{'=' * 60}")
    print(f"  ONBOARDING SUMMARY — {len(onboarded_users)} user(s) provisioned")
    print(f"{'=' * 60}")
    print(f"  {'User ID':<10} {'Name':<22} {'Department':<14} {'Role':<18}")
    print(f"  {'-' * 10} {'-' * 22} {'-' * 14} {'-' * 18}")

    for user in onboarded_users:
        name = f"{user['first_name']} {user['last_name']}"
        print(f"  {user['user_id']:<10} {name:<22} "
              f"{user['department']:<14} {user['role']:<18}")

    print(f"\n  All access granted per RBAC policy (Least Privilege enforced).")
    print(f"  Full audit trail available in logs/audit.log\n")
