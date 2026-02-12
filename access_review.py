"""
access_review.py — Access Review & Governance Reporting
========================================================
Implements periodic access certification — the process of reviewing all
user entitlements to detect policy violations, privilege creep, and
orphaned access.

Access reviews (also called access certifications) are a compliance
requirement in virtually every regulated industry:
  - SOX Section 404: Requires quarterly review of financial system access
  - HIPAA: Requires periodic review of PHI access rights
  - SOC 2: Requires evidence of access review processes
  - ISO 27001: Requires systematic management of access rights

In production IAM platforms, access reviews are managed by:
  - Okta Access Certifications (managers review direct reports' access)
  - Azure AD Access Reviews (automated or delegated review campaigns)
  - SailPoint IdentityIQ (certification campaigns with escalation)

This module scans all users and flags:
  1. Over-privileged users (more access than their role warrants)
  2. Disabled users with residual access (orphaned entitlements)
  3. Users with access to Critical-tier apps outside their department
  4. Users missing expected baseline access (under-provisioned)

Results are written to access_review_report.txt and logged to audit.log.
"""

import os
from datetime import datetime, timezone

from models import load_users
from rbac import get_role_mapping, get_app_sensitivity
from logger import log_action, log_separator

# ---------------------------------------------------------------------------
# Path Configuration
# ---------------------------------------------------------------------------
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
REPORT_FILE = os.path.join(BASE_DIR, "access_review_report.txt")


# ---------------------------------------------------------------------------
# Access Review Workflow
# ---------------------------------------------------------------------------

def run_access_review():
    """
    Execute a full access review across all users in the directory.

    This simulates a quarterly access certification campaign. In a real
    enterprise, this would:
      1. Pull the full user population from the IdP
      2. Cross-reference each user's entitlements against RBAC policy
      3. Flag deviations for manager/owner review
      4. Generate a compliance report for auditors
      5. Optionally auto-remediate clear violations

    The review checks four categories of violations:
      - PRIVILEGE_CREEP: User has groups/apps beyond their role baseline
      - ORPHANED_ACCESS: Disabled user still has entitlements
      - CRITICAL_APP_VIOLATION: User has Critical-tier app from another dept
      - UNDER_PROVISIONED: Active user missing expected baseline access
    """
    log_separator("ACCESS REVIEW STARTED")

    print(f"\n{'=' * 60}")
    print(f"  ACCESS REVIEW & GOVERNANCE REPORT")
    print(f"  Generated: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}")
    print(f"{'=' * 60}\n")

    users = load_users()

    if not users:
        print("  [INFO] No users in directory. Nothing to review.\n")
        log_action("ACCESS_REVIEW_SKIPPED", "SYSTEM", "SUCCESS",
                    "No users in directory")
        return

    log_action("ACCESS_REVIEW_STARTED", "SYSTEM", "SUCCESS",
                f"Reviewing {len(users)} user(s)")

    # Collect all findings
    findings = []
    total_users = len(users)
    active_users = 0
    disabled_users = 0
    compliant_users = 0

    for user in users:
        user_display = (f"{user['first_name']} {user['last_name']} "
                        f"({user['user_id']})")
        user_findings = []

        if user["status"] == "active":
            active_users += 1
        else:
            disabled_users += 1

        # --- Check 1: Orphaned Access (disabled users with entitlements) ---
        # This is a critical finding. When a user is disabled, they should
        # have zero access. Any remaining entitlements indicate an incomplete
        # offboarding — a compliance red flag.
        if user["status"] == "disabled":
            if user.get("groups") or user.get("applications"):
                finding = {
                    "user": user_display,
                    "email": user["email"],
                    "type": "ORPHANED_ACCESS",
                    "severity": "HIGH",
                    "details": (
                        f"Disabled user still has "
                        f"{len(user.get('groups', []))} group(s) and "
                        f"{len(user.get('applications', []))} app(s). "
                        f"Offboarding may be incomplete."
                    )
                }
                user_findings.append(finding)
                log_action("VIOLATION_FOUND", user["email"], "FLAGGED",
                            f"ORPHANED_ACCESS: {finding['details']}")
            # Disabled users with no access are compliant (properly offboarded)
            elif not user.get("groups") and not user.get("applications"):
                compliant_users += 1
            continue  # Skip further checks for disabled users

        # --- Check 2: Privilege Creep (over-provisioned active users) ---
        # Compare actual entitlements against RBAC baseline.
        role_mapping = get_role_mapping(user.get("department", ""))

        if role_mapping is None:
            # No RBAC mapping for department — flag if user has any access
            if user.get("groups") or user.get("applications"):
                finding = {
                    "user": user_display,
                    "email": user["email"],
                    "type": "UNMAPPED_DEPARTMENT",
                    "severity": "MEDIUM",
                    "details": (
                        f"Department '{user.get('department')}' has no RBAC "
                        f"mapping, but user has "
                        f"{len(user.get('groups', []))} group(s) and "
                        f"{len(user.get('applications', []))} app(s)."
                    )
                }
                user_findings.append(finding)
                log_action("VIOLATION_FOUND", user["email"], "FLAGGED",
                            f"UNMAPPED_DEPARTMENT: {finding['details']}")
        else:
            expected_groups = set(role_mapping.get("groups", []))
            expected_apps = set(role_mapping.get("applications", []))
            actual_groups = set(user.get("groups", []))
            actual_apps = set(user.get("applications", []))

            excess_groups = actual_groups - expected_groups
            excess_apps = actual_apps - expected_apps
            missing_groups = expected_groups - actual_groups
            missing_apps = expected_apps - actual_apps

            # Flag excess access (privilege creep)
            if excess_groups or excess_apps:
                details_parts = []
                if excess_groups:
                    details_parts.append(
                        f"Excess groups: {', '.join(sorted(excess_groups))}"
                    )
                if excess_apps:
                    details_parts.append(
                        f"Excess apps: {', '.join(sorted(excess_apps))}"
                    )
                finding = {
                    "user": user_display,
                    "email": user["email"],
                    "type": "PRIVILEGE_CREEP",
                    "severity": "HIGH",
                    "details": "; ".join(details_parts)
                }
                user_findings.append(finding)
                log_action("VIOLATION_FOUND", user["email"], "FLAGGED",
                            f"PRIVILEGE_CREEP: {finding['details']}")

            # --- Check 3: Critical App Violations ---
            # Flag any user who has access to a Critical-tier app that
            # doesn't belong to their department. This is a Separation
            # of Duties (SoD) violation.
            for app in actual_apps:
                tier = get_app_sensitivity(app)
                if tier == "Critical" and app not in expected_apps:
                    finding = {
                        "user": user_display,
                        "email": user["email"],
                        "type": "CRITICAL_APP_VIOLATION",
                        "severity": "CRITICAL",
                        "details": (
                            f"User in {user.get('department')} department "
                            f"has access to Critical app '{app}' which is "
                            f"not part of their role baseline."
                        )
                    }
                    user_findings.append(finding)
                    log_action("VIOLATION_FOUND", user["email"], "FLAGGED",
                                f"CRITICAL_APP_VIOLATION: {finding['details']}")

            # --- Check 4: Under-Provisioned Users ---
            # Users missing baseline access may not be able to do their job.
            # This is less of a security issue and more of an operational one.
            if missing_groups or missing_apps:
                details_parts = []
                if missing_groups:
                    details_parts.append(
                        f"Missing groups: {', '.join(sorted(missing_groups))}"
                    )
                if missing_apps:
                    details_parts.append(
                        f"Missing apps: {', '.join(sorted(missing_apps))}"
                    )
                finding = {
                    "user": user_display,
                    "email": user["email"],
                    "type": "UNDER_PROVISIONED",
                    "severity": "LOW",
                    "details": "; ".join(details_parts)
                }
                user_findings.append(finding)
                log_action("VIOLATION_FOUND", user["email"], "FLAGGED",
                            f"UNDER_PROVISIONED: {finding['details']}")

        # Track compliant users
        if not user_findings:
            compliant_users += 1

        findings.extend(user_findings)

    # --- Generate report ---
    _print_review_results(findings, total_users, active_users,
                           disabled_users, compliant_users)
    _write_report_file(findings, total_users, active_users,
                        disabled_users, compliant_users)

    log_action("ACCESS_REVIEW_COMPLETED", "SYSTEM", "SUCCESS",
                f"Found {len(findings)} violation(s) across {total_users} user(s)")
    log_separator("ACCESS REVIEW COMPLETED")


# ---------------------------------------------------------------------------
# Report Output
# ---------------------------------------------------------------------------

def _print_review_results(findings, total, active, disabled, compliant):
    """
    Print the access review results to the console.

    Args:
        findings (list[dict]): List of violation findings.
        total (int): Total number of users reviewed.
        active (int): Number of active users.
        disabled (int): Number of disabled users.
        compliant (int): Number of fully compliant users.
    """
    print(f"  REVIEW SUMMARY")
    print(f"  {'-' * 40}")
    print(f"  Total Users Reviewed:  {total}")
    print(f"  Active Users:          {active}")
    print(f"  Disabled Users:        {disabled}")
    print(f"  Compliant Users:       {compliant}")
    print(f"  Violations Found:      {len(findings)}")
    print()

    if not findings:
        print(f"  [PASS] All users are compliant with RBAC policy.\n")
        return

    # Group findings by severity for clear prioritization
    severity_order = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
    for severity in severity_order:
        sev_findings = [f for f in findings if f["severity"] == severity]
        if not sev_findings:
            continue

        print(f"  --- {severity} Severity ({len(sev_findings)} finding(s)) ---")
        for f in sev_findings:
            print(f"  [{f['type']}] {f['user']}")
            print(f"    Email: {f['email']}")
            print(f"    Details: {f['details']}")
            print()

    print(f"  Report saved to: access_review_report.txt")
    print(f"  Full audit trail available in logs/audit.log\n")


def _write_report_file(findings, total, active, disabled, compliant):
    """
    Write a detailed access review report to a text file.

    This file serves as the compliance artifact that auditors review
    during SOC 2, SOX, or ISO 27001 assessments. It provides evidence
    that the organization is performing periodic access reviews.

    Args:
        findings (list[dict]): List of violation findings.
        total (int): Total number of users reviewed.
        active (int): Number of active users.
        disabled (int): Number of disabled users.
        compliant (int): Number of fully compliant users.
    """
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    lines = []
    lines.append("=" * 60)
    lines.append("  IAM ACCESS REVIEW REPORT")
    lines.append(f"  Generated: {timestamp}")
    lines.append("=" * 60)
    lines.append("")
    lines.append("SUMMARY")
    lines.append("-" * 40)
    lines.append(f"  Total Users Reviewed:  {total}")
    lines.append(f"  Active Users:          {active}")
    lines.append(f"  Disabled Users:        {disabled}")
    lines.append(f"  Compliant Users:       {compliant}")
    lines.append(f"  Violations Found:      {len(findings)}")
    lines.append("")

    if not findings:
        lines.append("[PASS] All users are compliant with RBAC policy.")
        lines.append("")
        lines.append("No remediation actions required.")
    else:
        lines.append("FINDINGS")
        lines.append("-" * 40)
        lines.append("")

        severity_order = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
        for severity in severity_order:
            sev_findings = [f for f in findings if f["severity"] == severity]
            if not sev_findings:
                continue

            lines.append(f"--- {severity} ({len(sev_findings)} finding(s)) ---")
            lines.append("")
            for f in sev_findings:
                lines.append(f"  Type:    {f['type']}")
                lines.append(f"  User:    {f['user']}")
                lines.append(f"  Email:   {f['email']}")
                lines.append(f"  Details: {f['details']}")
                lines.append("")

        lines.append("")
        lines.append("RECOMMENDED ACTIONS")
        lines.append("-" * 40)
        lines.append("  1. Review CRITICAL findings immediately")
        lines.append("  2. Remediate HIGH findings within 48 hours")
        lines.append("  3. Address MEDIUM findings within 1 week")
        lines.append("  4. Resolve LOW findings during next review cycle")
        lines.append("")
        lines.append("  For each finding, verify with the user's manager")
        lines.append("  whether the access is still justified. If not,")
        lines.append("  revoke the excess entitlements promptly.")

    lines.append("")
    lines.append("=" * 60)
    lines.append("  END OF REPORT")
    lines.append("=" * 60)

    with open(REPORT_FILE, "w") as f:
        f.write("\n".join(lines) + "\n")
