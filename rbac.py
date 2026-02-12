"""
rbac.py — Role-Based Access Control Engine
===========================================
Implements the core RBAC logic that maps departments to roles, roles to
security groups, and groups to application entitlements.

RBAC is the industry-standard model for enterprise access management.
Instead of granting access directly to individual users (which leads to
unmanageable sprawl), organizations define:

    Department  →  Role  →  Groups  →  Applications

This hierarchy is the backbone of IdPs like Okta (Group Rules + App
Assignments), Azure AD (Dynamic Groups + Enterprise Apps), and Google
Workspace (Organizational Units + SAML Apps).

Key principles enforced here:
  - Least Privilege: Users receive only the access their role requires.
  - Separation of Duties (SoD): Sensitive applications are tier-classified
    so cross-department access can be detected and flagged.
  - No Direct Grants: All access flows through the role mapping; there
    are no ad-hoc user-to-app assignments.
"""

import json
import os

# ---------------------------------------------------------------------------
# Path Configuration
# ---------------------------------------------------------------------------
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
ROLES_FILE = os.path.join(BASE_DIR, "data", "roles.json")
APPS_FILE = os.path.join(BASE_DIR, "data", "apps.json")


# ---------------------------------------------------------------------------
# Data Loaders
# ---------------------------------------------------------------------------

def load_roles():
    """
    Load the RBAC role definitions from roles.json.

    Each key is a department name mapping to:
      - role: The job title / role name
      - groups: Security groups the role is a member of
      - applications: SaaS apps the role is entitled to

    In Okta, this is analogous to Group Rules that auto-assign users
    to groups based on profile attributes (department, title).

    Returns:
        dict: Department-to-role mapping dictionary.
    """
    with open(ROLES_FILE, "r") as f:
        return json.load(f)


def load_apps():
    """
    Load the application catalog from apps.json.

    Each application has:
      - description: What the app does
      - sensitivity: Classification tier (Standard, Elevated, Critical)
      - owner: The department that owns/manages the application

    Sensitivity tiers drive access review policy:
      - Standard: Low-risk apps, broad access acceptable
      - Elevated: Moderate-risk, requires role justification
      - Critical: High-risk, restricted to specific roles, audited quarterly

    In Azure AD, this maps to Enterprise Applications with assignment
    requirements and conditional access policies.

    Returns:
        dict: Application name to metadata dictionary.
    """
    with open(APPS_FILE, "r") as f:
        return json.load(f)


# ---------------------------------------------------------------------------
# RBAC Core Functions
# ---------------------------------------------------------------------------

def get_role_mapping(department):
    """
    Retrieve the full role mapping for a given department.

    This is the central function called during onboarding to determine
    what access a new hire should receive based solely on their department.

    In production Okta/Azure AD, this is equivalent to:
      1. User joins → department attribute is set
      2. Group rule evaluates → user added to matching groups
      3. App assignments propagate → user gets SSO access to entitled apps

    Args:
        department (str): The business department (e.g., "Engineering").

    Returns:
        dict or None: The role mapping with keys 'role', 'groups', and
                      'applications'. Returns None if the department has
                      no defined role mapping.
    """
    roles = load_roles()
    return roles.get(department, None)


def get_app_sensitivity(app_name):
    """
    Look up the sensitivity tier of a specific application.

    Used by the access review module to determine if a user's access
    to a particular app is appropriate for their role level.

    Args:
        app_name (str): The application name (e.g., "AWS-Prod").

    Returns:
        str: Sensitivity tier ("Standard", "Elevated", or "Critical").
             Returns "Unknown" if the app is not in the catalog.
    """
    apps = load_apps()
    app_info = apps.get(app_name, {})
    return app_info.get("sensitivity", "Unknown")


def is_over_privileged(user):
    """
    Check whether a user has more access than their role warrants.

    This is the core privilege-creep detection function. Over time,
    users accumulate access beyond their baseline role — from temporary
    project grants, role changes, or manual overrides that were never
    cleaned up. This is called "privilege creep" and is one of the
    biggest IAM risks in any organization.

    Detection logic:
      1. Look up the user's department role mapping (the "should have" set)
      2. Compare against the user's actual groups and applications
      3. Any entitlements outside the baseline are flagged as excess

    In production, this powers:
      - Okta Access Certifications
      - Azure AD Access Reviews
      - SailPoint IdentityIQ certification campaigns

    Args:
        user (dict): A user record from the identity directory.

    Returns:
        dict: A report containing:
              - 'is_over_privileged' (bool): Whether excess access exists
              - 'excess_groups' (list[str]): Groups beyond role baseline
              - 'excess_applications' (list[str]): Apps beyond role baseline
              - 'details' (str): Human-readable explanation
    """
    department = user.get("department", "")
    role_mapping = get_role_mapping(department)

    result = {
        "is_over_privileged": False,
        "excess_groups": [],
        "excess_applications": [],
        "details": ""
    }

    # If no role mapping exists for the department, all access is excess
    if role_mapping is None:
        if user.get("groups") or user.get("applications"):
            result["is_over_privileged"] = True
            result["excess_groups"] = user.get("groups", [])
            result["excess_applications"] = user.get("applications", [])
            result["details"] = (
                f"No role mapping found for department '{department}'. "
                f"All current access is unauthorized."
            )
        return result

    # Compare actual entitlements against the role baseline
    expected_groups = set(role_mapping.get("groups", []))
    expected_apps = set(role_mapping.get("applications", []))

    actual_groups = set(user.get("groups", []))
    actual_apps = set(user.get("applications", []))

    excess_groups = actual_groups - expected_groups
    excess_apps = actual_apps - expected_apps

    if excess_groups or excess_apps:
        result["is_over_privileged"] = True
        result["excess_groups"] = list(excess_groups)
        result["excess_applications"] = list(excess_apps)

        details_parts = []
        if excess_groups:
            details_parts.append(
                f"Excess groups: {', '.join(excess_groups)}"
            )
        if excess_apps:
            # Flag the sensitivity tier of each excess app
            for app in excess_apps:
                tier = get_app_sensitivity(app)
                details_parts.append(
                    f"Excess app '{app}' (Sensitivity: {tier})"
                )
        result["details"] = "; ".join(details_parts)

    return result


def validate_department(department):
    """
    Check whether a department has a valid RBAC mapping defined.

    Used during onboarding to catch cases where a new hire's department
    doesn't match any entry in roles.json — which would mean we can't
    auto-provision their access.

    Args:
        department (str): The department name to validate.

    Returns:
        bool: True if a role mapping exists, False otherwise.
    """
    roles = load_roles()
    return department in roles


def list_all_roles():
    """
    Return a summary of all defined role mappings.

    Useful for administrative visibility into the current RBAC policy.

    Returns:
        dict: The complete roles dictionary from roles.json.
    """
    return load_roles()
