"""
models.py — User Identity Data Model
=====================================
Defines the user record schema and provides helpers for loading, saving,
searching, and creating user objects in the JSON-based identity directory.

In a real enterprise IAM system (Okta, Azure AD, Google Workspace), user
records live in an LDAP/SCIM directory. Here we simulate that directory
with a simple JSON file (data/users.json). Each user record mirrors the
attributes you would find in a real identity provider profile.

Key IAM concepts modeled:
  - Unique user identifiers (like Okta uid or Azure AD objectId)
  - Status lifecycle (active → disabled) for account state management
  - Group and application entitlements attached to the user profile
  - Timestamps for audit trail and compliance reporting
"""

import json
import os
from datetime import datetime, timezone

# ---------------------------------------------------------------------------
# Path Configuration
# ---------------------------------------------------------------------------
# Resolve paths relative to this file so the project works from any CWD.
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
USERS_FILE = os.path.join(BASE_DIR, "data", "users.json")


# ---------------------------------------------------------------------------
# User CRUD Helpers
# ---------------------------------------------------------------------------

def load_users():
    """
    Load all user records from the JSON identity directory.

    Returns:
        list[dict]: A list of user dictionaries. Returns an empty list if
                    the file is missing or empty.

    In production, this would be an API call to the IdP's SCIM /Users
    endpoint (e.g., GET https://company.okta.com/api/v1/users).
    """
    if not os.path.exists(USERS_FILE):
        return []
    with open(USERS_FILE, "r") as f:
        try:
            users = json.load(f)
        except json.JSONDecodeError:
            users = []
    return users


def save_users(users):
    """
    Persist the full list of user records back to the JSON directory.

    Args:
        users (list[dict]): The complete user list to write.

    In production, individual mutations go through SCIM PATCH/PUT; here
    we write the entire list for simplicity.
    """
    with open(USERS_FILE, "w") as f:
        json.dump(users, f, indent=4)


def generate_user_id(users):
    """
    Generate the next sequential user ID (e.g., U-1001, U-1002, ...).

    Mirrors how IdPs assign internal unique identifiers. In Azure AD this
    is an objectId (GUID); in Okta it's a 20-char alphanumeric uid. We
    use a human-readable sequential format for demonstration clarity.

    Args:
        users (list[dict]): The current user list, used to find the max ID.

    Returns:
        str: A new unique user ID string.
    """
    if not users:
        return "U-1001"

    # Extract numeric portion of existing IDs and find the maximum
    max_id = max(
        int(u["user_id"].split("-")[1])
        for u in users
        if "user_id" in u
    )
    return f"U-{max_id + 1}"


def create_user(first_name, last_name, email, department, role,
                groups=None, applications=None, existing_users=None):
    """
    Build a new user record dictionary.

    This mirrors the provisioning payload that an IdP would create when
    a new identity is established. The record starts in 'active' status
    with the supplied entitlements.

    Args:
        first_name (str): Employee's first name.
        last_name (str): Employee's last name.
        email (str): Corporate email address (used as login identifier).
        department (str): Business unit (drives RBAC mapping).
        role (str): Job role title derived from RBAC policy.
        groups (list[str], optional): Security/distribution groups.
        applications (list[str], optional): SaaS applications granted.
        existing_users (list[dict], optional): Pass the current in-memory
            user list when creating multiple users in a batch (e.g., during
            onboarding) so that IDs are generated sequentially without
            requiring a save between each creation.

    Returns:
        dict: A fully populated user record ready for directory insertion.
    """
    # Use the provided list or fall back to loading from disk
    users = existing_users if existing_users is not None else load_users()
    user_id = generate_user_id(users)

    now = datetime.now(timezone.utc).isoformat()

    user = {
        "user_id": user_id,
        "first_name": first_name,
        "last_name": last_name,
        "email": email,
        "department": department,
        "role": role,
        "status": "active",
        "groups": groups if groups else [],
        "applications": applications if applications else [],
        "created_at": now,
        "updated_at": now,
    }
    return user


def find_user(identifier):
    """
    Look up a user by name, email, or user_id.

    Supports flexible matching so the CLI can accept any reasonable
    identifier — similar to how an IdP admin console lets you search
    by display name, email, or unique ID.

    Args:
        identifier (str): A search string to match against user_id,
                          email, first_name, or last_name (case-insensitive).

    Returns:
        tuple: (index, user_dict) if found, or (None, None) if not found.
               The index is needed for in-place updates.
    """
    users = load_users()
    identifier_lower = identifier.lower()

    for idx, user in enumerate(users):
        # Match on user_id exactly
        if user.get("user_id", "").lower() == identifier_lower:
            return idx, user
        # Match on email exactly
        if user.get("email", "").lower() == identifier_lower:
            return idx, user
        # Match on first name or last name
        full_name = f"{user.get('first_name', '')} {user.get('last_name', '')}".lower()
        if identifier_lower == user.get("first_name", "").lower():
            return idx, user
        if identifier_lower == user.get("last_name", "").lower():
            return idx, user
        if identifier_lower == full_name:
            return idx, user

    return None, None
