# IAM Automation Engine

A production-structured Python CLI application that simulates an enterprise **Identity & Access Management (IAM)** lifecycle automation system. This project demonstrates core IAM engineering concepts including RBAC-driven provisioning, automated onboarding/offboarding workflows, access governance reviews, and compliance-ready audit logging.

---

## Table of Contents

- [Project Overview](#project-overview)
- [Architecture](#architecture)
- [IAM Concepts Implemented](#iam-concepts-implemented)
- [Project Structure](#project-structure)
- [Setup & Usage](#setup--usage)
- [CLI Commands](#cli-commands)
- [RBAC Policy Configuration](#rbac-policy-configuration)
- [Security Considerations](#security-considerations)
- [How Automation Reduces IAM Operational Toil](#how-automation-reduces-iam-operational-toil)
- [Enterprise Identity Provider Mapping](#enterprise-identity-provider-mapping)

---

## Project Overview

Every organization with more than a handful of employees needs a system to manage **who has access to what**. This is the domain of Identity & Access Management (IAM). The three fundamental lifecycle events in IAM are:

| Event | Also Known As | What Happens |
|-------|--------------|--------------|
| **Joiner** | Onboarding | New employee gets accounts, groups, and app access |
| **Mover** | Role Change | Employee transfers departments; access is adjusted |
| **Leaver** | Offboarding | Departing employee has all access revoked immediately |

This project automates the **Joiner** and **Leaver** workflows, enforces **Role-Based Access Control (RBAC)**, and provides **access review governance** to detect policy violations — all backed by a compliance-grade **audit trail**.

The system uses a JSON file as a mock identity directory (simulating a real LDAP/SCIM store like Okta Universal Directory or Azure Active Directory), CSV files for HR data feeds, and structured logging for audit compliance.

---

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                        main.py (CLI)                        │
│                  argparse command dispatcher                 │
└──────────┬──────────────┬──────────────────┬────────────────┘
           │              │                  │
           ▼              ▼                  ▼
   ┌──────────────┐ ┌───────────────┐ ┌─────────────────┐
   │ onboarding.py│ │offboarding.py │ │access_review.py │
   │  (Joiner)    │ │  (Leaver)     │ │  (Governance)   │
   └──────┬───────┘ └──────┬────────┘ └────────┬────────┘
          │                │                    │
          ▼                ▼                    ▼
   ┌─────────────────────────────────────────────────────┐
   │                    rbac.py                           │
   │         Role-Based Access Control Engine             │
   │    (role mappings, privilege-creep detection)        │
   └─────────────────────┬───────────────────────────────┘
                         │
          ┌──────────────┼──────────────┐
          ▼              ▼              ▼
   ┌────────────┐ ┌───────────┐ ┌────────────┐
   │ models.py  │ │ logger.py │ │  data/*.json│
   │ (User CRUD)│ │ (Audit)   │ │  (Directory)│
   └────────────┘ └───────────┘ └────────────┘
```

**Data flow:**
1. `main.py` parses CLI arguments and dispatches to the correct workflow module
2. Workflow modules (`onboarding.py`, `offboarding.py`, `access_review.py`) orchestrate the business logic
3. `rbac.py` provides the RBAC policy engine that all workflows consult
4. `models.py` handles user record CRUD against the JSON identity directory
5. `logger.py` records every action to `logs/audit.log` for compliance

---

## IAM Concepts Implemented

### Role-Based Access Control (RBAC)

Instead of granting access directly to individual users (which creates unmanageable sprawl), all access flows through a hierarchy:

```
Department → Role → Security Groups → Application Entitlements
```

This ensures consistency: every Engineer gets the same baseline access, every Finance Analyst gets the same tools. No ad-hoc grants that create security gaps.

### Least Privilege Principle

Users receive **only** the access required for their specific role — nothing more. During onboarding, entitlements come exclusively from the RBAC mapping. During offboarding, **all** access is revoked (zero residual entitlements). This minimizes the attack surface and limits blast radius if an account is compromised.

### Identity Lifecycle Management

The Joiner-Mover-Leaver (JML) framework ensures that access is tightly coupled to employment status. When someone joins, they get provisioned automatically. When they leave, everything is revoked automatically. No manual tickets, no forgotten accounts.

### Separation of Duties (SoD)

Applications are classified by sensitivity tier (Standard, Elevated, Critical). The access review module flags users who have access to Critical-tier applications outside their department — a Separation of Duties violation that could indicate unauthorized privilege escalation.

### Privilege Creep Detection

Over time, users accumulate access beyond their baseline through temporary project grants, role changes, or manual overrides that are never cleaned up. The access review module compares each user's actual entitlements against their RBAC baseline and flags any deviations.

### Audit Traceability

Every IAM action (create, disable, grant, revoke, review) is logged with a timestamp, the action type, the target user, the result, and descriptive details. This provides the audit trail required for compliance frameworks like SOC 2, SOX, HIPAA, and ISO 27001.

---

## Project Structure

```
iam-automation-engine/
│
├── main.py                 # CLI entry point — argparse dispatcher
├── onboarding.py           # Joiner workflow — CSV to provisioned users
├── offboarding.py          # Leaver workflow — disable + revoke all access
├── rbac.py                 # RBAC engine — role mappings & privilege checks
├── access_review.py        # Governance — detect violations, generate report
├── models.py               # User data model — CRUD against JSON directory
├── logger.py               # Audit logger — compliance-ready logging
│
├── data/
│   ├── users.json          # Identity directory (mock LDAP/SCIM store)
│   ├── roles.json          # RBAC policy — department → role → access
│   ├── apps.json           # Application catalog with sensitivity tiers
│   └── new_hires.csv       # HR data feed for onboarding
│
├── logs/
│   └── audit.log           # Compliance audit trail
│
└── README.md               # This file
```

---

## Setup & Usage

### Prerequisites

- **Python 3.7+** (uses only standard library modules — no external dependencies)

### Installation

```bash
# Clone or navigate to the project directory
cd iam-automation-engine
```

No `pip install` needed. The project uses only Python built-in modules (`argparse`, `json`, `csv`, `logging`, `os`, `datetime`).

### Quick Start

```bash
# 1. Onboard all new hires from the CSV
python main.py --onboard

# 2. Run an access review to verify compliance
python main.py --access-review

# 3. Offboard a specific user
python main.py --offboard --user manav

# 4. Run access review again to confirm clean offboarding
python main.py --access-review
```

---

## CLI Commands

### Onboarding (Joiner Workflow)

```bash
python main.py --onboard
```

Reads `data/new_hires.csv`, creates user accounts, assigns RBAC-based access (role, groups, applications), and logs all provisioning actions. Outputs a summary table of all granted access.

### Offboarding (Leaver Workflow)

```bash
python main.py --offboard --user <identifier>
```

Accepts a first name, last name, full name, email, or user ID. Disables the account, removes all group memberships, revokes all application access, and logs every deprovisioning step.

**Examples:**
```bash
python main.py --offboard --user manav
python main.py --offboard --user "manav.patel@company.com"
python main.py --offboard --user U-1001
```

### Access Review (Governance Scan)

```bash
python main.py --access-review
```

Scans all users in the directory, checks for policy violations (privilege creep, orphaned access, SoD violations, under-provisioning), and generates `access_review_report.txt` with prioritized findings.

---

## RBAC Policy Configuration

### Modifying Roles

Edit `data/roles.json` to add, remove, or modify department-role mappings:

```json
{
    "NewDepartment": {
        "role": "New Role Title",
        "groups": ["group-1", "group-2"],
        "applications": ["App1", "App2"]
    }
}
```

### Modifying Applications

Edit `data/apps.json` to add applications or change sensitivity tiers:

```json
{
    "NewApp": {
        "description": "Description of the application",
        "sensitivity": "Standard",
        "owner": "DepartmentName"
    }
}
```

Sensitivity tiers: `Standard` (low-risk), `Elevated` (moderate-risk), `Critical` (high-risk, audited).

---

## Security Considerations

While this is a simulation, the architecture enforces patterns that are critical in production IAM systems:

1. **No hardcoded credentials** — The system does not store or manage actual passwords. In production, authentication would be delegated to the IdP (SSO/SAML/OIDC).

2. **Complete deprovisioning** — Offboarding revokes ALL access atomically. Partial deprovisioning (leaving some apps active) is one of the most common IAM security failures.

3. **Audit everything** — Every mutation is logged with enough detail for forensic investigation. In production, these logs feed into SIEM platforms for real-time alerting.

4. **Policy as code** — RBAC definitions live in version-controllable JSON files, not in ad-hoc manual configurations. Changes to access policy are reviewable and auditable.

5. **Separation of duties** — Application sensitivity classification prevents inappropriate cross-department access to critical systems.

6. **Principle of least privilege** — Users receive only baseline access. Any additional entitlements are detectable by the access review module.

---

## How Automation Reduces IAM Operational Toil

| Manual Process | Automated Equivalent | Time Saved |
|---------------|----------------------|------------|
| IT creates accounts one-by-one from email requests | CSV-driven batch onboarding with RBAC auto-assignment | Hours → seconds |
| Manager emails IT to disable departing employee | CLI offboarding with complete access revocation | Days → seconds |
| Quarterly spreadsheet review of who has access to what | Automated access review with violation detection | Weeks → minutes |
| Auditor requests evidence of access controls | Structured audit.log with timestamped actions | Days → instant |
| Manual group and app assignments per new hire | RBAC policy engine assigns access based on department | Error-prone → consistent |

In real organizations, IAM automation:
- Reduces onboarding time from **days to minutes**
- Ensures offboarding happens **within hours**, not weeks
- Eliminates **human error** in access provisioning
- Provides **continuous compliance** instead of point-in-time audits
- Frees IAM engineers to focus on **policy design** instead of ticket processing

---

## Enterprise Identity Provider Mapping

This project simulates patterns found in production IAM platforms:

| This Project | Okta | Azure AD | Google Workspace |
|-------------|------|----------|-----------------|
| `users.json` | Universal Directory | Azure AD Users | Cloud Directory |
| `roles.json` | Group Rules | Dynamic Groups | Org Units |
| `apps.json` | Application Catalog | Enterprise Apps | SAML Apps |
| `new_hires.csv` | Workday Integration (SCIM) | HR Provisioning | HR Connector |
| `--onboard` | Lifecycle Management (JIT) | User Provisioning | Auto-provisioning |
| `--offboard` | User Deactivation | User Disable + License Removal | User Suspension |
| `--access-review` | Access Certifications | Access Reviews | Context-Aware Access |
| `audit.log` | System Log (Syslog) | Azure AD Audit Logs | Admin Audit Log |

The workflows, data models, and compliance patterns in this project directly translate to how IAM engineers design and implement automation in these enterprise platforms.

---

*Built as a demonstration of IAM lifecycle automation engineering principles.*
