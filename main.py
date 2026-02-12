#!/usr/bin/env python3
"""
main.py — IAM Automation Engine CLI
=====================================
Command-line entry point for the IAM Automation Engine. Uses argparse to
dispatch to the appropriate workflow module based on user input.

Usage:
    python main.py --onboard              Onboard all new hires from CSV
    python main.py --offboard --user X    Offboard a specific user
    python main.py --access-review        Run access review & governance scan

This tool simulates the day-to-day automation that IAM engineers build and
maintain in enterprise environments. In production, these workflows would be
triggered by:
  - Scheduled jobs (cron, Azure Automation, AWS Lambda)
  - Event-driven hooks (HR system webhooks, SCIM push)
  - ServiceNow / Jira ticket automation (ITSM integration)
  - Self-service portals with approval workflows

The CLI interface here allows manual execution for demonstration and testing,
mirroring how IAM teams initially build and validate automation before
connecting it to event sources.
"""

import argparse
import sys

from onboarding import run_onboarding
from offboarding import run_offboarding
from access_review import run_access_review


# ---------------------------------------------------------------------------
# CLI Banner
# ---------------------------------------------------------------------------

BANNER = """
╔══════════════════════════════════════════════════════════╗
║           IAM AUTOMATION ENGINE v1.0                     ║
║           Identity & Access Management                   ║
║           Lifecycle Automation System                    ║
╚══════════════════════════════════════════════════════════╝
"""


# ---------------------------------------------------------------------------
# Argument Parser
# ---------------------------------------------------------------------------

def build_parser():
    """
    Build and return the argparse argument parser.

    Defines three primary workflows as CLI flags:
      --onboard:        Trigger the Joiner workflow
      --offboard:       Trigger the Leaver workflow (requires --user)
      --access-review:  Trigger the governance review

    Returns:
        argparse.ArgumentParser: Configured parser instance.
    """
    parser = argparse.ArgumentParser(
        prog="iam-automation-engine",
        description=(
            "IAM Automation Engine — Simulates enterprise Identity & Access "
            "Management lifecycle operations including onboarding, offboarding, "
            "RBAC enforcement, and access review governance."
        ),
        epilog=(
            "Examples:\n"
            "  python main.py --onboard\n"
            "  python main.py --offboard --user manav\n"
            "  python main.py --access-review\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter
    )

    # --- Workflow Flags ---
    parser.add_argument(
        "--onboard",
        action="store_true",
        help="Run the onboarding (Joiner) workflow. Reads new_hires.csv "
             "and provisions user accounts with RBAC-based access."
    )

    parser.add_argument(
        "--offboard",
        action="store_true",
        help="Run the offboarding (Leaver) workflow. Disables a user and "
             "revokes all access. Requires --user flag."
    )

    parser.add_argument(
        "--user",
        type=str,
        default=None,
        help="Target user for offboarding. Accepts first name, last name, "
             "email, or user ID (e.g., --user manav)."
    )

    parser.add_argument(
        "--access-review",
        action="store_true",
        help="Run the access review & governance scan. Checks all users "
             "for policy violations and generates a compliance report."
    )

    return parser


# ---------------------------------------------------------------------------
# Main Entry Point
# ---------------------------------------------------------------------------

def main():
    """
    Parse CLI arguments and dispatch to the appropriate workflow.

    Validates argument combinations (e.g., --offboard requires --user)
    and provides clear error messages for invalid input.
    """
    parser = build_parser()
    args = parser.parse_args()

    # Print the application banner
    print(BANNER)

    # Ensure at least one workflow flag is provided
    if not (args.onboard or args.offboard or args.access_review):
        parser.print_help()
        print("\n[ERROR] Please specify a workflow: "
              "--onboard, --offboard, or --access-review\n")
        sys.exit(1)

    # --- Dispatch: Onboarding ---
    if args.onboard:
        run_onboarding()

    # --- Dispatch: Offboarding ---
    elif args.offboard:
        # Validate that --user is provided alongside --offboard
        if not args.user:
            print("[ERROR] --offboard requires --user <identifier>")
            print("Example: python main.py --offboard --user manav\n")
            sys.exit(1)
        run_offboarding(args.user)

    # --- Dispatch: Access Review ---
    elif args.access_review:
        run_access_review()


if __name__ == "__main__":
    main()
