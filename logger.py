"""
logger.py — Audit Logging for IAM Compliance
=============================================
Provides a centralized audit logger that records every IAM action to
logs/audit.log with structured fields for compliance reporting.

In enterprise IAM, every provisioning or deprovisioning action must be
logged for regulatory compliance (SOX, HIPAA, SOC 2, GDPR). Identity
providers like Okta and Azure AD emit system log events that feed into
SIEM platforms (Splunk, Sentinel, etc.) for real-time monitoring and
forensic investigation.

This module simulates that pattern using Python's built-in logging
library. Each log entry includes:
  - Timestamp (ISO 8601 format for SIEM compatibility)
  - Log level (INFO, WARNING, ERROR)
  - Action performed (e.g., USER_CREATED, ACCESS_REVOKED)
  - Target user identifier
  - Result of the action (SUCCESS, FAILURE, FLAGGED)
  - Descriptive details

The structured format makes logs easily parseable by log aggregation
tools, which is a core requirement for enterprise audit readiness.
"""

import logging
import os

# ---------------------------------------------------------------------------
# Path Configuration
# ---------------------------------------------------------------------------
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
LOG_DIR = os.path.join(BASE_DIR, "logs")
LOG_FILE = os.path.join(LOG_DIR, "audit.log")

# Ensure the logs directory exists (auto-create on first import)
os.makedirs(LOG_DIR, exist_ok=True)


# ---------------------------------------------------------------------------
# Logger Setup
# ---------------------------------------------------------------------------

def _setup_logger():
    """
    Configure and return the audit logger instance.

    Uses a dedicated logger name ('iam_audit') to avoid colliding with
    the root logger or any library loggers. Attaches two handlers:
      1. FileHandler  → writes to logs/audit.log (persistent record)
      2. StreamHandler → prints to stdout (operator visibility)

    The log format mirrors structured logging best practices used in
    production SIEM pipelines.

    Returns:
        logging.Logger: Configured audit logger.
    """
    logger = logging.getLogger("iam_audit")

    # Prevent duplicate handlers if this module is imported multiple times
    if logger.handlers:
        return logger

    logger.setLevel(logging.DEBUG)

    # --- File Handler (persistent compliance record) ---
    # In production, this would be a syslog or cloud logging handler
    # shipping events to Splunk, AWS CloudWatch, or Azure Monitor.
    file_handler = logging.FileHandler(LOG_FILE)
    file_handler.setLevel(logging.DEBUG)

    # --- Console Handler (operator visibility) ---
    console_handler = logging.StreamHandler()
    console_handler.setLevel(logging.INFO)

    # --- Structured Log Format ---
    # Format: [TIMESTAMP] [LEVEL] MESSAGE
    # The message itself will contain ACTION | USER | RESULT | DETAILS
    log_format = logging.Formatter(
        "[%(asctime)s] [%(levelname)s] %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S"
    )
    file_handler.setFormatter(log_format)
    console_handler.setFormatter(log_format)

    logger.addHandler(file_handler)
    logger.addHandler(console_handler)

    return logger


# Create a module-level logger instance for easy import
audit_logger = _setup_logger()


# ---------------------------------------------------------------------------
# Convenience Logging Functions
# ---------------------------------------------------------------------------

def log_action(action, user, result, details=""):
    """
    Record an IAM action in the audit log.

    This is the primary logging function used throughout the application.
    Every IAM operation (create, disable, grant, revoke) should call this
    to maintain a complete audit trail.

    Args:
        action (str): The IAM operation performed.
                      Examples: USER_CREATED, USER_DISABLED, ACCESS_GRANTED,
                      ACCESS_REVOKED, REVIEW_STARTED, VIOLATION_FOUND
        user (str): The target user identifier (user_id, email, or name).
        result (str): Outcome of the action (SUCCESS, FAILURE, FLAGGED).
        details (str, optional): Additional context about the action.

    Example log entry:
        [2026-02-12T10:30:00] [INFO] ACTION=USER_CREATED | USER=manav.patel
        | RESULT=SUCCESS | DETAILS=Assigned to Engineering department
    """
    message = f"ACTION={action} | USER={user} | RESULT={result}"
    if details:
        message += f" | DETAILS={details}"

    # Route to appropriate log level based on result
    if result == "FAILURE":
        audit_logger.error(message)
    elif result == "FLAGGED":
        # Flagged items are warnings — they indicate policy violations
        # that need human review but aren't outright failures.
        audit_logger.warning(message)
    else:
        audit_logger.info(message)


def log_separator(title=""):
    """
    Write a visual separator line to the log for readability.

    Useful for delineating workflow boundaries (e.g., start of onboarding
    batch, beginning of access review). In production SIEM dashboards,
    this would be replaced by structured event grouping.

    Args:
        title (str, optional): A title to display in the separator.
    """
    if title:
        audit_logger.info(f"{'=' * 20} {title} {'=' * 20}")
    else:
        audit_logger.info("=" * 60)
