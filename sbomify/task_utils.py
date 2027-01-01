"""
Shared utilities for Dramatiq tasks.
"""

from __future__ import annotations

import logging
import types
from typing import Any

from sbomify.apps.core.services.logging import log_error

logger = logging.getLogger(__name__)

_sentry_sdk: types.ModuleType | None
try:  # Optional Sentry integration
    import sentry_sdk as _sentry_sdk_imported

    _sentry_sdk = _sentry_sdk_imported
except Exception:  # pragma: no cover - optional dependency
    _sentry_sdk = None


def record_task_breadcrumb(
    task_name: str, message: str, level: str = "info", data: dict[str, Any] | None = None
) -> None:
    """Add a Sentry breadcrumb for task execution when Sentry is configured."""
    if _sentry_sdk is None:
        return
    try:
        _sentry_sdk.add_breadcrumb(
            category="tasks",
            message=f"{task_name}: {message}",
            level=level,
            data=data or {},
        )
    except Exception:
        # Breadcrumbs should never break task execution
        return


def format_task_error(task_name: str, sbom_id: str, error_msg: str) -> dict[str, Any]:
    """
    Format a standardized error response for SBOM processing tasks.

    Args:
        task_name: Name of the task that failed
        sbom_id: SBOM ID being processed
        error_msg: Error message

    Returns:
        Standardized error response dictionary
    """
    log_error(logger, "task_error", task=task_name, sbom_id=sbom_id, error=error_msg)
    return {"error": error_msg, "status": "failed", "sbom_id": sbom_id, "task": task_name}
