"""trust-center.json generation service.

Builds a trust-center.json document (draft specification version 0.1) from a
workspace's public Trust Center data, for serving at
/.well-known/trust-center.json.
Spec: https://kushalpuriri7.github.io/trust-center-json-spec/spec/
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from sbomify.apps.teams.models import Workspace

TRUST_CENTER_JSON_VERSION = "0.1"
TRUST_CENTER_JSON_PATH = "/.well-known/trust-center.json"


def _https(url: str) -> str:
    """Return the URL if it is an https URL, otherwise an empty string."""
    url = (url or "").strip()
    return url if url.startswith("https://") and len(url) > len("https://") else ""


def generate_trust_center_json(team: Workspace) -> str:
    """Generate trust-center.json content for a workspace.

    Returns an empty string when the workspace has not opted in
    (trust_center_json_enabled is false) or has no name to publish.
    Only information the workspace already publishes is included: its name,
    its public Trust Center URL, and, when security.txt is enabled, a pointer
    to its security.txt.
    """
    if not getattr(team, "trust_center_json_enabled", False):
        return ""

    name = (team.display_name or "").strip()
    if not name:
        return ""

    from sbomify.apps.core.url_utils import build_custom_domain_url
    from sbomify.apps.teams.services.security_txt import generate_security_txt

    document: dict[str, Any] = {
        "trust_center_version": TRUST_CENTER_JSON_VERSION,
        "organization": {"name": name},
        "last_updated": datetime.now(timezone.utc).strftime("%Y-%m-%d"),
    }

    if team.is_public:
        if trust_center_url := _https(build_custom_domain_url(team, "/")):
            document["trust_center"] = trust_center_url
        if canonical := _https(build_custom_domain_url(team, TRUST_CENTER_JSON_PATH)):
            document["canonical"] = canonical
        if generate_security_txt(team):
            if security_txt := _https(build_custom_domain_url(team, "/.well-known/security.txt")):
                document["security_contact"] = {"security_txt": security_txt}

    return json.dumps(document, indent=2, ensure_ascii=False) + "\n"
