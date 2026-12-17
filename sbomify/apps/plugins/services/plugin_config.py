"""Which plugin config keys a workspace may set.

A plugin's configuration has two owners. The operator owns ``default_config`` on
the ``RegisteredPlugin`` row (set at registration or in the Django admin): the
OSV ``scanner_path`` and ``timeout``, the verification plugin's
``certificate_oidc_issuer`` and ``certificate_identity_regexp``. Those decide
which binary runs on the shared worker and which signer identity counts as
verified, so a workspace must never be able to change them.

A workspace owns only the fields the plugin declares in ``config_schema`` (today
Dependency Track's ``dt_server_id``), plus the few API-only flags listed in
``_API_ONLY_TENANT_KEYS``. Everything else in a workspace's ``plugin_configs``
is refused when written and ignored when a plugin is built.
"""

from __future__ import annotations

from typing import Any

# Workspace-owned flags a plugin reads that have no field on the settings page,
# so they are not in ``config_schema``. Each one only changes what happens to the
# workspace's own data.
_API_ONLY_TENANT_KEYS: dict[str, frozenset[str]] = {
    # Opt-in import of analysis decisions from the workspace's DT project.
    "dependency-track": frozenset({"sync_triage_vex"}),
}


def tenant_settable_keys(plugin_name: str, config_schema: list[dict[str, Any]] | None) -> frozenset[str]:
    """The config keys a workspace may set for ``plugin_name``."""
    declared = frozenset(
        field["key"]
        for field in (config_schema or [])
        if isinstance(field, dict) and isinstance(field.get("key"), str) and field["key"]
    )
    return declared | _API_ONLY_TENANT_KEYS.get(plugin_name, frozenset())


def tenant_config_only(
    plugin_name: str, config: dict[str, Any] | None, config_schema: list[dict[str, Any]] | None
) -> dict[str, Any]:
    """``config`` restricted to the keys a workspace may set for ``plugin_name``."""
    if not isinstance(config, dict):
        return {}
    allowed = tenant_settable_keys(plugin_name, config_schema)
    return {key: value for key, value in config.items() if key in allowed}
