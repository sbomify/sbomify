"""Tests for builtin plugin lifecycle reconciliation."""

import pytest
from django.apps import apps

from sbomify.apps.plugins.models import RegisteredPlugin


@pytest.fixture
def _register_builtins() -> None:
    """Run _register_builtin_plugins() to seed builtin plugins."""
    from sbomify.apps.plugins.apps import PluginsConfig

    config = PluginsConfig("sbomify.apps.plugins", __import__("sbomify.apps.plugins"))
    config._register_builtin_plugins()


@pytest.mark.django_db
@pytest.mark.usefixtures("_register_builtins")
class TestBuiltinReconciliation:
    """Tests for _register_builtin_plugins() reconciliation."""

    def test_reconciliation_disables_orphaned_builtins(self) -> None:
        """Orphaned builtin plugins are disabled after registration."""
        # Builtins are registered by the fixture; now create an orphaned builtin entry
        # Re-run registration so reconciliation disables this orphaned builtin
        RegisteredPlugin.objects.create(
            name="old-removed-plugin",
            display_name="Old Removed Plugin",
            category="compliance",
            version="1.0.0",
            plugin_class_path="sbomify.apps.plugins.builtins.old.OldPlugin",
            is_enabled=True,
            is_builtin=True,
        )

        from sbomify.apps.plugins.apps import PluginsConfig

        config = PluginsConfig("sbomify.apps.plugins", __import__("sbomify.apps.plugins"))
        config._register_builtin_plugins()

        orphan = RegisteredPlugin.objects.get(name="old-removed-plugin")
        assert orphan.is_enabled is False
        assert orphan.is_builtin is True

    def test_reconciliation_does_not_touch_admin_plugins(self) -> None:
        """Admin-created plugins (is_builtin=False) are not affected."""
        RegisteredPlugin.objects.create(
            name="custom-admin-plugin",
            display_name="Custom Admin Plugin",
            category="security",
            version="1.0.0",
            plugin_class_path="some.external.plugin.CustomPlugin",
            is_enabled=True,
            is_builtin=False,
        )

        from sbomify.apps.plugins.apps import PluginsConfig

        config = PluginsConfig("sbomify.apps.plugins", __import__("sbomify.apps.plugins"))
        config._register_builtin_plugins()

        admin_plugin = RegisteredPlugin.objects.get(name="custom-admin-plugin")
        assert admin_plugin.is_enabled is True
        assert admin_plugin.is_builtin is False

    def test_builtins_registered_with_is_builtin_true(self) -> None:
        """All builtin plugins are registered with is_builtin=True and correct names."""
        builtins = RegisteredPlugin.objects.filter(is_builtin=True)
        expected_names = {
            "ntia-minimum-elements-2021",
            "cisa-minimum-elements-2026",
            "cisa-minimum-elements-2025",
            "openchain-telco-1.1",
            "fda-medical-device-2025",
            "bsi-tr03183-v2.1-compliance",
            "sbom-verification",
            "osv",
            "dependency-track",
            "pqc-readiness",
            "nist-sp800-131a",
            "bsi-tr02102",
            "certificate-lifecycle",
            "cnsa-2.0",
        }
        assert set(builtins.values_list("name", flat=True)) == expected_names

        for plugin in builtins:
            assert plugin.is_enabled is True

    def test_what_the_operator_changed_survives_a_migrate(self) -> None:
        """The admin offers all three, and every deploy runs migrate."""
        changed = {"is_enabled": False, "is_beta": False, "default_config": {"timeout": 60, "scanner_path": "/opt/osv"}}
        RegisteredPlugin.objects.filter(name="osv").update(**changed)

        self._register_again()

        assert RegisteredPlugin.objects.filter(name="osv").values(*changed).get() == changed

    def test_what_the_code_owns_is_still_refreshed(self) -> None:
        stale = {"version": "0.0.1", "description": "Old", "config_schema": [], "plugin_class_path": "gone.Plugin"}
        RegisteredPlugin.objects.filter(name="dependency-track").update(**stale)

        self._register_again()

        row = RegisteredPlugin.objects.filter(name="dependency-track").values(*stale).get()
        assert [field for field in stale if row[field] == stale[field]] == []

    @pytest.mark.parametrize("disabled_by_operator", [False, True])
    def test_a_plugin_that_left_the_code_and_came_back(self, disabled_by_operator: bool) -> None:
        """A rollback runs migrate from code that lacks the plugin, and the next deploy brings it back."""
        RegisteredPlugin.objects.filter(name="osv").update(is_enabled=not disabled_by_operator)
        # Under a name the code does not register, the row is what the older code sees.
        RegisteredPlugin.objects.filter(name="osv").update(name="left-the-code")
        self._register_again()
        RegisteredPlugin.objects.filter(name="osv").delete()
        RegisteredPlugin.objects.filter(name="left-the-code").update(name="osv")
        assert RegisteredPlugin.objects.get(name="osv").is_enabled is False

        self._register_again()

        assert RegisteredPlugin.objects.get(name="osv").is_enabled is not disabled_by_operator

    @staticmethod
    def _register_again() -> None:
        apps.get_app_config("plugins")._register_builtin_plugins()
