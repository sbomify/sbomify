"""A registry row's class path can only import modules the deployment allowed."""

from __future__ import annotations

import sys

import pytest

from sbomify.apps.plugins.builtins.ntia import NTIAMinimumElementsPlugin
from sbomify.apps.plugins.orchestrator import load_plugin_class


def test_builtin_plugin_loads() -> None:
    path = "sbomify.apps.plugins.builtins.ntia.NTIAMinimumElementsPlugin"
    assert load_plugin_class(path) is NTIAMinimumElementsPlugin


@pytest.mark.parametrize(
    "path",
    [
        "os.system",
        "subprocess.Popen",
        "sbomify.apps.plugins.builtinsevil.Plugin",
        "sbomify.apps.plugins.orchestrator.PluginOrchestrator",
        "NoDots",
        "",
    ],
)
def test_path_outside_the_allowed_modules_is_refused(path: str) -> None:
    with pytest.raises(ImportError, match="outside the allowed plugin modules"):
        load_plugin_class(path)


def test_refused_path_is_never_imported() -> None:
    sys.modules.pop("this", None)
    with pytest.raises(ImportError):
        load_plugin_class("this.Anything")
    assert "this" not in sys.modules


def test_non_plugin_attribute_in_an_allowed_module_is_refused() -> None:
    with pytest.raises(AttributeError, match="is not an AssessmentPlugin"):
        load_plugin_class("sbomify.apps.plugins.builtins.ntia.logger")


def test_extra_prefix_from_settings_is_allowed(settings) -> None:
    settings.EXTRA_PLUGIN_MODULE_PREFIXES = ("sbomify.apps.plugins.sdk",)
    from sbomify.apps.plugins.sdk.base import AssessmentPlugin

    assert issubclass(load_plugin_class("sbomify.apps.plugins.sdk.base.AssessmentPlugin"), AssessmentPlugin)


def test_extra_prefix_matches_whole_module_names_only(settings) -> None:
    settings.EXTRA_PLUGIN_MODULE_PREFIXES = ("sbomify.apps.plugins.sd",)
    with pytest.raises(ImportError, match="outside the allowed plugin modules"):
        load_plugin_class("sbomify.apps.plugins.sdk.base.AssessmentPlugin")
