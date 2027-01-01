from __future__ import annotations

from typing import TYPE_CHECKING, Any

from django.contrib import admin
from django.db import models

from .models import SBOM

if TYPE_CHECKING:
    _SBOMAdminBase = admin.ModelAdmin[SBOM]
else:
    _SBOMAdminBase = admin.ModelAdmin


class SBOMAdmin(_SBOMAdminBase):
    """Admin configuration for SBOM model.

    Note: NTIA compliance data is now available via AssessmentRun records
    in the plugins app (plugin_name="ntia-minimum-elements-2021").
    """

    list_display = (
        "name",
        "version",
        "format",
        "format_version",
        "component",
        "workspace",
        "created_at",
    )

    list_filter = (
        "format",
        "component__team",
        "created_at",
    )

    search_fields = (
        "name",
        "version",
        "sbom_filename",
        "component__name",
        "component__team__name",
    )

    readonly_fields = (
        "id",
        "created_at",
    )

    formfield_overrides = {models.URLField: {"assume_scheme": "https"}}

    @admin.display(description="Workspace", ordering="component__team__name")
    def workspace(self, obj: Any) -> str:
        """Display the workspace (team) name for the SBOM."""
        return obj.component.team.name if obj.component and obj.component.team else "No Team"


# Product, Component admin moved to core app
admin.site.register(SBOM, SBOMAdmin)
