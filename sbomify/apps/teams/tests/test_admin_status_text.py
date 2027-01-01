"""The admin status columns: fixed markup stays HTML, values are escaped."""

from django.contrib.admin.sites import AdminSite

from sbomify.apps.teams.admin import TeamAdmin
from sbomify.apps.teams.models import Workspace


def _status(**fields) -> str:
    return TeamAdmin(Workspace, AdminSite()).custom_domain_status_display(Workspace(name="Acme", **fields))


def test_no_custom_domain():
    assert _status() == '<span style="color: #666;">No custom domain configured</span>'


def test_parts_are_joined_as_html():
    html = _status(custom_domain="sbom.example.com", custom_domain_verification_failures=3)

    assert "Pending Validation</span><br><small" in html
    assert "Verification failures: 3</small>" in html
    assert "&lt;" not in html
