"""The team's pages: the triage queue and each report."""

from django.urls import path

from . import views_triage

app_name = "security_reports_triage"

urlpatterns = [
    path("workspaces/<str:workspace_key>/bug-bounty/", views_triage.QueueView.as_view(), name="queue"),
    path(
        "workspaces/<str:workspace_key>/bug-bounty/<str:report_id>/",
        views_triage.ReportView.as_view(),
        name="report",
    ),
    path(
        "workspaces/<str:workspace_key>/bug-bounty/<str:report_id>/act/",
        views_triage.ReportActionView.as_view(),
        name="act",
    ),
]
