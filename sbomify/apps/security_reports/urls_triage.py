"""The team's pages: the triage queue and each report."""

from django.urls import path

from . import views_triage

app_name = "security_reports_triage"

urlpatterns = [
    path("workspaces/<str:workspace_key>/bug-bounty/", views_triage.QueueView.as_view(), name="queue"),
    # Before the report's own path, which would otherwise read "bulk" and "filters" as report ids.
    path("workspaces/<str:workspace_key>/bug-bounty/bulk/", views_triage.BulkActionView.as_view(), name="bulk"),
    path(
        "workspaces/<str:workspace_key>/bug-bounty/filters/",
        views_triage.SaveFilterView.as_view(),
        name="save_filter",
    ),
    path(
        "workspaces/<str:workspace_key>/bug-bounty/filters/<str:filter_id>/delete/",
        views_triage.DeleteFilterView.as_view(),
        name="delete_filter",
    ),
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
