"""The researcher's pages. Each one answers under the workspace's public URL and on its own domain."""

from django.urls import path

from . import views

app_name = "security_reports"

urlpatterns = [
    path("public/workspace/<str:workspace_key>/report/", views.ReportFormView.as_view(), name="report_form"),
    path(
        "public/workspace/<str:workspace_key>/report/confirm/<str:token>/",
        views.ReportConfirmView.as_view(),
        name="report_confirm",
    ),
    path(
        "public/workspace/<str:workspace_key>/report/r/<str:token>/",
        views.ResearcherReportView.as_view(),
        name="report_private",
    ),
    path("report/", views.ReportFormView.as_view(), name="report_form_current"),
    path("report/confirm/<str:token>/", views.ReportConfirmView.as_view(), name="report_confirm_current"),
    path("report/r/<str:token>/", views.ResearcherReportView.as_view(), name="report_private_current"),
]
