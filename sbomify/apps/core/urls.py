from __future__ import annotations

from django.conf import settings
from django.urls import include, path, re_path
from django.views.generic import RedirectView

from sbomify.apps.tea.mappers import TEA_API_VERSION
from sbomify.apps.tea.views import TeaSubscribeView, TeaSubscriptionCheckView

from . import views
from .views.component_metadata import ComponentMetadataFormView
from .views.component_vulnerabilities import ComponentTriageModalView
from .views.markdown_preview import MarkdownPreviewView
from .views.package_search import PackageSearchView
from .views.repository_setup import RepositorySetupInstructionsView, RepositorySetupTokenView
from .views.trust_center_access import TrustCenterAccessView
from .views.trust_center_session import TrustCenterSessionView, TrustCenterSignInView

app_name = "core"
urlpatterns = [
    path("markdown/preview/", MarkdownPreviewView.as_view(), name="markdown_preview"),
    path(
        "component/<str:component_id>/triage/modal/", ComponentTriageModalView.as_view(), name="component_triage_modal"
    ),
    path("", views.home, name="home"),
    path("dashboard", views.DashboardView.as_view(), name="dashboard"),
    path("dashboard/trends/", views.DashboardView.as_view(show_trends=True), name="dashboard_trends"),
    path("getting-started/", views.DashboardView.as_view(show_setup=True), name="repository_setup"),
    path("setup.md", RepositorySetupInstructionsView.as_view(), name="repository_setup_instructions"),
    path(
        "workspaces/<str:workspace_key>/setup-token/",
        RepositorySetupTokenView.as_view(),
        name="repository_setup_token",
    ),
    path("settings", views.user_settings, name="settings"),
    path(
        "settings/invitations/<int:invitation_id>/accept/",
        views.accept_user_invitation,
        name="accept_user_invitation",
    ),
    path(
        "settings/invitations/<int:invitation_id>/reject/",
        views.reject_user_invitation,
        name="reject_user_invitation",
    ),
    path("settings/trust-centers/", TrustCenterAccessView.as_view(), name="trust_center_access"),
    path("access_tokens/<token_id>/delete", views.delete_access_token, name="delete_access_token"),
    path("logout", views.logout, name="logout"),
    path("signed-out/", views.SignedOutView.as_view(), name="signed_out"),
    path("login_error", views.login_error, name="login_error"),
    # Webhook support for Keycloak can be added here in the future if needed.
    # https://github.com/sbomify/sbomify/issues/69
    path("login/", views.keycloak_login, name="keycloak_login"),
    path(
        "trust-center/<str:workspace_key>/sign-in/",
        TrustCenterSignInView.as_view(),
        name="trust_center_sign_in",
    ),
    path("trust-center/session/", TrustCenterSessionView.as_view(), name="trust_center_session"),
    # Product/Component URLs - moved from sboms app
    # Backward compatibility redirects for URLs that now have trailing slashes
    path("products", RedirectView.as_view(pattern_name="core:products_dashboard", permanent=True)),
    path("components", RedirectView.as_view(pattern_name="core:components_dashboard", permanent=True)),
    path("product/<str:product_id>", RedirectView.as_view(pattern_name="core:product_details", permanent=True)),
    path("component/<str:component_id>", RedirectView.as_view(pattern_name="core:component_details", permanent=True)),
    path(
        "public/product/<str:product_id>",
        RedirectView.as_view(pattern_name="core:product_details_public", permanent=True),
    ),
    path(
        "public/component/<str:component_id>",
        RedirectView.as_view(pattern_name="core:component_details_public", permanent=True),
    ),
    # Main URLs
    path("products/", views.ProductsDashboardView.as_view(), name="products_dashboard"),
    path("products/new/", views.ProductCreateView.as_view(), name="product_new"),
    path(
        "product/<str:product_id>/",
        views.ProductDetailsPrivateView.as_view(),
        name="product_details",
    ),
    path(
        "public/product/<str:product_id>/",
        views.ProductDetailsPublicView.as_view(),
        name="product_details_public",
    ),
    path(
        "product/<str:product_id>/identifiers/",
        views.ProductIdentifiersView.as_view(),
        name="product_identifiers",
    ),
    path(
        "product/<str:product_id>/links/",
        views.ProductLinksView.as_view(),
        name="product_links",
    ),
    path(
        "product/<str:product_id>/lifecycle/",
        views.ProductLifecycleView.as_view(),
        name="product_lifecycle",
    ),
    path(
        "product/<str:product_id>/custom-metadata/",
        views.ProductCustomMetadataView.as_view(),
        name="product_custom_metadata",
    ),
    path(
        "public/link/<str:link_id>/",
        views.ProductLinkRedirectView.as_view(),
        name="product_link_redirect",
    ),
    path("components/", views.ComponentsDashboardView.as_view(), name="components_dashboard"),
    path("packages/", PackageSearchView.as_view(), name="package_search"),
    path("components/new/", views.ComponentCreateView.as_view(), name="component_new"),
    path("components/new/tea-subscription/", TeaSubscribeView.as_view(), name="tea_subscription_new"),
    path(
        "component/<str:component_id>/tea-subscription/check/",
        TeaSubscriptionCheckView.as_view(),
        name="tea_subscription_check",
    ),
    path("upload/", views.ArtifactUploadView.as_view(), name="artifact_upload"),
    path(
        "component/<str:component_id>/",
        views.ComponentDetailsPrivateView.as_view(),
        name="component_details",
    ),
    path(
        "component/<str:component_id>/scope",
        views.ComponentScopeView.as_view(),
        name="component_scope",
    ),
    path(
        "component/<str:component_id>/vulnerabilities/panel/",
        views.ComponentVulnerabilitiesPanelView.as_view(),
        name="component_vulnerabilities_panel",
    ),
    path("releases/new/", views.ReleaseCreateView.as_view(), name="release_new"),
    path("releases/", views.ReleasesDashboardView.as_view(), name="releases_dashboard"),
    path(
        "security-advisories/",
        views.SecurityAdvisoriesDashboardView.as_view(),
        name="security_advisories_dashboard",
    ),
    path(
        "security-advisories/table/",
        views.SecurityAdvisoriesTableView.as_view(),
        name="security_advisories_table",
    ),
    # Before the <advisory_id> pattern, which would otherwise swallow "new" and "delete".
    path(
        "security-advisories/delete/",
        views.SecurityAdvisoriesBulkDeleteView.as_view(),
        name="security_advisories_bulk_delete",
    ),
    path(
        "security-advisories/new/",
        views.SecurityAdvisoryCreateView.as_view(),
        name="security_advisory_new",
    ),
    path(
        "security-advisories/<str:advisory_id>/",
        views.SecurityAdvisoryDetailView.as_view(),
        name="security_advisory_detail",
    ),
    path(
        "security-advisories/<str:advisory_id>/product-releases/",
        views.SecurityAdvisoryProductReleasesView.as_view(),
        name="security_advisory_product_releases",
    ),
    path(
        "public/component/<str:component_id>/",
        views.ComponentDetailsPublicView.as_view(),
        name="component_details_public",
    ),
    path(
        "public/workspace/<str:workspace_key>/",
        views.WorkspacePublicView.as_view(),
        name="workspace_public",
    ),
    path(
        "public/workspace/",
        views.WorkspacePublicView.as_view(),
        name="workspace_public_current",
    ),
    # Trust-center advisories. The /public/ pair is the main app domain; the
    # bare /advisories/ pair is the clean URL a custom domain or trust-center
    # subdomain serves, matching how /product/<slug>/ already works there.
    path(
        "public/workspace/<str:workspace_key>/advisories/",
        views.TrustCenterAdvisoriesView.as_view(),
        name="workspace_advisories_public",
    ),
    path(
        "public/workspace/<str:workspace_key>/advisories/<str:advisory_id>/",
        views.TrustCenterAdvisoryDetailView.as_view(),
        name="advisory_details_public",
    ),
    path(
        "advisories/",
        views.TrustCenterAdvisoriesView.as_view(),
        name="workspace_advisories_public_current",
    ),
    path(
        "advisories/<str:advisory_id>/",
        views.TrustCenterAdvisoryDetailView.as_view(),
        name="advisory_details_public_current",
    ),
    # TEA (Transparency Exchange API) endpoints for non-branded trust centers
    path(
        f"public/<str:workspace_key>/tea/v{TEA_API_VERSION}/",
        include("sbomify.apps.tea.urls"),
    ),
    path(
        "component/<str:component_id>/transfer",
        views.transfer_component_to_team,
        name="transfer_component",
    ),
    # Release URLs
    path(
        "product/<str:product_id>/releases/",
        views.ProductReleasesPrivateView.as_view(),
        name="product_releases",
    ),
    path(
        "public/product/<str:product_id>/releases/",
        views.ProductReleasesPublicView.as_view(),
        name="product_releases_public",
    ),
    path(
        "product/<str:product_id>/release/<str:release_id>/",
        views.ReleaseDetailsPrivateView.as_view(),
        name="release_details",
    ),
    path(
        "product/<str:product_id>/release/<str:release_id>/diff/<str:other_release_id>/",
        views.ReleaseDiffView.as_view(),
        name="release_diff",
    ),
    path(
        "product/<str:product_id>/release/<str:release_id>/lifecycle/",
        views.ReleaseLifecycleView.as_view(),
        name="release_lifecycle",
    ),
    path(
        "product/<str:product_id>/release/<str:release_id>/links/",
        views.ReleaseLinksView.as_view(),
        name="release_links",
    ),
    path(
        "public/product/<str:product_id>/release/<str:release_id>/",
        views.ReleaseDetailsPublicView.as_view(),
        name="release_details_public",
    ),
    re_path(
        r"^toggle-public-status/(?P<item_type>component|product)/(?P<item_id>[^/]+)/$",
        views.TogglePublicStatusView.as_view(),
        name="toggle_public_status",
    ),
    # Download URLs
    path(
        "product/<str:product_id>/sbom/download",
        views.sbom_download_product,
        name="sbom_download_product",
    ),
    path(
        "component/<str:component_id>/metadata",
        views.get_component_metadata,
        name="get_component_metadata",
    ),
    path(
        "component/<str:component_id>/metadata/form/",
        ComponentMetadataFormView.as_view(),
        name="component_metadata_form",
    ),
    # Support contact pages
    path("support/contact/", views.support_contact, name="support_contact"),
    path("support/contact/success/", views.support_contact_success, name="support_contact_success"),
    path("search/", views.SearchView.as_view(), name="search"),
    re_path(
        r"^components/(?P<component_id>[^/]+)/(?P<item_type>sboms|documents|vex|cbom)/(?P<item_id>[^/]+)/$",
        views.ComponentItemView.as_view(),
        name="component_item",
    ),
    re_path(
        r"^public/components/(?P<component_id>[^/]+)/(?P<item_type>sboms|documents|vex|cbom)/(?P<item_id>[^/]+)/$",
        views.ComponentItemPublicView.as_view(),
        name="component_item_public",
    ),
]

if settings.DEBUG:
    urlpatterns += [
        path("design-system/", views.DesignSystemView.as_view(), name="design_system"),
    ]
