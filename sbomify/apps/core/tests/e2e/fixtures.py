import hashlib
from datetime import timedelta
from typing import Generator

import pytest
from django.utils import timezone

from sbomify.apps.billing.models import BillingPlan
from sbomify.apps.teams.models import Workspace

from sbomify.apps.controls.models import Control, ControlCatalog, ControlStatus
from sbomify.apps.core.models import LATEST_RELEASE_NAME, Component, Product, Release
from sbomify.apps.core.tests.e2e.factories import *  # noqa: F403
from sbomify.apps.documents.models import Document
from sbomify.apps.sboms.models import ProductIdentifier, ProductLink


@pytest.fixture
def dashboard(
    product_factory,
    component_factory,
    sbom_factory,
    vulnerability_scan_factory,
) -> Generator[dict[str, list], None, None]:
    data = {}

    products = [product_factory(f"Test Product {i}", is_public=(i % 2 == 0)) for i in range(5)]
    data["products"] = products

    components = []

    for i in range(2):
        args = {"product": products[0]} if i % 2 == 0 else {}
        components.append(component_factory(f"Product 0 BOM Component {i}", Component.ComponentType.BOM, **args))

    bom_comp = component_factory("Private BOM Component", Component.ComponentType.BOM, product=products[1])
    sbom_factory(bom_comp, name="private-sbom.json", version="1.0.0")
    components.append(bom_comp)
    components.append(
        component_factory("Private Document Component", Component.ComponentType.DOCUMENT, product=products[1])
    )

    for i in range(4):
        args: dict = {"product": products[4]}
        if i % 2 == 0:
            args["product"] = None
        if i % 3 == 0:
            args["is_global"] = True
        components.append(component_factory(f"Product 4 Component {i}", **args))

    data["components"] = components

    sboms = [
        sbom_factory(c, name=f"sbom-{i}.json", version=f"1.0.{i}")
        for i, c in enumerate(components)
        if c.component_type == Component.ComponentType.BOM
    ]
    data["sboms"] = sboms

    scan_results = []
    start_date = timezone.now() - timedelta(days=29)
    # The names the plugins actually register under. "dependency_track" is not
    # one of them, and spelling it that way sent every page that labels a
    # provider down its unmapped-name branch, so the snapshots were guarding a
    # rendering production never reaches.
    providers = ["osv", "dependency-track"]

    for day_offset in range(30):
        created_at = start_date + timedelta(days=day_offset)
        scans_per_day = 1 if day_offset % 2 == 0 else 2

        for scan_idx in range(scans_per_day):
            sbom = sboms[scan_idx % len(sboms)]
            provider = providers[scan_idx % len(providers)]
            result = vulnerability_scan_factory(sbom, provider=provider, created_at=created_at)
            scan_results.append(result)

    data["scan_results"] = scan_results

    yield data


@pytest.fixture
def empty_product_details(product_factory) -> Generator[Product, None, None]:
    name = "Empty Product"
    _id = hashlib.md5(name.encode()).hexdigest()[:12]
    yield product_factory(name=name, _id=_id)


@pytest.fixture
def product_details(product_factory, component_factory, sbom_factory) -> Generator[Product, None, None]:
    name = "Test Product Details"
    _id = hashlib.md5(name.encode()).hexdigest()[:12]
    product = product_factory(name=name, _id=_id)

    bom = component_factory("Product BOM Component", Component.ComponentType.BOM, product=product)
    sbom_factory(bom, name="product-sbom.json", version="1.0.0")
    component_factory("Product Document Component", Component.ComponentType.DOCUMENT, product=product)

    ProductIdentifier.objects.bulk_create(
        [
            ProductIdentifier(
                product=product,
                identifier_type=ProductIdentifier.IdentifierType.SKU,
                value="SKU-12345",
                team=product.team,
            ),
            ProductIdentifier(
                product=product,
                identifier_type=ProductIdentifier.IdentifierType.CPE,
                value="cpe:2.3:a:test:product:1.0.0:*:*:*:*:*:*:*",
                team=product.team,
            ),
        ]
    )

    ProductLink.objects.bulk_create(
        [
            ProductLink(
                product=product,
                link_type=ProductLink.LinkType.WEBSITE,
                title="Product Website",
                url="https://example.com/product",
                team=product.team,
            ),
            ProductLink(
                product=product,
                link_type=ProductLink.LinkType.REPOSITORY,
                title="GitHub Repository",
                url="https://github.com/example/product",
                team=product.team,
            ),
            ProductLink(
                product=product,
                link_type=ProductLink.LinkType.DOCUMENTATION,
                title="Documentation",
                url="https://docs.example.com/product",
                team=product.team,
            ),
        ]
    )

    Release.objects.bulk_create(
        [
            Release(
                product=product, name="v1.0.0", description="Initial release", is_latest=False, is_prerelease=False
            ),
            Release(product=product, name="v1.1.0", description="Minor update", is_latest=True, is_prerelease=False),
            Release(
                product=product, name="v2.0.0-beta", description="Beta release", is_latest=False, is_prerelease=True
            ),
        ]
    )

    yield product


@pytest.fixture
def sbom_component_details(
    component_factory,
    product_factory,
    component_author_factory,
    component_license_factory,
    vulnerability_scan_factory,
    sbom_factory,
):
    product = product_factory("Test Product")

    name = "Test BOM Component"
    _id = hashlib.md5(name.encode()).hexdigest()[:12]
    component = component_factory(
        name=name,
        _id=_id,
        component_type=Component.ComponentType.BOM,
        product=product,
        supplier_urls=["https://example.com/supplier"],
        metadata={"source": "e2e-fixture"},
    )

    component_author_factory(component, name="Alice Example", email="alice@example.com", order=0)
    component_author_factory(component, name="Bob Example", email="bob@example.com", order=1)

    component_license_factory(component, license_id="MIT", order=0)

    sbom = sbom_factory(component, name="simple-sbom.json", version="1.0.0")
    vulnerability_scan_factory(sbom, provider="osv")

    return component


@pytest.fixture
def document_component_details(component_factory, product_factory, document_factory):
    product = product_factory("Test Product")

    name = "Test Document Component"
    _id = hashlib.md5(name.encode()).hexdigest()[:12]
    component = component_factory(
        name=name,
        _id=_id,
        component_type=Component.ComponentType.DOCUMENT,
        product=product,
        supplier_urls=["https://example.com/supplier"],
        metadata={"source": "e2e-fixture"},
    )

    document_factory(component, name="simple-document.pdf", version="1.0.0")

    return component


@pytest.fixture
def trust_center_product(product_factory, component_factory, sbom_factory, document_factory, team_with_business_plan):
    """Realistic trust-center product: SBOM + doc + identifiers + links + releases."""
    team_with_business_plan.is_public = True
    team_with_business_plan.save()

    name = "UX Review Product"
    _id = hashlib.md5(name.encode()).hexdigest()[:12]
    product = product_factory(name=name, _id=_id, is_public=True)

    bom = component_factory(
        "Backend API",
        Component.ComponentType.BOM,
        product=product,
        visibility=Component.Visibility.PUBLIC,
    )
    sbom_factory(bom, name="backend-api-sbom.json", version="2.4.1")

    doc = component_factory(
        "Compliance Pack",
        Component.ComponentType.DOCUMENT,
        product=product,
        visibility=Component.Visibility.PUBLIC,
    )
    document_factory(doc, name="soc2-report.pdf", version="2025")

    # Company-wide certifications, each with a file on it, which is what earns
    # the badges on the trust center overview.
    for label, subcategory, filename in [
        ("ISO 27001", Document.ComplianceSubcategory.ISO27001, "iso27001-certificate.pdf"),
        ("SOC 2 Type II", Document.ComplianceSubcategory.SOC2_TYPE2, "soc2-type2-report.pdf"),
        ("SOC 2 Type I", Document.ComplianceSubcategory.SOC2_TYPE1, "soc2-type1-report.pdf"),
        ("CRA conformity", Document.ComplianceSubcategory.CRA, "cra-declaration-of-conformity.pdf"),
    ]:
        certification = component_factory(
            label,
            Component.ComponentType.DOCUMENT,
            visibility=Component.Visibility.PUBLIC,
            is_global=True,
        )
        document_factory(
            certification,
            name=filename,
            version="2026",
            document_type=Document.DocumentType.COMPLIANCE,
            compliance_subcategory=subcategory,
            document_filename=filename,
        )

    # A company-wide policy that is not a certification, so the Compliance
    # artifacts section has something the badges above do not already show.
    policy = component_factory(
        "Access Control Policy",
        Component.ComponentType.DOCUMENT,
        visibility=Component.Visibility.PUBLIC,
        is_global=True,
    )
    document_factory(
        policy,
        name="access-control-policy.pdf",
        version="2026",
        document_type=Document.DocumentType.COMPLIANCE,
        document_filename="access-control-policy.pdf",
    )

    # A published framework with a category deep enough to fold, so the page
    # shows the control grid and its "Show N more".
    catalog = ControlCatalog.objects.create(
        team=team_with_business_plan,
        name="SOC 2",
        version="2017",
        source=ControlCatalog.Source.BUILTIN,
        is_active=True,
        is_published=True,
    )
    for order, (group, control_id, title) in enumerate(
        [
            ("Access control", "CC6.1", "Unique account authentication enforced"),
            ("Access control", "CC6.2", "Encryption key access restricted"),
            ("Access control", "CC6.3", "Access reviews conducted"),
            ("Access control", "CC6.6", "Remote access encrypted"),
            ("Access control", "CC6.7", "Portable media encrypted"),
            ("Incident response", "CC7.3", "Incident response plan established"),
            ("Incident response", "CC7.4", "Incidents reviewed after resolution"),
            ("Change management", "CC8.1", "Changes are peer reviewed"),
        ]
    ):
        control = Control.objects.create(
            catalog=catalog, group=group, control_id=control_id, title=title, sort_order=order
        )
        ControlStatus.objects.create(control=control, product=None, status=ControlStatus.Status.COMPLIANT)

    ProductIdentifier.objects.bulk_create(
        [
            ProductIdentifier(
                product=product,
                identifier_type=ProductIdentifier.IdentifierType.SKU,
                value="SKU-UX-001",
                team=product.team,
            ),
            ProductIdentifier(
                product=product,
                identifier_type=ProductIdentifier.IdentifierType.GTIN_13,
                value="0123456789012",
                team=product.team,
            ),
            ProductIdentifier(
                product=product,
                identifier_type=ProductIdentifier.IdentifierType.CPE,
                value="cpe:2.3:a:test:product:1.0.0:*:*:*:*:*:*:*",
                team=product.team,
            ),
        ]
    )

    ProductLink.objects.bulk_create(
        [
            ProductLink(
                product=product,
                link_type=ProductLink.LinkType.WEBSITE,
                title="Product Website",
                url="https://example.com",
                team=product.team,
            ),
            ProductLink(
                product=product,
                link_type=ProductLink.LinkType.REPOSITORY,
                title="GitHub Repository",
                url="https://github.com/example/product",
                team=product.team,
            ),
            ProductLink(
                product=product,
                link_type=ProductLink.LinkType.DOCUMENTATION,
                title="Documentation",
                url="https://docs.example.com",
                team=product.team,
            ),
        ]
    )

    # Versioned releases: is_latest=False. The model reserves is_latest for
    # the auto-managed `latest` synthetic release; `.create()` (not bulk) so
    # save-time validations and signals run.
    for name_, description, is_prerelease in [
        ("v1.0.0", "Initial GA release", False),
        ("v1.1.0", "Maintenance release", False),
        ("v2.0.0", "Major update — new dashboard, faster scans", False),
        ("v2.1.0-beta", "Beta — preview of release-channel feature", True),
    ]:
        Release.objects.create(
            product=product,
            name=name_,
            description=description,
            is_latest=False,
            is_prerelease=is_prerelease,
        )

    # The synthetic auto-managed `latest` release already exists: adding the
    # SBOM and the document above fires the signals that create it. Creating a
    # second one trips the "A product can only have one latest release" guard,
    # which is what broke every case built on this fixture. get_or_create so the
    # fixture still works if it is ever used without artifacts.
    #
    # The public views filter it out of release lists; the UX-review pages
    # exercise both the filtered list rendering and the synthetic-release
    # download CTA.
    Release.objects.get_or_create(
        product=product,
        name=LATEST_RELEASE_NAME,
        defaults={"is_latest": True, "is_prerelease": False},
    )

    yield product


@pytest.fixture
def priced_plans(team_with_business_plan: Workspace) -> Workspace:
    """Priced plans served from the database, with a promotion and renewal date."""
    business = BillingPlan.objects.get(key="business")
    business.monthly_price = 199
    business.annual_price = 1990
    business.discount_percent_monthly = 20
    business.discount_percent_annual = 20
    business.promo_message = "Launch offer"
    business.last_synced_at = timezone.now()
    business.save()

    BillingPlan.objects.get_or_create(
        key="community",
        defaults={
            "name": "Community",
            "description": "For open source and evaluation",
            "max_products": 1,
            "max_components": 5,
            "max_users": 1,
        },
    )
    BillingPlan.objects.get_or_create(
        key="enterprise",
        defaults={
            "name": "Enterprise",
            "description": "For organizations with custom needs",
        },
    )

    limits = dict(team_with_business_plan.billing_plan_limits or {})
    limits["next_billing_date"] = (timezone.now() + timedelta(days=21)).date().isoformat()
    team_with_business_plan.billing_plan_limits = limits
    team_with_business_plan.save(update_fields=["billing_plan_limits"])

    return team_with_business_plan
