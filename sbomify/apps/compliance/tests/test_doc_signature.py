"""Tests for the manufacturer signature flow on the CRA DoC.

Covers:
  - ``CRAAssessment.is_signed`` property
  - ``GET /api/v1/compliance/cra/<id>/signature`` returns current state
  - ``PUT /api/v1/compliance/cra/<id>/signature`` validates payload,
    persists fields, sets signed_at + signed_by, and marks the
    existing DoC ``CRAGeneratedDocument`` as stale
  - DoC template renders filled signature when present and falls
    back to underscore placeholders when not
  - Markdown image renderer accepts the signature data URL and
    rejects javascript: schemes
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
from datetime import UTC, datetime
from unittest.mock import patch

import pytest
from django.test import Client
from django.urls import reverse
from freezegun import freeze_time
from PIL import Image, ImageFile

from sbomify.apps.compliance.models import (
    CRAAssessment,
    CRAGeneratedDocument,
    CRAScopeScreening,
    OSCALAssessmentResult,
    OSCALCatalog,
)
from sbomify.apps.compliance.services.document_generation_service import (
    _build_document_context,
    _render_template,
    declaration_is_signed,
    generate_document,
)
from sbomify.apps.core.models import Component, Product
from sbomify.apps.core.tests.shared_fixtures import setup_authenticated_client_session
from sbomify.apps.sboms.models import SBOM

pytestmark = pytest.mark.django_db


# A valid 1x1 PNG — small enough to fit comfortably under the API cap
# and big enough to satisfy the data-URL prefix check.
_TINY_PNG_BYTES = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkAAIAAAoAAv/lxKUAAAAASUVORK5CYII="
)
_TINY_PNG_DATA_URL = "data:image/png;base64," + base64.b64encode(_TINY_PNG_BYTES).decode("ascii")


@pytest.fixture(autouse=True)
def _disable_billing(settings):
    settings.BILLING = False


@pytest.fixture
def product(sample_team_with_owner_member):
    team = sample_team_with_owner_member.team
    return Product.objects.create(name="Sig Test Product", team=team)


@pytest.fixture
def assessment(sample_team_with_owner_member, product):
    team = sample_team_with_owner_member.team
    CRAScopeScreening.objects.create(product=product, team=team, has_data_connection=True)
    catalog = OSCALCatalog.objects.create(
        name="BSI TR-03183-1",
        version="1.0",
        catalog_json={"metadata": {"title": "stub"}},
    )
    oscal_result = OSCALAssessmentResult.objects.create(catalog=catalog, team=team, title="Sig Test")
    return CRAAssessment.objects.create(
        team=team,
        product=product,
        oscal_assessment_result=oscal_result,
        status=CRAAssessment.WizardStatus.IN_PROGRESS,
    )


@pytest.fixture
def web_client(sample_team_with_owner_member, sample_user):
    client = Client()
    client.force_login(sample_user)
    setup_authenticated_client_session(client, sample_team_with_owner_member.team, sample_user)
    return client


def _put(client: Client, assessment_id: str, payload: dict) -> tuple[int, dict]:
    resp = client.put(
        f"/api/v1/compliance/cra/{assessment_id}/signature",
        data=json.dumps(payload),
        content_type="application/json",
    )
    body = resp.json() if resp["Content-Type"].startswith("application/json") else {}
    return resp.status_code, body


def _add_component(product: Product, name: str, component_type: str = Component.ComponentType.BOM) -> Component:
    component = Component.objects.create(name=name, team=product.team, component_type=component_type)
    product.components.add(component)
    return component


def _sign(client: Client, assessment: CRAAssessment) -> None:
    status, body = _put(
        client,
        assessment.id,
        {
            "place": "Berlin, Germany",
            "name": "Ada Signer",
            "function": "Managing Director",
            "image": _TINY_PNG_DATA_URL,
        },
    )
    assert status == 200, body


class TestSignatureProperty:
    def test_is_signed_false_until_all_fields_present(self, assessment):
        assert not assessment.is_signed
        assessment.signature_place = "Berlin"
        assessment.signature_name = "Rana"
        assessment.signature_function = "Maintainer"
        # Image still empty
        assert not assessment.is_signed
        assessment.signature_image = _TINY_PNG_DATA_URL
        assert assessment.is_signed

    def test_is_signed_rejects_whitespace_only_text(self, assessment):
        """If a field gets populated outside the API (admin shell,
        manual SQL, future migration) with whitespace only, the
        property must NOT report the assessment as signed — otherwise
        the DoC template would render with a blank place/name/etc."""
        assessment.signature_place = "   "
        assessment.signature_name = "Rana"
        assessment.signature_function = "Maintainer"
        assessment.signature_image = _TINY_PNG_DATA_URL
        assert not assessment.is_signed

    def test_is_signed_rejects_image_prefix_with_no_payload(self, assessment):
        """Image string starting with the data-URL prefix but carrying
        no base64 payload (a stub) must NOT count as signed. Mirrors
        the API-layer rejection."""
        assessment.signature_place = "Berlin"
        assessment.signature_name = "Rana"
        assessment.signature_function = "Maintainer"
        assessment.signature_image = "data:image/png;base64,"
        assert not assessment.is_signed


class TestSignatureGet:
    def test_unsigned_returns_empty_strings(self, assessment, web_client):
        resp = web_client.get(f"/api/v1/compliance/cra/{assessment.id}/signature")
        assert resp.status_code == 200
        body = resp.json()
        assert body["place"] == ""
        assert body["is_signed"] is False
        assert body["signed_at"] is None

    def test_a_signature_does_not_cover_a_changed_declaration(self, assessment, web_client):
        _sign(web_client, assessment)
        url = f"/api/v1/compliance/cra/{assessment.id}/signature"
        assert web_client.get(url).json()["is_signed"] is True

        Product.objects.filter(pk=assessment.product_id).update(name="Other product")

        body = web_client.get(url).json()
        assert body["is_signed"] is False
        assert body["signed_at"] is not None


class TestSignaturePut:
    def test_happy_path_persists_and_marks_doc_stale(self, assessment, sample_user, web_client):
        # Existing DoC document for this assessment — should flip to stale.
        doc = CRAGeneratedDocument.objects.create(
            assessment=assessment,
            document_kind=CRAGeneratedDocument.DocumentKind.DECLARATION_OF_CONFORMITY,
            storage_key=f"compliance/{assessment.id}/declaration_of_conformity.md",
            content_hash="0" * 64,
            is_stale=False,
        )

        status, body = _put(
            web_client,
            assessment.id,
            {
                "place": "Berlin, Germany",
                "name": "Rana Aurangzaib",
                "function": "Lead Maintainer",
                "image": _TINY_PNG_DATA_URL,
            },
        )
        assert status == 200, body
        assert body["is_signed"] is True
        assert body["signed_at"] is not None

        assessment.refresh_from_db()
        assert assessment.signature_place == "Berlin, Germany"
        assert assessment.signature_name == "Rana Aurangzaib"
        assert assessment.signature_function == "Lead Maintainer"
        assert assessment.signature_image == _TINY_PNG_DATA_URL
        assert assessment.signed_at is not None
        assert assessment.signed_by_id == sample_user.id

        doc.refresh_from_db()
        assert doc.is_stale is True

    def test_rejects_blank_text_field(self, assessment, web_client):
        status, body = _put(
            web_client,
            assessment.id,
            {"place": "  ", "name": "Rana", "function": "Maintainer", "image": _TINY_PNG_DATA_URL},
        )
        assert status == 400
        assert body["error_code"] == "signature_incomplete"

    def test_rejects_overlong_text_field(self, assessment, web_client):
        status, body = _put(
            web_client,
            assessment.id,
            {
                "place": "x" * 256,
                "name": "Rana",
                "function": "Maintainer",
                "image": _TINY_PNG_DATA_URL,
            },
        )
        assert status == 400
        assert body["error_code"] == "signature_field_too_long"

    def test_rejects_non_png_data_url(self, assessment, web_client):
        status, body = _put(
            web_client,
            assessment.id,
            {
                "place": "Berlin",
                "name": "Rana",
                "function": "Maintainer",
                "image": "javascript:alert(1)",
            },
        )
        assert status == 400
        assert body["error_code"] == "signature_invalid_image"

    def test_rejects_oversized_image(self, assessment, web_client):
        # Build a PNG-prefixed payload whose *decoded* size exceeds the
        # 64 KB cap. The previous form padded the base64 string with
        # ``A`` only, which now fails the earlier PNG-magic check
        # before the size cap fires; constructing real PNG-magic-prefixed
        # bytes exercises the size-cap branch we actually care about.
        big_bytes = _TINY_PNG_BYTES + b"\x00" * (70 * 1024)
        big = "data:image/png;base64," + base64.b64encode(big_bytes).decode("ascii")
        status, body = _put(
            web_client,
            assessment.id,
            {"place": "Berlin", "name": "Rana", "function": "Maintainer", "image": big},
        )
        assert status == 400
        assert body["error_code"] == "signature_image_too_large"

    def test_rejects_empty_base64_payload(self, assessment, web_client):
        """A bare prefix with no base64 body must be rejected — the
        previous validation accepted it because the string still
        ``startswith`` the prefix."""
        status, body = _put(
            web_client,
            assessment.id,
            {
                "place": "Berlin",
                "name": "Rana",
                "function": "Maintainer",
                "image": "data:image/png;base64,",
            },
        )
        assert status == 400
        assert body["error_code"] == "signature_invalid_image"

    def test_rejects_invalid_base64(self, assessment, web_client):
        """Bytes that look like base64 but contain illegal characters
        (e.g. control bytes from a corrupted upload) must be rejected
        before the PNG-magic check."""
        status, body = _put(
            web_client,
            assessment.id,
            {
                "place": "Berlin",
                "name": "Rana",
                "function": "Maintainer",
                "image": "data:image/png;base64,!!!not-base64!!!",
            },
        )
        assert status == 400
        assert body["error_code"] == "signature_invalid_image"

    @pytest.mark.parametrize(
        ("size", "expected"),
        [
            ((5120, 800), None),  # the pad at five times its CSS size
            ((13000, 13000), "signature_image_too_large"),  # some 20 KB of file
        ],
    )
    def test_limits_the_image_in_pixels(self, assessment, web_client, size, expected):
        png = io.BytesIO()
        Image.new("1", size).save(png, "PNG")
        image = "data:image/png;base64," + base64.b64encode(png.getvalue()).decode("ascii")
        status, body = _put(
            web_client, assessment.id, {"place": "Berlin", "name": "Rana", "function": "Maintainer", "image": image}
        )
        assert (status, body.get("error_code")) == (400 if expected else 200, expected)

    @pytest.mark.parametrize("weasyprint_loaded", [False, True])
    @pytest.mark.parametrize("missing", [2000, 12])  # in the middle of the picture, and the end marker only
    def test_rejects_a_png_that_is_cut_off(self, assessment, web_client, monkeypatch, missing, weasyprint_loaded):
        # Importing WeasyPrint sets this for the whole process, and Pillow then loads what there is of a file.
        monkeypatch.setattr(ImageFile, "LOAD_TRUNCATED_IMAGES", weasyprint_loaded)
        png = io.BytesIO()
        Image.effect_noise((300, 100), 50).save(png, "PNG")
        image = "data:image/png;base64," + base64.b64encode(png.getvalue()[:-missing]).decode("ascii")
        status, body = _put(
            web_client, assessment.id, {"place": "Berlin", "name": "Rana", "function": "Maintainer", "image": image}
        )
        assert (status, body["error_code"]) == (400, "signature_invalid_image")

    def test_rejects_non_png_bytes(self, assessment, web_client):
        """Valid base64 of arbitrary bytes (e.g. JPEG, HTML, plain
        text) must be rejected. Without the PNG-magic check the DoC
        renderer / WeasyPrint would later trip on the wrong format."""
        # ``Hello, world!`` is plainly not a PNG.
        not_png = base64.b64encode(b"Hello, world!").decode("ascii")
        status, body = _put(
            web_client,
            assessment.id,
            {
                "place": "Berlin",
                "name": "Rana",
                "function": "Maintainer",
                "image": "data:image/png;base64," + not_png,
            },
        )
        assert status == 400
        assert body["error_code"] == "signature_invalid_image"


class TestDoCTemplateSignatureBlock:
    def test_renders_underscores_when_unsigned(self, assessment):
        from sbomify.apps.compliance.services.document_generation_service import get_document_preview

        result = get_document_preview(assessment, CRAGeneratedDocument.DocumentKind.DECLARATION_OF_CONFORMITY)

        assert result.ok
        text = result.value or ""
        # Underscores remain: none of the fields were captured.
        assert "**Place:** _______________" in text
        assert "**Date:** _______________" in text
        assert "**Name:** _______________" in text
        assert "**Function:** _______________" in text
        assert "**Signature:** _______________" in text

    def test_renders_filled_block_when_signed(self, assessment, web_client):
        from sbomify.apps.compliance.services.document_generation_service import get_document_preview

        _sign(web_client, assessment)
        assessment.refresh_from_db()

        result = get_document_preview(assessment, CRAGeneratedDocument.DocumentKind.DECLARATION_OF_CONFORMITY)

        assert result.ok
        text = result.value or ""
        assert "**Place:** Berlin, Germany" in text
        assert "**Name:** Ada Signer" in text
        assert "**Function:** Managing Director" in text
        # The signature line emits a Markdown image (rendered into <img>
        # by the public reader) rather than an underscore placeholder.
        assert f"![Signature]({_TINY_PNG_DATA_URL})" in text
        assert "**Signature:** _______________" not in text


@pytest.fixture
def documents():
    """An object store that keeps what is written, by key."""
    stored: dict[str, bytes] = {}
    with patch("sbomify.apps.core.object_store.StorageClient") as client:
        client.return_value.upload_data_as_file.side_effect = lambda bucket, key, data: stored.update({key: data})
        yield stored


class TestSignatureBelongsToWhatWasSigned:
    """The block names a person, so it stands only on the text they signed, under the day they signed it."""

    DECLARATION = CRAGeneratedDocument.DocumentKind.DECLARATION_OF_CONFORMITY

    def _generate(self, assessment, documents) -> tuple[CRAGeneratedDocument, str]:
        """Generate the declaration in a new request, and return it with its stored text."""
        result = generate_document(CRAAssessment.objects.get(pk=assessment.pk), self.DECLARATION)
        assert result.ok, result.error
        return result.value, documents[result.value.storage_key].decode()

    def test_a_later_generation_keeps_the_day_it_was_signed(self, assessment, web_client, documents):
        with freeze_time("2026-03-02 10:00"):
            _sign(web_client, assessment)
        with freeze_time("2026-03-09 10:00"):
            first, text = self._generate(assessment, documents)
        with freeze_time("2026-08-01 10:00"):
            CRAGeneratedDocument.objects.update(is_stale=True)
            second, later_text = self._generate(assessment, documents)

        assert "**Date:** 2026-03-02" in text
        assert later_text == text
        assert (second.version, second.generated_at, second.is_stale) == (1, first.generated_at, False)

    @pytest.mark.parametrize(
        ("model", "change"),
        [
            (Product, {"name": "Other product"}),
            (CRAAssessment, {"product_category": "class_ii", "conformity_assessment_procedure": "module_h"}),
            (CRAAssessment, {"support_period_end": "2040-01-01"}),
        ],
    )
    def test_a_changed_declaration_is_unsigned(self, assessment, web_client, documents, model, change):
        _sign(web_client, assessment)
        _, signed = self._generate(assessment, documents)
        assert "![Signature]" in signed

        model.objects.update(**change)
        document, text = self._generate(assessment, documents)

        assert document.version == 2
        for field in ("Place", "Date", "Name", "Function", "Signature"):
            assert f"**{field}:** _______________" in text
        assert "Ada Signer" not in text

    def test_undoing_the_change_restores_the_signed_text(self, assessment, web_client, documents):
        _sign(web_client, assessment)
        _, signed = self._generate(assessment, documents)
        Product.objects.update(name="Other product")
        self._generate(assessment, documents)

        Product.objects.update(name="Sig Test Product")

        assert self._generate(assessment, documents)[1] == signed

    def test_signing_again_covers_the_changed_declaration(self, assessment, web_client, documents):
        _sign(web_client, assessment)
        Product.objects.update(name="Other product")
        assert "![Signature]" not in self._generate(assessment, documents)[1]

        _sign(web_client, assessment)

        text = self._generate(assessment, documents)[1]
        assert "Other product" in text
        assert "![Signature]" in text

    @pytest.mark.parametrize(
        "change",
        [
            pytest.param(lambda p, c: c.sbom_set.all().delete(), id="its only SBOM is deleted"),
            pytest.param(lambda p, c: c.delete(), id="its only component is deleted"),
            pytest.param(lambda p, c: SBOM.objects.create(name="new", component=c, format="spdx"), id="SPDX upload"),
            pytest.param(lambda p, c: _add_component(p, "Bootloader"), id="a component without an SBOM"),
            pytest.param(
                lambda p, c: _add_component(p, "Radio", Component.ComponentType.TEA_SUBSCRIPTION),
                id="a component followed on another server",
            ),
        ],
    )
    def test_the_products_sboms_do_not_end_a_signature(self, assessment, web_client, documents, change):
        """The declaration points to the package's SBOM list, so it reads the same whatever the list says."""
        component = _add_component(assessment.product, "Firmware")
        SBOM.objects.create(name="fw", component=component, format="cyclonedx")
        _sign(web_client, assessment)
        _, signed = self._generate(assessment, documents)

        change(assessment.product, component)

        assert declaration_is_signed(CRAAssessment.objects.get(pk=assessment.pk))
        document, text = self._generate(assessment, documents)
        assert (document.version, text) == (1, signed)
        assert "![Signature]" in text


class TestSignatureFromBeforeTheTextWasRecorded:
    """It stays on the declaration on file, and does not move to one that says something else."""

    DECLARATION = CRAGeneratedDocument.DocumentKind.DECLARATION_OF_CONFORMITY

    @pytest.fixture
    def on_file(self, assessment) -> str:
        """A declaration as the previous release wrote it: in its words, and dated the day it was generated."""
        component = _add_component(assessment.product, "Firmware")
        SBOM.objects.create(name="fw", component=component, format="cyclonedx")
        CRAAssessment.objects.update(
            signature_place="Berlin",
            signature_name="Ada Signer",
            signature_function="Managing Director",
            signature_image=_TINY_PNG_DATA_URL,
            signed_at=datetime(2026, 3, 1, tzinfo=UTC),
        )
        assessment.refresh_from_db()
        context = _build_document_context(assessment, self.DECLARATION)
        text = _render_template(self.DECLARATION, {**context, "is_signed": True, "signature_date": "2026-03-09"})
        now = (
            "- `sboms/`: the Software Bills of Materials in this package. "
            "`sboms/README.md` names each component that has one and each that lacks one ("
        )
        assert text.count(now) == 1
        text = text.replace(now, "- `sboms/*.cdx.json` \N{EM DASH} Software Bill of Materials in CycloneDX format (")
        with freeze_time("2026-03-09 10:00"):
            CRAGeneratedDocument.objects.create(
                assessment=assessment,
                document_kind=self.DECLARATION,
                storage_key=f"compliance/{assessment.pk}/declaration_of_conformity.md",
                content_hash=hashlib.sha256(text.encode()).hexdigest(),
            )
        return text

    def _generate(self, assessment, documents) -> tuple[int, str, bool]:
        """Generate the declaration in a new request: its version, its stored text, and whether it is signed."""
        assessment = CRAAssessment.objects.get(pk=assessment.pk)
        result = generate_document(assessment, self.DECLARATION)
        assert result.ok, result.error
        return result.value.version, documents[result.value.storage_key].decode(), declaration_is_signed(assessment)

    def test_it_stands_while_the_declaration_reads_the_same(self, assessment, documents, on_file):
        assert self._generate(assessment, documents) == (1, on_file, True)

        _add_component(assessment.product, "Bootloader")
        assert self._generate(assessment, documents) == (1, on_file, True)

    @pytest.mark.parametrize(
        "change",
        [
            pytest.param(lambda: Product.objects.update(name="Other product"), id="another name"),
            pytest.param(lambda: SBOM.objects.all().delete(), id="no CycloneDX SBOM for the package"),
        ],
    )
    def test_it_ends_when_the_declaration_no_longer_holds(self, assessment, documents, on_file, change):
        change()

        version, text, is_signed = self._generate(assessment, documents)

        assert (version, is_signed) == (2, False)
        assert "![Signature]" not in text
        assert "sboms/*.cdx.json" not in text


class TestImageRendering:
    def test_signature_data_url_renders_as_img(self):
        from sbomify.apps.compliance.views._public_helpers import inline_markup

        out = inline_markup(f"![Signature]({_TINY_PNG_DATA_URL})")
        assert '<img src="data:image/png;base64,' in out
        assert 'alt="Signature"' in out

    def test_javascript_image_url_is_rejected(self):
        from sbomify.apps.compliance.views._public_helpers import inline_markup

        out = inline_markup("![evil](javascript:alert(1))")
        assert "<img" not in out
        assert "javascript:" not in out

    def test_http_image_url_renders(self):
        from sbomify.apps.compliance.views._public_helpers import inline_markup

        out = inline_markup("![logo](https://example.com/logo.png)")
        assert '<img src="https://example.com/logo.png"' in out

    def test_alt_and_link_text_are_html_escaped(self):
        """Direct callers (tests, future helpers) might pass un-escaped
        markdown into ``inline_markup`` — defensively HTML-escape the
        alt/link text and the URL inside ``<img>`` / ``<a>`` so a
        literal ``"`` or ``>`` can't break out of the attribute / tag
        even when the caller skipped the outer ``html.escape`` pass."""
        from sbomify.apps.compliance.views._public_helpers import inline_markup

        out = inline_markup('[click "me" >](https://example.com)')
        # Must NOT carry a raw ``"`` inside the link text (would break
        # the attribute) or a raw ``>`` (would close the opening tag).
        assert 'click "me"' not in out
        assert "click &quot;me&quot;" in out
        assert "&gt;" in out

        # Same for image alt: ``"alt with quote"`` must be escaped.
        img = inline_markup('![alt "x"](https://example.com/x.png)')
        assert 'alt with raw "' not in img
        assert "&quot;" in img
