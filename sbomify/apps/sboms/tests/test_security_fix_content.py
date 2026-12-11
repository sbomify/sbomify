"""Supplier URLs are rendered as a link, so input takes http(s) only (F-31e975545f)."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from sbomify.apps.sboms.schemas import ComponentMetaData, ComponentMetaDataPatch, ComponentMetaDataUpdate


@pytest.mark.parametrize("schema", [ComponentMetaDataPatch, ComponentMetaDataUpdate])
@pytest.mark.parametrize(
    "urls", [["javascript:alert(document.domain)"], ["https://ok.example", "data:text/html,x"], "javascript:alert(1)"]
)
def test_supplier_url_refuses_non_http(schema: type, urls: object) -> None:
    with pytest.raises(ValidationError):
        schema(supplier={"name": "Acme", "url": urls})


@pytest.mark.parametrize("schema", [ComponentMetaDataPatch, ComponentMetaDataUpdate])
def test_supplier_url_keeps_http_and_drops_blanks(schema: type) -> None:
    payload = schema(supplier={"name": "Acme", "url": [" https://acme.example ", "", "  ", "http://b.example"]})
    assert payload.supplier.url == ["https://acme.example", "http://b.example"]


def test_reading_stored_metadata_does_not_fail_on_an_old_value() -> None:
    meta = ComponentMetaData.model_validate({"id": "c1", "name": "c", "supplier": {"url": ["javascript:alert(1)"]}})
    assert meta.supplier.name is None
