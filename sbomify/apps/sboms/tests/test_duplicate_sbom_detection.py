"""Only a clash with an SBOM that exists already counts as a duplicate. Another broken constraint is a fault."""

from types import SimpleNamespace

import pytest
from django.db import IntegrityError, transaction

from sbomify.apps.sboms.models import SBOM
from sbomify.apps.sboms.utils import _is_duplicate_integrity_error

NAME = "sboms_sbom_unique_component_version_format_qualifiers_bom_type"


def _error(message: str, **cause: object) -> IntegrityError:
    error = IntegrityError(message)
    if cause:
        error.__cause__ = type("DriverError", (Exception,), cause)()
    return error


@pytest.mark.django_db
@pytest.mark.parametrize(
    ("clash", "expected"),
    [
        pytest.param({"version": "1.0"}, True, id="same version, format and kind"),
        pytest.param({"version": "2.0", "uuid": True}, False, id="another unique field"),
    ],
)
def test_the_error_of_the_database_is_told_apart(clash, expected, sample_component):
    first = SBOM.objects.create(name="a", version="1.0", format="spdx", component=sample_component)
    if "uuid" in clash:
        clash = {**clash, "uuid": first.uuid}

    with pytest.raises(IntegrityError) as error, transaction.atomic():
        SBOM.objects.create(name="a", format="spdx", component=sample_component, **clash)

    assert _is_duplicate_integrity_error(error.value) is expected


@pytest.mark.parametrize(
    ("error", "expected"),
    [
        pytest.param(_error("x", diag=SimpleNamespace(constraint_name=NAME)), True, id="named by the driver"),
        pytest.param(_error(f'violates "{NAME}"', pgcode="23505"), True, id="named in the text"),
        pytest.param(_error('violates "other"', pgcode="23505"), False, id="another unique constraint"),
        pytest.param(_error(f'violates "{NAME}"'), True, id="text alone"),
        pytest.param(_error("null value in column", pgcode="23502"), False, id="a missing value"),
        pytest.param(
            _error(
                "UNIQUE constraint failed: sboms_sboms.component_id, sboms_sboms.version, sboms_sboms.format, "
                "sboms_sboms.qualifiers, sboms_sboms.bom_type"
            ),
            True,
            id="SQLite",
        ),
        pytest.param(
            _error("UNIQUE constraint failed: sboms_sboms.component_id, sboms_sboms.version"),
            False,
            id="SQLite, another constraint",
        ),
    ],
)
def test_the_error_is_told_apart_from_what_the_driver_gives(error, expected):
    assert _is_duplicate_integrity_error(error) is expected
