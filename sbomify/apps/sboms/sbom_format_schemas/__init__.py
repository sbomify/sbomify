"""Pydantic models generated from the SBOM format schemas.

The modules beside this file are generated, so whatever has to survive a regeneration lives here.
"""

from typing import Any

from pydantic import GetCoreSchemaHandler
from pydantic_core import core_schema

from . import spdx


def _short_license_error(cls: type, source: Any, handler: GetCoreSchemaHandler) -> core_schema.CoreSchema:
    # pydantic's own enum error names every member, about 10 KB for one wrong id, and a union
    # keeps a copy for each branch that tried it: 60 KB of wrong ids cost over 100 MB to refuse.
    return core_schema.custom_error_schema(
        handler(source),
        custom_error_type="spdx_license_id",
        custom_error_message="Input should be a known SPDX license id",
    )


spdx.Schema.__get_pydantic_core_schema__ = classmethod(_short_license_error)
