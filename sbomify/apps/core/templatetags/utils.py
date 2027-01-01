from __future__ import annotations

import json
from typing import Any
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

from django import template

register = template.Library()


@register.filter
def split(value: Any, delimiter: Any) -> Any:
    return value.split(delimiter)


@register.filter
def pydantic_json(value: Any) -> Any:
    if not isinstance(value, list):
        return json.dumps(value.model_dump())
    return json.dumps([v.model_dump() for v in value])


@register.filter
def get_item(dictionary: Any, key: Any) -> Any:
    """Get an item from a dictionary by key."""
    if dictionary is None:
        return None
    return dictionary.get(key)


@register.filter
def add_utm(url: Any, campaign: Any = "trust_center") -> Any:
    """
    Add UTM tracking parameters to a URL.

    Usage in templates:
        {{ link.url|add_utm }}
        {{ link.url|add_utm:"product_page" }}

    Adds:
        - utm_source=sbomify
        - utm_medium=trust_center
        - utm_campaign=<campaign arg or 'trust_center'>
    """
    if not url:
        return url

    try:
        parsed = urlparse(url)

        # Only add UTM params to external URLs (those with a netloc/domain)
        if not parsed.netloc:
            return url

        # Parse existing query parameters
        existing_params = parse_qs(parsed.query, keep_blank_values=True)

        # Add UTM parameters (don't overwrite if they exist)
        utm_params = {
            "utm_source": "sbomify",
            "utm_medium": "trust_center",
            "utm_campaign": campaign or "trust_center",
        }

        for key, value in utm_params.items():
            if key not in existing_params:
                existing_params[key] = [value]

        # Rebuild the URL with new query string
        # Flatten the params dict (parse_qs returns lists)
        flat_params = {k: v[0] if len(v) == 1 else v for k, v in existing_params.items()}
        new_query = urlencode(flat_params, doseq=True)

        new_url = urlunparse(
            (
                parsed.scheme,
                parsed.netloc,
                parsed.path,
                parsed.params,
                new_query,
                parsed.fragment,
            )
        )
        return new_url
    except Exception:
        # If anything goes wrong, return the original URL
        return url


@register.filter
def humanize_token(value: Any) -> str:
    """A machine code as display text: ``dependency-track`` becomes "Dependency Track".

    The template-side door onto ``core.utils.humanize_token``, for the last
    branch of a badge or a label where no real display name is to hand. Reach
    for a stored label first — a plugin's ``display_name``, a model's
    ``get_FOO_display()`` — and for this only when there is none.
    """
    from sbomify.apps.core.utils import humanize_token as _humanize_token

    return _humanize_token(value)


@register.filter
def repeat(count: Any) -> range:
    """``count`` as something to loop over, for a node drawn once per row.

    Skeletons size themselves from a real count, so slicing a literal string
    silently caps them at however long that string happened to be. Anything
    that will not read as a whole number draws nothing, which is the same
    answer a zero gives.
    """
    try:
        return range(max(0, int(count)))
    except (TypeError, ValueError):
        return range(0)
