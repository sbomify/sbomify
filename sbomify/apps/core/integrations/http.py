from __future__ import annotations

from typing import Any, Mapping

import requests
from tenacity import RetryCallState, retry, retry_if_exception_type, wait_exponential

DEFAULT_TIMEOUT = (3.05, 10)
DEFAULT_ATTEMPTS = 3


def _out_of_attempts(state: RetryCallState) -> bool:
    return bool(state.attempt_number >= state.kwargs.get("attempts", DEFAULT_ATTEMPTS))


@retry(
    retry=retry_if_exception_type(requests.RequestException),
    wait=wait_exponential(multiplier=1, min=1, max=5),
    stop=_out_of_attempts,
    reraise=True,
)
def request_with_retry(
    method: str,
    url: str,
    *,
    timeout: tuple[float, float] | float = DEFAULT_TIMEOUT,
    attempts: int = DEFAULT_ATTEMPTS,
    **kwargs: Any,
) -> requests.Response:
    """Send a request, again if it fails on the way. ``attempts=1`` for one that must not be sent twice."""
    return requests.request(method, url, timeout=timeout, **kwargs)


def post_form(
    url: str,
    data: Mapping[str, Any],
    *,
    timeout: tuple[float, float] | float = DEFAULT_TIMEOUT,
    **kwargs: Any,
) -> requests.Response:
    return request_with_retry("POST", url, data=data, timeout=timeout, **kwargs)


def get_json(
    url: str,
    *,
    timeout: tuple[float, float] | float = DEFAULT_TIMEOUT,
    **kwargs: Any,
) -> requests.Response:
    headers = kwargs.pop("headers", {})
    headers.setdefault("Accept", "application/json")
    return request_with_retry("GET", url, headers=headers, timeout=timeout, **kwargs)
