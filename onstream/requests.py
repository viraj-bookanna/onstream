"""
onstream.requests – drop-in replacement for the `requests` library that
automatically attaches a valid OnStream `device-info` header to every request.

Usage:

    import onstream.requests as requests
    import onstream

    onstream.configure(
        device_fingerprint=...,   # 50 bytes
        per_launch_scalar=...,    # 32 bytes or index 0-255
    )

    r = requests.get("https://p.freewings.boo/v3/app/home-page")
    r = requests.post(..., json={...})

You can also create a per-session object with its own crypto material:

    sess = requests.Session(per_launch_scalar=7)
    r = sess.get(...)
"""

from __future__ import annotations

import requests as _real_requests
from typing import Any, Dict, Optional, Union

from .device_info import generate_device_info, get_per_launch_scalar

# Use the package's central configuration (populated by onstream.configure() or per-Session values).
from ._config import get_default_crypto_material


def _resolve_crypto_material(
    device_fingerprint: Optional[bytes] = None,
    per_launch_scalar: Optional[Union[bytes, int]] = None,
) -> tuple[bytes, bytes]:
    """
    Resolve the two required values, falling back to the global onstream config.
    """
    if device_fingerprint is None or per_launch_scalar is None:
        try:
            default_fp, default_scalar = get_default_crypto_material()
        except RuntimeError:
            default_fp, default_scalar = None, None  # type: ignore

        if device_fingerprint is None:
            device_fingerprint = default_fp
        if per_launch_scalar is None:
            per_launch_scalar = default_scalar

    if device_fingerprint is None or per_launch_scalar is None:
        raise RuntimeError(
            "No device-info material configured. "
            "Either call onstream.configure(...) globally, or pass "
            "device_fingerprint=... and per_launch_scalar=... (or an index) "
            "to Session(...)."
        )

    if isinstance(per_launch_scalar, int):
        per_launch_scalar = get_per_launch_scalar(per_launch_scalar)

    if len(device_fingerprint) != 50:
        raise ValueError("device_fingerprint must be exactly 50 bytes")
    if len(per_launch_scalar) != 32:
        raise ValueError("per_launch_scalar must be exactly 32 bytes")

    return device_fingerprint, per_launch_scalar


class Session(_real_requests.Session):
    """
    A requests.Session subclass that injects the `device-info` header on every request.

    You can pass the crypto material at construction time, or rely on the
    global configuration set via onstream.configure(...).
    """

    def __init__(
        self,
        *,
        device_fingerprint: Optional[bytes] = None,
        per_launch_scalar: Optional[Union[bytes, int]] = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(**kwargs)
        self._device_fingerprint = device_fingerprint
        self._per_launch_scalar = per_launch_scalar

    def _inject_device_info(self, headers: Optional[Dict[str, str]]) -> Dict[str, str]:
        if headers is None:
            headers = {}
        fp, scalar = _resolve_crypto_material(self._device_fingerprint, self._per_launch_scalar)

        # Best-effort path/query for the token.
        # Callers can pass the magic keys "__device_info_path" / "__device_info_query"
        # (they are stripped before the real request).
        path = headers.pop("__device_info_path", "/")
        query = headers.pop("__device_info_query", "")

        try:
            dinfo = generate_device_info(path, query, fp, scalar)
        except Exception as e:
            # Never let a header-generation failure kill the request silently.
            # Re-raise with context.
            raise RuntimeError(f"Failed to generate device-info header: {e}") from e

        headers.setdefault("device-info", dinfo)
        return headers

    def request(self, method: str, url: str, *args: Any, **kwargs: Any) -> _real_requests.Response:
        from urllib.parse import urlparse

        headers = dict(kwargs.get("headers") or {})

        # Automatically derive the real path + query from the URL so the
        # device-info token is generated for the exact request being made.
        # Users can still override with the magic keys if they really want to.
        parsed = urlparse(url)
        path = headers.pop("__device_info_path", parsed.path or "/")
        query = headers.pop("__device_info_query", parsed.query or "")

        # Temporarily stash them so _inject_device_info picks them up
        headers["__device_info_path"] = path
        headers["__device_info_query"] = query

        new_headers = self._inject_device_info(headers)
        kwargs["headers"] = new_headers
        return super().request(method, url, *args, **kwargs)


# Module-level convenience functions that mirror the requests API.

def request(method: str, url: str, **kwargs: Any) -> _real_requests.Response:
    return Session().request(method, url, **kwargs)


def get(url: str, params: Optional[Dict[str, Any]] = None, **kwargs: Any) -> _real_requests.Response:
    return request("get", url, params=params, **kwargs)


def post(url: str, data: Any = None, json: Any = None, **kwargs: Any) -> _real_requests.Response:
    return request("post", url, data=data, json=json, **kwargs)


def put(url: str, data: Any = None, **kwargs: Any) -> _real_requests.Response:
    return request("put", url, data=data, **kwargs)


def patch(url: str, data: Any = None, **kwargs: Any) -> _real_requests.Response:
    return request("patch", url, data=data, **kwargs)


def delete(url: str, **kwargs: Any) -> _real_requests.Response:
    return request("delete", url, **kwargs)


def head(url: str, **kwargs: Any) -> _real_requests.Response:
    return request("head", url, **kwargs)


def options(url: str, **kwargs: Any) -> _real_requests.Response:
    return request("options", url, **kwargs)


# Re-export the real requests objects so advanced users can still reach them
# if they really need to (e.g. requests.Request, requests.PreparedRequest, ...).
Request = _real_requests.Request
PreparedRequest = _real_requests.PreparedRequest
Response = _real_requests.Response
HTTPError = _real_requests.HTTPError
ConnectionError = _real_requests.ConnectionError
Timeout = _real_requests.Timeout
URLRequired = _real_requests.URLRequired
TooManyRedirects = _real_requests.TooManyRedirects
ConnectTimeout = _real_requests.ConnectTimeout
ReadTimeout = _real_requests.ReadTimeout
JSONDecodeError = _real_requests.JSONDecodeError  # type: ignore[attr-defined]

__all__ = [
    "Session",
    "request",
    "get",
    "post",
    "put",
    "patch",
    "delete",
    "head",
    "options",
    "Request",
    "PreparedRequest",
    "Response",
]
