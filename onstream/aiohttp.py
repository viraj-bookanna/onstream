"""
onstream.aiohttp – drop-in replacement for the `aiohttp` library that
automatically attaches a valid OnStream `device-info` header.

Usage (async):

    import asyncio
    import onstream.aiohttp as aiohttp
    import onstream

    onstream.configure(device_fingerprint=..., per_launch_scalar=...)

    async def main():
        async with aiohttp.ClientSession() as session:
            async with session.get("https://p.freewings.boo/v3/app/home-page") as resp:
                print(await resp.text())

    asyncio.run(main())

Per-session configuration is also supported:

    sess = aiohttp.ClientSession(per_launch_scalar=13)
"""

from __future__ import annotations

import asyncio
from typing import Any, Optional, Union, Mapping

try:
    import aiohttp as _real_aiohttp
except ImportError as e:  # pragma: no cover
    raise ImportError(
        "onstream.aiohttp requires the 'aiohttp' package to be installed. "
        "Install it with: pip install aiohttp"
    ) from e

from .device_info import generate_device_info, get_per_launch_scalar
from ._config import get_default_crypto_material


def _resolve_crypto_material(
    device_fingerprint: Optional[bytes] = None,
    per_launch_scalar: Optional[Union[bytes, int]] = None,
) -> tuple[bytes, bytes]:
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
            "Call onstream.configure(...) or pass values to ClientSession()."
        )

    if isinstance(per_launch_scalar, int):
        per_launch_scalar = get_per_launch_scalar(per_launch_scalar)

    if len(device_fingerprint) != 50:
        raise ValueError("device_fingerprint must be exactly 50 bytes")
    if len(per_launch_scalar) != 32:
        raise ValueError("per_launch_scalar must be exactly 32 bytes")

    return device_fingerprint, per_launch_scalar


class ClientSession(_real_aiohttp.ClientSession):
    """
    Async ClientSession that injects the `device-info` header on every request.

    Accepts the same crypto material parameters as onstream.requests.Session.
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

    async def _request(
        self,
        method: str,
        url: str,
        *,
        headers: Optional[Mapping[str, str]] = None,
        **kwargs: Any,
    ) -> _real_aiohttp.ClientResponse:
        from urllib.parse import urlparse

        fp, scalar = _resolve_crypto_material(self._device_fingerprint, self._per_launch_scalar)

        # Automatically derive path + query from the actual URL (like the sync wrapper).
        # Callers can still force specific values with the magic keys (they get stripped).
        h = dict(headers) if headers is not None else {}
        parsed = urlparse(url)
        path = h.pop("__device_info_path", parsed.path or "/")
        query = h.pop("__device_info_query", parsed.query or "")

        try:
            dinfo = generate_device_info(path, query, fp, scalar)
        except Exception as e:
            raise RuntimeError(f"Failed to generate device-info header: {e}") from e

        h.setdefault("device-info", dinfo)

        return await super()._request(method, url, headers=h, **kwargs)


# Convenience top-level functions (similar to aiohttp.request)

async def request(
    method: str,
    url: str,
    *,
    headers: Optional[Mapping[str, str]] = None,
    **kwargs: Any,
) -> _real_aiohttp.ClientResponse:
    # We create a throw-away session for the one-shot case.
    async with ClientSession() as session:
        return await session._request(method, url, headers=headers, **kwargs)


# Re-export common symbols from the real aiohttp so that code like
# `async with onstream.aiohttp.ClientSession() as s:` works, and also
# people can still reach aiohttp.ClientTimeout, TCPConnector, etc.

ClientTimeout = _real_aiohttp.ClientTimeout
TCPConnector = _real_aiohttp.TCPConnector
ClientResponse = _real_aiohttp.ClientResponse
ClientRequest = _real_aiohttp.ClientRequest
ClientWebSocketResponse = _real_aiohttp.ClientWebSocketResponse
WSMsgType = _real_aiohttp.WSMsgType
FormData = _real_aiohttp.FormData
MultipartWriter = _real_aiohttp.MultipartWriter

__all__ = [
    "ClientSession",
    "request",
    "ClientTimeout",
    "TCPConnector",
    "ClientResponse",
    "ClientRequest",
    "ClientWebSocketResponse",
    "WSMsgType",
    "FormData",
    "MultipartWriter",
]
