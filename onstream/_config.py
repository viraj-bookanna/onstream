"""
Internal configuration state for the onstream package.

This module holds the global device fingerprint and per-launch scalar
that the requests / aiohttp wrappers will use to generate the
`device-info` header.

Users normally interact with this via:

    import onstream
    onstream.configure(device_fingerprint=..., per_launch_scalar=...)

The wrappers (onstream.requests, onstream.aiohttp) read from here
when no per-Session / per-ClientSession values are provided.

This module has no dependencies on requests.py or aiohttp.py,
so it can be imported from anywhere without causing circular imports.
"""

from __future__ import annotations

from typing import Optional, Union

from .device_info import get_per_launch_scalar

# Internal mutable state.
# Keys:
#   "device_fingerprint": bytes | None   (exactly 50 bytes when set)
#   "per_launch_scalar":  bytes | None   (exactly 32 bytes when set)
_config: dict[str, Optional[bytes]] = {
    "device_fingerprint": None,
    "per_launch_scalar": None,
}


def configure(
    *,
    device_fingerprint: Optional[bytes] = None,
    per_launch_scalar: Optional[Union[bytes, int]] = None,
) -> None:
    """
    Set global defaults for device-info generation.

    These defaults are used by onstream.requests.Session / onstream.aiohttp.ClientSession
    when the caller does not pass explicit crypto material to the Session constructor.

    Args:
        device_fingerprint: 50-byte stable device fingerprint (the first 50 bytes
            of any real device-info token captured from the target install).
        per_launch_scalar: Either:
            - a 32-byte scalar (raw bytes), or
            - an integer index 0-255 into the P-256 scalar table.
              In this case the table is loaded and the corresponding 32-byte
              entry is stored.

    The values must correspond to a real app launch (the exact scalar chosen
    by the app on that launch) for the server to accept the generated tokens.
    """
    if device_fingerprint is not None:
        if len(device_fingerprint) != 50:
            raise ValueError("device_fingerprint must be exactly 50 bytes")
        _config["device_fingerprint"] = device_fingerprint

    if per_launch_scalar is not None:
        if isinstance(per_launch_scalar, int):
            per_launch_scalar = get_per_launch_scalar(per_launch_scalar)
        if len(per_launch_scalar) != 32:
            raise ValueError("per_launch_scalar must be exactly 32 bytes (or an index 0-255)")
        _config["per_launch_scalar"] = per_launch_scalar


def get_default_crypto_material() -> tuple[bytes, bytes]:
    """
    Return the currently configured (device_fingerprint, per_launch_scalar).

    Raises:
        RuntimeError: if configure() has not been called (or no values were passed
            to a Session/ClientSession).
    """
    fp = _config.get("device_fingerprint")
    scalar = _config.get("per_launch_scalar")
    if fp is None or scalar is None:
        raise RuntimeError(
            "onstream is not configured. "
            "Call onstream.configure(device_fingerprint=..., per_launch_scalar=...) "
            "or pass the values explicitly to Session(...) / ClientSession(...)."
        )
    return fp, scalar


def _get_raw_config() -> dict[str, Optional[bytes]]:
    """
    Internal: return the raw config dict.

    Used by the wrappers when they want to read the current global values.
    Not part of the public API.
    """
    return _config


__all__ = [
    "configure",
    "get_default_crypto_material",
]
