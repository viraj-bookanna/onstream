"""
onstream - Drop-in wrappers for requests / aiohttp that automatically attach
OnStream's `device-info` cryptographic header.

This package is the result of reverse-engineering the native `device-info`
generation logic from libplayer.so (com.maertsno.m).

The two supported import styles (both work):

    # Style 1: from ... import submodule
    from onstream import requests          # synchronous client
    from onstream import aiohttp           # asynchronous client

    # Style 2: import submodule as alias (very common pattern)
    import onstream.requests as requests
    import onstream.aiohttp as aiohttp

Typical usage:

    import onstream
    import onstream.requests as requests
    # or: from onstream import requests

    # One-time global configuration (you must supply values from a real app run)
    onstream.configure(
        device_fingerprint=bytes.fromhex("d87e4f...c1"),  # 50 bytes
        per_launch_scalar=0,   # index 0-255, or the raw 32-byte scalar
    )

    r = requests.get("https://p.freewings.boo/v3/app/home-page")

    # Or per-Session crypto material (overrides global config):
    sess = requests.Session(per_launch_scalar=42)
    r = sess.get(...)

    # Async example:
    import asyncio
    import onstream.aiohttp as aiohttp

    async def main():
        async with aiohttp.ClientSession() as session:
            async with session.get("https://p.freewings.boo/...") as resp:
                print(await resp.text())
    asyncio.run(main())

The low-level generator is also available directly:

    from onstream.device_info import generate_device_info, get_per_launch_scalar
"""

from __future__ import annotations

__version__ = "0.1.0"

# Re-export the core generator for advanced / testing use
from .device_info import (
    generate_device_info,
    load_per_launch_table,
    get_per_launch_scalar,
    get_random_per_launch_scalar,
)

# Public configuration API (the single source of truth for global defaults)
from ._config import configure, get_default_crypto_material

# Submodules that act as drop-in replacements for the real libraries.
# This enables BOTH of the user's desired styles:
#
#     from onstream import requests
#     from onstream import aiohttp
#
#     import onstream.requests as requests
#     import onstream.aiohttp as aiohttp
#
# Because we do "from . import X as X", the names are also bound in the
# package namespace, so "from onstream import requests" works.
from . import requests as requests
from . import aiohttp as aiohttp


__all__ = [
    "generate_device_info",
    "load_per_launch_table",
    "get_per_launch_scalar",
    "get_random_per_launch_scalar",
    "configure",
    "get_default_crypto_material",
    "requests",
    "aiohttp",
]
