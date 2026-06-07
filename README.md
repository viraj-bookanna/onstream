# onstream

Drop-in replacements for `requests` and `aiohttp` that automatically attach OnStream's `device-info` cryptographic header.

## Installation

You can use either `pip` or the much faster `uv`:

**With uv (recommended):**
```bash
uv venv
source .venv/bin/activate
uv pip install onstream
# With async support:
uv pip install "onstream[aiohttp]"
```

**With pip:**
```bash
python -m venv .venv
source .venv/bin/activate
pip install onstream
# With async support:
pip install "onstream[aiohttp]"
```

To install from a local checkout (for development):
```bash
uv pip install -e ".[aiohttp]"   # or pip install -e ".[aiohttp]"
```

## Quick start

```python
import onstream
import onstream.requests as requests          # or: from onstream import requests

# You must supply values captured from a real app run on the target device/install
onstream.configure(
    device_fingerprint=bytes.fromhex("d87e4fff...acc1"),  # exactly 50 bytes
    per_launch_scalar=0,                                   # index 0-255 or the raw 32-byte scalar
)

r = requests.get("https://p.freewings.boo/v3/app/home-page")
print(r.status_code)

# Or per-session:
sess = requests.Session(per_launch_scalar=42)
r = sess.get("https://p.freewings.boo/...")
```

Async works the same way:

```python
import asyncio
import onstream.aiohttp as aiohttp
import onstream

onstream.configure(device_fingerprint=..., per_launch_scalar=...)

async def main():
    async with aiohttp.ClientSession() as session:
        async with session.get("https://p.freewings.boo/...") as resp:
            print(await resp.text())

asyncio.run(main())
```

## Important notes

- The `device_fingerprint` (50 bytes) and `per_launch_scalar` (32 bytes, or table index 0-255) **must come from a real run of the official OnStream app** on the device/install you want to emulate. Incorrect values produce tokens the server will reject.
- Both import styles work:
  ```python
  from onstream import requests
  import onstream.requests as requests
  ```
  (same for `aiohttp`).
- The low-level generator is available if you ever need it directly:

  ```python
  from onstream.device_info import generate_device_info, get_per_launch_scalar
  ```
- This package only adds the `device-info` header automatically. Everything else (timeouts, retries, JSON, streaming, etc.) is handled by the real underlying `requests` or `aiohttp` library.
- The package is a standard wheel and works with both `pip` and `uv`. `uv` is significantly faster for installation and builds.
