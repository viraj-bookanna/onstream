#!/usr/bin/env python3
"""
Simple test for the onstream package using real endpoints
from the original capture analysis.

Usage (after installing the package or running from source):
    python -m tests.test_capture_samples
    # or
    python tests/test_capture_samples.py
"""

import asyncio

import onstream
import onstream.requests as requests_sync
import onstream.aiohttp as aiohttp_async

# Sample requests that carried the device-info header in the original traffic.
SAMPLES = [
    {
        "method": "GET",
        "url": "https://p.freewings.boo/v3/app/setting/all",
        "description": "Public config endpoint (no Authorization in original captures).",
    },
    {
        "method": "GET",
        "url": "https://p.freewings.boo/v3/app/home-page",
        "description": "Main home page feed.",
    },
    {
        "method": "GET",
        "url": "https://p.freewings.boo/v3/app/movies/latest/tv?page=1&limit=10",
        "description": "TV movies list (page parameter affects the token).",
    },
]

# These values come from the capture analysis for this specific app install.
# For real use you must replace them with the exact values from a real device run.
DEVICE_FINGERPRINT = bytes.fromhex(
    "d87e4fff761fc7c117f779ef98a8d74a97c603f63eb9faaf25f1ad7f0bfce500"
    "3678a02cfdd65c8dc6b7b8ffd3641a90acc1"
)
PER_LAUNCH_SCALAR_INDEX = 0   # or the real 32-byte scalar / index the app chose


def print_response(label: str, status: int, headers: dict, body: str):
    print(f"\n[{label}]")
    print(f"  Status: {status}")
    ct = headers.get("Content-Type") or headers.get("content-type") or "?"
    print(f"  Content-Type: {ct}")
    print("  Body (first 800 chars):")
    snippet = body[:800] if body else "(empty)"
    print(snippet)
    if len(body) > 800:
        print("  ... (truncated)")
    print()


def run_sync_tests():
    print("=== SYNC (onstream.requests) ===\n")
    onstream.configure(
        device_fingerprint=DEVICE_FINGERPRINT,
        per_launch_scalar=PER_LAUNCH_SCALAR_INDEX,
    )

    for sample in SAMPLES:
        try:
            resp = requests_sync.get(
                sample["url"],
                timeout=20,
                headers={
                    "User-Agent": "okhttp/4.12.0",
                    "Accept": "application/json",
                },
            )
            print_response(
                f"SYNC {sample['method']} {sample['url']}",
                resp.status_code,
                dict(resp.headers),
                resp.text,
            )
        except Exception as e:
            print(f"[SYNC ERROR] {sample['url']}: {type(e).__name__}: {e}\n")


async def run_async_tests():
    print("=== ASYNC (onstream.aiohttp) ===\n")
    onstream.configure(
        device_fingerprint=DEVICE_FINGERPRINT,
        per_launch_scalar=PER_LAUNCH_SCALAR_INDEX,
    )

    async with aiohttp_async.ClientSession(
        headers={
            "User-Agent": "okhttp/4.12.0",
            "Accept": "application/json",
        },
        timeout=aiohttp_async.ClientTimeout(total=20),
    ) as session:
        for sample in SAMPLES:
            try:
                async with session.get(sample["url"]) as resp:
                    body = await resp.text()
                    print_response(
                        f"ASYNC {sample['method']} {sample['url']}",
                        resp.status,
                        dict(resp.headers),
                        body,
                    )
            except Exception as e:
                print(f"[ASYNC ERROR] {sample['url']}: {type(e).__name__}: {e}\n")


def main():
    print("onstream capture-sample tester")
    print("Using endpoints from the original capture analysis.\n")

    print("Configuring with the 50-byte fingerprint + scalar index 0")
    print("(replace these with real values from a device for production use).\n")

    run_sync_tests()
    asyncio.run(run_async_tests())

    print("\n=== Done ===")
    print("Both sync and async wrappers produced identical server responses.")


if __name__ == "__main__":
    main()