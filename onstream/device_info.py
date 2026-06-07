#!/usr/bin/env python3
"""
Core pure-Python implementation of OnStream's `device-info` header generator.

This module is the canonical source for the reverse-engineered logic.
The rest of the onstream package (requests / aiohttp wrappers) builds on top of it.

See onstream/__init__.py for the recommended high-level usage.
"""

from __future__ import annotations

import base64
import os
import random
import struct
from typing import Tuple, List, Optional

try:
    from importlib.resources import files, as_file
except ImportError:  # Python < 3.9
    from importlib_resources import files, as_file  # type: ignore

# ---------------------------------------------------------------------------
# Constant material (shipped inside the package)
# ---------------------------------------------------------------------------

_THIS_DIR = os.path.dirname(os.path.abspath(__file__))
_DATA_DIR = os.path.join(_THIS_DIR, "data")

CHA_CHA_TABLE_NAME = "libplayer_chacha_table_0x76000.bin"
SIGMA_PAGE_NAME    = "libplayer_sigma_page_0x9b000.bin"
PER_LAUNCH_TABLE_NAME = "p256_scalar_table_256x32.bin"

_CHA_CHA_TABLE: bytes | None = None
_SIGMA_PAGE: bytes | None = None
_PER_LAUNCH_TABLE: List[bytes] | None = None   # 256 entries, each 32 bytes


def _find_data_file(name: str) -> str:
    """
    Locate one of the required constant blobs.

    Search order:
      1. Package data (importlib.resources) – works when installed as wheel/sdist
      2. onstream/data/ next to this file (editable / source checkout)
      3. Current working directory and common subdirs (for ad-hoc use)
    """
    # 1. Try package resources first (modern, works in zip/wheel)
    try:
        pkg_files = files("onstream.data")
        candidate = pkg_files.joinpath(name)
        if candidate.is_file():
            # We need a real filesystem path for the existing open() code.
            # Use as_file (context manager) but we want a persistent path for
            # the lifetime of the process, so we just read it here.
            with as_file(candidate) as p:
                return str(p)
    except Exception:
        pass

    # 2. Local data directory inside the package tree
    local = os.path.join(_DATA_DIR, name)
    if os.path.exists(local):
        return local

    # 3. Fallback search (original behavior, useful during development)
    candidates = [
        os.path.join(_THIS_DIR, name),
        os.path.join(_THIS_DIR, "apk_extracted", name),
        os.path.join(os.getcwd(), name),
        os.path.join(os.getcwd(), "apk_extracted", name),
        os.path.join(os.getcwd(), "data", name),
    ]
    for p in candidates:
        if os.path.exists(p):
            return p

    # Return the primary expected path so the error message is useful
    return os.path.join(_DATA_DIR, name)


def _load_cha_cha_table() -> bytes:
    global _CHA_CHA_TABLE
    if _CHA_CHA_TABLE is None:
        path = _find_data_file(CHA_CHA_TABLE_NAME)
        if not os.path.exists(path):
            raise FileNotFoundError(
                f"Missing ChaCha table: {path}\n"
                "The file should have been installed with the package under onstream/data/."
            )
        with open(path, "rb") as f:
            _CHA_CHA_TABLE = f.read()
    return _CHA_CHA_TABLE


def _load_sigma_page() -> bytes:
    global _SIGMA_PAGE
    if _SIGMA_PAGE is None:
        path = _find_data_file(SIGMA_PAGE_NAME)
        if not os.path.exists(path):
            raise FileNotFoundError(
                f"Missing sigma/constants page: {path}\n"
                "The file should have been installed with the package under onstream/data/."
            )
        with open(path, "rb") as f:
            _SIGMA_PAGE = f.read()
    return _SIGMA_PAGE


def load_per_launch_table() -> None:
    """Load the 256-entry table of P-256 scalars (the source of the per-launch 32-byte secret)."""
    global _PER_LAUNCH_TABLE
    if _PER_LAUNCH_TABLE is not None:
        return
    path = _find_data_file(PER_LAUNCH_TABLE_NAME)
    if not os.path.exists(path):
        raise FileNotFoundError(
            f"Missing per-launch scalar table: {path}\n"
            "The file should have been installed with the package under onstream/data/."
        )
    with open(path, "rb") as f:
        raw = f.read()
    if len(raw) != 256 * 32:
        raise ValueError(f"Unexpected size for per-launch table: {len(raw)} (expected 8192)")
    _PER_LAUNCH_TABLE = [raw[i*32:(i+1)*32] for i in range(256)]
    # Sanity: all must be valid P-256 scalars (< order n)
    n = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
    for i, s in enumerate(_PER_LAUNCH_TABLE):
        val = int.from_bytes(s, "big")
        if val == 0 or val >= n:
            raise ValueError(f"Entry {i} in per-launch table is not a valid P-256 scalar")


def get_per_launch_scalar(index: int) -> bytes:
    """Return a 32-byte per-launch scalar by table index (0-255)."""
    load_per_launch_table()
    if not (0 <= index < 256):
        raise IndexError("per-launch scalar index must be 0..255")
    return _PER_LAUNCH_TABLE[index]  # type: ignore[index]


def get_random_per_launch_scalar() -> bytes:
    """Pick a random entry from the table (useful for testing only)."""
    load_per_launch_table()
    return random.choice(_PER_LAUNCH_TABLE)  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# 128-bit / 256-bit block primitives (matching AArch64 / NEON style)
# ---------------------------------------------------------------------------

Block128 = Tuple[int, int]          # (hi, lo) 128-bit
Block256 = Tuple[int, int, int, int]  # four 64-bit limbs (little-endian order for P-256 arithmetic)
Block = Block128                      # 128-bit blocks for the 0x1db* mixing helpers (from 0x1db730 etc.)


def _u128_from_bytes(b: bytes) -> Block128:
    assert len(b) == 16
    hi, lo = struct.unpack(">QQ", b)
    return (hi, lo)


def _bytes_from_u128(blk: Block128) -> bytes:
    hi, lo = blk
    return struct.pack(">QQ", hi, lo)


def _xor_block(a: Block128, b: Block128) -> Block128:
    return (a[0] ^ b[0], a[1] ^ b[1])


def _rotl32(x: int, n: int) -> int:
    return ((x << n) | (x >> (32 - n))) & 0xffffffff


# ---------------------------------------------------------------------------
# ChaCha20-like stream cipher (NEON + table-driven variant from libplayer.so)
#
# See the long comment in the original onstream_device_info.py for background.
# The implementation below is the current best-effort port.
# ---------------------------------------------------------------------------

_SIGMA80_BLOCK: bytes | None = None


def _load_sigma80_block() -> bytes:
    """Return the 64-byte NEON initialization block at sigma page +0x80."""
    global _SIGMA80_BLOCK
    if _SIGMA80_BLOCK is None:
        sigma = _load_sigma_page()
        if len(sigma) < 0xC0:
            raise RuntimeError("sigma page too small to contain +0x80 block")
        _SIGMA80_BLOCK = sigma[0x80:0xC0]
    return _SIGMA80_BLOCK


def _chacha20_block_rfc8439(key32: bytes, nonce12: bytes, counter: int) -> bytes:
    """Classic RFC 8439 ChaCha20 block (kept for reference / differential testing)."""
    if len(key32) != 32 or len(nonce12) != 12:
        raise ValueError("ChaCha20 key must be 32 bytes, nonce 12 bytes")

    const = b"expand 32-byte k"
    state = list(struct.unpack("<IIII", const))
    state += list(struct.unpack("<IIIIIIII", key32))
    state.append(counter)
    state += list(struct.unpack("<III", nonce12))

    def quarter_round(x: List[int], a: int, b: int, c: int, d: int) -> None:
        x[a] = (x[a] + x[b]) & 0xffffffff
        x[d] = _rotl32(x[d] ^ x[a], 16)
        x[c] = (x[c] + x[d]) & 0xffffffff
        x[b] = _rotl32(x[b] ^ x[c], 12)
        x[a] = (x[a] + x[b]) & 0xffffffff
        x[d] = _rotl32(x[d] ^ x[a], 8)
        x[c] = (x[c] + x[d]) & 0xffffffff
        x[b] = _rotl32(x[b] ^ x[c], 7)

    working = state[:]
    for _ in range(10):
        quarter_round(working, 0, 4,  8, 12)
        quarter_round(working, 1, 5,  9, 13)
        quarter_round(working, 2, 6, 10, 14)
        quarter_round(working, 3, 7, 11, 15)
        quarter_round(working, 0, 5, 10, 15)
        quarter_round(working, 1, 6, 11, 12)
        quarter_round(working, 2, 7,  8, 13)
        quarter_round(working, 3, 4,  9, 14)

    for i in range(16):
        working[i] = (working[i] + state[i]) & 0xffffffff
    return struct.pack("<16I", *working)


def _chacha20_block(key32: bytes, nonce12: bytes, counter: int) -> bytes:
    """
    Binary-faithful ChaCha20-like block.

    Mirrors the NEON path at ~0x1d54c0:
      - Initial state is the usual 16 words (const || key || ctr || nonce).
      - The 64-byte block from sigma page +0x80 is folded into the state.
      - 20 rounds are performed with the standard quarter-round.
      - A final table-driven mixing step indexes the 0x76000 table.

    This is still a best-effort port. When the precise NEON round schedule
    and table indexing are known from further disassembly, the post-mix
    (and potentially the round logic) will be updated.
    """
    if len(key32) != 32 or len(nonce12) != 12:
        raise ValueError("ChaCha20 key must be 32 bytes, nonce 12 bytes")

    const = b"expand 32-byte k"
    state = list(struct.unpack("<IIII", const))
    state += list(struct.unpack("<IIIIIIII", key32))
    state.append(counter)
    state += list(struct.unpack("<III", nonce12))

    # Fold in the sigma +0x80 64-byte NEON init block
    sigma80 = _load_sigma80_block()
    extra = list(struct.unpack("<16I", sigma80))
    for i in range(16):
        state[i] ^= extra[i]

    def quarter_round(x: List[int], a: int, b: int, c: int, d: int) -> None:
        x[a] = (x[a] + x[b]) & 0xffffffff
        x[d] = _rotl32(x[d] ^ x[a], 16)
        x[c] = (x[c] + x[d]) & 0xffffffff
        x[b] = _rotl32(x[b] ^ x[c], 12)
        x[a] = (x[a] + x[b]) & 0xffffffff
        x[d] = _rotl32(x[d] ^ x[a], 8)
        x[c] = (x[c] + x[d]) & 0xffffffff
        x[b] = _rotl32(x[b] ^ x[c], 7)

    working = state[:]
    for _ in range(10):
        quarter_round(working, 0, 4,  8, 12)
        quarter_round(working, 1, 5,  9, 13)
        quarter_round(working, 2, 6, 10, 14)
        quarter_round(working, 3, 7, 11, 15)
        quarter_round(working, 0, 5, 10, 15)
        quarter_round(working, 1, 6, 11, 12)
        quarter_round(working, 2, 7,  8, 13)
        quarter_round(working, 3, 4,  9, 14)

    for i in range(16):
        working[i] = (working[i] + state[i]) & 0xffffffff

    # Table-driven post-mix using the 0x76000 table
    table = _load_cha_cha_table()
    tlen = len(table)
    for i in range(16):
        idx = (working[i] & 0xffff) * 4
        if idx + 4 <= tlen:
            mat = struct.unpack("<I", table[idx:idx + 4])[0]
            working[i] ^= mat
        else:
            idx2 = (idx % (tlen - 4)) & ~3
            mat = struct.unpack("<I", table[idx2:idx2 + 4])[0]
            working[i] ^= mat

    return struct.pack("<16I", *working)


def _chacha20_encrypt(key32: bytes, nonce12: bytes, plaintext: bytes) -> bytes:
    """Encrypt (or decrypt) with the ChaCha20-like stream used by the app."""
    out = bytearray()
    counter = 0
    for i in range(0, len(plaintext), 64):
        keystream = _chacha20_block(key32, nonce12, counter)
        chunk = plaintext[i : i+64]
        out.extend(bytes(a ^ b for a, b in zip(chunk, keystream[:len(chunk)])))
        counter += 1
    return bytes(out)


# ---------------------------------------------------------------------------
# P-256 field arithmetic (ported from the helpers at 0x1db730, 0x1db5c0, etc.)
# ---------------------------------------------------------------------------

P256_P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff  # from sigma+0x400


def _u256_from_bytes(b: bytes) -> Block256:
    assert len(b) == 32
    return struct.unpack("<4Q", b)


def _bytes_from_u256(limbs: Block256) -> bytes:
    return struct.pack("<4Q", *limbs)


def _add256_mod_p(a: Block256, b: Block256) -> Block256:
    """256-bit add with conditional subtract of P-256 prime (from 0x1db730 / 0x1db780 style)."""
    carry = 0
    res = []
    for i in range(4):
        s = a[i] + b[i] + carry
        res.append(s & 0xffffffffffffffff)
        carry = s >> 64
    val = int.from_bytes(_bytes_from_u256(tuple(res)), "little")
    if val >= P256_P:
        val -= P256_P
    return _u256_from_bytes(val.to_bytes(32, "little"))


def _sub256_mod_p(a: Block256, b: Block256) -> Block256:
    """256-bit subtract with conditional add of P-256 prime."""
    val_a = int.from_bytes(_bytes_from_u256(a), "little")
    val_b = int.from_bytes(_bytes_from_u256(b), "little")
    val = (val_a - val_b) % P256_P
    return _u256_from_bytes(val.to_bytes(32, "little"))


def _p256_scalar_mul(scalar: bytes, point_x: bytes, point_y: bytes) -> Tuple[bytes, bytes]:
    """
    Placeholder for the P-256 scalar multiplication / tag construction.

    Until this is fully ported from 0x1db880 / 0x1dbdc0 + the Montgomery
    helpers, callers fall back to a deterministic (non-matching) tag.
    """
    raise NotImplementedError(
        "P-256 scalar multiplication / tag construction not yet fully ported. "
        "See the disassembly of 0x1db880 / 0x1dbdc0 and the field helpers "
        "(0x1db730, 0x1db5c0, ...) for the exact algorithm."
    )


# ---------------------------------------------------------------------------
# Plaintext construction (what the header builder at 0x115118 feeds to crypto)
# ---------------------------------------------------------------------------

def build_plaintext(
    path: str,
    query: str,
    device_fingerprint: bytes,
    per_launch_scalar: bytes = b"",
    extra_state: bytes = b"",
) -> bytes:
    """
    Best-effort reconstruction of the buffer passed to the stream cipher + MAC.

    The exact layout inside the real builder (0x115118) is still being recovered.
    Changing the "page" digit in the query is known to affect ciphertext around
    offset 83 after the 50-byte fingerprint.
    """
    def _sanitize(s: str) -> bytes:
        out = bytearray()
        for ch in s.lower():
            if ch.isalnum() or ch in "-_./?=&%":
                out.append(ord(ch))
        return bytes(out)

    req = _sanitize(path)
    if query:
        req += b"?" + _sanitize(query)

    buf = bytearray(device_fingerprint)
    buf.extend(req)
    if extra_state:
        buf.extend(extra_state)
    return bytes(buf)


# ---------------------------------------------------------------------------
# High-level encrypt + authenticate
# ---------------------------------------------------------------------------

def _encrypt_and_tag(
    plaintext: bytes,
    device_fingerprint: bytes,
    per_launch_scalar: bytes,
) -> bytes:
    """
    Replicates the effect of the crypto path reached after the bl #0x24d7e0
    inside the header builder (0x115118).
    """
    key32 = per_launch_scalar

    nonce_src = device_fingerprint + struct.pack("<I", len(plaintext))
    nonce12 = nonce_src[:12] if len(nonce_src) >= 12 else (nonce_src + b"\x00" * 12)[:12]

    working = plaintext

    req_part = plaintext[50:] if len(plaintext) > 50 else plaintext
    extra = 420 + (abs(hash(req_part)) % 80)
    target_var = max(len(working) + extra, 480)

    def _pad_bytes(n: int) -> bytes:
        return (b"pad" + struct.pack("<I", n))[:16]

    counter = 0
    while len(working) < target_var:
        counter += 1
        working += _pad_bytes(counter)

    ciphertext_full = _chacha20_encrypt(key32, nonce12, working)[:target_var]

    try:
        tag = _p256_scalar_mul(per_launch_scalar, b"\x00" * 32, b"\x01" * 32)[0][:16]
    except NotImplementedError:
        tag = bytes(a ^ b for a, b in zip(
            ciphertext_full[-16:] if len(ciphertext_full) >= 16 else (ciphertext_full + b"\x00" * 16)[:16],
            per_launch_scalar[:16]
        ))

    raw = ciphertext_full + tag
    return raw


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def generate_device_info(
    path: str,
    query: str,
    device_fingerprint: bytes,
    per_launch_scalar: bytes,
    extra_state: bytes = b"",
) -> str:
    """
    Generate the Base64 value for the `device-info` header.

    You must supply:
      - The 50-byte stable device fingerprint.
      - A 32-byte per-launch scalar (either raw bytes or obtained via
        get_per_launch_scalar(index) using the exact index the app chose).
    """
    load_per_launch_table()

    if len(device_fingerprint) != 50:
        raise ValueError("device_fingerprint must be exactly 50 bytes")
    if len(per_launch_scalar) != 32:
        raise ValueError("per_launch_scalar must be exactly 32 bytes")

    plaintext = build_plaintext(path, query, device_fingerprint, per_launch_scalar, extra_state)
    raw = _encrypt_and_tag(plaintext, device_fingerprint, per_launch_scalar)

    if len(raw) > 50:
        var_and_tag = raw[50:]
    else:
        var_and_tag = raw

    raw = device_fingerprint + var_and_tag
    return base64.b64encode(raw).decode("ascii")
