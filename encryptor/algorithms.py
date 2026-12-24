"""Streaming byte-level encryption algorithms: XOR, Keyed Byte Substitution, and Combo."""

from __future__ import annotations

import hashlib
from typing import Dict, Tuple

ALGORITHM_IDS: Dict[str, int] = {
    "xor": 1,
    "sub": 2,
    "combo": 3,
}

ID_TO_ALGORITHM: Dict[int, str] = {v: k for k, v in ALGORITHM_IDS.items()}


def validate_key(key: bytes) -> None:
    """Ensure the encryption key is non-empty."""
    if not key:
        raise ValueError("Encryption key must not be empty.")


def xor_chunk(chunk: bytes, key: bytes, offset: int = 0) -> bytes:
    """Apply repeating-key XOR to a chunk starting at the given stream byte offset."""
    validate_key(key)
    key_len = len(key)
    return bytes(b ^ key[(offset + i) % key_len] for i, b in enumerate(chunk))


def _deterministic_prng_bytes(seed_key: bytes, count: int) -> bytes:
    """Generate deterministic pseudo-random bytes from SHA-256(seed_key || counter)."""
    out = bytearray()
    counter = 0
    while len(out) < count:
        digest = hashlib.sha256(seed_key + counter.to_bytes(4, "big")).digest()
        out.extend(digest)
        counter += 1
    return bytes(out[:count])


def build_substitution_tables(key: bytes) -> Tuple[bytes, bytes]:
    """Build deterministic bijective 256-byte forward & inverse S-Box lookup tables."""
    validate_key(key)
    sbox = list(range(256))
    # Fisher-Yates shuffle driven by SHA-256 counter stream (cross-platform deterministic)
    rand_stream = _deterministic_prng_bytes(key, 256 * 4)
    for i in range(255, 0, -1):
        rand_int = int.from_bytes(rand_stream[(255 - i) * 4 : (256 - i) * 4], "big")
        j = rand_int % (i + 1)
        sbox[i], sbox[j] = sbox[j], sbox[i]

    inv_sbox = [0] * 256
    for original_byte, mapped_byte in enumerate(sbox):
        inv_sbox[mapped_byte] = original_byte

    return bytes(sbox), bytes(inv_sbox)


def substitute_chunk(chunk: bytes, table: bytes) -> bytes:
    """Apply a 256-byte substitution lookup table at C speed via bytes.translate."""
    return chunk.translate(table)


def transform_chunk(
    chunk: bytes,
    key: bytes,
    algorithm: str,
    decrypt: bool = False,
    offset: int = 0,
    sub_tables: Tuple[bytes, bytes] | None = None,
) -> bytes:
    """Transform a byte chunk using 'xor', 'sub' (byte substitution), or 'combo' (XOR + sub)."""
    algo = algorithm.lower()
    if algo not in ALGORITHM_IDS:
        raise ValueError(f"Unsupported algorithm '{algorithm}'. Choose from: xor, sub, combo.")

    validate_key(key)

    if algo == "xor":
        return xor_chunk(chunk, key, offset=offset)

    forward_table, inverse_table = sub_tables if sub_tables is not None else build_substitution_tables(key)

    if algo == "sub":
        return substitute_chunk(chunk, inverse_table if decrypt else forward_table)

    # combo: encrypt = XOR then Byte Substitution; decrypt = Inverse Substitution then XOR
    if decrypt:
        unsub = substitute_chunk(chunk, inverse_table)
        return xor_chunk(unsub, key, offset=offset)
    xored = xor_chunk(chunk, key, offset=offset)
    return substitute_chunk(xored, forward_table)
