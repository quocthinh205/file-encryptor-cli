"""Streaming file encryptor/decryptor with optional integrity header."""

from __future__ import annotations

import hashlib
import os
import tempfile
from pathlib import Path
from typing import Dict

from .algorithms import (
    ALGORITHM_IDS,
    ID_TO_ALGORITHM,
    build_substitution_tables,
    transform_chunk,
    validate_key,
)

HEADER_MAGIC = b"FENC"
HEADER_VERSION = 1
HEADER_SIZE = 4 + 1 + 1 + 32  # magic(4) + version(1) + algo_id(1) + sha256(32) = 38 bytes
DEFAULT_CHUNK_SIZE = 65536  # 64 KiB


def _sha256_file(path: Path, chunk_size: int = DEFAULT_CHUNK_SIZE) -> bytes:
    """Compute SHA-256 digest of a file in streaming chunks."""
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(chunk_size)
            if not chunk:
                break
            digest.update(chunk)
    return digest.digest()


def _validate_paths(input_path: Path, output_path: Path, force: bool) -> None:
    if not input_path.is_file():
        raise FileNotFoundError(f"Input file not found: {input_path}")
    if input_path.resolve() == output_path.resolve():
        raise ValueError("Output path must be different from input path.")
    if output_path.exists() and not force:
        raise FileExistsError(
            f"Output file already exists: {output_path}. Use --force to overwrite."
        )


def encrypt_file(
    input_path: str | Path,
    output_path: str | Path,
    key: bytes,
    algorithm: str = "xor",
    raw: bool = False,
    force: bool = False,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> Dict[str, object]:
    """Encrypt any text or binary file in streaming chunks and write to output_path."""
    validate_key(key)
    algo = algorithm.lower()
    if algo not in ALGORITHM_IDS:
        raise ValueError(f"Unsupported algorithm '{algorithm}'. Choose from: xor, sub, combo.")

    in_path = Path(input_path)
    out_path = Path(output_path)
    _validate_paths(in_path, out_path, force=force)
    out_path.parent.mkdir(parents=True, exist_ok=True)

    sub_tables = build_substitution_tables(key) if algo in ("sub", "combo") else None
    plaintext_hash = _sha256_file(in_path, chunk_size=chunk_size) if not raw else b""

    bytes_processed = 0
    with in_path.open("rb") as fin, out_path.open("wb") as fout:
        if not raw:
            header = (
                HEADER_MAGIC
                + bytes([HEADER_VERSION, ALGORITHM_IDS[algo]])
                + plaintext_hash
            )
            fout.write(header)

        offset = 0
        while True:
            chunk = fin.read(chunk_size)
            if not chunk:
                break
            transformed = transform_chunk(
                chunk,
                key=key,
                algorithm=algo,
                decrypt=False,
                offset=offset,
                sub_tables=sub_tables,
            )
            fout.write(transformed)
            offset += len(chunk)
            bytes_processed += len(chunk)

    return {
        "input": str(in_path),
        "output": str(out_path),
        "algorithm": algo,
        "raw": raw,
        "bytes_processed": bytes_processed,
        "output_size": out_path.stat().st_size,
        "sha256": plaintext_hash.hex() if plaintext_hash else None,
    }


def decrypt_file(
    input_path: str | Path,
    output_path: str | Path,
    key: bytes,
    algorithm: str | None = None,
    raw: bool = False,
    force: bool = False,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> Dict[str, object]:
    """Decrypt an encrypted file (header-verified by default, or --raw mode)."""
    validate_key(key)
    in_path = Path(input_path)
    out_path = Path(output_path)
    _validate_paths(in_path, out_path, force=force)
    out_path.parent.mkdir(parents=True, exist_ok=True)

    expected_hash: bytes | None = None
    data_start = 0

    with in_path.open("rb") as fin:
        if raw:
            if not algorithm:
                raise ValueError("Algorithm (-a/--algorithm) is required when using --raw mode.")
            algo = algorithm.lower()
            if algo not in ALGORITHM_IDS:
                raise ValueError(f"Unsupported algorithm '{algorithm}'. Choose from: xor, sub, combo.")
        else:
            header = fin.read(HEADER_SIZE)
            if len(header) < HEADER_SIZE or header[:4] != HEADER_MAGIC:
                raise ValueError(
                    "Invalid encrypted file header (missing FENC magic). "
                    "If the file was encrypted in raw mode, pass --raw and -a/--algorithm."
                )
            version = header[4]
            if version != HEADER_VERSION:
                raise ValueError(f"Unsupported header version: {version}")
            algo_id = header[5]
            if algo_id not in ID_TO_ALGORITHM:
                raise ValueError(f"Unknown algorithm ID in header: {algo_id}")
            algo = ID_TO_ALGORITHM[algo_id]
            if algorithm and algorithm.lower() != algo:
                raise ValueError(
                    f"Algorithm mismatch: file header specifies '{algo}', but '{algorithm}' was requested."
                )
            expected_hash = header[6:HEADER_SIZE]
            data_start = HEADER_SIZE

        sub_tables = build_substitution_tables(key) if algo in ("sub", "combo") else None

        # Write to a temporary file first so failed integrity checks never leave corrupt output
        fd, temp_name = tempfile.mkstemp(dir=str(out_path.parent), prefix=".fenc_tmp_")
        temp_path = Path(temp_name)
        bytes_processed = 0
        actual_hasher = hashlib.sha256()

        try:
            with os.fdopen(fd, "wb") as fout:
                fin.seek(data_start)
                offset = 0
                while True:
                    chunk = fin.read(chunk_size)
                    if not chunk:
                        break
                    recovered = transform_chunk(
                        chunk,
                        key=key,
                        algorithm=algo,
                        decrypt=True,
                        offset=offset,
                        sub_tables=sub_tables,
                    )
                    fout.write(recovered)
                    actual_hasher.update(recovered)
                    offset += len(chunk)
                    bytes_processed += len(chunk)

            if expected_hash is not None and actual_hasher.digest() != expected_hash:
                raise ValueError(
                    "Integrity check failed (SHA-256 mismatch): wrong key or corrupted file."
                )

            temp_path.replace(out_path)
        except Exception:
            if temp_path.exists():
                temp_path.unlink()
            raise

    return {
        "input": str(in_path),
        "output": str(out_path),
        "algorithm": algo,
        "raw": raw,
        "verified": expected_hash is not None,
        "bytes_processed": bytes_processed,
        "sha256": actual_hasher.hexdigest(),
    }


def inspect_file(input_path: str | Path) -> Dict[str, object]:
    """Read metadata header from an encrypted FENC file without decrypting it."""
    in_path = Path(input_path)
    if not in_path.is_file():
        raise FileNotFoundError(f"File not found: {in_path}")

    total_size = in_path.stat().st_size
    with in_path.open("rb") as fh:
        header = fh.read(HEADER_SIZE)

    if len(header) < HEADER_SIZE or header[:4] != HEADER_MAGIC:
        return {
            "file": str(in_path),
            "has_fenc_header": False,
            "total_size": total_size,
        }

    version = header[4]
    algo_id = header[5]
    algo = ID_TO_ALGORITHM.get(algo_id, f"unknown({algo_id})")
    expected_sha256 = header[6:HEADER_SIZE].hex()

    return {
        "file": str(in_path),
        "has_fenc_header": True,
        "version": version,
        "algorithm": algo,
        "payload_size": total_size - HEADER_SIZE,
        "total_size": total_size,
        "original_sha256": expected_sha256,
    }
