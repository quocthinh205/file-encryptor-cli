"""File Encryptor/Decryptor CLI - Core encryption package."""

from .algorithms import (
    ALGORITHM_IDS,
    ID_TO_ALGORITHM,
    build_substitution_tables,
    transform_chunk,
)
from .processor import (
    HEADER_MAGIC,
    decrypt_file,
    encrypt_file,
    inspect_file,
)

__all__ = [
    "ALGORITHM_IDS",
    "ID_TO_ALGORITHM",
    "HEADER_MAGIC",
    "build_substitution_tables",
    "transform_chunk",
    "encrypt_file",
    "decrypt_file",
    "inspect_file",
]
