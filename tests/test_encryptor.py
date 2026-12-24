"""Unit tests for File Encryptor/Decryptor CLI."""

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from encryptor import build_substitution_tables, decrypt_file, encrypt_file, inspect_file


class TestFileEncryptor(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmpdir.name)

    def tearDown(self) -> None:
        self._tmpdir.cleanup()

    def test_substitution_table_is_bijective(self) -> None:
        fwd, inv = build_substitution_tables(b"strong-key-123")
        self.assertEqual(len(fwd), 256)
        self.assertEqual(len(set(fwd)), 256)
        # Round-trip every possible byte value 0x00..0xFF
        all_bytes = bytes(range(256))
        self.assertEqual(all_bytes.translate(fwd).translate(inv), all_bytes)

    def test_text_file_all_algorithms_with_header(self) -> None:
        src = self.tmp / "sample.txt"
        content = "Xin chào Việt Nam! Hello World 2026 🔐\nLine 2: 1234567890"
        src.write_text(content, encoding="utf-8")

        for algo in ("xor", "sub", "combo"):
            enc = self.tmp / f"sample_{algo}.enc"
            dec = self.tmp / f"sample_{algo}_dec.txt"
            encrypt_file(src, enc, key=b"my-secret-key", algorithm=algo)

            # Encrypted payload must differ from plaintext
            self.assertNotEqual(enc.read_bytes(), src.read_bytes())

            # Inspect header detects correct algorithm
            meta = inspect_file(enc)
            self.assertTrue(meta["has_fenc_header"])
            self.assertEqual(meta["algorithm"], algo)

            # Decrypt auto-detects algorithm and verifies SHA-256
            res = decrypt_file(enc, dec, key=b"my-secret-key")
            self.assertTrue(res["verified"])
            self.assertEqual(res["algorithm"], algo)
            self.assertEqual(dec.read_text(encoding="utf-8"), content)

    def test_large_binary_file_streaming_chunks(self) -> None:
        src = self.tmp / "binary.bin"
        # 180 KiB binary data covering all 256 byte values (> 2 streaming chunks)
        payload = bytes(range(256)) * 720
        src.write_bytes(payload)

        for algo in ("xor", "sub", "combo"):
            enc = self.tmp / f"binary_{algo}.enc"
            dec = self.tmp / f"binary_{algo}_out.bin"
            encrypt_file(src, enc, key=b"bin-key-!@#", algorithm=algo, chunk_size=16384)
            decrypt_file(enc, dec, key=b"bin-key-!@#", chunk_size=16384)
            self.assertEqual(dec.read_bytes(), payload)

    def test_raw_mode_roundtrip(self) -> None:
        src = self.tmp / "raw.bin"
        payload = bytes(range(256)) * 10
        src.write_bytes(payload)

        for algo in ("xor", "sub", "combo"):
            enc = self.tmp / f"raw_{algo}.bin"
            dec = self.tmp / f"raw_{algo}_dec.bin"
            encrypt_file(src, enc, key=b"rawkey", algorithm=algo, raw=True)
            # Raw mode produces exact same byte length
            self.assertEqual(enc.stat().st_size, len(payload))
            self.assertFalse(inspect_file(enc)["has_fenc_header"])

            decrypt_file(enc, dec, key=b"rawkey", algorithm=algo, raw=True)
            self.assertEqual(dec.read_bytes(), payload)

    def test_wrong_key_rejected_in_header_mode(self) -> None:
        src = self.tmp / "secret.txt"
        src.write_text("Top secret data!", encoding="utf-8")
        enc = self.tmp / "secret.enc"
        dec = self.tmp / "secret_wrong.txt"

        encrypt_file(src, enc, key=b"correct-key", algorithm="combo")
        with self.assertRaises(ValueError):
            decrypt_file(enc, dec, key=b"wrong-key")
        # Ensure failed decryption cleans up and does not leave a corrupt output file
        self.assertFalse(dec.exists())

    def test_safety_guards(self) -> None:
        src = self.tmp / "guard.txt"
        src.write_text("hello", encoding="utf-8")
        out = self.tmp / "guard.enc"
        out.write_bytes(b"existing")

        # Cannot overwrite input in-place
        with self.assertRaises(ValueError):
            encrypt_file(src, src, key=b"k")

        # Cannot overwrite existing output without force=True
        with self.assertRaises(FileExistsError):
            encrypt_file(src, out, key=b"k", force=False)

        # Empty key rejected
        with self.assertRaises(ValueError):
            encrypt_file(src, self.tmp / "new.enc", key=b"")

    def test_cli_end_to_end(self) -> None:
        repo_root = Path(__file__).resolve().parent.parent
        main_py = repo_root / "main.py"
        src = self.tmp / "cli.txt"
        enc = self.tmp / "cli.enc"
        dec = self.tmp / "cli_dec.txt"
        src.write_text("CLI test payload 2026!", encoding="utf-8")

        r_enc = subprocess.run(
            [sys.executable, str(main_py), "encrypt", "-i", str(src), "-o", str(enc), "-k", "cli-key", "-a", "sub"],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("File encrypted successfully", r_enc.stdout)

        r_ins = subprocess.run(
            [sys.executable, str(main_py), "inspect", "-i", str(enc)],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("Algorithm  : sub", r_ins.stdout)

        r_dec = subprocess.run(
            [sys.executable, str(main_py), "decrypt", "-i", str(enc), "-o", str(dec), "-k", "cli-key"],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("VERIFIED", r_dec.stdout)
        self.assertEqual(dec.read_text(encoding="utf-8"), "CLI test payload 2026!")


if __name__ == "__main__":
    unittest.main()
