#!/usr/bin/env python3
"""File Encryptor/Decryptor CLI & Bilingual Interactive Menu."""

from __future__ import annotations

import argparse
import getpass
import sys
from pathlib import Path
from typing import Optional

from encryptor import decrypt_file, encrypt_file, inspect_file


def _resolve_key(key: Optional[str], key_file: Optional[str], prompt_if_missing: bool = True) -> bytes:
    if key is not None and key_file is not None:
        raise ValueError("Provide either -k/--key or -K/--key-file, not both.")
    if key_file is not None:
        key_bytes = Path(key_file).read_bytes()
        if not key_bytes:
            raise ValueError(f"Key file is empty: {key_file}")
        return key_bytes
    if key is not None:
        if not key:
            raise ValueError("Key must not be empty.")
        return key.encode("utf-8")
    if prompt_if_missing:
        entered = getpass.getpass("Enter secret key / Nhap khoa bi mat: ")
        if not entered:
            raise ValueError("Key must not be empty.")
        return entered.encode("utf-8")
    raise ValueError("Encryption key is required (-k/--key or -K/--key-file).")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="file-encryptor-cli",
        description=(
            "File Encryptor/Decryptor CLI - Encrypt & decrypt any text (.txt) or binary file "
            "using Repeating-Key XOR, Keyed Byte Substitution (S-Box), or Combo mode."
        ),
    )
    subparsers = parser.add_subparsers(dest="command", help="Available commands")

    # encrypt
    p_enc = subparsers.add_parser("encrypt", help="Encrypt a text or binary file")
    p_enc.add_argument("-i", "--input", required=True, help="Path to input file")
    p_enc.add_argument(
        "-o",
        "--output",
        help="Path to encrypted output file (default: <input>.enc)",
    )
    p_enc.add_argument(
        "-a",
        "--algorithm",
        choices=["xor", "sub", "combo"],
        default="xor",
        help="Encryption algorithm: xor, sub (byte substitution), or combo (default: xor)",
    )
    p_enc.add_argument("-k", "--key", help="Secret key string (prompts securely if omitted)")
    p_enc.add_argument("-K", "--key-file", help="Path to a binary/text key file")
    p_enc.add_argument(
        "--raw",
        action="store_true",
        help="Output raw transformed bytes without FENC metadata/integrity header",
    )
    p_enc.add_argument("-f", "--force", action="store_true", help="Overwrite output file if it exists")

    # decrypt
    p_dec = subparsers.add_parser("decrypt", help="Decrypt an encrypted file")
    p_dec.add_argument("-i", "--input", required=True, help="Path to encrypted file")
    p_dec.add_argument("-o", "--output", required=True, help="Path to decrypted output file")
    p_dec.add_argument(
        "-a",
        "--algorithm",
        choices=["xor", "sub", "combo"],
        default=None,
        help="Algorithm (auto-detected from header unless --raw is used)",
    )
    p_dec.add_argument("-k", "--key", help="Secret key string (prompts securely if omitted)")
    p_dec.add_argument("-K", "--key-file", help="Path to a binary/text key file")
    p_dec.add_argument(
        "--raw",
        action="store_true",
        help="Decrypt raw bytes without FENC header (requires -a/--algorithm)",
    )
    p_dec.add_argument("-f", "--force", action="store_true", help="Overwrite output file if it exists")

    # inspect
    p_ins = subparsers.add_parser("inspect", help="Inspect header metadata of an encrypted file")
    p_ins.add_argument("-i", "--input", required=True, help="Path to encrypted file")

    return parser


def run_cli(args: argparse.Namespace) -> int:
    if args.command == "encrypt":
        out_path = args.output or f"{args.input}.enc"
        key_bytes = _resolve_key(args.key, args.key_file)
        info = encrypt_file(
            input_path=args.input,
            output_path=out_path,
            key=key_bytes,
            algorithm=args.algorithm,
            raw=args.raw,
            force=args.force,
        )
        print("[OK] File encrypted successfully / Ma hoa file thanh cong!")
        print(f"  Input      : {info['input']}")
        print(f"  Output     : {info['output']} ({info['output_size']} bytes)")
        print(f"  Algorithm  : {info['algorithm']} ({'raw' if info['raw'] else 'FENC header + SHA-256'})")
        if info["sha256"]:
            print(f"  SHA-256    : {info['sha256']}")
        return 0

    if args.command == "decrypt":
        key_bytes = _resolve_key(args.key, args.key_file)
        info = decrypt_file(
            input_path=args.input,
            output_path=args.output,
            key=key_bytes,
            algorithm=args.algorithm,
            raw=args.raw,
            force=args.force,
        )
        print("[OK] File decrypted successfully / Giai ma file thanh cong!")
        print(f"  Input      : {info['input']}")
        print(f"  Output     : {info['output']} ({info['bytes_processed']} bytes)")
        print(f"  Algorithm  : {info['algorithm']}")
        print(f"  Integrity  : {'VERIFIED (SHA-256 matched)' if info['verified'] else 'Raw mode (unverified)'}")
        return 0

    if args.command == "inspect":
        info = inspect_file(args.input)
        print(f"File       : {info['file']}")
        print(f"Total Size : {info['total_size']} bytes")
        if info["has_fenc_header"]:
            print("Format     : FENC Encrypted File")
            print(f"Version    : {info['version']}")
            print(f"Algorithm  : {info['algorithm']}")
            print(f"Payload    : {info['payload_size']} bytes")
            print(f"SHA-256    : {info['original_sha256']}")
        else:
            print("Format     : No FENC header detected (plain or --raw encrypted file)")
        return 0

    return 1


def interactive_menu() -> None:
    """Launch bilingual interactive terminal menu."""
    banner = """
================================================================
   FILE ENCRYPTOR / DECRYPTOR CLI | MA HOA & GIAI MA FILE
================================================================
  1. Encrypt File / Ma hoa file (.txt hoac nhi phan bat ky)
  2. Decrypt File / Giai ma file
  3. Inspect Encrypted File / Xem thong tin file da ma hoa
  0. Exit / Thoat
================================================================
"""
    while True:
        print(banner)
        choice = input("Choose / Chon [0-3]: ").strip()

        if choice == "0":
            print("Goodbye! / Tam biet!")
            break

        try:
            if choice == "1":
                in_file = input("Input file / File goc: ").strip().strip('"')
                out_file = input(f"Output file / File xuat (mac dinh: {in_file}.enc): ").strip().strip('"')
                if not out_file:
                    out_file = f"{in_file}.enc"
                algo = input("Algorithm [xor / sub / combo] (default: xor): ").strip().lower() or "xor"
                raw_choice = input("Raw mode (no header)? / Che do raw khong header? [y/N]: ").strip().lower()
                force_choice = input("Overwrite if exists? / Ghi de neu file da ton tai? [y/N]: ").strip().lower()
                key = getpass.getpass("Secret key / Khoa bi mat: ").encode("utf-8")

                info = encrypt_file(
                    in_file,
                    out_file,
                    key=key,
                    algorithm=algo,
                    raw=(raw_choice == "y"),
                    force=(force_choice == "y"),
                )
                print(f"\n[OK] Encrypted -> {info['output']} ({info['output_size']} bytes, algo={info['algorithm']})\n")

            elif choice == "2":
                in_file = input("Encrypted file / File da ma hoa: ").strip().strip('"')
                out_file = input("Output file / File giai ma: ").strip().strip('"')
                raw_choice = input("Was it encrypted in --raw mode? [y/N]: ").strip().lower()
                raw = raw_choice == "y"
                algo = None
                if raw:
                    algo = input("Algorithm [xor / sub / combo]: ").strip().lower()
                force_choice = input("Overwrite if exists? / Ghi de neu file da ton tai? [y/N]: ").strip().lower()
                key = getpass.getpass("Secret key / Khoa bi mat: ").encode("utf-8")

                info = decrypt_file(
                    in_file,
                    out_file,
                    key=key,
                    algorithm=algo,
                    raw=raw,
                    force=(force_choice == "y"),
                )
                status = "SHA-256 verified" if info["verified"] else "raw mode"
                print(f"\n[OK] Decrypted -> {info['output']} ({info['bytes_processed']} bytes, {status})\n")

            elif choice == "3":
                in_file = input("File path / Duong dan file: ").strip().strip('"')
                info = inspect_file(in_file)
                print()
                for k, v in info.items():
                    print(f"  {k}: {v}")
                print()

            else:
                print("Invalid choice. Please enter 0-3.")
        except Exception as exc:
            print(f"\n[Error / Loi]: {exc}\n")


def main() -> int:
    if len(sys.argv) == 1:
        interactive_menu()
        return 0

    parser = build_parser()
    args = parser.parse_args()
    if not args.command:
        parser.print_help()
        return 1

    try:
        return run_cli(args)
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
