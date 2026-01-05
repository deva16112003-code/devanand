#!/usr/bin/env python3
"""
fernet_tool.py

Simple command-line utility for generating a Fernet key, encrypting and decrypting text or files.

Features:
- safer key file handling with clear errors
- options to encrypt/decrypt text or files
- save encrypted output to file
- basic exception handling (invalid token, file errors)
- minimal dependencies: cryptography (Fernet)
"""

from cryptography.fernet import Fernet, InvalidToken
import sys
from pathlib import Path
import argparse

DEFAULT_KEY_PATH = Path("secret.key")


def generate_key(path: Path = DEFAULT_KEY_PATH) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    key = Fernet.generate_key()
    path.write_bytes(key)
    print(f"🔐 Key generated and saved to: {path}")
    return path


def load_key(path: Path = DEFAULT_KEY_PATH) -> bytes:
    try:
        return path.read_bytes()
    except FileNotFoundError:
        raise FileNotFoundError(f"Key file not found at {path}. Generate a key first.")


def encrypt_bytes(data: bytes, key_path: Path = DEFAULT_KEY_PATH) -> bytes:
    key = load_key(key_path)
    f = Fernet(key)
    return f.encrypt(data)


def decrypt_bytes(token: bytes, key_path: Path = DEFAULT_KEY_PATH) -> bytes:
    key = load_key(key_path)
    f = Fernet(key)
    try:
        return f.decrypt(token)
    except InvalidToken as e:
        raise InvalidToken("Failed to decrypt: invalid token or wrong key.") from e


def encrypt_text(text: str, key_path: Path = DEFAULT_KEY_PATH) -> bytes:
    return encrypt_bytes(text.encode("utf-8"), key_path)


def decrypt_text(token_text: str, key_path: Path = DEFAULT_KEY_PATH) -> str:
    token = token_text.encode("utf-8")
    return decrypt_bytes(token, key_path).decode("utf-8")


def encrypt_file(input_path: Path, output_path: Path, key_path: Path = DEFAULT_KEY_PATH) -> None:
    data = input_path.read_bytes()
    encrypted = encrypt_bytes(data, key_path)
    output_path.write_bytes(encrypted)
    print(f"🔒 Encrypted {input_path} -> {output_path}")


def decrypt_file(input_path: Path, output_path: Path, key_path: Path = DEFAULT_KEY_PATH) -> None:
    token = input_path.read_bytes()
    decrypted = decrypt_bytes(token, key_path)
    output_path.write_bytes(decrypted)
    print(f"🔓 Decrypted {input_path} -> {output_path}")


def main():
    parser = argparse.ArgumentParser(description="Fernet text/file encrypt/decrypt tool")
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub_gen = sub.add_parser("generate", help="Generate a new Fernet key")
    sub_gen.add_argument("--out", "-o", type=Path, default=DEFAULT_KEY_PATH, help="Path to save the key")

    sub_enc = sub.add_parser("encrypt", help="Encrypt text or file")
    sub_enc.add_argument("--text", "-t", type=str, help="Text to encrypt")
    sub_enc.add_argument("--infile", "-i", type=Path, help="File to encrypt")
    sub_enc.add_argument("--outfile", "-o", type=Path, help="File to write encrypted output to")
    sub_enc.add_argument("--key", "-k", type=Path, default=DEFAULT_KEY_PATH, help="Key file path")

    sub_dec = sub.add_parser("decrypt", help="Decrypt text or file")
    sub_dec.add_argument("--text", "-t", type=str, help="Encrypted token (as string) to decrypt")
    sub_dec.add_argument("--infile", "-i", type=Path, help="File containing encrypted bytes")
    sub_dec.add_argument("--outfile", "-o", type=Path, help="File to write decrypted output to")
    sub_dec.add_argument("--key", "-k", type=Path, default=DEFAULT_KEY_PATH, help="Key file path")

    args = parser.parse_args()

    try:
        if args.cmd == "generate":
            generate_key(args.out)

        elif args.cmd == "encrypt":
            if args.text:
                encrypted = encrypt_text(args.text, args.key)
                if args.outfile:
                    args.outfile.write_bytes(encrypted)
                    print(f"🔒 Encrypted text written to {args.outfile}")
                else:
                    print("🔒 Encrypted Text:\n", encrypted.decode("utf-8"))
            elif args.infile:
                if not args.outfile:
                    parser.error("When encrypting a file, --outfile is required")
                encrypt_file(args.infile, args.outfile, args.key)
            else:
                parser.error("Provide --text or --infile to encrypt")

        elif args.cmd == "decrypt":
            if args.text:
                try:
                    decrypted = decrypt_text(args.text, args.key)
                    print("🔓 Decrypted Text:\n", decrypted)
                except InvalidToken as e:
                    print("❌ Decryption failed:", e)
            elif args.infile:
                if not args.outfile:
                    parser.error("When decrypting a file, --outfile is required")
                try:
                    decrypt_file(args.infile, args.outfile, args.key)
                except InvalidToken as e:
                    print("❌ Decryption failed:", e)
            else:
                parser.error("Provide --text or --infile to decrypt")

    except FileNotFoundError as e:
        print("❌", e)
        sys.exit(1)


if __name__ == "__main__":
    main()
