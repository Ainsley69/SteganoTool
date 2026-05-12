#!/usr/bin/env python3
from __future__ import annotations
import argparse
import math
import os
import struct
import sys
import tempfile
from pathlib import Path
from typing import Tuple
import numpy as np
from PIL import Image
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAGIC = b"STEG0"
VERSION = 1
FIXED_FMT = ">BBBBHQ"
FIXED_LEN = 1 + 1 + 1 + 1 + 2 + 8


def derive_key(passphrase: str, salt: bytes, n: int = 2**14, r: int = 8, p: int = 1, length: int = 32) -> bytes:
    return Scrypt(salt=salt, length=length, n=n, r=r, p=p).derive(passphrase.encode("utf-8"))


def aes_gcm_encrypt(plaintext: bytes, passphrase: str, salt: bytes, nonce: bytes, aad: bytes = b"") -> bytes:
    return AESGCM(derive_key(passphrase, salt)).encrypt(nonce, plaintext, aad)


def aes_gcm_decrypt(ciphertext: bytes, passphrase: str, salt: bytes, nonce: bytes, aad: bytes = b"") -> bytes:
    return AESGCM(derive_key(passphrase, salt)).decrypt(nonce, ciphertext, aad)


def bytes_to_bits(data: bytes) -> np.ndarray:
    return np.unpackbits(np.frombuffer(data, dtype=np.uint8)).astype(np.uint8)


def bits_to_bytes(bits: np.ndarray) -> bytes:
    if bits.size % 8:
        bits = np.concatenate([bits, np.zeros(8 - (bits.size % 8), dtype=np.uint8)])
    return np.packbits(bits).tobytes()


def load_image_rgb(path: Path) -> np.ndarray:
    with Image.open(path) as img:
        if img.mode != "RGB":
            img = img.convert("RGB")
        return np.array(img)


def save_image(arr: np.ndarray, out_path: Path) -> None:
    Image.fromarray(arr.astype(np.uint8), mode="RGB").save(out_path)


def calc_capacity_bits(img_arr: np.ndarray) -> int:
    h, w, c = img_arr.shape
    if c < 3:
        raise ValueError("Image must have 3 channels (RGB).")
    return h * w * 3


def embed_bits_into_image(img_arr: np.ndarray, bits: np.ndarray) -> np.ndarray:
    cap = calc_capacity_bits(img_arr)
    if bits.size > cap:
        raise ValueError(f"Not enough capacity: need {bits.size} bits, have {cap} bits.")
    out = img_arr.copy()
    stream = out.reshape(-1, 3)[:, :3].reshape(-1)
    stream[:bits.size] = (stream[:bits.size] & 0xFE) | bits
    return out


def extract_bits_from_image(img_arr: np.ndarray, num_bits: int) -> np.ndarray:
    cap = calc_capacity_bits(img_arr)
    if num_bits > cap:
        raise ValueError(f"Requested {num_bits} bits but image capacity is {cap}.")
    return (img_arr.reshape(-1, 3)[:, :3].reshape(-1) & 1).astype(np.uint8)[:num_bits]


def build_header(filename: str, salt: bytes, nonce: bytes, ciphertext: bytes) -> bytes:
    name_b = filename.encode("utf-8")
    salt_len = len(salt)
    nonce_len = len(nonce)
    name_len = len(name_b)
    ct_len = len(ciphertext)
    if salt_len > 255 or nonce_len > 255:
        raise ValueError("Salt/nonce too long.")
    if name_len > 65535:
        raise ValueError("Filename too long.")
    fixed = struct.pack(FIXED_FMT, VERSION, salt_len, nonce_len, 0, name_len, ct_len)
    return MAGIC + fixed + salt + nonce + name_b


def parse_header(blob: bytes):
    if not blob.startswith(MAGIC):
        raise ValueError("Invalid magic")
    off = len(MAGIC)
    if len(blob) < off + FIXED_LEN:
        raise ValueError("Header too short")
    version, salt_len, nonce_len, _flags, name_len, ct_len = struct.unpack(FIXED_FMT, blob[off:off+FIXED_LEN])
    off += FIXED_LEN
    need = off + salt_len + nonce_len + name_len
    if len(blob) < need:
        raise ValueError("Header incomplete")
    salt = blob[off:off+salt_len]; off += salt_len
    nonce = blob[off:off+nonce_len]; off += nonce_len
    name_b = blob[off:off+name_len]; off += name_len
    return version, salt_len, nonce_len, name_len, ct_len, salt, nonce, name_b.decode("utf-8"), off


def embed(cover_path: Path, secret_path: Path, out_path: Path, passphrase: str, salt_len: int = 16, nonce_len: int = 12):
    if nonce_len != 12:
        raise ValueError("AES-GCM nonce must be 12 bytes (96 bits).")
    cover_arr = load_image_rgb(cover_path)
    plaintext = Path(secret_path).read_bytes()
    salt = os.urandom(salt_len)
    nonce = os.urandom(nonce_len)
    aad = MAGIC + bytes([VERSION])
    ciphertext = aes_gcm_encrypt(plaintext, passphrase, salt, nonce, aad=aad)
    payload = build_header(Path(secret_path).name, salt, nonce, ciphertext) + ciphertext
    bits = bytes_to_bits(payload)
    cap = calc_capacity_bits(cover_arr)
    need_px = math.ceil(bits.size / 3)
    print(f"[*] Payload bytes: {len(payload)} | bits: {bits.size}")
    print(f"[*] Image capacity: {cap} bits (~{cap//3} pixels)")
    print(f"[*] Required pixels: {need_px}")
    out_arr = embed_bits_into_image(cover_arr, bits)
    if out_path.suffix.lower() not in {".png", ".bmp"}:
        out_path = out_path.with_suffix(".png")
    save_image(out_arr, out_path)
    print(f"[+] Stego image written to {out_path}")


def extract(stego_path: Path, out_dir: Path, passphrase: str):
    stego_arr = load_image_rgb(stego_path)
    pre = len(MAGIC) + FIXED_LEN
    prefix = bits_to_bytes(extract_bits_from_image(stego_arr, pre * 8))[:pre]
    if not (len(prefix) == pre and prefix.startswith(MAGIC)):
        raise ValueError("Invalid or too short header")
    off = len(MAGIC)
    version, salt_len, nonce_len, _flags, name_len, ct_len = struct.unpack(FIXED_FMT, prefix[off:off+FIXED_LEN])
    if version != VERSION:
        raise ValueError("Unsupported version")
    total_header_len = len(MAGIC) + FIXED_LEN + salt_len + nonce_len + name_len
    total_payload_len = total_header_len + ct_len
    payload = bits_to_bytes(extract_bits_from_image(stego_arr, total_payload_len * 8))[:total_payload_len]
    _, _, _, _, ct_len2, salt, nonce, name, offset = parse_header(payload)
    if ct_len2 != ct_len:
        raise ValueError("Ciphertext length mismatch")
    aad = MAGIC + bytes([VERSION])
    try:
        plaintext = aes_gcm_decrypt(payload[offset:offset+ct_len], passphrase, salt, nonce, aad=aad)
    except Exception:
        raise ValueError("Decryption failed — wrong passphrase or data corrupted.")
    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = out_dir / name
    i = 1
    base = out_path.stem
    suf = out_path.suffix
    while out_path.exists():
        out_path = out_dir / f"{base}({i}){suf}"
        i += 1
    out_path.write_bytes(plaintext)
    print(f"[+] Extracted and decrypted to {out_path}")


def human_readable_capacity(img_path: Path) -> str:
    arr = load_image_rgb(img_path)
    bits = calc_capacity_bits(arr)
    bytes_cap = bits // 8
    mb = bytes_cap / (1024 * 1024)
    return f"{bits} bits (~{bytes_cap} bytes, {mb:.2f} MiB)"


def run_selftests() -> int:
    with tempfile.TemporaryDirectory() as td:
        temp = Path(td)
        cover = temp / "cover.png"
        secret = temp / "secret.txt"
        stego = temp / "stego.png"
        outdir = temp / "out"
        Image.new("RGB", (64, 64), (127, 127, 127)).save(cover)
        secret.write_text("hello-stego")
        embed(cover, secret, stego, "pass123")
        extract(stego, outdir, "pass123")
        recovered = next(outdir.iterdir())
        assert recovered.read_text() == "hello-stego"
        try:
            extract(stego, outdir, "wrong")
            raise AssertionError("Expected decryption failure")
        except ValueError:
            pass
        small = temp / "small.png"
        Image.new("RGB", (8, 8), (0, 0, 0)).save(small)
        try:
            embed(small, secret, temp / "x.png", "pass123")
            raise AssertionError("Expected capacity failure")
        except ValueError:
            pass
    print("[OK] Selftests passed")
    return 0


def main():
    parser = argparse.ArgumentParser(description="AES-LSB Steganography Tool (AES-256-GCM + scrypt)", add_help=True)
    sub = parser.add_subparsers(dest="cmd")

    p_embed = sub.add_parser("embed")
    p_embed.add_argument("--cover", required=True, type=Path)
    p_embed.add_argument("--secret", required=True, type=Path)
    p_embed.add_argument("--out", required=True, type=Path)
    p_embed.add_argument("--passphrase", required=True)
    p_embed.add_argument("--salt-len", type=int, default=16)
    p_embed.add_argument("--nonce-len", type=int, default=12)

    p_extract = sub.add_parser("extract")
    p_extract.add_argument("--stego", required=True, type=Path)
    p_extract.add_argument("--outdir", required=True, type=Path)
    p_extract.add_argument("--passphrase", required=True)

    p_cap = sub.add_parser("capacity")
    p_cap.add_argument("--image", required=True, type=Path)

    p_test = sub.add_parser("selftest")

    if len(sys.argv) == 1:
        parser.print_help()
        script = Path(sys.argv[0]).name
        print(f"\nExamples:\n  python {script} embed --cover cover.png --secret secret.pdf --out stego.png --passphrase \"MyStrongPass!\"\n  python {script} extract --stego stego.png --outdir recovered --passphrase \"MyStrongPass!\"\n  python {script} capacity --image cover.png\n  python {script} selftest")
        sys.exit(0)

    args = parser.parse_args()

    if args.cmd == "embed":
        if not args.cover.exists():
            raise SystemExit("Cover image not found")
        if not args.secret.exists():
            raise SystemExit("Secret file not found")
        embed(args.cover, args.secret, args.out, args.passphrase, args.salt_len, args.nonce_len)
    elif args.cmd == "extract":
        if not args.stego.exists():
            raise SystemExit("Stego image not found")
        extract(args.stego, args.outdir, args.passphrase)
    elif args.cmd == "capacity":
        if not args.image.exists():
            raise SystemExit("Image not found")
        print("Capacity:", human_readable_capacity(args.image))
    elif args.cmd == "selftest":
        sys.exit(run_selftests())
    else:
        parser.print_help()
        sys.exit(0)


if __name__ == "__main__":
    main()
