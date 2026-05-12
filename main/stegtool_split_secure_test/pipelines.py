from __future__ import annotations

import hashlib
import math
import os
import re
import struct
from pathlib import Path

from .bit_utils import bits_to_bytes, bytes_to_bits
from .carriers import (
    calc_audio_capacity_bits,
    calc_image_capacity_bits,
    embed_bits_into_audio,
    embed_bits_into_image,
    extract_bits_from_audio,
    extract_bits_from_image,
    load_image_rgb,
    load_wav_pcm16,
    save_image,
    save_wav_pcm16,
)
from .constants import (
    AAD_PREFIX,
    FIXED_FMT,
    FIXED_LEN,
    HEADER_REPEAT_COUNT,
    MAGIC,
    SECRET_ALLOWED_SUFFIXES,
    VERSION,
)
from .crypto_utils import aes_gcm_decrypt, aes_gcm_encrypt
from .header import (
    build_header,
    build_repeated_header,
    extract_repeated_ecc_header,
    header_ecc_available,
    parse_header,
)
from .owner_binding import effective_passphrase

ANSI_GREEN = "\x1b[32m"
ANSI_RED = "\x1b[31m"
ANSI_RESET = "\x1b[0m"


def _colorize(text: str, ok: bool) -> str:
    return f"{ANSI_GREEN if ok else ANSI_RED}{text}{ANSI_RESET}"


def _build_payload_passphrase(account_passphrase: str, payload_passphrase: str) -> str:
    if not payload_passphrase or not payload_passphrase.strip():
        raise ValueError("Payload passphrase is required.")
    base = effective_passphrase(account_passphrase)
    return f"{base}|payload:{payload_passphrase.strip()}"


def _validate_payload_passphrase_for_embed(payload_passphrase: str) -> str:
    pw = payload_passphrase.strip()
    if len(pw) < 8:
        raise ValueError("Payload passphrase must be at least 8 characters.")
    if len(pw) > 128:
        raise ValueError("Payload passphrase must be at most 128 characters.")
    if not re.search(r"[A-Z]", pw):
        raise ValueError("Payload passphrase must include at least one uppercase letter.")
    if not re.search(r"[a-z]", pw):
        raise ValueError("Payload passphrase must include at least one lowercase letter.")
    if not re.search(r"[0-9]", pw):
        raise ValueError("Payload passphrase must include at least one number.")
    if not re.search(r"[^A-Za-z0-9]", pw):
        raise ValueError("Payload passphrase must include at least one special character.")
    return pw


def embed_image(
    cover_path: Path,
    secret_path: Path,
    out_path: Path,
    passphrase: str,
    salt_len: int = 16,
    nonce_len: int = 12,
    payload_passphrase: str = "",
) -> Path:
    if nonce_len != 12:
        raise ValueError("AES-GCM nonce must be 12 bytes (96 bits).")
    payload_passphrase = _validate_payload_passphrase_for_embed(payload_passphrase)
    _validate_secret_file_type(secret_path)
    cover_arr = load_image_rgb(cover_path)
    file_bytes = Path(secret_path).read_bytes()
    sha = hashlib.sha256(file_bytes).digest()
    plaintext = sha + file_bytes
    salt = os.urandom(salt_len)
    nonce = os.urandom(nonce_len)
    unlock_phrase = _build_payload_passphrase(passphrase, payload_passphrase)
    ciphertext = aes_gcm_encrypt(plaintext, unlock_phrase, salt, nonce, aad=AAD_PREFIX)
    raw_header = build_header(Path(secret_path).name, salt, nonce, ciphertext)
    payload = (
        build_repeated_header(raw_header) + ciphertext
        if header_ecc_available()
        else (raw_header + ciphertext)
    )
    bits = bytes_to_bits(payload)
    cap = calc_image_capacity_bits(cover_arr)
    need_px = math.ceil(bits.size / 3)
    fits = bits.size <= cap
    print(f"[*] Payload bytes: {len(payload)} | bits: {bits.size}")
    print(_colorize(f"[*] Image capacity: {cap} bits (~{cap // 3} pixels)", fits))
    print(_colorize(f"[*] Required pixels: {need_px}", fits))
    print(_colorize(f"[*] Size suitability: {'SUITABLE' if fits else 'UNSUITABLE'}", fits))
    out_arr = embed_bits_into_image(cover_arr, bits)
    final_out = out_path
    if final_out.suffix.lower() not in {".png", ".bmp"}:
        final_out = final_out.with_suffix(".png")
    save_image(out_arr, final_out)
    print(f"[+] Stego image written to {final_out}")
    return final_out


def extract_image(stego_path: Path, out_dir: Path, passphrase: str, payload_passphrase: str = "") -> Path:
    stego_arr = load_image_rgb(stego_path)
    ct, salt, nonce, name = _extract_payload(
        stego_arr, extract_bits_from_image, invalid_header_msg="Invalid or too short header"
    )
    unlock_phrase = _build_payload_passphrase(passphrase, payload_passphrase)
    return _decrypt_to_file(ct, salt, nonce, name, out_dir, unlock_phrase)


def embed_audio(
    cover_wav: Path,
    secret_path: Path,
    out_wav: Path,
    passphrase: str,
    salt_len: int = 16,
    nonce_len: int = 12,
    payload_passphrase: str = "",
) -> Path:
    _validate_secret_file_type(secret_path)
    payload_passphrase = _validate_payload_passphrase_for_embed(payload_passphrase)
    samples, params = load_wav_pcm16(cover_wav)
    file_bytes = Path(secret_path).read_bytes()
    sha = hashlib.sha256(file_bytes).digest()
    plaintext = sha + file_bytes
    salt = os.urandom(salt_len)
    nonce = os.urandom(nonce_len)
    unlock_phrase = _build_payload_passphrase(passphrase, payload_passphrase)
    ciphertext = aes_gcm_encrypt(plaintext, unlock_phrase, salt, nonce, aad=AAD_PREFIX)
    raw_header = build_header(Path(secret_path).name, salt, nonce, ciphertext)
    payload = (
        build_repeated_header(raw_header) + ciphertext
        if header_ecc_available()
        else (raw_header + ciphertext)
    )
    bits = bytes_to_bits(payload)
    cap = calc_audio_capacity_bits(samples)
    fits = bits.size <= cap
    print(f"[*] Audio payload bytes: {len(payload)} | bits: {bits.size}")
    print(_colorize(f"[*] Audio capacity: {cap} bits (~{cap} samples)", fits))
    print(_colorize(f"[*] Required samples: {bits.size}", fits))
    print(_colorize(f"[*] Size suitability: {'SUITABLE' if fits else 'UNSUITABLE'}", fits))
    out_samples = embed_bits_into_audio(samples, bits)
    save_wav_pcm16(out_samples, params, out_wav)
    print(f"[+] Stego audio written to {out_wav}")
    return out_wav


def extract_audio(
    stego_wav: Path, out_dir: Path, passphrase: str, payload_passphrase: str = ""
) -> Path:
    samples, _params = load_wav_pcm16(stego_wav)
    ct, salt, nonce, name = _extract_payload(
        samples, extract_bits_from_audio, invalid_header_msg="Invalid or too short header (audio)"
    )
    unlock_phrase = _build_payload_passphrase(passphrase, payload_passphrase)
    return _decrypt_to_file(ct, salt, nonce, name, out_dir, unlock_phrase)


def _extract_payload(carrier, extract_bits_fn, invalid_header_msg: str) -> tuple[bytes, bytes, bytes, str]:
    ct = b""
    salt = b""
    nonce = b""
    name = ""
    used_ecc = False
    ecc_err = None

    if header_ecc_available():
        try:
            header_full, header_len, ct_len = extract_repeated_ecc_header(extract_bits_fn, carrier)
            _, _, _, _, ct_len2, salt, nonce, name, _raw_off = parse_header(header_full)
            if ct_len2 != ct_len:
                raise ValueError("Ciphertext length mismatch")
            combined = bits_to_bytes(extract_bits_fn(carrier, (HEADER_REPEAT_COUNT * header_len + ct_len) * 8))[
                : HEADER_REPEAT_COUNT * header_len + ct_len
            ]
            ct_off = HEADER_REPEAT_COUNT * header_len
            ct = combined[ct_off : ct_off + ct_len]
            used_ecc = True
        except Exception as exc:
            ecc_err = exc

    if not used_ecc:
        pre = len(MAGIC) + FIXED_LEN
        prefix = bits_to_bytes(extract_bits_fn(carrier, pre * 8))[:pre]
        if not (len(prefix) == pre and prefix.startswith(MAGIC)):
            if ecc_err is not None:
                raise ValueError(f"Invalid or too short header (ECC parse failed: {ecc_err})")
            raise ValueError(invalid_header_msg)
        off = len(MAGIC)
        version, salt_len, nonce_len, _flags, name_len, ct_len = struct.unpack(
            FIXED_FMT, prefix[off : off + FIXED_LEN]
        )
        if version != VERSION:
            raise ValueError("Unsupported version")
        total_header_len = len(MAGIC) + FIXED_LEN + salt_len + nonce_len + name_len
        total_payload_len = total_header_len + ct_len
        payload = bits_to_bytes(extract_bits_fn(carrier, total_payload_len * 8))[:total_payload_len]
        _, _, _, _, ct_len2, salt, nonce, name, offset = parse_header(payload)
        if ct_len2 != ct_len:
            raise ValueError("Ciphertext length mismatch")
        ct = payload[offset : offset + ct_len]

    return ct, salt, nonce, name


def _decrypt_to_file(ct: bytes, salt: bytes, nonce: bytes, name: str, out_dir: Path, passphrase: str) -> Path:
    try:
        plaintext = aes_gcm_decrypt(ct, passphrase, salt, nonce, aad=AAD_PREFIX)
    except Exception:
        raise ValueError("Decryption failed - wrong passphrase or data corrupted.")
    if len(plaintext) < 32:
        raise ValueError("Decrypted payload too short for SHA-256")
    stored_sha = plaintext[:32]
    file_bytes = plaintext[32:]
    calc_sha = hashlib.sha256(file_bytes).digest()
    if stored_sha != calc_sha:
        raise ValueError("Integrity check failed - SHA-256 mismatch")
    out_dir.mkdir(parents=True, exist_ok=True)
    safe_name = _safe_output_filename(name)
    out_root = out_dir.resolve()
    out_path = (out_root / safe_name).resolve()
    try:
        out_path.relative_to(out_root)
    except ValueError as exc:
        raise ValueError("Unsafe output filename in stego header.") from exc
    i = 1
    base = out_path.stem
    suf = out_path.suffix
    while out_path.exists():
        out_path = (out_root / f"{base}({i}){suf}").resolve()
        i += 1
    out_path.write_bytes(file_bytes)
    print(f"[+] Extracted and decrypted to {out_path}")
    print("[+] Integrity OK (SHA-256 verified)")
    return out_path


def _safe_output_filename(name: str) -> str:
    safe = Path(str(name).replace("\x00", "")).name.strip()
    if not safe or safe in {".", ".."}:
        raise ValueError("Invalid output filename in stego header.")
    return safe


def _validate_secret_file_type(secret_path: Path) -> None:
    suffix = secret_path.suffix.lower()
    if suffix not in SECRET_ALLOWED_SUFFIXES:
        allowed = ", ".join(sorted(SECRET_ALLOWED_SUFFIXES))
        raise ValueError(
            f"Unsupported secret file type: {secret_path.suffix or '(no extension)'}.\n"
            f"Allowed file extensions: {allowed}"
        )
