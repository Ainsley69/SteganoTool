from __future__ import annotations

import struct
from typing import Callable, Tuple

from .bit_utils import bits_to_bytes
from .constants import (
    FIXED_FMT,
    FIXED_LEN,
    HEADER_ECC_BYTES,
    HEADER_FIXED_RAW_LEN,
    HEADER_REPEAT_COUNT,
    MAGIC,
    VERSION,
    pack_fixed_header,
)

try:
    from reedsolo import RSCodec

    _HEADER_RS = RSCodec(HEADER_ECC_BYTES)
except Exception:  # pragma: no cover
    RSCodec = None
    _HEADER_RS = None


def header_ecc_available() -> bool:
    return _HEADER_RS is not None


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
    fixed = pack_fixed_header(VERSION, salt_len, nonce_len, name_len, ct_len)
    return MAGIC + fixed + salt + nonce + name_b


def parse_header(blob: bytes):
    if not blob.startswith(MAGIC):
        raise ValueError("Invalid magic")
    off = len(MAGIC)
    if len(blob) < off + FIXED_LEN:
        raise ValueError("Header too short")
    version, salt_len, nonce_len, _flags, name_len, ct_len = struct.unpack(FIXED_FMT, blob[off : off + FIXED_LEN])
    off += FIXED_LEN
    need = off + salt_len + nonce_len + name_len
    if len(blob) < need:
        raise ValueError("Header incomplete")
    salt = blob[off : off + salt_len]
    off += salt_len
    nonce = blob[off : off + nonce_len]
    off += nonce_len
    name_b = blob[off : off + name_len]
    off += name_len
    try:
        name = name_b.decode("utf-8")
    except UnicodeDecodeError:
        name = name_b.decode("utf-8", errors="replace")
    return version, salt_len, nonce_len, name_len, ct_len, salt, nonce, name, off


def _decode_rs(data: bytes) -> bytes:
    if _HEADER_RS is None:
        raise RuntimeError("Header ECC unavailable. Install reedsolo: pip install reedsolo")
    decoded = _HEADER_RS.decode(data)
    if isinstance(decoded, tuple):
        decoded = decoded[0]
    return bytes(decoded)


def _encode_header(header: bytes) -> bytes:
    if _HEADER_RS is None:
        return bytes(header)
    if len(header) < HEADER_FIXED_RAW_LEN:
        raise ValueError("Header too short to encode")
    fixed = bytes(header[:HEADER_FIXED_RAW_LEN])
    tail = bytes(header[HEADER_FIXED_RAW_LEN:])
    return _HEADER_RS.encode(fixed) + _HEADER_RS.encode(tail)


def _decode_header(payload: bytes) -> Tuple[bytes, int]:
    if _HEADER_RS is None:
        raise RuntimeError("Header ECC unavailable. Install reedsolo: pip install reedsolo")
    fixed_ecc_len = HEADER_FIXED_RAW_LEN + HEADER_ECC_BYTES
    if len(payload) < fixed_ecc_len:
        raise ValueError("Payload too short for ECC-fixed header")
    fixed = _decode_rs(payload[:fixed_ecc_len])
    if not fixed.startswith(MAGIC):
        raise ValueError("Invalid ECC-fixed header magic.")
    off = len(MAGIC)
    if len(fixed) < off + FIXED_LEN:
        raise ValueError("Decoded fixed header too short")
    version, salt_len, nonce_len, _flags, name_len, _ct_len = struct.unpack(FIXED_FMT, fixed[off : off + FIXED_LEN])
    if version != VERSION:
        raise ValueError("Unsupported version in ECC-fixed header")
    tail_len = salt_len + nonce_len + name_len
    tail_ecc_len = tail_len + HEADER_ECC_BYTES
    total_len = fixed_ecc_len + tail_ecc_len
    if len(payload) < total_len:
        raise ValueError("Payload too short for ECC tail header")
    tail = _decode_rs(payload[fixed_ecc_len:total_len])
    return fixed + tail, total_len


def _decode_ecc_fixed(fixed_payload: bytes) -> Tuple[bytes, int, int, int, int, int]:
    if _HEADER_RS is None:
        raise RuntimeError("Header ECC unavailable. Install reedsolo: pip install reedsolo")
    if len(fixed_payload) < HEADER_FIXED_RAW_LEN + HEADER_ECC_BYTES:
        raise ValueError("Fixed ECC block too short")
    fixed = _decode_rs(fixed_payload[: HEADER_FIXED_RAW_LEN + HEADER_ECC_BYTES])
    if not fixed.startswith(MAGIC):
        raise ValueError("Invalid ECC-fixed header magic.")
    off = len(MAGIC)
    version, salt_len, nonce_len, _flags, name_len, ct_len = struct.unpack(FIXED_FMT, fixed[off : off + FIXED_LEN])
    if version != VERSION:
        raise ValueError("Unsupported version in ECC-fixed header")
    return fixed, salt_len, nonce_len, name_len, ct_len, off + FIXED_LEN


def build_repeated_header(raw_header: bytes) -> bytes:
    encoded = _encode_header(raw_header)
    return encoded * HEADER_REPEAT_COUNT


def extract_repeated_ecc_header(extract_bits: Callable, carrier) -> Tuple[bytes, int, int]:
    if _HEADER_RS is None:
        raise RuntimeError("Header ECC unavailable. Install reedsolo: pip install reedsolo")

    fixed_copy_len = HEADER_FIXED_RAW_LEN + HEADER_ECC_BYTES
    copy0_bits = extract_bits(carrier, fixed_copy_len * 8)
    copy0_data = bits_to_bytes(copy0_bits)[:fixed_copy_len]
    _, salt_len, nonce_len, name_len, ct_len, _off = _decode_ecc_fixed(copy0_data)

    tail_len = salt_len + nonce_len + name_len
    copy_header_len = fixed_copy_len + tail_len + HEADER_ECC_BYTES

    for idx in range(HEADER_REPEAT_COUNT):
        bit_off = idx * copy_header_len * 8
        copy_bits = extract_bits(carrier, bit_off + copy_header_len * 8)[bit_off:]
        copy_data = bits_to_bytes(copy_bits)[:copy_header_len]
        try:
            header_full, header_len = _decode_header(copy_data)
            _, _, _, _, ct_len2, _salt, _nonce, _name, _raw_off = parse_header(header_full)
            if ct_len2 != ct_len:
                raise ValueError("Ciphertext length mismatch")
            return header_full, header_len, ct_len
        except Exception:
            continue

    raise ValueError("All repeated ECC header copies failed to decode")
