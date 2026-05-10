from __future__ import annotations

import struct

MAGIC = b"STG2X"
VERSION = 2
FIXED_FMT = ">BBBBHQ"
FIXED_LEN = 1 + 1 + 1 + 1 + 2 + 8
HEADER_ECC_BYTES = 12
HEADER_REPEAT_COUNT = 3
HEADER_FIXED_RAW_LEN = len(MAGIC) + FIXED_LEN
AAD_PREFIX = MAGIC + bytes([VERSION])

SECRET_ALLOWED_SUFFIXES = {
    ".txt",
    ".csv",
    ".pdf",
    ".doc",
    ".docx",
    ".xls",
    ".xlsx",
    ".ppt",
    ".pptx",
    ".png",
    ".jpg",
    ".jpeg",
    ".bmp",
    ".gif",
    ".tiff",
    ".webp",
    ".wav",
    ".mp3",
    ".zip",
    ".7z",
    ".rar",
}


def pack_fixed_header(version: int, salt_len: int, nonce_len: int, name_len: int, ct_len: int) -> bytes:
    return struct.pack(FIXED_FMT, version, salt_len, nonce_len, 0, name_len, ct_len)
