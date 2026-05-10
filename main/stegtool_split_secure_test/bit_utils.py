from __future__ import annotations

import numpy as np


def bytes_to_bits(data: bytes) -> np.ndarray:
    return np.unpackbits(np.frombuffer(data, dtype=np.uint8)).astype(np.uint8)


def bits_to_bytes(bits: np.ndarray) -> bytes:
    if bits.size % 8:
        bits = np.concatenate([bits, np.zeros(8 - (bits.size % 8), dtype=np.uint8)])
    return np.packbits(bits).tobytes()
