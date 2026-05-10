from __future__ import annotations

import wave
from pathlib import Path
from typing import Tuple

import numpy as np
from PIL import Image


def load_image_rgb(path: Path) -> np.ndarray:
    with Image.open(path) as img:
        if img.mode != "RGB":
            img = img.convert("RGB")
        return np.array(img)


def save_image(arr: np.ndarray, out_path: Path) -> None:
    Image.fromarray(arr.astype(np.uint8), mode="RGB").save(out_path)


def calc_image_capacity_bits(img_arr: np.ndarray) -> int:
    h, w, c = img_arr.shape
    if c < 3:
        raise ValueError("Image must have 3 channels (RGB).")
    return h * w * 3


def embed_bits_into_image(img_arr: np.ndarray, bits: np.ndarray) -> np.ndarray:
    cap = calc_image_capacity_bits(img_arr)
    if bits.size > cap:
        raise ValueError(f"Not enough capacity: need {bits.size} bits, have {cap} bits.")
    out = img_arr.copy()
    stream = out.reshape(-1, 3)[:, :3].reshape(-1)
    stream[:bits.size] = (stream[:bits.size] & 0xFE) | bits
    return out


def extract_bits_from_image(img_arr: np.ndarray, num_bits: int) -> np.ndarray:
    cap = calc_image_capacity_bits(img_arr)
    if num_bits > cap:
        raise ValueError(f"Requested {num_bits} bits but image capacity is {cap}.")
    return (img_arr.reshape(-1, 3)[:, :3].reshape(-1) & 1).astype(np.uint8)[:num_bits]


def load_wav_pcm16(path: Path) -> Tuple[np.ndarray, dict]:
    with wave.open(str(path), "rb") as wf:
        n_channels = wf.getnchannels()
        sampwidth = wf.getsampwidth()
        framerate = wf.getframerate()
        n_frames = wf.getnframes()
        comptype = wf.getcomptype()
        compname = wf.getcompname()
        if sampwidth != 2 or comptype != "NONE":
            raise ValueError("Only uncompressed 16-bit PCM WAV is supported.")
        frames = wf.readframes(n_frames)
    samples = np.frombuffer(frames, dtype=np.int16)
    if n_channels > 1:
        samples = samples.reshape(-1, n_channels)
    else:
        samples = samples.reshape(-1, 1)
    params = {
        "n_channels": n_channels,
        "sampwidth": sampwidth,
        "framerate": framerate,
        "comptype": comptype,
        "compname": compname,
    }
    return samples.copy(), params


def save_wav_pcm16(samples: np.ndarray, params: dict, out_path: Path) -> None:
    samples_i16 = samples.astype(np.int16)
    frames = samples_i16.reshape(-1).tobytes()
    with wave.open(str(out_path), "wb") as wf:
        wf.setnchannels(int(params["n_channels"]))
        wf.setsampwidth(2)
        wf.setframerate(int(params["framerate"]))
        wf.setcomptype(params["comptype"], params["compname"])
        wf.writeframes(frames)


def calc_audio_capacity_bits(samples: np.ndarray) -> int:
    if samples.ndim == 1:
        total_samples = samples.shape[0]
    else:
        total_samples = samples.shape[0] * samples.shape[1]
    return total_samples


def embed_bits_into_audio(samples: np.ndarray, bits: np.ndarray) -> np.ndarray:
    cap = calc_audio_capacity_bits(samples)
    if bits.size > cap:
        raise ValueError(f"Not enough audio capacity: need {bits.size} bits, have {cap} bits.")
    out = samples.copy()
    stream_u16 = out.reshape(-1).view(np.uint16)
    mask = np.uint16(0xFFFE)
    bits_u16 = bits.astype(np.uint16, copy=False)
    stream_u16[:bits.size] = (stream_u16[:bits.size] & mask) | bits_u16
    return out


def extract_bits_from_audio(samples: np.ndarray, num_bits: int) -> np.ndarray:
    cap = calc_audio_capacity_bits(samples)
    if num_bits > cap:
        raise ValueError(f"Requested {num_bits} bits but audio capacity is {cap}.")
    stream_u16 = samples.reshape(-1).view(np.uint16)
    return (stream_u16[:num_bits] & np.uint16(1)).astype(np.uint8)
