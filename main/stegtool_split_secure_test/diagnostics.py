from __future__ import annotations

import math
import tempfile
from pathlib import Path
from typing import Any, Dict

import numpy as np
from PIL import Image

from .carriers import (
    load_image_rgb,
    load_wav_pcm16,
    save_wav_pcm16,
)
from .pipelines import embed_audio, embed_image, extract_audio, extract_image


def compare_image_files(original_path: Path, stego_path: Path) -> Dict[str, Any]:
    original = load_image_rgb(original_path)
    stego = load_image_rgb(stego_path)
    if original.shape != stego.shape:
        raise ValueError(f"Image shape mismatch: original={original.shape}, stego={stego.shape}")

    original_f = original.astype(np.float64, copy=False)
    stego_f = stego.astype(np.float64, copy=False)
    diff = original_f - stego_f

    mse = float(np.mean(diff * diff))
    mae = float(np.mean(np.abs(diff)))
    max_abs = float(np.max(np.abs(diff)))
    changed_pixels = int(np.any((original != stego), axis=2).sum())
    total_pixels = int(original.shape[0] * original.shape[1])
    percent_changed = (changed_pixels / total_pixels) * 100 if total_pixels else 0.0
    psnr = psnr_image(original, stego)

    return {
        "original_path": str(original_path),
        "stego_path": str(stego_path),
        "media": "image",
        "shape": original.shape,
        "mse": mse,
        "mae": mae,
        "max_abs_diff": max_abs,
        "changed_pixels": changed_pixels,
        "total_pixels": total_pixels,
        "percent_changed_pixels": percent_changed,
        "psnr_db": psnr,
    }


def compare_audio_files(original_path: Path, stego_path: Path) -> Dict[str, Any]:
    original_samples, _ = load_wav_pcm16(original_path)
    stego_samples, _ = load_wav_pcm16(stego_path)
    if original_samples.shape != stego_samples.shape:
        raise ValueError(
            f"Audio sample shape mismatch: original={original_samples.shape}, stego={stego_samples.shape}"
        )

    original_f = original_samples.astype(np.float64, copy=False)
    stego_f = stego_samples.astype(np.float64, copy=False)
    diff = original_f - stego_f

    mse = float(np.mean(diff * diff))
    mae = float(np.mean(np.abs(diff)))
    max_abs = float(np.max(np.abs(diff)))
    changed_samples = int(np.count_nonzero(original_samples != stego_samples))
    total_samples = int(original_samples.size)
    percent_changed = (changed_samples / total_samples) * 100 if total_samples else 0.0
    snr = snr_db(
        original_samples.astype(np.float64, copy=False),
        stego_samples.astype(np.float64, copy=False),
    )

    return {
        "original_path": str(original_path),
        "stego_path": str(stego_path),
        "media": "audio",
        "shape": original_samples.shape,
        "mse": mse,
        "mae": mae,
        "max_abs_diff": max_abs,
        "changed_samples": changed_samples,
        "total_samples": total_samples,
        "percent_changed_samples": percent_changed,
        "snr_db": snr,
    }


def format_comparison_report(stats: Dict[str, Any]) -> str:
    if stats.get("media") == "image":
        return (
            f"[+] Comparing image files:\n"
            f"    Original: {stats['original_path']}\n"
            f"    Stego: {stats['stego_path']}\n"
            f"    Shape: {stats['shape']}\n"
            f"    MSE: {stats['mse']:.6f}\n"
            f"    MAE: {stats['mae']:.6f}\n"
            f"    Max abs diff: {stats['max_abs_diff']:.6f}\n"
            f"    Changed pixels: {stats['changed_pixels']}/{stats['total_pixels']} "
            f"({stats['percent_changed_pixels']:.4f}%)\n"
            f"    PSNR: {stats['psnr_db'] if stats['psnr_db'] != float('inf') else 'inf'}"
        )

    return (
        f"[+] Comparing audio files:\n"
        f"    Original: {stats['original_path']}\n"
        f"    Stego: {stats['stego_path']}\n"
        f"    Shape: {stats['shape']}\n"
        f"    MSE: {stats['mse']:.6f}\n"
        f"    MAE: {stats['mae']:.6f}\n"
        f"    Max abs diff: {stats['max_abs_diff']:.6f}\n"
        f"    Changed samples: {stats['changed_samples']}/{stats['total_samples']} "
        f"({stats['percent_changed_samples']:.4f}%)\n"
        f"    SNR: {stats['snr_db'] if stats['snr_db'] != float('inf') else 'inf'}"
    )


def psnr_image(a: np.ndarray, b: np.ndarray) -> float:
    a_f = a.astype(np.float64, copy=False)
    b_f = b.astype(np.float64, copy=False)
    mse = np.mean((a_f - b_f) ** 2)
    if mse == 0:
        return float("inf")
    return 20.0 * math.log10(255.0 / math.sqrt(mse))


def snr_db(a: np.ndarray, b: np.ndarray) -> float:
    a_f = a.astype(np.float64, copy=False)
    b_f = b.astype(np.float64, copy=False)
    noise = a_f - b_f
    signal_power = np.mean(a_f * a_f)
    noise_power = np.mean(noise * noise)
    if noise_power == 0:
        return float("inf")
    if signal_power == 0:
        return float("-inf")
    return 10.0 * math.log10(signal_power / noise_power)


def run_selftests() -> int:
    with tempfile.TemporaryDirectory() as td:
        temp = Path(td)
        cover = temp / "cover.png"
        secret = temp / "secret.txt"
        stego = temp / "stego.png"
        outdir = temp / "out"
        Image.new("RGB", (64, 64), (127, 127, 127)).save(cover)
        secret.write_text("hello-stego")
        payload_pass = "payload-pass-1"
        embed_image(cover, secret, stego, "pass123", payload_passphrase=payload_pass)
        extract_image(stego, outdir, "pass123", payload_passphrase=payload_pass)
        recovered = next(outdir.iterdir())
        assert recovered.read_text() == "hello-stego"
        try:
            extract_image(stego, outdir, "wrong", payload_passphrase=payload_pass)
            raise AssertionError("Expected decryption failure")
        except ValueError:
            pass

        wav = temp / "cover.wav"
        stego_wav = temp / "stego.wav"
        outdir_a = temp / "out_a"
        sr = 44100
        samples = np.zeros(sr, dtype=np.int16).reshape(-1, 1)
        save_wav_pcm16(
            samples,
            {
                "n_channels": 1,
                "sampwidth": 2,
                "framerate": sr,
                "comptype": "NONE",
                "compname": "not compressed",
            },
            wav,
        )
        embed_audio(wav, secret, stego_wav, "pass123", payload_passphrase=payload_pass)
        extract_audio(stego_wav, outdir_a, "pass123", payload_passphrase=payload_pass)
        rec_a = next(outdir_a.iterdir())
        assert rec_a.read_text() == "hello-stego"
        try:
            extract_audio(stego_wav, outdir_a, "wrong", payload_passphrase=payload_pass)
            raise AssertionError("Expected audio decryption failure")
        except ValueError:
            pass

    print("[OK] Selftests passed")
    return 0
