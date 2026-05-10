from __future__ import annotations

import csv
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import numpy as np

from .carriers import load_image_rgb, load_wav_pcm16, save_image, save_wav_pcm16
from .diagnostics import psnr_image, snr_db
from .pipelines import extract_audio, extract_image


def _format_metric(value: Optional[float]) -> str:
    if value is None:
        return ""
    if value == float("inf"):
        return "inf"
    if value == float("-inf"):
        return "-inf"
    return f"{value:.4f}"


def _attempt_extract(
    extract_fn,
    path: Path,
    extracts_dir: Path,
    passphrase: Optional[str],
    payload_passphrase: Optional[str],
    tag: str,
    metric_key: str,
    metric_value: Optional[float],
) -> Dict[str, Any]:
    row: Dict[str, Any] = {
        "variant": tag,
        "file": str(path),
        metric_key: _format_metric(metric_value),
        "extract_ok": "0",
        "error": "",
    }
    if not passphrase or not payload_passphrase:
        row["extract_ok"] = "n/a"
        row["error"] = "Extraction skipped (external stego mode)."
        return row

    outd = extracts_dir / tag
    outd.mkdir(parents=True, exist_ok=True)
    try:
        extract_fn(path, outd, passphrase, payload_passphrase)
        row["extract_ok"] = "1"
    except Exception as e:
        row["error"] = str(e)
    return row


def _remove_variants(variants_dir: Path) -> None:
    for path in variants_dir.glob("*"):
        try:
            path.unlink()
        except Exception:
            pass


def robust_audio_test(
    stego_wav: Path,
    passphrase: Optional[str],
    payload_passphrase: Optional[str],
    work_dir: Path,
    report_csv: Path,
    keep_variants: bool = False,
) -> Tuple[Path, List[Dict[str, Any]]]:
    work_dir.mkdir(parents=True, exist_ok=True)
    variants_dir = work_dir / "variants"
    extracts_dir = work_dir / "extracts"
    variants_dir.mkdir(parents=True, exist_ok=True)
    extracts_dir.mkdir(parents=True, exist_ok=True)

    base_samples, params = load_wav_pcm16(stego_wav)

    def save_variant(samples: np.ndarray, name: str) -> Path:
        p = variants_dir / name
        save_wav_pcm16(samples, params, p)
        return p

    rows: List[Dict[str, Any]] = []
    rows.append(_attempt_extract(extract_audio, stego_wav, extracts_dir, passphrase, payload_passphrase, "original", "snr_db", None))

    lossless_copy = base_samples.copy()
    p = save_variant(lossless_copy, "lossless_resave.wav")
    rows.append(
        _attempt_extract(
            extract_audio,
            p,
            extracts_dir,
            passphrase,
            payload_passphrase,
            "lossless_resave",
            "snr_db",
            snr_db(base_samples.reshape(-1), lossless_copy.reshape(-1)),
        )
    )

    plus2 = np.clip(base_samples.astype(np.int32) + 2, -32768, 32767).astype(np.int16)
    p = save_variant(plus2, "offset_plus2.wav")
    rows.append(
        _attempt_extract(
            extract_audio, p, extracts_dir, passphrase, payload_passphrase, "offset_plus2", "snr_db", snr_db(base_samples.reshape(-1), plus2.reshape(-1))
        )
    )

    minus2 = np.clip(base_samples.astype(np.int32) - 2, -32768, 32767).astype(np.int16)
    p = save_variant(minus2, "offset_minus2.wav")
    rows.append(
        _attempt_extract(
            extract_audio,
            p,
            extracts_dir,
            passphrase,
            payload_passphrase,
            "offset_minus2",
            "snr_db",
            snr_db(base_samples.reshape(-1), minus2.reshape(-1)),
        )
    )

    flat = base_samples.reshape(-1).copy()
    if flat.size:
        rng = np.random.default_rng()
        for frac, label in [(0.001, "lsb_flip_0p1pct"), (0.01, "lsb_flip_1pct")]:
            n_flip = max(1, int(flat.size * frac))
            idx = rng.choice(flat.size, size=n_flip, replace=False)
            variant_flat = flat.copy().view(np.uint16)
            variant_flat[idx] ^= np.uint16(1)
            variant = variant_flat.view(np.int16).reshape(base_samples.shape)
            p = save_variant(variant, f"{label}.wav")
            rows.append(
                _attempt_extract(
                    extract_audio,
                    p,
                    extracts_dir,
                    passphrase,
                    payload_passphrase,
                    label,
                    "snr_db",
                    snr_db(base_samples.reshape(-1), variant.reshape(-1)),
                )
            )

    report_csv.parent.mkdir(parents=True, exist_ok=True)
    with open(report_csv, "w", newline="", encoding="utf-8") as f:
        wcsv = csv.DictWriter(f, fieldnames=["variant", "file", "snr_db", "extract_ok", "error"])
        wcsv.writeheader()
        for r in rows:
            wcsv.writerow(r)

    if not keep_variants:
        _remove_variants(variants_dir)

    print(f"[+] Robust audio test report written to {report_csv}")
    print(f"[+] Work dir: {work_dir}")
    return report_csv, rows


def robust_image_test(
    stego_img: Path,
    passphrase: Optional[str],
    payload_passphrase: Optional[str],
    work_dir: Path,
    report_csv: Path,
    keep_variants: bool = False,
) -> Tuple[Path, List[Dict[str, Any]]]:
    work_dir.mkdir(parents=True, exist_ok=True)
    variants_dir = work_dir / "variants"
    extracts_dir = work_dir / "extracts"
    variants_dir.mkdir(parents=True, exist_ok=True)
    extracts_dir.mkdir(parents=True, exist_ok=True)

    base_arr = load_image_rgb(stego_img)

    def save_variant(arr: np.ndarray, name: str) -> Path:
        p = variants_dir / name
        save_image(arr, p)
        return p

    rows: List[Dict[str, Any]] = []
    rows.append(_attempt_extract(extract_image, stego_img, extracts_dir, passphrase, payload_passphrase, "original", "psnr_db", None))

    lossless_copy = base_arr.copy()
    p = save_variant(lossless_copy, "lossless_resave.png")
    rows.append(
        _attempt_extract(extract_image, p, extracts_dir, passphrase, payload_passphrase, "lossless_resave", "psnr_db", psnr_image(base_arr, lossless_copy))
    )

    plus2 = np.clip(base_arr.astype(np.int16) + 2, 0, 255).astype(np.uint8)
    p = save_variant(plus2, "offset_plus2.png")
    rows.append(_attempt_extract(extract_image, p, extracts_dir, passphrase, payload_passphrase, "offset_plus2", "psnr_db", psnr_image(base_arr, plus2)))

    minus2 = np.clip(base_arr.astype(np.int16) - 2, 0, 255).astype(np.uint8)
    p = save_variant(minus2, "offset_minus2.png")
    rows.append(_attempt_extract(extract_image, p, extracts_dir, passphrase, payload_passphrase, "offset_minus2", "psnr_db", psnr_image(base_arr, minus2)))

    flat = base_arr.reshape(-1).copy()
    if flat.size:
        rng = np.random.default_rng()
        for frac, label in [(0.001, "lsb_flip_0p1pct"), (0.01, "lsb_flip_1pct")]:
            n_flip = max(1, int(flat.size * frac))
            idx = rng.choice(flat.size, size=n_flip, replace=False)
            variant_flat = flat.copy()
            variant_flat[idx] ^= np.uint8(1)
            variant = variant_flat.reshape(base_arr.shape)
            p = save_variant(variant, f"{label}.png")
            rows.append(_attempt_extract(extract_image, p, extracts_dir, passphrase, payload_passphrase, label, "psnr_db", psnr_image(base_arr, variant)))

    report_csv.parent.mkdir(parents=True, exist_ok=True)
    with open(report_csv, "w", newline="", encoding="utf-8") as f:
        wcsv = csv.DictWriter(f, fieldnames=["variant", "file", "psnr_db", "extract_ok", "error"])
        wcsv.writeheader()
        for r in rows:
            wcsv.writerow(r)

    if not keep_variants:
        _remove_variants(variants_dir)

    print(f"[+] Robust image test report written to {report_csv}")
    print(f"[+] Work dir: {work_dir}")
    return report_csv, rows
