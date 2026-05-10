from __future__ import annotations

import numpy as np

from .carriers import load_image_rgb, load_wav_pcm16

try:
    import matplotlib.pyplot as plt
except Exception:  # pragma: no cover
    plt = None


def ensure_plotting_available() -> None:
    if plt is None:
        raise RuntimeError("Matplotlib is required for plots. Install with `pip install matplotlib`.")


def plot_image_comparison(original_path, stego_path) -> None:
    ensure_plotting_available()
    original = load_image_rgb(original_path).astype(np.uint8)
    stego = load_image_rgb(stego_path).astype(np.uint8)
    if original.shape != stego.shape:
        raise ValueError(f"Image shape mismatch: original={original.shape}, stego={stego.shape}")

    fig_files, ax_files = plt.subplots(1, 2, figsize=(12, 5))
    ax_files[0].imshow(original)
    ax_files[0].set_title(f"Original\n{original_path.name}")
    ax_files[0].axis("off")
    ax_files[1].imshow(stego)
    ax_files[1].set_title(f"Stego\n{stego_path.name}")
    ax_files[1].axis("off")
    fig_files.tight_layout()

    fig_hist, ax_hist = plt.subplots(1, 1, figsize=(10, 5))
    colors = [("r", "Red"), ("g", "Green"), ("b", "Blue")]
    bins = np.arange(257)
    for idx, (color, label) in enumerate(colors):
        ax_hist.hist(
            original[..., idx].reshape(-1),
            bins=bins,
            histtype="step",
            linewidth=1.2,
            color=color,
            alpha=0.9,
            label=f"Original {label}",
        )
        ax_hist.hist(
            stego[..., idx].reshape(-1),
            bins=bins,
            histtype="step",
            linestyle="--",
            linewidth=1.2,
            color=color,
            alpha=0.9,
            label=f"Stego {label}",
        )
    ax_hist.set_title("RGB histogram comparison")
    ax_hist.set_xlabel("Pixel intensity")
    ax_hist.set_ylabel("Count")
    ax_hist.set_xlim(0, 255)
    ax_hist.grid(True, alpha=0.3)
    ax_hist.legend(loc="upper right", ncol=2, fontsize=8)
    fig_hist.tight_layout()
    plt.show()


def plot_audio_comparison(original_path, stego_path) -> None:
    ensure_plotting_available()
    original, params_o = load_wav_pcm16(original_path)
    stego, params_s = load_wav_pcm16(stego_path)
    if params_o["framerate"] != params_s["framerate"]:
        raise ValueError("Audio sample rates differ. Resample before comparing.")
    if original.shape != stego.shape:
        raise ValueError(f"Audio sample shape mismatch: original={original.shape}, stego={stego.shape}")

    framerate = params_o["framerate"]
    o = original.astype(np.float64)
    s = stego.astype(np.float64)
    if o.ndim > 1:
        o_mono = o[:, 0]
        s_mono = s[:, 0]
    else:
        o_mono = o
        s_mono = s
    t = np.arange(o_mono.shape[0], dtype=np.float64) / float(framerate)
    max_points = 200000
    step = max(1, int(np.ceil(o_mono.shape[0] / max_points)))
    t_plot = t[::step]
    o_plot = o_mono[::step]
    s_plot = s_mono[::step]

    fig_files, ax_files = plt.subplots(2, 1, figsize=(14, 8), sharex=True)
    ax_files[0].plot(t_plot, o_plot, linewidth=0.8)
    ax_files[0].set_title(f"Original waveform\n{original_path.name}")
    ax_files[0].set_ylabel("Amplitude")
    ax_files[0].grid(True, alpha=0.3)

    ax_files[1].plot(t_plot, s_plot, color="tab:orange", linewidth=0.8)
    ax_files[1].set_title(f"Stego waveform\n{stego_path.name}")
    ax_files[1].set_xlabel("Time (s)")
    ax_files[1].set_ylabel("Amplitude")
    ax_files[1].grid(True, alpha=0.3)
    fig_files.tight_layout()

    plt.show()


def plot_robust_image_variants(work_dir) -> None:
    ensure_plotting_available()
    variants_dir = work_dir / "variants"
    if not variants_dir.exists():
        raise ValueError(f"Variants directory not found: {variants_dir}")
    paths = sorted(variants_dir.glob("*.png"))
    if not paths:
        raise ValueError(f"No image variants found in: {variants_dir}")

    cols = 3
    rows = int(np.ceil(len(paths) / cols))
    fig, axes = plt.subplots(rows, cols, figsize=(14, 4 * rows))
    axes_arr = np.atleast_1d(axes).reshape(rows, cols)
    for i, path in enumerate(paths):
        r = i // cols
        c = i % cols
        arr = load_image_rgb(path).astype(np.uint8)
        axes_arr[r, c].imshow(arr)
        axes_arr[r, c].set_title(path.stem)
        axes_arr[r, c].axis("off")
    for j in range(len(paths), rows * cols):
        r = j // cols
        c = j % cols
        axes_arr[r, c].axis("off")
    fig.suptitle("Robustness Image Variants", fontsize=14)
    fig.tight_layout()
    plt.show()


def plot_robust_audio_variants(work_dir) -> None:
    ensure_plotting_available()
    variants_dir = work_dir / "variants"
    if not variants_dir.exists():
        raise ValueError(f"Variants directory not found: {variants_dir}")
    paths = sorted(variants_dir.glob("*.wav"))
    if not paths:
        raise ValueError(f"No audio variants found in: {variants_dir}")

    fig, axes = plt.subplots(len(paths), 1, figsize=(14, 2.2 * len(paths)), sharex=True)
    axes_arr = np.atleast_1d(axes)
    max_points = 120000

    for ax, path in zip(axes_arr, paths):
        samples, params = load_wav_pcm16(path)
        framerate = params["framerate"]
        s = samples.astype(np.float64)
        mono = s[:, 0] if s.ndim > 1 else s
        t = np.arange(mono.shape[0], dtype=np.float64) / float(framerate)
        step = max(1, int(np.ceil(mono.shape[0] / max_points)))
        ax.plot(t[::step], mono[::step], linewidth=0.7)
        ax.set_title(path.stem)
        ax.set_ylabel("Amp")
        ax.grid(True, alpha=0.25)
    axes_arr[-1].set_xlabel("Time (s)")
    fig.suptitle("Robustness Audio Variants", fontsize=14)
    fig.tight_layout()
    plt.show()
