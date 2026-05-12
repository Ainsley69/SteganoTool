from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List

from .constants import SECRET_ALLOWED_SUFFIXES
from .diagnostics import (
    compare_audio_files,
    compare_image_files,
    format_comparison_report,
)
from .carriers import calc_audio_capacity_bits, calc_image_capacity_bits, load_image_rgb, load_wav_pcm16
from .header import build_header, build_repeated_header, header_ecc_available
from .owner_binding import (
    init_owner,
    owner_exists,
    recover_owner_passphrase,
    reset_owner,
    reset_owner_with_recovery,
    validate_new_passphrase,
    verify_owner_login,
)
from .pipelines import embed_audio, embed_image, extract_audio, extract_image
from .plotting import (
    plot_audio_comparison,
    plot_image_comparison,
    plot_robust_audio_variants,
    plot_robust_image_variants,
)
from .robustness import robust_audio_test, robust_image_test


def launch_gui() -> None:
    try:
        import tkinter as tk
        from tkinter import filedialog, messagebox, simpledialog, ttk
    except Exception as exc:
        print(f"[!] Tkinter is required for the GUI but is unavailable: {exc}")
        return

    try:
        root = tk.Tk()
    except Exception as exc:
        print("[!] GUI initialization failed (Tk runtime is not usable).")
        print("[!] Reinstall/repair Python with Tcl/Tk support, then rebuild the executable.")
        print(f"[!] Details: {exc}")
        return
    root.title("Stegtool")
    root.geometry("980x760")
    root.minsize(900, 620)
    root.attributes("-alpha", 0.0)
    root.overrideredirect(True)

    style = ttk.Style(root)
    try:
        style.theme_use("clam")
    except Exception:
        pass
    app_bg = "#d9d6cf"
    root.configure(bg=app_bg)
    style.configure("TFrame", background=app_bg)
    style.configure("TLabel", background=app_bg)
    style.configure("TLabelframe", background=app_bg)
    style.configure("TLabelframe.Label", background=app_bg)
    style.configure("TNotebook", background=app_bg, borderwidth=0)
    style.configure("TNotebook.Tab", background="#cfcac1")
    style.map("TNotebook.Tab", background=[("selected", "#e4e1da")])
    style.configure("Card.TLabelframe", padding=10)
    style.configure("Card.TLabelframe.Label", font=("Segoe UI", 10, "bold"))
    style.configure("Primary.TButton", padding=(10, 6))

    status_var = tk.StringVar(value="Ready")
    auth_var = tk.StringVar(value="Not logged in")
    selected_paths: Dict[str, str] = {}
    file_entries: List[ttk.Entry] = []
    passphrase_entries: List[ttk.Entry] = []
    session: Dict[str, str] = {"passphrase": ""}
    auth_ready: Dict[str, bool] = {"ok": False}

    def set_status(text: str) -> None:
        status_var.set(text)

    def clear_file_entries() -> None:
        for entry in file_entries:
            entry.delete(0, tk.END)
            selected_paths.pop(str(entry), None)

    def clear_passphrase_entries() -> None:
        for entry in passphrase_entries:
            entry.delete(0, tk.END)

    def set_file_entry(entry: ttk.Entry, full_path: str) -> None:
        entry.delete(0, tk.END)
        entry.insert(0, Path(full_path).name)
        selected_paths[str(entry)] = full_path
        entry.event_generate("<<PathChanged>>")

    def resolve_entry_path(entry: ttk.Entry) -> str:
        raw = entry.get().strip()
        saved = selected_paths.get(str(entry))
        if not raw:
            return ""
        if saved and raw == Path(saved).name:
            return saved
        return raw

    def choose_file(entry: ttk.Entry, filetypes) -> None:
        path = filedialog.askopenfilename(filetypes=filetypes)
        if path:
            set_file_entry(entry, path)

    def choose_dir(entry: ttk.Entry) -> None:
        path = filedialog.askdirectory()
        if path:
            entry.delete(0, tk.END)
            entry.insert(0, path)
            selected_paths.pop(str(entry), None)
            entry.event_generate("<<PathChanged>>")

    def choose_save(entry: ttk.Entry, def_ext: str, filetypes) -> None:
        path = filedialog.asksaveasfilename(defaultextension=def_ext, filetypes=filetypes)
        if path:
            set_file_entry(entry, path)

    def human_readable_size(size_bytes: int) -> str:
        units = ["B", "KB", "MB", "GB", "TB"]
        size = float(size_bytes)
        for unit in units:
            if size < 1024.0 or unit == units[-1]:
                return f"{size:.2f} {unit}" if unit != "B" else f"{int(size)} B"
            size /= 1024.0
        return f"{size_bytes} B"

    def _estimate_payload_len(secret: Path, salt_len: int = 16, nonce_len: int = 12) -> int:
        file_bytes = secret.read_bytes()
        plaintext_len = 32 + len(file_bytes)
        ciphertext_len = plaintext_len + 16
        raw_header = build_header(secret.name, b"\x00" * salt_len, b"\x00" * nonce_len, b"\x00" * ciphertext_len)
        if header_ecc_available():
            return len(build_repeated_header(raw_header)) + ciphertext_len
        return len(raw_header) + ciphertext_len

    def update_embed_suitability(
        carrier_entry: ttk.Entry,
        secret_entry: ttk.Entry,
        suitability_var,
        suitability_label,
        is_audio: bool,
    ) -> None:
        cover_raw = resolve_entry_path(carrier_entry).strip()
        secret_raw = resolve_entry_path(secret_entry).strip()
        if not cover_raw or not secret_raw:
            suitability_var.set("Size suitability: waiting for cover + secret")
            suitability_label.configure(fg="#5a5a5a")
            return
        try:
            cover = Path(cover_raw)
            secret = Path(secret_raw)
            if not (cover.exists() and cover.is_file() and secret.exists() and secret.is_file()):
                suitability_var.set("Size suitability: invalid path")
                suitability_label.configure(fg="#a11f1f")
                return
            payload_len = _estimate_payload_len(secret)
            needed_bits = payload_len * 8
            if is_audio:
                samples, _ = load_wav_pcm16(cover)
                cap_bits = calc_audio_capacity_bits(samples)
                carrier_name = "Audio"
            else:
                img = load_image_rgb(cover)
                cap_bits = calc_image_capacity_bits(img)
                carrier_name = "Image"
            fits = needed_bits <= cap_bits
            cap_bytes = cap_bits // 8
            needed_bytes = (needed_bits + 7) // 8
            suitability_var.set(
                f"Size suitability: {'SUITABLE' if fits else 'UNSUITABLE'} "
                f"({carrier_name} capacity {human_readable_size(cap_bytes)}, need {human_readable_size(needed_bytes)})"
            )
            suitability_label.configure(fg=("#1e7f34" if fits else "#b32020"))
        except Exception as exc:
            suitability_var.set(f"Size suitability: unavailable ({exc})")
            suitability_label.configure(fg="#a11f1f")

    def require_paths(paths: List[Path]) -> None:
        missing = [p for p in paths if not p.exists()]
        if missing:
            raise FileNotFoundError(", ".join(str(p) for p in missing))

    def require_allowed_secret(secret: Path) -> None:
        if secret.suffix.lower() not in SECRET_ALLOWED_SUFFIXES:
            allowed = ", ".join(sorted(SECRET_ALLOWED_SUFFIXES))
            raise ValueError(
                f"Unsupported secret file type: {secret.suffix or '(no extension)'}\nAllowed file extensions: {allowed}"
            )

    def require_payload_passphrase(value: str) -> str:
        payload = value.strip()
        if not payload:
            raise ValueError("Passphrase is required for payload encryption/decryption.")
        return payload

    def require_login(passphrase_override: str = "") -> str:
        if not owner_exists():
            raise ValueError("Owner profile not initialized. Create account in Access Control tab first.")
        candidate = passphrase_override.strip() or session["passphrase"]
        if not candidate:
            raise ValueError("Login required. Use Access Control tab or enter passphrase.")
        verify_owner_login(candidate)
        session["passphrase"] = candidate
        auth_var.set("Logged in")
        return candidate

    def show_startup_auth_popup() -> None:
        popup = tk.Toplevel(root)
        popup.title("Stegtool Access Setup")
        popup.geometry("460x300")
        popup.resizable(False, False)
        popup.transient(root)
        popup.grab_set()
        popup.protocol("WM_DELETE_WINDOW", root.destroy)

        frame = ttk.Frame(popup, padding=14)
        frame.pack(fill="both", expand=True)

        ttk.Label(frame, text="Authentication Required", font=("Segoe UI", 12, "bold")).pack(anchor="w")
        ttk.Label(
            frame,
            text="Create an account on first run, or log in to continue.",
            foreground="#4a4a4a",
        ).pack(anchor="w", pady=(4, 10))

        info_var = tk.StringVar(value="")
        pass_var = tk.StringVar(value="")
        pass2_var = tk.StringVar(value="")

        ttk.Label(frame, text="Passphrase").pack(anchor="w")
        pass_entry = ttk.Entry(frame, show="*", textvariable=pass_var)
        pass_entry.pack(fill="x", pady=(2, 8))

        ttk.Label(frame, text="Confirm passphrase (signup only)").pack(anchor="w")
        pass2_entry = ttk.Entry(frame, show="*", textvariable=pass2_var)
        pass2_entry.pack(fill="x", pady=(2, 10))

        ttk.Label(frame, textvariable=info_var, foreground="#8a1f1f").pack(anchor="w", pady=(0, 8))

        def finish_success(passphrase: str) -> None:
            session["passphrase"] = passphrase
            auth_var.set("Logged in")
            auth_ready["ok"] = True
            root.overrideredirect(False)
            root.attributes("-alpha", 1.0)
            main.pack(fill="both", expand=True)
            notebook.select(image_outer)
            popup.destroy()

        def do_signup() -> None:
            try:
                p1 = pass_var.get()
                p2 = pass2_var.get()
                if p1 != p2:
                    raise ValueError("Passphrases do not match.")
                validate_new_passphrase(p1)
                _path, recovery_key = init_owner(p1)
                messagebox.showinfo("Recovery Key", f"Save this recovery key now:\n\n{recovery_key}", parent=popup)
                finish_success(p1)
            except Exception as exc:
                info_var.set(str(exc))

        def do_login() -> None:
            try:
                p = pass_var.get()
                verify_owner_login(p)
                finish_success(p)
            except Exception as exc:
                info_var.set(str(exc))

        def do_recover_popup() -> None:
            try:
                recovery_key = simpledialog.askstring("Recover Access", "Enter recovery key:", parent=popup)
                if not recovery_key:
                    return
                new_pass = simpledialog.askstring("Recover Access", "Enter new passphrase:", show="*", parent=popup)
                if not new_pass:
                    return
                validate_new_passphrase(new_pass)
                recover_owner_passphrase(recovery_key.strip(), new_pass.strip())
                info_var.set("Recovery complete. Log in with the new passphrase.")
                pass_var.set(new_pass.strip())
                pass2_var.set("")
                messagebox.showinfo("Recovered", "Passphrase reset successful.", parent=popup)
            except Exception as exc:
                info_var.set(str(exc))

        def do_reset_popup() -> None:
            try:
                recovery_key = simpledialog.askstring(
                    "Reset Account",
                    "Enter recovery key to permanently delete owner profile:",
                    parent=popup,
                )
                if not recovery_key:
                    return
                confirmed = messagebox.askyesno(
                    "Confirm reset",
                    "This will permanently delete the device-bound owner profile.\n\n"
                    "Warning: existing stego files created with this account cannot be extracted anymore "
                    "after the account key is deleted.\n\n"
                    "Continue?",
                    parent=popup,
                )
                if not confirmed:
                    return
                reset_owner_with_recovery(recovery_key.strip())
                info_var.set("Owner reset complete. Create a new account.")
                pass_var.set("")
                pass2_var.set("")
                pass2_entry.configure(state="normal")
                for child in buttons.winfo_children():
                    child.destroy()
                ttk.Button(buttons, text="Create account", style="Primary.TButton", command=do_signup).pack(side="right")
                messagebox.showinfo(
                    "Reset Complete",
                    "Owner profile deleted.\n\nExisting stego files from this account are no longer extractable.",
                    parent=popup,
                )
            except Exception as exc:
                info_var.set(str(exc))

        buttons = ttk.Frame(frame)
        buttons.pack(fill="x", pady=(2, 0))

        if owner_exists():
            ttk.Button(buttons, text="Login", style="Primary.TButton", command=do_login).pack(side="right")
            ttk.Button(buttons, text="Recover", command=do_recover_popup).pack(side="right", padx=(0, 6))
            ttk.Button(buttons, text="Reset", command=do_reset_popup).pack(side="right", padx=(0, 6))
            info_var.set("Owner already initialized on this device.")
            pass2_entry.configure(state="disabled")
        else:
            ttk.Button(buttons, text="Create account", style="Primary.TButton", command=do_signup).pack(side="right")
            info_var.set("First run detected. Create a device-bound account.")

        pass_entry.focus_set()

    def run_action(label: str, fn) -> None:
        try:
            set_status(f"Running: {label}...")
            root.update_idletasks()
            fn()
            clear_file_entries()
            clear_passphrase_entries()
            set_status(f"Done: {label}")
            messagebox.showinfo("Success", f"{label} completed.")
        except Exception as exc:
            set_status(f"Failed: {label}")
            messagebox.showerror("Error", f"{label} failed:\n{exc}")

    def run_reset_action() -> None:
        try:
            set_status("Running: Reset account...")
            root.update_idletasks()
            should_close = reset_action()
            if should_close:
                set_status("Done: Reset account")
                messagebox.showinfo("Success", "Reset account completed.")
                root.destroy()
            else:
                set_status("Cancelled: Reset account")
                messagebox.showinfo("Cancelled", "Reset/Delete is cancelled.")
        except Exception as exc:
            set_status("Failed: Reset account")
            messagebox.showerror("Error", f"Reset account failed:\n{exc}")

    def show_robust_report(rows: List[Dict[str, Any]], metric_key: str) -> None:
        total = len(rows)
        passed = sum(1 for r in rows if r.get("extract_ok") == "1")
        failed = sum(1 for r in rows if r.get("extract_ok") == "0")
        skipped = sum(1 for r in rows if r.get("extract_ok") == "n/a")
        lines = [
            f"Total variants: {total}",
            f"Successful extractions: {passed}",
            f"Failed extractions: {failed}",
            f"Skipped extraction checks: {skipped}",
        ]
        for row in rows:
            tag = row.get("variant", "unknown")
            metric = row.get(metric_key, "") or "n/a"
            if row.get("extract_ok") == "1":
                lines.append(f"- {tag}: PASS ({metric_key}={metric})")
            elif row.get("extract_ok") == "n/a":
                lines.append(f"- {tag}: SKIPPED extraction ({metric_key}={metric})")
            else:
                lines.append(f"- {tag}: FAIL ({metric_key}={metric}) | {row.get('error', '')}")
        messagebox.showinfo("Robustness Test Report", "\n".join(lines))

    def prompt_keep_robust_files(work_dir: Path) -> None:
        # Keep robustness artifacts by default for later inspection.
        _ = work_dir

    def add_field(parent, row: int, label: str, browse_cmd=None, show=None) -> ttk.Entry:
        ttk.Label(parent, text=label).grid(row=row, column=0, sticky="w", padx=(0, 8), pady=6)
        entry = ttk.Entry(parent, show=show)
        entry.grid(row=row, column=1, sticky="we", padx=(0, 8), pady=6)
        if show == "*":
            passphrase_entries.append(entry)
        if browse_cmd is not None:
            file_entries.append(entry)
            ttk.Button(parent, text="Browse", command=lambda e=entry: browse_cmd(e)).grid(row=row, column=2, sticky="e", pady=6)
        parent.columnconfigure(1, weight=1)
        return entry

    def make_scroll_tab(notebook):
        tab_bg = app_bg
        outer = tk.Frame(notebook, bg=tab_bg)
        canvas = tk.Canvas(
            outer,
            highlightthickness=0,
            bd=0,
            relief="flat",
            bg=tab_bg,
        )
        scrollbar = ttk.Scrollbar(outer, orient="vertical", command=canvas.yview)
        inner = tk.Frame(canvas, bg=tab_bg, padx=2, pady=2)

        inner.bind("<Configure>", lambda _e: canvas.configure(scrollregion=canvas.bbox("all")))
        window_id = canvas.create_window((0, 0), window=inner, anchor="nw")
        canvas.configure(yscrollcommand=scrollbar.set)

        canvas.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")

        def _resize(_e):
            canvas.itemconfigure(window_id, width=canvas.winfo_width())

        canvas.bind("<Configure>", _resize)
        return outer, inner

    main = ttk.Frame(root, padding=14)

    header = ttk.Frame(main)
    header.pack(fill="x", pady=(0, 10))
    ttk.Label(header, text="Stegtool", font=("Segoe UI", 16, "bold")).pack(anchor="w")
    ttk.Label(header, text="AES-GCM steganography for image and WAV carriers", foreground="#4a4a4a").pack(anchor="w")
    ttk.Label(header, textvariable=auth_var, foreground="#1f4f7f").pack(anchor="w", pady=(2, 0))

    nav_row = ttk.Frame(main)
    nav_row.pack(fill="x")

    notebook = ttk.Notebook(main)
    notebook.pack(fill="both", expand=True)

    access_outer, access_tab = make_scroll_tab(notebook)
    image_outer, image_tab = make_scroll_tab(notebook)
    audio_outer, audio_tab = make_scroll_tab(notebook)
    tools_outer, tools_tab = make_scroll_tab(notebook)
    help_outer, help_tab = make_scroll_tab(notebook)
    notebook.add(image_outer, text="Image")
    notebook.add(audio_outer, text="Audio")
    notebook.add(tools_outer, text="Tools")
    notebook.add(help_outer, text="Help Guide")

    def open_manage_account_tab() -> None:
        try:
            notebook.index(access_outer)
        except Exception:
            notebook.add(access_outer, text="Manage Account")
        notebook.select(access_outer)

    def on_notebook_tab_changed(_event) -> None:
        try:
            current = notebook.select()
            access_id = str(access_outer)
            if current != access_id:
                try:
                    notebook.forget(access_outer)
                except Exception:
                    pass
        except Exception:
            pass

    ttk.Button(
        nav_row,
        text="Manage Account",
        command=open_manage_account_tab,
    ).pack(side="right", pady=(0, 2))
    notebook.bind("<<NotebookTabChanged>>", on_notebook_tab_changed)

    help_quick = ttk.LabelFrame(help_tab, text="Quick Start", style="Card.TLabelframe")
    help_quick.pack(fill="x", pady=(0, 10))
    ttk.Label(
        help_quick,
        justify="left",
        text=(
            "1. On first run, create an account from the startup Authentication popup.\n"
            "2. Go to Image or Audio tab and choose cover, secret, and output files.\n"
            "3. Enter the payload passphrase in the single Passphrase field.\n"
            "4. Click Embed to create stego output.\n"
            "5. For extraction, use the same payload passphrase used during embed."
        ),
    ).pack(anchor="w")

    help_recovery = ttk.LabelFrame(help_tab, text="Account & Recovery", style="Card.TLabelframe")
    help_recovery.pack(fill="x", pady=(0, 10))
    ttk.Label(
        help_recovery,
        justify="left",
        text=(
            "1. First run: create account from the startup Authentication popup.\n"
            "2. Save the recovery key shown during signup.\n"
            "3. Later runs: log in from the startup Authentication popup.\n"
            "4. Use Manage Account for recovery or reset only.\n"
            "5. If you forget account passphrase, use Manage Account > Change Password.\n"
            "6. To start fresh, use Manage Account > Delete / Reset Account.\n"
            "7. Warning: deleting/resetting the account removes the account key.\n"
            "   Existing stego files from that account cannot be extracted anymore."
        ),
    ).pack(anchor="w")

    help_tools = ttk.LabelFrame(help_tab, text="Tools Tab Usage", style="Card.TLabelframe")
    help_tools.pack(fill="x", pady=(0, 10))
    ttk.Label(
        help_tools,
        justify="left",
        text=(
            "1. Compare Images: choose original and stego image, then click Compare.\n"
            "2. Compare Audio: choose original and stego WAV, then click Compare.\n"
            "3. Robustness Test (Audio/Image): select stego file, payload passphrase,\n"
            "   optional work/report paths, then run test."
        ),
    ).pack(anchor="w")

    access_recovery = ttk.LabelFrame(access_tab, text="Change Password", style="Card.TLabelframe")
    access_recovery.pack(fill="x", pady=(0, 10))
    recovery_key = add_field(access_recovery, 0, "Recovery key", show="*")
    recovery_new_pass = add_field(access_recovery, 1, "New passphrase", show="*")

    def recover_action() -> None:
        key = recovery_key.get().strip()
        new_pass = recovery_new_pass.get().strip()
        if not key or not new_pass:
            raise ValueError("Recovery key and new passphrase are required.")
        validate_new_passphrase(new_pass)
        recover_owner_passphrase(key, new_pass)
        session["passphrase"] = new_pass
        auth_var.set("Logged in")

    ttk.Button(access_recovery, text="Change password", command=lambda: run_action("Change password", recover_action)).grid(
        row=2, column=2, sticky="e", pady=(4, 2)
    )

    access_reset = ttk.LabelFrame(access_tab, text="Delete / Reset Account", style="Card.TLabelframe")
    access_reset.pack(fill="x")
    reset_pass = add_field(access_reset, 0, "Passphrase", show="*")

    def reset_action() -> bool:
        p = reset_pass.get().strip() or session["passphrase"]
        if not p:
            raise ValueError("Passphrase required for reset.")
        if not messagebox.askyesno(
            "Confirm reset",
            "This will permanently delete the device-bound owner profile.\n\n"
            "Warning: existing stego files created with this account cannot be extracted anymore "
            "after the account key is deleted.\n\n"
            "Continue?",
        ):
            return False
        reset_owner(p)
        session["passphrase"] = ""
        auth_var.set("Not logged in")
        return True

    ttk.Button(access_reset, text="Reset account", command=run_reset_action).grid(
        row=1, column=2, sticky="e", pady=(4, 2)
    )

    image_types = [("Images", "*.png *.bmp *.jpg *.jpeg *.tiff *.webp *.gif"), ("All files", "*.*")]
    wav_types = [("WAV", "*.wav"), ("All files", "*.*")]
    secret_pattern = " ".join(f"*{ext}" for ext in sorted(SECRET_ALLOWED_SUFFIXES))
    secret_types = [("Allowed secret files", secret_pattern)]

    img_embed = ttk.LabelFrame(image_tab, text="Embed Secret File", style="Card.TLabelframe")
    img_embed.pack(fill="x", pady=(0, 10))
    img_cover = add_field(img_embed, 0, "Cover image", lambda e: choose_file(e, image_types))
    img_secret = add_field(img_embed, 1, "Secret file", lambda e: choose_file(e, secret_types))
    img_out = add_field(img_embed, 2, "Output stego", lambda e: choose_save(e, ".png", [("PNG", "*.png"), ("BMP", "*.bmp"), ("All files", "*.*")]))
    img_payload_pass = add_field(img_embed, 3, "Passphrase", show="*")
    img_fit_var = tk.StringVar(value="Size suitability: waiting for cover + secret")
    img_fit_lbl = tk.Label(img_embed, textvariable=img_fit_var, fg="#5a5a5a", bg=root.cget("bg"), anchor="w")
    img_fit_lbl.grid(row=4, column=0, columnspan=3, sticky="w", pady=(0, 4))
    img_cover.bind(
        "<<PathChanged>>",
        lambda _e: update_embed_suitability(img_cover, img_secret, img_fit_var, img_fit_lbl, is_audio=False),
    )
    img_secret.bind(
        "<<PathChanged>>",
        lambda _e: update_embed_suitability(img_cover, img_secret, img_fit_var, img_fit_lbl, is_audio=False),
    )
    img_cover.bind(
        "<KeyRelease>",
        lambda _e: update_embed_suitability(img_cover, img_secret, img_fit_var, img_fit_lbl, is_audio=False),
    )
    img_secret.bind(
        "<KeyRelease>",
        lambda _e: update_embed_suitability(img_cover, img_secret, img_fit_var, img_fit_lbl, is_audio=False),
    )
    update_embed_suitability(img_cover, img_secret, img_fit_var, img_fit_lbl, is_audio=False)

    def image_embed_action() -> None:
        cover = Path(resolve_entry_path(img_cover))
        secret = Path(resolve_entry_path(img_secret))
        out = Path(resolve_entry_path(img_out))
        passphrase = require_login()
        require_paths([cover, secret])
        require_allowed_secret(secret)
        payload_passphrase = require_payload_passphrase(img_payload_pass.get())
        final_out = embed_image(cover, secret, out, passphrase, payload_passphrase=payload_passphrase)
        if messagebox.askyesno("Run Robustness Test", "Embedding completed. Run automated robustness test now?"):
            work_dir = final_out.parent / "robust_test_image"
            report_csv = work_dir / "robust_image_report.csv"
            _, rows = robust_image_test(final_out, passphrase, payload_passphrase, work_dir, report_csv, True)
            show_robust_report(rows, "psnr_db")
            prompt_keep_robust_files(work_dir)
            if messagebox.askyesno("Show Variants Plot", "Show robustness image variants using matplotlib?"):
                try:
                    plot_robust_image_variants(work_dir)
                except RuntimeError as exc:
                    messagebox.showwarning("Plot unavailable", str(exc))
                except Exception as exc:
                    messagebox.showwarning("Plot error", str(exc))

    ttk.Button(img_embed, text="Embed", style="Primary.TButton", command=lambda: run_action("Image embed", image_embed_action)).grid(row=5, column=2, sticky="e", pady=(4, 2))

    img_extract = ttk.LabelFrame(image_tab, text="Extract Secret File", style="Card.TLabelframe")
    img_extract.pack(fill="x", pady=(0, 10))
    img_stego = add_field(img_extract, 0, "Stego image", lambda e: choose_file(e, image_types))
    img_outdir = add_field(img_extract, 1, "Output folder", choose_dir)
    img_payload_pass_extract = add_field(img_extract, 2, "Passphrase", show="*")

    def image_extract_action() -> None:
        stego = Path(resolve_entry_path(img_stego))
        outdir = Path(img_outdir.get())
        passphrase = require_login()
        require_paths([stego])
        payload_passphrase = require_payload_passphrase(img_payload_pass_extract.get())
        extract_image(stego, outdir, passphrase, payload_passphrase)

    ttk.Button(img_extract, text="Extract", style="Primary.TButton", command=lambda: run_action("Image extract", image_extract_action)).grid(row=3, column=2, sticky="e", pady=(4, 2))

    aud_embed = ttk.LabelFrame(audio_tab, text="Embed Secret File", style="Card.TLabelframe")
    aud_embed.pack(fill="x", pady=(0, 10))
    aud_cover = add_field(aud_embed, 0, "Cover WAV", lambda e: choose_file(e, wav_types))
    aud_secret = add_field(aud_embed, 1, "Secret file", lambda e: choose_file(e, secret_types))
    aud_out = add_field(aud_embed, 2, "Output stego WAV", lambda e: choose_save(e, ".wav", wav_types))
    aud_payload_pass = add_field(aud_embed, 3, "Passphrase", show="*")
    aud_fit_var = tk.StringVar(value="Size suitability: waiting for cover + secret")
    aud_fit_lbl = tk.Label(aud_embed, textvariable=aud_fit_var, fg="#5a5a5a", bg=root.cget("bg"), anchor="w")
    aud_fit_lbl.grid(row=4, column=0, columnspan=3, sticky="w", pady=(0, 4))
    aud_cover.bind(
        "<<PathChanged>>",
        lambda _e: update_embed_suitability(aud_cover, aud_secret, aud_fit_var, aud_fit_lbl, is_audio=True),
    )
    aud_secret.bind(
        "<<PathChanged>>",
        lambda _e: update_embed_suitability(aud_cover, aud_secret, aud_fit_var, aud_fit_lbl, is_audio=True),
    )
    aud_cover.bind(
        "<KeyRelease>",
        lambda _e: update_embed_suitability(aud_cover, aud_secret, aud_fit_var, aud_fit_lbl, is_audio=True),
    )
    aud_secret.bind(
        "<KeyRelease>",
        lambda _e: update_embed_suitability(aud_cover, aud_secret, aud_fit_var, aud_fit_lbl, is_audio=True),
    )
    update_embed_suitability(aud_cover, aud_secret, aud_fit_var, aud_fit_lbl, is_audio=True)

    def audio_embed_action() -> None:
        cover = Path(resolve_entry_path(aud_cover))
        secret = Path(resolve_entry_path(aud_secret))
        out = Path(resolve_entry_path(aud_out))
        passphrase = require_login()
        require_paths([cover, secret])
        require_allowed_secret(secret)
        payload_passphrase = require_payload_passphrase(aud_payload_pass.get())
        final_out = embed_audio(cover, secret, out, passphrase, payload_passphrase=payload_passphrase)
        if messagebox.askyesno("Run Robustness Test", "Embedding completed. Run automated robustness test now?"):
            work_dir = final_out.parent / "robust_test_audio"
            report_csv = work_dir / "robust_audio_report.csv"
            _, rows = robust_audio_test(final_out, passphrase, payload_passphrase, work_dir, report_csv, True)
            show_robust_report(rows, "snr_db")
            prompt_keep_robust_files(work_dir)
            if messagebox.askyesno("Show Variants Plot", "Show robustness audio variants using matplotlib?"):
                try:
                    plot_robust_audio_variants(work_dir)
                except RuntimeError as exc:
                    messagebox.showwarning("Plot unavailable", str(exc))
                except Exception as exc:
                    messagebox.showwarning("Plot error", str(exc))

    ttk.Button(aud_embed, text="Embed", style="Primary.TButton", command=lambda: run_action("Audio embed", audio_embed_action)).grid(row=5, column=2, sticky="e", pady=(4, 2))

    aud_extract = ttk.LabelFrame(audio_tab, text="Extract Secret File", style="Card.TLabelframe")
    aud_extract.pack(fill="x", pady=(0, 10))
    aud_stego = add_field(aud_extract, 0, "Stego WAV", lambda e: choose_file(e, wav_types))
    aud_outdir = add_field(aud_extract, 1, "Output folder", choose_dir)
    aud_payload_pass_extract = add_field(aud_extract, 2, "Passphrase", show="*")

    def audio_extract_action() -> None:
        stego = Path(resolve_entry_path(aud_stego))
        outdir = Path(aud_outdir.get())
        passphrase = require_login()
        require_paths([stego])
        payload_passphrase = require_payload_passphrase(aud_payload_pass_extract.get())
        extract_audio(stego, outdir, passphrase, payload_passphrase)

    ttk.Button(aud_extract, text="Extract", style="Primary.TButton", command=lambda: run_action("Audio extract", audio_extract_action)).grid(row=3, column=2, sticky="e", pady=(4, 2))

    compare_img = ttk.LabelFrame(tools_tab, text="Compare Images", style="Card.TLabelframe")
    compare_img.pack(fill="x", pady=(0, 10))
    img_comp_original = add_field(compare_img, 0, "Original image", lambda e: choose_file(e, image_types))
    img_comp_stego = add_field(compare_img, 1, "Stego image", lambda e: choose_file(e, image_types))

    def compare_images_action() -> None:
        original = Path(resolve_entry_path(img_comp_original))
        stego = Path(resolve_entry_path(img_comp_stego))
        require_paths([original, stego])
        report = compare_image_files(original, stego)
        messagebox.showinfo("Image Comparison", format_comparison_report(report))
        try:
            plot_image_comparison(original, stego)
        except RuntimeError as exc:
            messagebox.showwarning("Plot unavailable", str(exc))

    ttk.Button(compare_img, text="Compare", command=lambda: run_action("Image compare", compare_images_action)).grid(row=2, column=2, sticky="e", pady=(4, 2))

    compare_aud = ttk.LabelFrame(tools_tab, text="Compare Audio", style="Card.TLabelframe")
    compare_aud.pack(fill="x", pady=(0, 10))
    aud_comp_original = add_field(compare_aud, 0, "Original WAV", lambda e: choose_file(e, wav_types))
    aud_comp_stego = add_field(compare_aud, 1, "Stego WAV", lambda e: choose_file(e, wav_types))

    def compare_audio_action() -> None:
        original = Path(resolve_entry_path(aud_comp_original))
        stego = Path(resolve_entry_path(aud_comp_stego))
        require_paths([original, stego])
        report = compare_audio_files(original, stego)
        messagebox.showinfo("Audio Comparison", format_comparison_report(report))
        try:
            plot_audio_comparison(original, stego)
        except RuntimeError as exc:
            messagebox.showwarning("Plot unavailable", str(exc))

    ttk.Button(compare_aud, text="Compare", command=lambda: run_action("Audio compare", compare_audio_action)).grid(row=2, column=2, sticky="e", pady=(4, 2))

    robust_audio = ttk.LabelFrame(tools_tab, text="Robustness Test (Audio)", style="Card.TLabelframe")
    robust_audio.pack(fill="x", pady=(0, 10))
    robust_stego = add_field(robust_audio, 0, "Stego WAV", lambda e: choose_file(e, wav_types))
    robust_work = add_field(robust_audio, 1, "Work folder", choose_dir)
    robust_report = add_field(robust_audio, 2, "Report CSV", lambda e: choose_save(e, ".csv", [("CSV", "*.csv"), ("All files", "*.*")]))
    robust_pass = add_field(robust_audio, 3, "Passphrase", show="*")
    robust_payload_pass = add_field(robust_audio, 4, "Payload passphrase", show="*")
    robust_keep = tk.BooleanVar(value=True)
    ttk.Checkbutton(robust_audio, text="Keep variants", variable=robust_keep).grid(row=4, column=2, sticky="w", pady=6)

    def audio_robustness_action() -> None:
        stego = Path(resolve_entry_path(robust_stego))
        require_paths([stego])
        work_raw = robust_work.get().strip()
        report_raw = resolve_entry_path(robust_report).strip()
        payload_raw = robust_payload_pass.get().strip()
        if payload_raw:
            passphrase = require_login(robust_pass.get())
            payload_passphrase = payload_raw
        else:
            passphrase = None
            payload_passphrase = None
        work_dir = Path(work_raw) if work_raw else stego.parent / "robust_test_audio"
        report_csv = Path(report_raw) if report_raw else work_dir / "robust_audio_report.csv"
        _, rows = robust_audio_test(stego, passphrase, payload_passphrase, work_dir, report_csv, robust_keep.get())
        show_robust_report(rows, "snr_db")
        if messagebox.askyesno("Show Variants Plot", "Show robustness audio variants using matplotlib?"):
            try:
                plot_robust_audio_variants(work_dir)
            except RuntimeError as exc:
                messagebox.showwarning("Plot unavailable", str(exc))
            except Exception as exc:
                messagebox.showwarning("Plot error", str(exc))

    ttk.Button(robust_audio, text="Run robustness test", command=lambda: run_action("Audio robustness", audio_robustness_action)).grid(row=5, column=2, sticky="e", pady=(4, 2))

    robust_image = ttk.LabelFrame(tools_tab, text="Robustness Test (Image)", style="Card.TLabelframe")
    robust_image.pack(fill="x", pady=(0, 10))
    robust_img_stego = add_field(robust_image, 0, "Stego image", lambda e: choose_file(e, image_types))
    robust_img_work = add_field(robust_image, 1, "Work folder", choose_dir)
    robust_img_report = add_field(robust_image, 2, "Report CSV", lambda e: choose_save(e, ".csv", [("CSV", "*.csv"), ("All files", "*.*")]))
    robust_img_pass = add_field(robust_image, 3, "Passphrase", show="*")
    robust_img_payload_pass = add_field(robust_image, 4, "Payload passphrase", show="*")
    robust_img_keep = tk.BooleanVar(value=True)
    ttk.Checkbutton(robust_image, text="Keep variants", variable=robust_img_keep).grid(row=4, column=2, sticky="w", pady=6)

    def image_robustness_action() -> None:
        stego = Path(resolve_entry_path(robust_img_stego))
        require_paths([stego])
        work_raw = robust_img_work.get().strip()
        report_raw = resolve_entry_path(robust_img_report).strip()
        payload_raw = robust_img_payload_pass.get().strip()
        if payload_raw:
            passphrase = require_login(robust_img_pass.get())
            payload_passphrase = payload_raw
        else:
            passphrase = None
            payload_passphrase = None
        work_dir = Path(work_raw) if work_raw else stego.parent / "robust_test_image"
        report_csv = Path(report_raw) if report_raw else work_dir / "robust_image_report.csv"
        _, rows = robust_image_test(stego, passphrase, payload_passphrase, work_dir, report_csv, robust_img_keep.get())
        show_robust_report(rows, "psnr_db")
        if messagebox.askyesno("Show Variants Plot", "Show robustness image variants using matplotlib?"):
            try:
                plot_robust_image_variants(work_dir)
            except RuntimeError as exc:
                messagebox.showwarning("Plot unavailable", str(exc))
            except Exception as exc:
                messagebox.showwarning("Plot error", str(exc))

    ttk.Button(robust_image, text="Run robustness test", command=lambda: run_action("Image robustness", image_robustness_action)).grid(row=5, column=2, sticky="e", pady=(4, 2))

    status = ttk.Frame(main)
    status.pack(fill="x", pady=(10, 0))
    ttk.Separator(status, orient="horizontal").pack(fill="x", pady=(0, 8))
    ttk.Label(status, textvariable=status_var, foreground="#3f3f3f").pack(anchor="w")

    root.after(0, show_startup_auth_popup)
    root.mainloop()
