from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

from .diagnostics import (
    compare_audio_files,
    compare_image_files,
    format_comparison_report,
    run_selftests,
)
from .gui import launch_gui
from .owner_binding import (
    delete_owner_key,
    init_owner,
    owner_exists,
    recover_owner_passphrase,
    reset_owner,
    reset_owner_with_recovery,
    validate_new_passphrase,
    verify_owner_login,
)
from .pipelines import embed_audio, embed_image, extract_audio, extract_image
from .robustness import robust_audio_test, robust_image_test

ACCOUNT_DELETE_WARNING = (
    "[!] Warning: deleting/resetting the owner account removes the account key. "
    "Existing stego files created with this account cannot be extracted anymore."
)

CLI_ALLOWED_ROOT = Path.cwd().resolve()
PATH_SEGMENT_RE = re.compile(r"[\x00\r\n]")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Split AES-LSB Steganography Prototype (Images & WAV Audio)",
        add_help=True,
    )
    sub = parser.add_subparsers(dest="cmd")

    p_embed = sub.add_parser("embed")
    p_embed.add_argument("--cover", required=True)
    p_embed.add_argument("--secret", required=True)
    p_embed.add_argument("--out", required=True)
    p_embed.add_argument("--passphrase", required=True)
    p_embed.add_argument("--payload-passphrase", required=True)
    p_embed.add_argument("--salt-len", type=int, default=16)
    p_embed.add_argument("--nonce-len", type=int, default=12)

    p_extract = sub.add_parser("extract")
    p_extract.add_argument("--stego", required=True)
    p_extract.add_argument("--outdir", required=True)
    p_extract.add_argument("--passphrase", required=True)
    p_extract.add_argument("--payload-passphrase", required=True)

    p_embed_a = sub.add_parser("embed-audio")
    p_embed_a.add_argument("--cover", required=True)
    p_embed_a.add_argument("--secret", required=True)
    p_embed_a.add_argument("--out", required=True)
    p_embed_a.add_argument("--passphrase", required=True)
    p_embed_a.add_argument("--payload-passphrase", required=True)
    p_embed_a.add_argument("--salt-len", type=int, default=16)
    p_embed_a.add_argument("--nonce-len", type=int, default=12)

    p_extract_a = sub.add_parser("extract-audio")
    p_extract_a.add_argument("--stego", required=True)
    p_extract_a.add_argument("--outdir", required=True)
    p_extract_a.add_argument("--passphrase", required=True)
    p_extract_a.add_argument("--payload-passphrase", required=True)

    p_compare = sub.add_parser("compare")
    p_compare.add_argument("--original", required=True)
    p_compare.add_argument("--stego", required=True)

    p_compare_a = sub.add_parser("compare-audio")
    p_compare_a.add_argument("--original", required=True)
    p_compare_a.add_argument("--stego", required=True)

    p_robust_a = sub.add_parser("robust-audio")
    p_robust_a.add_argument("--stego", required=True)
    p_robust_a.add_argument("--passphrase", required=True)
    p_robust_a.add_argument("--payload-passphrase", required=True)
    p_robust_a.add_argument("--work-dir", required=True)
    p_robust_a.add_argument("--report-csv", required=True)
    p_robust_a.add_argument("--keep-variants", action="store_true")

    p_robust_i = sub.add_parser("robust-image")
    p_robust_i.add_argument("--stego", required=True)
    p_robust_i.add_argument("--passphrase", required=True)
    p_robust_i.add_argument("--payload-passphrase", required=True)
    p_robust_i.add_argument("--work-dir", required=True)
    p_robust_i.add_argument("--report-csv", required=True)
    p_robust_i.add_argument("--keep-variants", action="store_true")

    sub.add_parser("selftest")
    sub.add_parser("gui")

    p_signup = sub.add_parser("signup")
    p_signup.add_argument("--passphrase", required=True)

    p_init_owner = sub.add_parser("init-owner")
    p_init_owner.add_argument("--passphrase", required=True)

    p_login = sub.add_parser("login")
    p_login.add_argument("--passphrase", required=True)

    p_recover = sub.add_parser("recover-owner")
    p_recover.add_argument("--recovery-key", required=True)
    p_recover.add_argument("--new-passphrase", required=True)

    p_reset = sub.add_parser("reset-owner")
    p_reset.add_argument("--passphrase")
    p_reset.add_argument("--recovery-key")
    p_reset.add_argument("--yes", action="store_true")

    p_delete_owner = sub.add_parser("delete-owner-key")
    p_delete_owner.add_argument("--yes", action="store_true")

    sub.add_parser("owner-status")
    return parser


def _require_exists(path: Path, error_message: str) -> None:
    if not path.exists():
        raise SystemExit(error_message)


def _validate_cli_path_text(raw: str, label: str) -> str:
    value = str(raw).strip()
    if not value:
        raise SystemExit(f"Invalid {label} path: empty path")
    if PATH_SEGMENT_RE.search(value):
        raise SystemExit(f"Invalid {label} path: control characters are not allowed")
    normalized = value.replace("\\", "/")
    if any(part == ".." for part in normalized.split("/")):
        raise SystemExit(f"Invalid {label} path: parent directory traversal is not allowed")
    return value


def _resolve_cli_path(raw: str, label: str, must_exist: bool = False, must_be_file: bool = False) -> Path:
    raw = _validate_cli_path_text(raw, label)
    candidate = Path(raw).expanduser()
    if not candidate.is_absolute():
        candidate = CLI_ALLOWED_ROOT / candidate
    try:
        resolved = candidate.resolve(strict=must_exist)
    except OSError as exc:
        raise SystemExit(f"Invalid {label} path: {exc}")

    try:
        resolved.relative_to(CLI_ALLOWED_ROOT)
    except ValueError:
        raise SystemExit(f"Invalid {label} path: path must stay inside {CLI_ALLOWED_ROOT}")

    if must_exist and must_be_file and not resolved.is_file():
        raise SystemExit(f"Invalid {label} path: expected a file")
    return resolved


def _resolve_cli_output(raw: str, label: str) -> Path:
    resolved = _resolve_cli_path(raw, label, must_exist=False)
    parent = resolved.parent.resolve(strict=True) if resolved.parent.exists() else resolved.parent.resolve(strict=False)
    try:
        parent.relative_to(CLI_ALLOWED_ROOT)
    except ValueError:
        raise SystemExit(f"Invalid {label} path: parent must stay inside {CLI_ALLOWED_ROOT}")
    return resolved


def _require_owner_login(passphrase: str) -> None:
    if not owner_exists():
        raise SystemExit("Owner profile is not initialized. Run: signup --passphrase <passphrase>")
    try:
        verify_owner_login(passphrase)
    except ValueError as exc:
        raise SystemExit(str(exc))


def _print_signup(path: Path, recovery_key: str) -> None:
    print(f"[+] Owner initialized and bound to this device: {path}")
    print("[!] Save this recovery key in a safe place (shown only now):")
    print(recovery_key)


def main() -> int:
    parser = build_parser()

    if len(sys.argv) == 1:
        parser.print_help()
        return 0

    args = parser.parse_args()

    if args.cmd == "embed":
        _require_owner_login(args.passphrase)
        cover = _resolve_cli_path(args.cover, "cover", must_exist=True, must_be_file=True)
        secret = _resolve_cli_path(args.secret, "secret", must_exist=True, must_be_file=True)
        out = _resolve_cli_output(args.out, "output")
        _require_exists(cover, "Cover image not found")
        _require_exists(secret, "Secret file not found")
        embed_image(
            cover,
            secret,
            out,
            args.passphrase,
            args.salt_len,
            args.nonce_len,
            args.payload_passphrase,
        )
        return 0

    if args.cmd == "extract":
        _require_owner_login(args.passphrase)
        stego = _resolve_cli_path(args.stego, "stego", must_exist=True, must_be_file=True)
        outdir = _resolve_cli_output(args.outdir, "output directory")
        _require_exists(stego, "Stego image not found")
        extract_image(stego, outdir, args.passphrase, args.payload_passphrase)
        return 0

    if args.cmd == "embed-audio":
        _require_owner_login(args.passphrase)
        cover = _resolve_cli_path(args.cover, "cover WAV", must_exist=True, must_be_file=True)
        secret = _resolve_cli_path(args.secret, "secret", must_exist=True, must_be_file=True)
        out = _resolve_cli_output(args.out, "output WAV")
        _require_exists(cover, "Cover WAV not found")
        _require_exists(secret, "Secret file not found")
        embed_audio(
            cover,
            secret,
            out,
            args.passphrase,
            args.salt_len,
            args.nonce_len,
            args.payload_passphrase,
        )
        return 0

    if args.cmd == "extract-audio":
        _require_owner_login(args.passphrase)
        stego = _resolve_cli_path(args.stego, "stego WAV", must_exist=True, must_be_file=True)
        outdir = _resolve_cli_output(args.outdir, "output directory")
        _require_exists(stego, "Stego WAV not found")
        extract_audio(stego, outdir, args.passphrase, args.payload_passphrase)
        return 0

    if args.cmd == "compare":
        original = _resolve_cli_path(args.original, "original image", must_exist=True, must_be_file=True)
        stego = _resolve_cli_path(args.stego, "stego image", must_exist=True, must_be_file=True)
        _require_exists(original, "Original image not found")
        _require_exists(stego, "Stego image not found")
        report = compare_image_files(original, stego)
        print(format_comparison_report(report))
        return 0

    if args.cmd == "compare-audio":
        original = _resolve_cli_path(args.original, "original WAV", must_exist=True, must_be_file=True)
        stego = _resolve_cli_path(args.stego, "stego WAV", must_exist=True, must_be_file=True)
        _require_exists(original, "Original WAV not found")
        _require_exists(stego, "Stego WAV not found")
        report = compare_audio_files(original, stego)
        print(format_comparison_report(report))
        return 0

    if args.cmd == "robust-audio":
        _require_owner_login(args.passphrase)
        stego = _resolve_cli_path(args.stego, "stego WAV", must_exist=True, must_be_file=True)
        work_dir = _resolve_cli_output(args.work_dir, "work directory")
        report_csv = _resolve_cli_output(args.report_csv, "report CSV")
        _require_exists(stego, "Stego WAV not found")
        robust_audio_test(stego, args.passphrase, args.payload_passphrase, work_dir, report_csv, args.keep_variants)
        return 0

    if args.cmd == "robust-image":
        _require_owner_login(args.passphrase)
        stego = _resolve_cli_path(args.stego, "stego image", must_exist=True, must_be_file=True)
        work_dir = _resolve_cli_output(args.work_dir, "work directory")
        report_csv = _resolve_cli_output(args.report_csv, "report CSV")
        _require_exists(stego, "Stego image not found")
        robust_image_test(stego, args.passphrase, args.payload_passphrase, work_dir, report_csv, args.keep_variants)
        return 0

    if args.cmd == "selftest":
        return run_selftests()

    if args.cmd == "gui":
        launch_gui()
        return 0

    if args.cmd in {"signup", "init-owner"}:
        validate_new_passphrase(args.passphrase)
        path, recovery_key = init_owner(args.passphrase)
        _print_signup(path, recovery_key)
        return 0

    if args.cmd == "login":
        try:
            verify_owner_login(args.passphrase)
        except ValueError as exc:
            raise SystemExit(str(exc))
        print("[+] Login OK. Device and passphrase verified.")
        return 0

    if args.cmd == "recover-owner":
        validate_new_passphrase(args.new_passphrase)
        recover_owner_passphrase(args.recovery_key, args.new_passphrase)
        print("[+] Passphrase reset successful on bound device.")
        return 0

    if args.cmd == "reset-owner":
        if not args.yes:
            raise SystemExit("Refusing to reset without --yes")
        print(ACCOUNT_DELETE_WARNING)
        if bool(args.passphrase) == bool(args.recovery_key):
            raise SystemExit("Provide exactly one of --passphrase or --recovery-key")
        if args.recovery_key:
            deleted = reset_owner_with_recovery(args.recovery_key)
        else:
            deleted = reset_owner(args.passphrase)
        print("[+] Owner key deleted." if deleted else "[*] Owner key already absent.")
        return 0

    if args.cmd == "delete-owner-key":
        if not args.yes:
            raise SystemExit("Refusing to delete without --yes")
        print(ACCOUNT_DELETE_WARNING)
        deleted = delete_owner_key()
        print("[+] Owner key deleted." if deleted else "[*] Owner key already absent.")
        return 0

    if args.cmd == "owner-status":
        print("initialized" if owner_exists() else "not-initialized")
        return 0

    parser.print_help()
    return 0
