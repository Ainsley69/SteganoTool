from __future__ import annotations

import base64
import json
import os
import platform
import secrets
import uuid
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .crypto_utils import derive_key

OWNER_AAD = b"STEG_OWNER_BIND_V1"
OWNER_RECOVERY_AAD = b"STEG_OWNER_RECOVERY_V1"
OWNER_STATE_PATH = Path.home() / ".stegtool_secure_test_owner.json"
MIN_PASSPHRASE_LEN = 12
MAX_PASSPHRASE_LEN = 128
MAX_FAILED_LOGIN_ATTEMPTS = 5


class _WrongPassphraseError(ValueError):
    pass


def _device_fingerprint() -> str:
    raw = f"{platform.system()}|{platform.machine()}|{platform.node()}|{uuid.getnode():012x}"
    return base64.urlsafe_b64encode(raw.encode("utf-8")).decode("ascii")


def validate_new_passphrase(passphrase: str) -> None:
    if len(passphrase) < MIN_PASSPHRASE_LEN:
        raise ValueError(f"Passphrase must be at least {MIN_PASSPHRASE_LEN} characters.")
    if len(passphrase) > MAX_PASSPHRASE_LEN:
        raise ValueError(f"Passphrase must be at most {MAX_PASSPHRASE_LEN} characters.")
    if passphrase != passphrase.strip():
        raise ValueError("Passphrase cannot start or end with whitespace.")
    if passphrase.islower() or passphrase.isupper() or passphrase.isdigit():
        raise ValueError(
            "Passphrase is too weak. Use a mix of upper/lower letters, numbers, and symbols."
        )
    if passphrase.lower() in {"password", "123456789", "qwerty", "letmein", "admin"}:
        raise ValueError("Passphrase is too common. Choose a unique passphrase.")


def owner_exists() -> bool:
    return OWNER_STATE_PATH.exists()


def _load_state() -> dict:
    if not owner_exists():
        raise ValueError("Owner not initialized. Run signup/init-owner first.")
    return json.loads(OWNER_STATE_PATH.read_text(encoding="utf-8"))


def _write_state(state: dict) -> None:
    OWNER_STATE_PATH.write_text(json.dumps(state, indent=2), encoding="utf-8")


def _wipe_owner_state() -> None:
    if owner_exists():
        OWNER_STATE_PATH.unlink()


def _record_failed_login_and_maybe_wipe(state: dict) -> int:
    attempts = int(state.get("failed_login_attempts", 0)) + 1
    if attempts >= MAX_FAILED_LOGIN_ATTEMPTS:
        state["failed_login_attempts"] = attempts
        state["locked"] = True
        state["locked_utc"] = datetime.now(timezone.utc).isoformat()
        _write_state(state)
        return attempts
    state["failed_login_attempts"] = attempts
    state["last_failed_login_utc"] = datetime.now(timezone.utc).isoformat()
    _write_state(state)
    return attempts


def _reset_failed_login_attempts(state: dict) -> None:
    if (
        int(state.get("failed_login_attempts", 0)) == 0
        and "last_failed_login_utc" not in state
        and not state.get("locked", False)
        and "locked_utc" not in state
    ):
        return
    state["failed_login_attempts"] = 0
    state["locked"] = False
    state.pop("last_failed_login_utc", None)
    state.pop("locked_utc", None)
    _write_state(state)


def _ensure_not_locked(state: dict) -> None:
    if bool(state.get("locked", False)):
        raise ValueError(
            "Account is locked after 5 failed login attempts. Use recovery key to reset passphrase."
        )


def _unlock_master_key_with_passphrase(state: dict, passphrase: str) -> bytes:
    current_device_fp = _device_fingerprint()
    if state.get("device_fp", "") != current_device_fp:
        raise ValueError("This device is not authorized for this owner profile.")
    salt = base64.b64decode(state["salt_b64"])
    nonce = base64.b64decode(state["nonce_b64"])
    wrapped = base64.b64decode(state["wrapped_master_key_b64"])
    bind_input = f"{passphrase}|{current_device_fp}"
    key = derive_key(bind_input, salt)
    try:
        return AESGCM(key).decrypt(nonce, wrapped, OWNER_AAD)
    except Exception as exc:
        raise _WrongPassphraseError("Owner unlock failed. Wrong passphrase or invalid owner state.") from exc


def _unlock_master_key_with_recovery(state: dict, recovery_key: str) -> bytes:
    recovery_salt = base64.b64decode(state["recovery_salt_b64"])
    recovery_nonce = base64.b64decode(state["recovery_nonce_b64"])
    wrapped_recovery = base64.b64decode(state["wrapped_master_key_recovery_b64"])
    recovery_derive = derive_key(recovery_key, recovery_salt)
    try:
        return AESGCM(recovery_derive).decrypt(recovery_nonce, wrapped_recovery, OWNER_RECOVERY_AAD)
    except Exception as exc:
        raise ValueError("Recovery failed. Invalid recovery key.") from exc


def init_owner(passphrase: str) -> tuple[Path, str]:
    validate_new_passphrase(passphrase)
    if owner_exists():
        raise ValueError(f"Owner is already initialized at: {OWNER_STATE_PATH}")

    master_key = os.urandom(32)
    salt = os.urandom(16)
    nonce = os.urandom(12)

    recovery_key = secrets.token_urlsafe(24)
    recovery_salt = os.urandom(16)
    recovery_nonce = os.urandom(12)

    device_fp = _device_fingerprint()
    bind_input = f"{passphrase}|{device_fp}"
    passphrase_key = derive_key(bind_input, salt)
    wrapped = AESGCM(passphrase_key).encrypt(nonce, master_key, OWNER_AAD)

    recovery_derive = derive_key(recovery_key, recovery_salt)
    wrapped_recovery = AESGCM(recovery_derive).encrypt(recovery_nonce, master_key, OWNER_RECOVERY_AAD)

    state = {
        "version": 2,
        "failed_login_attempts": 0,
        "device_fp": device_fp,
        "salt_b64": base64.b64encode(salt).decode("ascii"),
        "nonce_b64": base64.b64encode(nonce).decode("ascii"),
        "wrapped_master_key_b64": base64.b64encode(wrapped).decode("ascii"),
        "recovery_salt_b64": base64.b64encode(recovery_salt).decode("ascii"),
        "recovery_nonce_b64": base64.b64encode(recovery_nonce).decode("ascii"),
        "wrapped_master_key_recovery_b64": base64.b64encode(wrapped_recovery).decode("ascii"),
        "created_utc": datetime.now(timezone.utc).isoformat(),
    }
    _write_state(state)
    return OWNER_STATE_PATH, recovery_key


def load_master_key(passphrase: str) -> bytes:
    state = _load_state()
    _ensure_not_locked(state)
    try:
        master_key = _unlock_master_key_with_passphrase(state, passphrase)
    except _WrongPassphraseError as exc:
        attempts = _record_failed_login_and_maybe_wipe(state)
        if attempts >= MAX_FAILED_LOGIN_ATTEMPTS:
            raise ValueError(
                "Wrong passphrase entered 5 times. Account is now locked."
            ) from exc
        remaining = MAX_FAILED_LOGIN_ATTEMPTS - attempts
        raise ValueError(
            f"Wrong passphrase. {remaining} attempt(s) remaining before account lock."
        ) from exc
    _reset_failed_login_attempts(state)
    return master_key


def verify_owner_login(passphrase: str) -> None:
    _ = load_master_key(passphrase)


def recover_owner_passphrase(recovery_key: str, new_passphrase: str) -> None:
    validate_new_passphrase(new_passphrase)
    state = _load_state()
    master_key = _unlock_master_key_with_recovery(state, recovery_key)

    current_device_fp = _device_fingerprint()
    if state.get("device_fp", "") != current_device_fp:
        raise ValueError("Recovery must be done on the bound device.")

    salt = os.urandom(16)
    nonce = os.urandom(12)
    bind_input = f"{new_passphrase}|{current_device_fp}"
    passphrase_key = derive_key(bind_input, salt)
    wrapped = AESGCM(passphrase_key).encrypt(nonce, master_key, OWNER_AAD)

    state["salt_b64"] = base64.b64encode(salt).decode("ascii")
    state["nonce_b64"] = base64.b64encode(nonce).decode("ascii")
    state["wrapped_master_key_b64"] = base64.b64encode(wrapped).decode("ascii")
    state["failed_login_attempts"] = 0
    state["locked"] = False
    state.pop("last_failed_login_utc", None)
    state.pop("locked_utc", None)
    state["passphrase_reset_utc"] = datetime.now(timezone.utc).isoformat()
    _write_state(state)


def effective_passphrase(passphrase: str) -> str:
    master_key = load_master_key(passphrase)
    mk_b64 = base64.b64encode(master_key).decode("ascii")
    return f"{passphrase}|{mk_b64}"


def delete_owner_key() -> bool:
    if not owner_exists():
        return False
    OWNER_STATE_PATH.unlink()
    return True


def reset_owner(passphrase: str) -> bool:
    verify_owner_login(passphrase)
    _wipe_owner_state()
    return True


def reset_owner_with_recovery(recovery_key: str) -> bool:
    state = _load_state()
    _ = _unlock_master_key_with_recovery(state, recovery_key)
    _wipe_owner_state()
    return True
