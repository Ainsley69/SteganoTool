from __future__ import annotations

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt


def derive_key(passphrase: str, salt: bytes, n: int = 2**14, r: int = 8, p: int = 1, length: int = 32) -> bytes:
    return Scrypt(salt=salt, length=length, n=n, r=r, p=p).derive(passphrase.encode("utf-8"))


def aes_gcm_encrypt(plaintext: bytes, passphrase: str, salt: bytes, nonce: bytes, aad: bytes = b"") -> bytes:
    return AESGCM(derive_key(passphrase, salt)).encrypt(nonce, plaintext, aad)


def aes_gcm_decrypt(ciphertext: bytes, passphrase: str, salt: bytes, nonce: bytes, aad: bytes = b"") -> bytes:
    return AESGCM(derive_key(passphrase, salt)).decrypt(nonce, ciphertext, aad)
