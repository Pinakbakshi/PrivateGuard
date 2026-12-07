"""Client-side password-vault cryptography primitives.

Local reference implementation only. It has no Supabase client and never uploads
plaintext. Native iOS must implement the same protocol with CryptoKit + Keychain.
"""
from __future__ import annotations
import base64, hashlib, hmac, json, os
from dataclasses import dataclass
from typing import Any
from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes

FORMAT_VERSION = 1
CIPHER = "AES-256-GCM"
KDF = "Argon2id"
ARGON2_MEMORY_KIB = 65536
ARGON2_ITERATIONS = 3
ARGON2_PARALLELISM = 1

def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")

def _unb64(value: str) -> bytes:
    return base64.b64decode(value.encode("ascii"), validate=True)

def _derive_password_key(password: str, salt: bytes) -> bytes:
    if not isinstance(password, str) or len(password) < 12:
        raise ValueError("Master password must contain at least 12 characters")
    return hash_secret_raw(password.encode("utf-8"), salt, time_cost=ARGON2_ITERATIONS,
        memory_cost=ARGON2_MEMORY_KIB, parallelism=ARGON2_PARALLELISM,
        hash_len=32, type=Type.ID)

def _wrap_key(key_to_wrap: bytes, wrapping_key: bytes, context: bytes) -> dict[str, str]:
    nonce = os.urandom(12)
    ciphertext = AESGCM(wrapping_key).encrypt(nonce, key_to_wrap, context)
    return {"algorithm": CIPHER, "nonce_b64": _b64(nonce),
            "wrapped_key_b64": _b64(ciphertext)}

def _unwrap_key(envelope: dict[str, str], wrapping_key: bytes, context: bytes) -> bytes:
    if envelope.get("algorithm") != CIPHER:
        raise ValueError("Unsupported key-wrapping algorithm")
    return AESGCM(wrapping_key).decrypt(_unb64(envelope["nonce_b64"]),
        _unb64(envelope["wrapped_key_b64"]), context)

@dataclass(frozen=True)
class VaultBootstrap:
    profile: dict[str, Any]
    password_envelope: dict[str, str]
    recovery_envelope: dict[str, str]
    recovery_key: str

def create_vault(master_password: str) -> VaultBootstrap:
    """Create a random root key with independent password and recovery wrapping."""
    salt = os.urandom(16)
    root_key = AESGCM.generate_key(bit_length=256)
    password_key = _derive_password_key(master_password, salt)
    recovery_key = os.urandom(32)
    profile = {"kdf_algorithm": KDF, "kdf_salt_b64": _b64(salt),
        "kdf_parameters": {"memory_kib": ARGON2_MEMORY_KIB,
        "iterations": ARGON2_ITERATIONS, "parallelism": ARGON2_PARALLELISM},
        "profile_version": FORMAT_VERSION}
    password_envelope = _wrap_key(root_key, password_key,
        b"privateguard:vault-root:password:v1")
    recovery_envelope = _wrap_key(root_key, recovery_key,
        b"privateguard:vault-root:recovery:v1")
    return VaultBootstrap(profile, password_envelope, recovery_envelope, _b64(recovery_key))

def unlock_with_password(master_password: str, profile: dict[str, Any],
                         envelope: dict[str, str]) -> bytes:
    if profile.get("kdf_algorithm") != KDF:
        raise ValueError("Unsupported KDF")
    expected = {"memory_kib": ARGON2_MEMORY_KIB,
        "iterations": ARGON2_ITERATIONS, "parallelism": ARGON2_PARALLELISM}
    if profile.get("kdf_parameters") != expected:
        raise ValueError("Unapproved Argon2id parameters")
    password_key = _derive_password_key(master_password, _unb64(profile["kdf_salt_b64"]))
    return _unwrap_key(envelope, password_key, b"privateguard:vault-root:password:v1")

def unlock_with_recovery(recovery_key: str, envelope: dict[str, str]) -> bytes:
    key = _unb64(recovery_key)
    if len(key) != 32:
        raise ValueError("Invalid recovery key")
    return _unwrap_key(envelope, key, b"privateguard:vault-root:recovery:v1")

def _derive_index_key(root_key: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32,
        salt=b"privateguard:index-salt:v1",
        info=b"privateguard:domain-index:v1").derive(root_key)

def domain_lookup_hmac(root_key: bytes, domain: str) -> str:
    """Keyed exact-match token. Equality/frequency for a domain remains observable."""
    normalized = domain.strip().lower().strip(".")
    if not normalized or any(char in normalized for char in ("/", "@", ":")):
        raise ValueError("Provide a hostname, not a URL, email address, or host:port")
    # Match the iOS implementation: base64-encoded raw HMAC-SHA256 bytes.
    return _b64(hmac.new(_derive_index_key(root_key), normalized.encode(),
        hashlib.sha256).digest())

def encrypt_credential(root_key: bytes, credential: dict[str, Any],
                       *, credential_id: str) -> dict[str, Any]:
    if len(root_key) != 32:
        raise ValueError("Vault root key must be 32 bytes")
    if not credential_id or len(credential_id) > 128:
        raise ValueError("Invalid credential identifier")
    dek = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)
    aad = f"privateguard:credential:{credential_id}:v{FORMAT_VERSION}".encode()
    plaintext = json.dumps(credential, separators=(",", ":"),
        ensure_ascii=False).encode("utf-8")
    ciphertext = AESGCM(dek).encrypt(nonce, plaintext, aad)
    wrapped = _wrap_key(dek, root_key,
        f"privateguard:credential-dek:{credential_id}:v1".encode())
    return {"cipher_algorithm": CIPHER, "cipher_version": FORMAT_VERSION,
        "nonce_b64": _b64(nonce), "ciphertext_b64": _b64(ciphertext),
        "dek_envelope": wrapped}

def decrypt_credential(root_key: bytes, record: dict[str, Any],
                       *, credential_id: str) -> dict[str, Any]:
    if record.get("cipher_algorithm") != CIPHER or record.get("cipher_version") != FORMAT_VERSION:
        raise ValueError("Unsupported credential ciphertext format")
    dek = _unwrap_key(record["dek_envelope"], root_key,
        f"privateguard:credential-dek:{credential_id}:v1".encode())
    aad = f"privateguard:credential:{credential_id}:v{FORMAT_VERSION}".encode()
    plaintext = AESGCM(dek).decrypt(_unb64(record["nonce_b64"]),
        _unb64(record["ciphertext_b64"]), aad)
    value = json.loads(plaintext.decode("utf-8"))
    if not isinstance(value, dict):
        raise ValueError("Credential payload must be a JSON object")
    return value
