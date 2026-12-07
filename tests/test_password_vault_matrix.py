"""Encryption coverage matrix for every credential type supported by the vault."""
import base64
import hashlib
import hmac
import json

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from privateguard.password_manager import LocalPasswordVault
from privateguard.password_vault import (
    _derive_index_key,
    create_vault,
    decrypt_credential,
    domain_lookup_hmac,
    encrypt_credential,
    unlock_with_password,
    unlock_with_recovery,
)

MASTER_PASSWORD = "Synthetic-Only-Passphrase-2026!"
FIXTURE_MARKER = "PRIVATEGUARD-SYNTHETIC-DO-NOT-USE"


def test_vault_envelopes_are_independent_and_random():
    first = create_vault(MASTER_PASSWORD)
    second = create_vault(MASTER_PASSWORD)

    assert first.profile["kdf_algorithm"] == "Argon2id"
    assert first.profile["kdf_parameters"] == {
        "memory_kib": 65536, "iterations": 3, "parallelism": 1
    }
    assert len(first.profile["kdf_salt_b64"]) > 0
    assert first.password_envelope["nonce_b64"] != second.password_envelope["nonce_b64"]
    assert first.recovery_envelope["nonce_b64"] != second.recovery_envelope["nonce_b64"]
    assert first.password_envelope["wrapped_key_b64"] != first.recovery_envelope["wrapped_key_b64"]
    assert unlock_with_password(MASTER_PASSWORD, first.profile, first.password_envelope) == unlock_with_recovery(
        first.recovery_key, first.recovery_envelope
    )


def test_all_supported_credential_types_encrypt_and_decrypt():
    setup = create_vault(MASTER_PASSWORD)
    root_key = unlock_with_password(MASTER_PASSWORD, setup.profile, setup.password_envelope)
    fixtures = {
        "login": {"username": "user@" + FIXTURE_MARKER + ".test", "password": FIXTURE_MARKER},
        "api_key": {"key": FIXTURE_MARKER, "service": "synthetic"},
        "secure_note": {"text": FIXTURE_MARKER},
        "card": {"holder": "Synthetic User", "number": "4111111111111111", "cvv": "123"},
        "identity": {"document_number": FIXTURE_MARKER},
        "ssh_key": {"private_key": FIXTURE_MARKER, "public_key": "ssh-ed25519 synthetic"},
        "wifi": {"ssid": FIXTURE_MARKER, "password": FIXTURE_MARKER},
        "totp": {"secret": FIXTURE_MARKER, "issuer": "Synthetic"},
    }

    for index, (credential_type, payload) in enumerate(fixtures.items()):
        credential_id = f"matrix-{index}"
        encrypted = encrypt_credential(root_key, payload, credential_id=credential_id)
        assert encrypted["cipher_algorithm"] == "AES-256-GCM"
        assert encrypted["cipher_version"] == 1
        assert len(encrypted["nonce_b64"]) > 0
        assert FIXTURE_MARKER not in json.dumps(encrypted)
        assert decrypt_credential(root_key, encrypted, credential_id=credential_id) == payload


def test_domain_index_hkdf_parameters_match_swift_implementation():
    root_key = bytes(range(32))
    expected = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=b"privateguard:index-salt:v1",
        info=b"privateguard:domain-index:v1",
    ).derive(root_key)
    assert _derive_index_key(root_key) == expected
    token = domain_lookup_hmac(root_key, "Example.COM")
    expected_token = base64.b64encode(
        hmac.new(expected, b"example.com", hashlib.sha256).digest()
    ).decode("ascii")
    assert token == expected_token
    assert token == domain_lookup_hmac(root_key, "example.com.")
    assert token != domain_lookup_hmac(bytes(reversed(range(32))), "example.com")
    for invalid in ("https://example.com", "user@example.com", "example.com:443"):
        with pytest.raises(ValueError):
            domain_lookup_hmac(root_key, invalid)


def test_local_database_stores_no_fixture_plaintext_for_all_types(tmp_path):
    vault = LocalPasswordVault(tmp_path / "matrix.sqlite3")
    recovery_key = vault.create(MASTER_PASSWORD)
    root_key = vault.unlock(MASTER_PASSWORD)
    credential_types = [
        "login", "api_key", "secure_note", "card",
        "identity", "ssh_key", "wifi", "totp",
    ]
    ids = []
    for index, credential_type in enumerate(credential_types):
        cid = vault.save(
            root_key,
            credential_type,
            {"secret": f"{FIXTURE_MARKER}-{credential_type}"},
            domain="example.test" if credential_type == "login" else None,
            credential_id=f"matrix-{index}",
        )
        ids.append(cid)
        assert vault.get(root_key, cid)["secret"] == f"{FIXTURE_MARKER}-{credential_type}"

    raw_db = (tmp_path / "matrix.sqlite3").read_bytes()
    assert FIXTURE_MARKER.encode() not in raw_db
    assert root_key not in raw_db
    assert vault.recover(recovery_key) == root_key


def test_wrong_root_key_cannot_decrypt_credential():
    record = encrypt_credential(bytes(range(32)), {"secret": FIXTURE_MARKER}, credential_id="aad-check")
    with pytest.raises(InvalidTag):
        decrypt_credential(bytes(reversed(range(32))), record, credential_id="aad-check")


def test_invalid_kdf_metadata_is_rejected_before_derivation():
    setup = create_vault(MASTER_PASSWORD)
    altered = dict(setup.profile)
    altered["kdf_parameters"] = {"memory_kib": 1, "iterations": 1, "parallelism": 1}
    with pytest.raises(ValueError, match="Unapproved Argon2id parameters"):
        unlock_with_password(MASTER_PASSWORD, altered, setup.password_envelope)
