import copy
import pytest
from cryptography.exceptions import InvalidTag
from privateguard.password_vault import (create_vault, decrypt_credential,
    domain_lookup_hmac, encrypt_credential, unlock_with_password, unlock_with_recovery)

def test_password_and_recovery_unlock_same_root_key():
    setup = create_vault("correct horse battery staple 2026")
    a = unlock_with_password("correct horse battery staple 2026", setup.profile, setup.password_envelope)
    b = unlock_with_recovery(setup.recovery_key, setup.recovery_envelope)
    assert a == b and len(a) == 32

def test_wrong_master_password_fails():
    setup = create_vault("correct horse battery staple 2026")
    with pytest.raises(InvalidTag):
        unlock_with_password("incorrect horse battery staple", setup.profile, setup.password_envelope)

def test_wrong_recovery_key_fails():
    setup = create_vault("correct horse battery staple 2026")
    with pytest.raises((InvalidTag, ValueError)):
        unlock_with_recovery("A" * 44, setup.recovery_envelope)

def test_credential_round_trip_and_fresh_ciphertext():
    setup = create_vault("correct horse battery staple 2026")
    root = unlock_with_password("correct horse battery staple 2026", setup.profile, setup.password_envelope)
    payload = {"username":"alice@example.test","password":"fixture-secret","url":"https://example.test/login"}
    first = encrypt_credential(root, payload, credential_id="cred-1")
    second = encrypt_credential(root, payload, credential_id="cred-1")
    assert first["ciphertext_b64"] != second["ciphertext_b64"]
    assert decrypt_credential(root, first, credential_id="cred-1") == payload

def test_ciphertext_tampering_is_detected():
    setup = create_vault("correct horse battery staple 2026")
    root = unlock_with_password("correct horse battery staple 2026", setup.profile, setup.password_envelope)
    record = encrypt_credential(root, {"password":"fixture"}, credential_id="cred-2")
    damaged = copy.deepcopy(record)
    damaged["ciphertext_b64"] = damaged["ciphertext_b64"][:-4] + "AAAA"
    with pytest.raises((InvalidTag, ValueError)):
        decrypt_credential(root, damaged, credential_id="cred-2")

def test_aad_prevents_record_swapping():
    setup = create_vault("correct horse battery staple 2026")
    root = unlock_with_password("correct horse battery staple 2026", setup.profile, setup.password_envelope)
    record = encrypt_credential(root, {"password":"fixture"}, credential_id="cred-a")
    with pytest.raises(InvalidTag):
        decrypt_credential(root, record, credential_id="cred-b")

def test_domain_lookup_is_keyed_and_normalized():
    setup = create_vault("correct horse battery staple 2026")
    root = unlock_with_password("correct horse battery staple 2026", setup.profile, setup.password_envelope)
    assert domain_lookup_hmac(root, "Example.COM") == domain_lookup_hmac(root, "example.com")
    assert domain_lookup_hmac(root, "example.com") != domain_lookup_hmac(b"Z"*32, "example.com")

def test_short_master_password_rejected():
    with pytest.raises(ValueError):
        create_vault("short")
