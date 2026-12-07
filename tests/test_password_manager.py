from pathlib import Path
import sqlite3
import pytest
from privateguard.password_manager import LocalPasswordVault

def test_local_vault_persists_ciphertext_only_and_recovers(tmp_path: Path):
    db_path = tmp_path / "vault.sqlite3"
    vault = LocalPasswordVault(db_path)
    recovery_key = vault.create("correct horse battery staple 2026")
    root = vault.unlock("correct horse battery staple 2026")
    credential_id = vault.save(root, "login",
        {"username":"person@example.test","password":"test-only-secret","url":"https://example.test"},
        domain="Example.Test")
    assert vault.get(root, credential_id)["password"] == "test-only-secret"
    assert vault.find_by_domain(root, "example.test") == [credential_id]
    recovered = vault.recover(recovery_key)
    assert vault.get(recovered, credential_id)["username"] == "person@example.test"
    raw = db_path.read_bytes()
    assert b"test-only-secret" not in raw
    assert b"person@example.test" not in raw

def test_local_vault_wrong_password_and_soft_delete(tmp_path: Path):
    vault = LocalPasswordVault(tmp_path / "vault.sqlite3")
    vault.create("correct horse battery staple 2026")
    with pytest.raises(Exception):
        vault.unlock("wrong password")
    root = vault.unlock("correct horse battery staple 2026")
    cid = vault.save(root, "secure_note", {"text":"private"}, credential_id="note-1")
    vault.delete(cid)
    with pytest.raises(KeyError):
        vault.get(root, cid)

def test_vault_cannot_be_initialized_twice(tmp_path: Path):
    vault = LocalPasswordVault(tmp_path / "vault.sqlite3")
    vault.create("correct horse battery staple 2026")
    with pytest.raises(ValueError):
        vault.create("another sufficiently long password")
