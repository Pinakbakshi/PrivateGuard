"""Encrypted local password-manager storage.

SQLite contains ciphertext and wrapped DEKs only. The caller supplies the unlocked
vault root key for each operation; this class never persists it.
"""
from __future__ import annotations
import json
import os
import sqlite3
import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from .password_vault import (
    create_vault, decrypt_credential, domain_lookup_hmac,
    encrypt_credential, unlock_with_password, unlock_with_recovery,
)

class LocalPasswordVault:
    def __init__(self, database_path: str | Path):
        self.path = str(database_path)
        Path(self.path).parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        with self._connect() as db:
            db.execute("""
                create table if not exists vault_state (
                    singleton integer primary key check (singleton = 1),
                    profile_json text not null,
                    password_envelope_json text not null,
                    recovery_envelope_json text not null,
                    created_at text not null default current_timestamp
                )
            """)
            db.execute("""
                create table if not exists credentials (
                    id text primary key,
                    credential_type text not null,
                    domain_lookup_hmac text,
                    encrypted_record_json text not null,
                    created_at text not null default current_timestamp,
                    updated_at text not null default current_timestamp,
                    deleted_at text
                )
            """)
            db.execute("create index if not exists credentials_domain_idx on credentials(domain_lookup_hmac) where deleted_at is null")
        try:
            Path(self.path).chmod(0o600)
        except OSError:
            pass

    @contextmanager
    def _connect(self):
        db = sqlite3.connect(self.path)
        db.row_factory = sqlite3.Row
        try:
            yield db
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def create(self, master_password: str) -> str:
        """Initialize once and return the one-time recovery key."""
        setup = create_vault(master_password)
        with self._connect() as db:
            exists = db.execute("select 1 from vault_state where singleton = 1").fetchone()
            if exists:
                raise ValueError("Vault is already initialized")
            db.execute(
                "insert into vault_state(singleton, profile_json, password_envelope_json, recovery_envelope_json) values(1,?,?,?)",
                (json.dumps(setup.profile), json.dumps(setup.password_envelope),
                 json.dumps(setup.recovery_envelope)),
            )
        return setup.recovery_key

    def unlock(self, master_password: str) -> bytes:
        with self._connect() as db:
            row = db.execute("select profile_json, password_envelope_json from vault_state where singleton=1").fetchone()
        if row is None:
            raise ValueError("Vault has not been initialized")
        return unlock_with_password(master_password, json.loads(row["profile_json"]),
                                    json.loads(row["password_envelope_json"]))

    def recover(self, recovery_key: str) -> bytes:
        with self._connect() as db:
            row = db.execute("select recovery_envelope_json from vault_state where singleton=1").fetchone()
        if row is None:
            raise ValueError("Vault has not been initialized")
        return unlock_with_recovery(recovery_key, json.loads(row["recovery_envelope_json"]))

    def save(self, root_key: bytes, credential_type: str, payload: dict[str, Any],
             *, domain: str | None = None, credential_id: str | None = None) -> str:
        allowed = {"login", "api_key", "secure_note", "card", "identity", "ssh_key", "wifi", "totp"}
        if credential_type not in allowed:
            raise ValueError("Unsupported credential type")
        cid = credential_id or str(uuid.uuid4())
        encrypted = encrypt_credential(root_key, payload, credential_id=cid)
        lookup = domain_lookup_hmac(root_key, domain) if domain else None
        with self._connect() as db:
            db.execute("""
                insert into credentials(id, credential_type, domain_lookup_hmac, encrypted_record_json)
                values(?,?,?,?)
                on conflict(id) do update set
                    credential_type=excluded.credential_type,
                    domain_lookup_hmac=excluded.domain_lookup_hmac,
                    encrypted_record_json=excluded.encrypted_record_json,
                    updated_at=current_timestamp, deleted_at=null
            """, (cid, credential_type, lookup, json.dumps(encrypted, separators=(",", ":"))))
        return cid

    def get(self, root_key: bytes, credential_id: str) -> dict[str, Any]:
        with self._connect() as db:
            row = db.execute("select encrypted_record_json from credentials where id=? and deleted_at is null",
                             (credential_id,)).fetchone()
        if row is None:
            raise KeyError("Credential not found")
        return decrypt_credential(root_key, json.loads(row["encrypted_record_json"]),
                                  credential_id=credential_id)

    def find_by_domain(self, root_key: bytes, domain: str) -> list[str]:
        lookup = domain_lookup_hmac(root_key, domain)
        with self._connect() as db:
            rows = db.execute(
                "select id from credentials where domain_lookup_hmac=? and deleted_at is null order by updated_at desc",
                (lookup,),
            ).fetchall()
        return [row["id"] for row in rows]

    def delete(self, credential_id: str) -> None:
        with self._connect() as db:
            result = db.execute(
                "update credentials set deleted_at=current_timestamp, updated_at=current_timestamp where id=? and deleted_at is null",
                (credential_id,),
            )
            if result.rowcount == 0:
                raise KeyError("Credential not found")
