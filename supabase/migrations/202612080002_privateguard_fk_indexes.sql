-- Cover owner-scoped foreign keys to avoid delete/update scans as the vault grows.
create index if not exists pg_vault_sessions_user_device_idx
  on public.pg_vault_access_sessions(user_id, device_id);
create index if not exists pg_vault_audit_user_idx
  on public.pg_vault_audit_events(user_id);
create index if not exists pg_vault_credentials_user_envelope_idx
  on public.pg_vault_credentials(user_id, key_envelope_id);
