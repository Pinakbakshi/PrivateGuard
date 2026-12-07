-- PrivateGuard zero-knowledge password vault.
-- All credential payloads and key envelopes are encrypted client-side before upload.
-- Never place plaintext usernames, passwords, URLs, notes, recovery keys or DEKs here.
create extension if not exists pgcrypto;

create table if not exists public.pg_vault_profiles (
  user_id uuid primary key references auth.users(id) on delete cascade,
  kdf_algorithm text not null default 'argon2id' check (kdf_algorithm = 'argon2id'),
  kdf_salt_b64 text not null,
  kdf_parameters jsonb not null default '{"memory_kib":65536,"iterations":3,"parallelism":1}'::jsonb,
  profile_version integer not null default 1 check (profile_version > 0),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create table if not exists public.pg_vault_key_envelopes (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  purpose text not null check (purpose in ('vault_root_password','vault_root_recovery','credential_dek')),
  key_version integer not null check (key_version > 0),
  wrapping_algorithm text not null,
  nonce_b64 text not null,
  wrapped_key_b64 text not null,
  metadata jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now(),
  unique (user_id, id)
);
create table if not exists public.pg_vault_credentials (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  credential_type text not null check (credential_type in ('login','api_key','secure_note','card','identity','ssh_key','wifi','totp')),
  domain_lookup_hmac text,
  key_envelope_id uuid not null,
  cipher_algorithm text not null default 'AES-256-GCM' check (cipher_algorithm = 'AES-256-GCM'),
  cipher_version integer not null default 1 check (cipher_version > 0),
  nonce_b64 text not null,
  ciphertext_b64 text not null,
  revision integer not null default 1 check (revision > 0),
  favorite boolean not null default false,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  deleted_at timestamptz,
  unique (user_id, id),
  constraint pg_vault_credentials_owned_envelope_fk
    foreign key (user_id, key_envelope_id)
    references public.pg_vault_key_envelopes(user_id, id) on delete restrict
);
create index if not exists pg_vault_credentials_user_updated_idx
  on public.pg_vault_credentials(user_id, updated_at desc) where deleted_at is null;
create index if not exists pg_vault_credentials_domain_idx
  on public.pg_vault_credentials(user_id, domain_lookup_hmac)
  where domain_lookup_hmac is not null and deleted_at is null;

create table if not exists public.pg_vault_devices (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  device_label text not null,
  platform text not null check (platform in ('ios','macos','windows','linux','browser','other')),
  device_public_key text,
  status text not null default 'active' check (status in ('active','revoked')),
  created_at timestamptz not null default now(),
  last_seen_at timestamptz,
  revoked_at timestamptz,
  unique (user_id, id)
);
create table if not exists public.pg_vault_access_sessions (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  device_id uuid,
  agent_id text not null,
  scopes text[] not null default '{}',
  token_hash text not null unique,
  expires_at timestamptz not null,
  revoked_at timestamptz,
  created_at timestamptz not null default now(),
  check (expires_at > created_at),
  constraint pg_vault_sessions_owned_device_fk
    foreign key (user_id, device_id)
    references public.pg_vault_devices(user_id, id) on delete cascade
);
create index if not exists pg_vault_sessions_user_expiry_idx
  on public.pg_vault_access_sessions(user_id, expires_at desc);

create table if not exists public.pg_vault_recovery_envelopes (
  user_id uuid not null references auth.users(id) on delete cascade,
  recovery_version integer not null check (recovery_version > 0),
  wrapping_algorithm text not null default 'AES-256-GCM',
  nonce_b64 text not null,
  wrapped_root_key_b64 text not null,
  created_at timestamptz not null default now(),
  primary key (user_id, recovery_version)
);
create table if not exists public.pg_vault_audit_events (
  id bigint generated always as identity primary key,
  user_id uuid not null references auth.users(id) on delete cascade,
  event_type text not null check (event_type in (
    'vault_created','credential_created','credential_updated','credential_deleted',
    'credential_viewed','autofill_used','session_created','session_revoked',
    'device_revoked','key_rotated','recovery_verified','backup_restored'
  )),
  resource_id uuid,
  event_metadata jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);

create or replace function public.pg_vault_reject_audit_mutation()
returns trigger language plpgsql set search_path = ''
as $$
begin
  raise exception 'PrivateGuard audit events are append-only';
end;
$$;
drop trigger if exists pg_vault_audit_no_update on public.pg_vault_audit_events;
create trigger pg_vault_audit_no_update
before update or delete on public.pg_vault_audit_events
for each row execute function public.pg_vault_reject_audit_mutation();

alter table public.pg_vault_profiles enable row level security;
alter table public.pg_vault_key_envelopes enable row level security;
alter table public.pg_vault_credentials enable row level security;
alter table public.pg_vault_devices enable row level security;
alter table public.pg_vault_access_sessions enable row level security;
alter table public.pg_vault_recovery_envelopes enable row level security;
alter table public.pg_vault_audit_events enable row level security;

revoke all on public.pg_vault_profiles, public.pg_vault_key_envelopes,
  public.pg_vault_credentials, public.pg_vault_devices,
  public.pg_vault_access_sessions, public.pg_vault_recovery_envelopes,
  public.pg_vault_audit_events from anon, authenticated;
grant select, insert, update, delete on public.pg_vault_profiles to authenticated;
grant select, insert, update, delete on public.pg_vault_key_envelopes to authenticated;
grant select, insert, update, delete on public.pg_vault_credentials to authenticated;
grant select, insert, update, delete on public.pg_vault_devices to authenticated;
grant select, insert, update, delete on public.pg_vault_access_sessions to authenticated;
grant select, insert, update, delete on public.pg_vault_recovery_envelopes to authenticated;
grant select, insert on public.pg_vault_audit_events to authenticated;
grant usage, select on sequence public.pg_vault_audit_events_id_seq to authenticated;

create policy "vault profile owner access" on public.pg_vault_profiles
  for all to authenticated using ((select auth.uid()) = user_id)
  with check ((select auth.uid()) = user_id);
create policy "key envelopes owner access" on public.pg_vault_key_envelopes
  for all to authenticated using ((select auth.uid()) = user_id)
  with check ((select auth.uid()) = user_id);
create policy "credentials owner access" on public.pg_vault_credentials
  for all to authenticated using ((select auth.uid()) = user_id)
  with check ((select auth.uid()) = user_id);
create policy "devices owner access" on public.pg_vault_devices
  for all to authenticated using ((select auth.uid()) = user_id)
  with check ((select auth.uid()) = user_id);
create policy "sessions owner access" on public.pg_vault_access_sessions
  for all to authenticated using ((select auth.uid()) = user_id)
  with check ((select auth.uid()) = user_id);
create policy "recovery envelopes owner access" on public.pg_vault_recovery_envelopes
  for all to authenticated using ((select auth.uid()) = user_id)
  with check ((select auth.uid()) = user_id);
create policy "audit owner read" on public.pg_vault_audit_events
  for select to authenticated using ((select auth.uid()) = user_id);
create policy "audit owner append" on public.pg_vault_audit_events
  for insert to authenticated with check ((select auth.uid()) = user_id);

comment on table public.pg_vault_credentials is
  'Zero-knowledge vault: ciphertext only. Domain lookup is a client-keyed HMAC for exact autofill matching.';
comment on table public.pg_vault_key_envelopes is
  'Wrapped key material only. Clients perform all wrapping and unwrapping; database never receives plaintext keys.';
comment on table public.pg_vault_recovery_envelopes is
  'Recovery-key-wrapped vault root key. The recovery secret remains offline with the user.';
