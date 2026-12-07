# PrivateGuard Password Manager – Security and iOS Architecture

## Selected decisions
- iOS first: native SwiftUI application plus an Authentication Services Credential Provider Extension.
- Unlock: master password plus Face ID. Face ID unlocks a device-local Keychain-protected vault-root key; it does not replace the master password.
- Existing PrivateGuard GitHub repository and intended PrivateGuard Supabase project.
- Hybrid storage: encrypted local cache plus encrypted Supabase synchronization.
- MCP: execute without revealing credentials, plus short-lived scoped sessions for trusted local connectors. Never provide vault master keys or DEKs to an LLM.
- Recovery: user-held random 256-bit recovery key, displayed once and stored offline.

## Cryptographic construction
1. Generate a random 256-bit vault root key (VRK) on the client.
2. Derive a password wrapping key using Argon2id (64 MiB, 3 iterations, parallelism 1; calibrate on target devices). Use a unique 16-byte random salt.
3. Wrap the VRK with AES-256-GCM under the password-derived key.
4. Generate a random 256-bit recovery key and independently wrap the VRK under it with AES-256-GCM.
5. For each credential, generate a fresh random 256-bit DEK and 96-bit nonce. Encrypt the complete credential JSON with AES-256-GCM and credential ID/version as associated data.
6. Wrap each DEK under the VRK using AES-256-GCM with a distinct nonce and credential-specific associated data.
7. Derive a separate domain-index key from the VRK with HKDF-SHA-256. Store only HMAC-SHA-256 of normalized hostnames for exact-match autofill lookup. This leaks equality/frequency for a given domain.
8. Upload only ciphertext, nonces, wrapped DEKs, KDF salt/parameters, keyed domain lookup tokens, and non-secret sync metadata.

Never store plaintext passwords, usernames, website URLs, card numbers, notes, master passwords, recovery keys, VRKs, or DEKs in Supabase. Never use a Supabase service-role key in an iOS app. Use Supabase Auth user sessions and owner-scoped RLS.

## iOS app and AutoFill extension
- App target: SwiftUI vault UI, onboarding, password generator, security settings, recovery flow, device list and sync status.
- Extension target: ASCredentialProviderViewController, credential list matching, selection and ASPasswordCredential completion.
- Enable Apple's AutoFill Credential Provider capability and configure the extension target and signing entitlements.
- Share encrypted local vault data and narrowly scoped key handles using a dedicated Keychain access group. Do not share plaintext files through an App Group container.
- Store a device-local wrapped VRK in Keychain with kSecAttrAccessibleWhenUnlockedThisDeviceOnly and SecAccessControl requiring current biometric enrollment/user presence. Handle biometric enrollment changes by requiring master-password unlock and re-enrollment.
- Require master password on first unlock and after explicit lock, device migration, recovery or biometric invalidation.
- On autofill, match relying-party domain against locally computed keyed HMACs, show matching accounts, authenticate with Face ID, decrypt only the selected credential in memory, return it through Authentication Services and clear transient buffers as soon as practical.
- Respect extension lifecycle, cancellation and timeout paths. Never silently autofill if the relying-party domain cannot be verified.

## Supabase data model
Migration: supabase/migrations/202612080001_privateguard_password_vault.sql
- pg_vault_profiles: Argon2id salt and approved KDF parameters; no password verifier.
- pg_vault_key_envelopes: password/recovery-wrapped root keys and wrapped credential DEKs.
- pg_vault_credentials: encrypted payloads and keyed domain lookup tokens.
- pg_vault_devices: device status and public-key metadata.
- pg_vault_access_sessions: hashed session tokens, scopes, expiry and revocation.
- pg_vault_recovery_envelopes: recovery-key-wrapped VRK.
- pg_vault_audit_events: append-only metadata-only event trail.

Every table has RLS enabled and ownership predicates based on auth.uid(). Apply only to a dedicated PrivateGuard Supabase project. Do not apply to the unrelated nifty-orderflow-users project.

## MCP model
Preferred tool: credential_action(credential_id, action, parameters). The gateway performs the upstream API request inside a trusted process and returns only the permitted result. The model never receives the secret.
Optional temporary session: issue a random high-entropy bearer token, store only SHA-256(token), scope it to one agent, device, credential and action set, expire quickly (default five minutes), support immediate revocation, and prohibit vault export or master-key operations. Deliver the token only to a trusted local connector process, not model context. Bind session creation to explicit user confirmation and fresh biometric unlock.

## Security acceptance tests
- Wrong master password and wrong recovery key fail.
- Ciphertext, nonce, wrapped DEK, key envelope or credential ID tampering fails closed.
- Credential AAD prevents swapping encrypted records between IDs.
- New encryption operation produces a fresh DEK and nonce.
- Domain HMAC lookup is stable for normalized hostnames but differs across vault keys.
- RLS denies cross-user reads, writes, updates and deletes.
- Anonymous role cannot read or write any vault table.
- Audit events cannot be updated or deleted.
- Expired, revoked, wrong-device, wrong-agent and over-scoped MCP sessions are rejected.
- No plaintext secrets appear in logs, analytics, crash reports, database rows or backup objects.
- Restore on a clean device succeeds with recovery key and fails with an incorrect key.
- iOS extension verifies relying-party domain and cancels safely on lock, timeout or user cancellation.

## Release caveats
The Python module in src/privateguard/password_vault.py is a reference implementation and test target, not the iOS runtime. Native iOS requires Swift implementation, Apple Developer signing, entitlements, physical-device testing and App Store review. Require independent cryptographic and RLS review before storing real credentials.
