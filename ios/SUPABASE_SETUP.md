# Supabase iOS setup

The dedicated PrivateGuard backend is provisioned in Mumbai:

- Project ref: `hyeoohqnsmqtlwdestbu`
- Project URL: `https://hyeoohqnsmqtlwdestbu.supabase.co`
- Database migrations: `202612080001_privateguard_password_vault` and `202612080002_privateguard_fk_indexes`

## Configure the iOS app

1. In Supabase Dashboard → Project Settings → API Keys, copy the **publishable** key for this project.
2. Copy `Config/PrivateGuard.example.xcconfig` to `Config/PrivateGuard.xcconfig` (or create an equivalent Xcode build configuration file).
3. Replace the placeholder with the project's publishable key. Do not commit the real configuration file.
4. Add these build settings to the app target's Info.plist:
   - `PRIVATEGUARD_SUPABASE_URL` = `$(PRIVATEGUARD_SUPABASE_URL)`
   - `PRIVATEGUARD_SUPABASE_PUBLISHABLE_KEY` = `$(PRIVATEGUARD_SUPABASE_PUBLISHABLE_KEY)`
5. Initialize `PrivateGuardSupabase()` and pass its client to `VaultAuthentication`.

The publishable key is intended for client applications and does not bypass RLS. Never add a service-role key, database password, or secret API key to the iOS app, Xcode project, or GitHub repository.

## Current integration boundary

- Supabase Auth is wired for email/password sign-up, sign-in, sign-out and current-user lookup.
- Credential records must be encrypted locally before a future sync repository uploads them.
- No credential CRUD/sync adapter is enabled yet. Do not send plaintext `CredentialPayload` values to Supabase.
- Auth email confirmation settings are controlled in Supabase Dashboard → Authentication → Providers → Email.
- The database RLS policies bind every vault row to `auth.uid()`.

## Security gate

The iOS core now includes a libsodium-backed Argon2id v1.3 provider (`LibsodiumArgon2idProvider`), CryptoKit vault bootstrap/recovery, and per-credential envelope encryption. The provider is configured for Argon2id with one lane, 65,536 KiB memory and three iterations to match the Python reference. Shared known-answer and Python-generated AES-GCM interoperability tests are included; they still need to pass on the macOS GitHub Actions runner and be exercised on supported physical iOS devices before production use. KDF parameters received from remote storage are bounds-checked before use. There is no PBKDF2 fallback.
