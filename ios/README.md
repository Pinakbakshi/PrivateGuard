# PrivateGuard iOS implementation plan

This directory defines the native iOS deliverable boundary. The Python vault module is a protocol reference, not code to embed in iOS.

## Targets
1. PrivateGuardApp (SwiftUI): master-password onboarding, vault list/search, credential create/edit, password generator, security center, device and recovery management, sync status.
2. PrivateGuardAutoFill (Credential Provider Extension): Authentication Services extension that searches exact relying-party matches and returns selected credentials to the system.

## Required Apple integration
- Enable the AutoFill Credential Provider capability for the extension target.
- Implement ASCredentialProviderViewController lifecycle methods and return ASPasswordCredential only after explicit user selection and successful unlock.
- Configure a dedicated Keychain access group shared by the app and extension.
- Add NSFaceIDUsageDescription to the app and extension where required.
- Use a Keychain item protected by SecAccessControl with biometryCurrentSet or userPresence, and kSecAttrAccessibleWhenUnlockedThisDeviceOnly.
- Sign both targets with the correct App ID and provisioning profile. Test on physical devices; simulator testing does not validate Face ID or all extension behaviour.

## Unlock flow
1. First unlock requires master password. Use the integrated libsodium Argon2id provider; CryptoKit does not provide Argon2id natively. Do not write a custom KDF.
2. Derive the password wrapping key using the versioned parameters in the vault profile and unwrap the VRK.
3. Store only a device-local Keychain-protected copy/handle for the VRK. Face ID authorizes access to this Keychain item.
4. If biometrics change, Keychain access is invalidated, the app is reinstalled, or the device is replaced, require master-password or recovery-key unlock again.
5. On autofill, validate the relying-party domain, locate matching records using the keyed domain HMAC, ask the user to choose an account, authenticate, decrypt only that record, and complete the Authentication Services request.
6. Handle cancellation, extension timeout, locked device, invalid metadata and unavailable network without falling back to plaintext or bypassing domain matching.

## Local/cloud data
- Local database/cache stores ciphertext, nonce, wrapped DEK, encrypted profile envelopes and non-secret sync metadata.
- Supabase receives only the same encrypted records plus keyed exact-match domain tokens.
- Keep plaintext credential fields in memory only for the shortest possible interval. Do not log them or place them in analytics/crash breadcrumbs.
- Use a dedicated Supabase Auth session and RLS. The service-role key must never be embedded in either iOS target.

## Required device tests
- First unlock, subsequent Face ID unlock, biometric enrollment change and explicit lock.
- Autofill matching for exact host, subdomain policy, lookalike domain, IDN/punycode and HTTP-to-HTTPS cases.
- Multiple accounts for one relying party.
- Offline autofill from local encrypted cache.
- Extension cancellation, timeout, app backgrounding and device lock.
- Recovery on a second device and revoked-device sync.


## iOS build workspace

This directory contains a Swift Package core and app/extension source scaffolds:
- `Package.swift`: iOS 17+ Swift Package manifest.
- `Sources/PrivateGuardCore/VaultCrypto.swift`: CryptoKit AES-256-GCM.
- `Sources/PrivateGuardCore/KeyDerivation.swift`: bounded Argon2id key-derivation contract.
- `Sources/PrivateGuardCore/LibsodiumArgon2idProvider.swift`: libsodium Argon2id v1.3 provider, fixed to one lane for Python parity.
- `Sources/PrivateGuardCore/VaultLifecycle.swift`: CryptoKit password/recovery key wrapping using the Python-compatible envelope format.
- `Sources/PrivateGuardCore/CredentialCipher.swift`: per-record DEK encryption and wrapped-DEK envelope using CryptoKit AES-256-GCM.
- `Sources/PrivateGuardCore/DeviceKeychain.swift`: biometric-gated device-only Keychain storage.
- `Sources/PrivateGuardCore/DomainIndexer.swift`: HKDF-SHA256 and HMAC-SHA256 exact-host lookup tokens.
- `Sources/PrivateGuardCore/VaultModels.swift`: typed credential models.
- `Tests/PrivateGuardCoreTests`: authenticated-encryption tests.
- `App/PrivateGuardApp.swift`: initial SwiftUI shell.
- `AutoFill/PrivateGuardCredentialProviderViewController.swift`: Authentication Services lifecycle scaffold.

These are source foundations, not a complete signed iOS app. Remaining work includes an Xcode project with separate app and credential-provider extension targets, entitlements, a passing macOS/iOS build and known-answer test run, Supabase sync adapter, local encrypted database, full onboarding/unlock UI and physical-device tests. The AutoFill controller intentionally cancels silent requests until interactive unlock is implemented.
