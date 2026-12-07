# PrivateGuard iOS app

PrivateGuard includes a generated Xcode project specification for a native SwiftUI app and a separate Authentication Services Credential Provider Extension target.

## Build on macOS

Requirements: Xcode 16+, iOS 17 SDK, Homebrew and XcodeGen.

```bash
cd ios
brew install xcodegen
xcodegen generate --spec PrivateGuard.yml
open PrivateGuard.xcodeproj
```

The GitHub Actions workflow generates the project and performs an unsigned iOS Simulator build. Configure your Apple Developer Team, App IDs, capabilities and provisioning profiles in Xcode before installing on a physical device or distributing through TestFlight/App Store.

## Implemented

- First-run vault creation with a 12-character minimum master password.
- Argon2id key derivation and independent password/recovery envelopes.
- Recovery key displayed once at vault creation; store it offline.
- Master-password unlock and biometric Keychain unlock when biometrics are configured.
- Per-record random DEK and CryptoKit AES-256-GCM encryption.
- Local encrypted JSON cache with complete-file protection; credential titles and secrets are not written to disk.
- Exact-host keyed HMAC index metadata.
- Add and list login records. Payloads are decrypted only while unlocked.
- Supabase ciphertext-only push/pull adapter mapped to the deployed vault schema. The adapter requires an authenticated Supabase session and is not yet connected to the app's onboarding UI.

## Targets and security boundaries

- `PrivateGuard`: native SwiftUI application.
- `PrivateGuardAutoFill`: Authentication Services extension target. Silent requests are deliberately rejected. Interactive selection and decryption are not enabled until the extension can securely share the encrypted repository and enforce relying-party matching.
- Shared Keychain access group is declared for both targets. Configure matching App ID capabilities and signing.
- Supabase URL and publishable key are public client configuration. Never add service-role keys or database passwords to the app.

## Remaining gates

Cloud account registration/sign-in and automatic sync orchestration still need to be connected to the app UI. Device registration, conflict resolution, tombstones, offline merge, RLS cross-user tests, recovery drills, physical-device Face ID/AutoFill tests and independent cryptographic review remain required. Do not use real credentials until these gates pass. This is a security-sensitive prototype, not an audited password manager.
