import Foundation
import Supabase

public enum VaultRemoteSyncError: Error {
    case missingProfile
    case missingPasswordEnvelope
    case missingRecoveryEnvelope
    case missingCredentialEnvelope(UUID)
    case unsupportedCredentialKind(String)
}

public struct VaultRemoteSnapshot: Sendable {
    public let profile: VaultPasswordProfile
    public let passwordEnvelope: VaultKeyEnvelope
    public let recoveryEnvelope: VaultKeyEnvelope
    public let credentials: [VaultStoredCredential]
}

/// Supabase transport for ciphertext-only records. This adapter never accepts
/// plaintext credential payloads or a vault root key.
public struct VaultRemoteSync {
    private let client: SupabaseClient

    public init(client: SupabaseClient) { self.client = client }

    public func push(userID: UUID, profile: VaultPasswordProfile,
                     passwordEnvelope: VaultKeyEnvelope,
                     recoveryEnvelope: VaultKeyEnvelope,
                     credentials: [VaultStoredCredential]) async throws {
        let remoteProfile = RemoteVaultProfile(
            userID: userID,
            kdfAlgorithm: profile.kdfAlgorithm.lowercased(),
            kdfSaltB64: profile.kdfSaltB64,
            kdfParameters: RemoteKDFParameters(
                memoryKiB: profile.kdfParameters.memoryKiB,
                iterations: profile.kdfParameters.iterations,
                parallelism: profile.kdfParameters.parallelism
            ),
            profileVersion: profile.profileVersion
        )
        try await client.from("pg_vault_profiles")
            .upsert(remoteProfile, onConflict: "user_id").execute()

        // Stable per-user id means retries update the same password envelope.
        let rootEnvelope = RemoteKeyEnvelope(
            id: userID, userID: userID, purpose: "vault_root_password",
            keyVersion: 1, wrappingAlgorithm: passwordEnvelope.algorithm,
            nonceB64: passwordEnvelope.nonceB64,
            wrappedKeyB64: passwordEnvelope.wrappedKeyB64, metadata: [:]
        )
        var keyRows = [rootEnvelope]
        var credentialRows: [RemoteCredential] = []
        for item in credentials {
            let dek = item.encryptedRecord.dekEnvelope
            keyRows.append(RemoteKeyEnvelope(
                id: item.id, userID: userID, purpose: "credential_dek",
                keyVersion: 1, wrappingAlgorithm: dek.algorithm,
                nonceB64: dek.nonceB64, wrappedKeyB64: dek.wrappedKeyB64,
                metadata: ["credential_id": item.id.uuidString]
            ))
            credentialRows.append(RemoteCredential(
                id: item.id, userID: userID, credentialType: item.kind.rawValue,
                domainLookupHMAC: item.domainLookupHMAC, keyEnvelopeID: item.id,
                cipherAlgorithm: item.encryptedRecord.cipherAlgorithm,
                cipherVersion: item.encryptedRecord.cipherVersion,
                nonceB64: item.encryptedRecord.nonceB64,
                ciphertextB64: item.encryptedRecord.ciphertextB64,
                revision: 1, favorite: false
            ))
        }
        try await client.from("pg_vault_key_envelopes")
            .upsert(keyRows, onConflict: "id").execute()
        let recoveryRow = RemoteRecoveryEnvelope(
            userID: userID, recoveryVersion: 1,
            wrappingAlgorithm: recoveryEnvelope.algorithm,
            nonceB64: recoveryEnvelope.nonceB64,
            wrappedRootKeyB64: recoveryEnvelope.wrappedKeyB64
        )
        try await client.from("pg_vault_recovery_envelopes")
            .upsert(recoveryRow, onConflict: "user_id,recovery_version").execute()
        if !credentialRows.isEmpty {
            try await client.from("pg_vault_credentials")
                .upsert(credentialRows, onConflict: "id").execute()
        }
    }

    public func pull(userID: UUID) async throws -> VaultRemoteSnapshot {
        let profiles: [RemoteVaultProfile] = try await client.from("pg_vault_profiles")
            .select().eq("user_id", value: userID.uuidString).limit(1).execute().value
        guard let remoteProfile = profiles.first else { throw VaultRemoteSyncError.missingProfile }

        let keyRows: [RemoteKeyEnvelope] = try await client.from("pg_vault_key_envelopes")
            .select().eq("user_id", value: userID.uuidString).execute().value
        guard let passwordRow = keyRows.first(where: { $0.purpose == "vault_root_password" }) else {
            throw VaultRemoteSyncError.missingPasswordEnvelope
        }
        let recoveryRows: [RemoteRecoveryEnvelope] = try await client.from("pg_vault_recovery_envelopes")
            .select().eq("user_id", value: userID.uuidString)
            .order("recovery_version", ascending: false).limit(1).execute().value
        guard let recoveryRow = recoveryRows.first else {
            throw VaultRemoteSyncError.missingRecoveryEnvelope
        }
        let remoteCredentials: [RemoteCredential] = try await client.from("pg_vault_credentials")
            .select().eq("user_id", value: userID.uuidString)
            .is("deleted_at", value: nil).execute().value

        let dekRows = Dictionary(uniqueKeysWithValues:
            keyRows.filter { $0.purpose == "credential_dek" }.map { ($0.id, $0) })
        let credentials = try remoteCredentials.map { remote -> VaultStoredCredential in
            guard let kind = CredentialKind(rawValue: remote.credentialType) else {
                throw VaultRemoteSyncError.unsupportedCredentialKind(remote.credentialType)
            }
            guard let dek = dekRows[remote.keyEnvelopeID] else {
                throw VaultRemoteSyncError.missingCredentialEnvelope(remote.id)
            }
            let wrappedDEK = VaultKeyEnvelope(algorithm: dek.wrappingAlgorithm,
                nonceB64: dek.nonceB64, wrappedKeyB64: dek.wrappedKeyB64)
            let encrypted = EncryptedCredentialRecord(
                cipherAlgorithm: remote.cipherAlgorithm, cipherVersion: remote.cipherVersion,
                nonceB64: remote.nonceB64, ciphertextB64: remote.ciphertextB64,
                dekEnvelope: wrappedDEK
            )
            return VaultStoredCredential(id: remote.id, kind: kind,
                encryptedRecord: encrypted, domainLookupHMAC: remote.domainLookupHMAC)
        }

        return VaultRemoteSnapshot(
            profile: VaultPasswordProfile(kdfAlgorithm: remoteProfile.kdfAlgorithm.capitalized,
                kdfSaltB64: remoteProfile.kdfSaltB64,
                kdfParameters: VaultKDFProfile(
                    memoryKiB: remoteProfile.kdfParameters.memoryKiB,
                    iterations: remoteProfile.kdfParameters.iterations,
                    parallelism: remoteProfile.kdfParameters.parallelism
                ), profileVersion: remoteProfile.profileVersion),
            passwordEnvelope: VaultKeyEnvelope(algorithm: passwordRow.wrappingAlgorithm,
                nonceB64: passwordRow.nonceB64, wrappedKeyB64: passwordRow.wrappedKeyB64),
            recoveryEnvelope: VaultKeyEnvelope(algorithm: recoveryRow.wrappingAlgorithm,
                nonceB64: recoveryRow.nonceB64, wrappedKeyB64: recoveryRow.wrappedRootKeyB64),
            credentials: credentials
        )
    }
}

private struct RemoteKDFParameters: Codable {
    let memoryKiB: Int
    let iterations: Int
    let parallelism: Int
    enum CodingKeys: String, CodingKey {
        case memoryKiB = "memory_kib"
        case iterations, parallelism
    }
}

private struct RemoteVaultProfile: Codable {
    let userID: UUID
    let kdfAlgorithm: String
    let kdfSaltB64: String
    let kdfParameters: RemoteKDFParameters
    let profileVersion: Int
    enum CodingKeys: String, CodingKey {
        case userID = "user_id"
        case kdfAlgorithm = "kdf_algorithm"
        case kdfSaltB64 = "kdf_salt_b64"
        case kdfParameters = "kdf_parameters"
        case profileVersion = "profile_version"
    }
}

private struct RemoteKeyEnvelope: Codable {
    let id: UUID
    let userID: UUID
    let purpose: String
    let keyVersion: Int
    let wrappingAlgorithm: String
    let nonceB64: String
    let wrappedKeyB64: String
    let metadata: [String: String]
    enum CodingKeys: String, CodingKey {
        case id
        case userID = "user_id"
        case purpose
        case keyVersion = "key_version"
        case wrappingAlgorithm = "wrapping_algorithm"
        case nonceB64 = "nonce_b64"
        case wrappedKeyB64 = "wrapped_key_b64"
        case metadata
    }
}

private struct RemoteCredential: Codable {
    let id: UUID
    let userID: UUID
    let credentialType: String
    let domainLookupHMAC: String?
    let keyEnvelopeID: UUID
    let cipherAlgorithm: String
    let cipherVersion: Int
    let nonceB64: String
    let ciphertextB64: String
    let revision: Int
    let favorite: Bool
    enum CodingKeys: String, CodingKey {
        case id
        case userID = "user_id"
        case credentialType = "credential_type"
        case domainLookupHMAC = "domain_lookup_hmac"
        case keyEnvelopeID = "key_envelope_id"
        case cipherAlgorithm = "cipher_algorithm"
        case cipherVersion = "cipher_version"
        case nonceB64 = "nonce_b64"
        case ciphertextB64 = "ciphertext_b64"
        case revision, favorite
    }
}

private struct RemoteRecoveryEnvelope: Codable {
    let userID: UUID
    let recoveryVersion: Int
    let wrappingAlgorithm: String
    let nonceB64: String
    let wrappedRootKeyB64: String
    enum CodingKeys: String, CodingKey {
        case userID = "user_id"
        case recoveryVersion = "recovery_version"
        case wrappingAlgorithm = "wrapping_algorithm"
        case nonceB64 = "nonce_b64"
        case wrappedRootKeyB64 = "wrapped_root_key_b64"
    }
}
