import Foundation
import CryptoKit

public enum VaultLifecycleError: Error, Equatable {
    case weakMasterPassword
    case malformedProfile
    case malformedEnvelope
    case unsupportedAlgorithm
    case authenticationFailed
}

/// Wire-compatible envelope with the Python reference implementation:
/// nonce_b64 is the 96-bit GCM nonce; wrapped_key_b64 is ciphertext || 128-bit tag.
public struct VaultKeyEnvelope: Codable, Sendable, Equatable {
    public let algorithm: String
    public let nonceB64: String
    public let wrappedKeyB64: String

    enum CodingKeys: String, CodingKey {
        case algorithm
        case nonceB64 = "nonce_b64"
        case wrappedKeyB64 = "wrapped_key_b64"
    }

    public init(algorithm: String = "AES-256-GCM", nonceB64: String, wrappedKeyB64: String) {
        self.algorithm = algorithm
        self.nonceB64 = nonceB64
        self.wrappedKeyB64 = wrappedKeyB64
    }
}

public struct VaultKDFProfile: Codable, Sendable, Equatable {
    public let memoryKiB: Int
    public let iterations: Int
    public let parallelism: Int

    enum CodingKeys: String, CodingKey {
        case memoryKiB = "memory_kib"
        case iterations
        case parallelism
    }

    public init(memoryKiB: Int, iterations: Int, parallelism: Int) {
        self.memoryKiB = memoryKiB
        self.iterations = iterations
        self.parallelism = parallelism
    }
}

public struct VaultPasswordProfile: Codable, Sendable, Equatable {
    public let kdfAlgorithm: String
    public let kdfSaltB64: String
    public let kdfParameters: VaultKDFProfile
    public let profileVersion: Int

    enum CodingKeys: String, CodingKey {
        case kdfAlgorithm = "kdf_algorithm"
        case kdfSaltB64 = "kdf_salt_b64"
        case kdfParameters = "kdf_parameters"
        case profileVersion = "profile_version"
    }

    public init(kdfAlgorithm: String, kdfSaltB64: String,
                kdfParameters: VaultKDFProfile, profileVersion: Int) {
        self.kdfAlgorithm = kdfAlgorithm
        self.kdfSaltB64 = kdfSaltB64
        self.kdfParameters = kdfParameters
        self.profileVersion = profileVersion
    }
}

public struct VaultBootstrapResult: Sendable, Equatable {
    public let profile: VaultPasswordProfile
    public let passwordEnvelope: VaultKeyEnvelope
    public let recoveryEnvelope: VaultKeyEnvelope
    /// Display once to the user. Never persist or upload this plaintext value.
    public let recoveryKey: String
}

/// Implements the same Argon2id + AES-256-GCM key-envelope protocol as
/// src/privateguard/password_vault.py. No network or Supabase calls occur here.
public struct VaultLifecycle: Sendable {
    private let passwordDeriver: VaultPasswordKeyDeriver

    public init(passwordDeriver: VaultPasswordKeyDeriver) {
        self.passwordDeriver = passwordDeriver
    }

    public static func production() -> VaultLifecycle {
        VaultLifecycle(passwordDeriver: VaultPasswordKeyDeriver(
            provider: LibsodiumArgon2idProvider()
        ))
    }

    public func create(masterPassword: String) throws -> VaultBootstrapResult {
        guard masterPassword.count >= 12 else {
            throw VaultLifecycleError.weakMasterPassword
        }

        let salt = Self.randomData(count: 16)
        var rootKey = Self.randomData(count: 32)
        defer { rootKey.resetBytes(in: 0..<rootKey.count) }
        var recoveryKey = Self.randomData(count: 32)
        defer { recoveryKey.resetBytes(in: 0..<recoveryKey.count) }
        let parameters = VaultKDFParameters.recommended
        var passwordKeyData = try passwordDeriver.derive(
            password: masterPassword,
            salt: salt,
            parameters: parameters
        )
        defer { passwordKeyData.resetBytes(in: 0..<passwordKeyData.count) }
        let passwordKey = SymmetricKey(data: passwordKeyData)
        let recoveryKeyString = recoveryKey.base64EncodedString()
        let recoverySymmetricKey = SymmetricKey(data: recoveryKey)

        let profile = VaultPasswordProfile(
            kdfAlgorithm: "Argon2id",
            kdfSaltB64: salt.base64EncodedString(),
            kdfParameters: VaultKDFProfile(
                memoryKiB: parameters.memoryKiB,
                iterations: parameters.iterations,
                parallelism: parameters.parallelism
            ),
            profileVersion: 1
        )
        let passwordEnvelope = try Self.wrap(
            rootKey,
            with: passwordKey,
            aad: Data("privateguard:vault-root:password:v1".utf8)
        )
        let recoveryEnvelope = try Self.wrap(
            rootKey,
            with: recoverySymmetricKey,
            aad: Data("privateguard:vault-root:recovery:v1".utf8)
        )

        return VaultBootstrapResult(
            profile: profile,
            passwordEnvelope: passwordEnvelope,
            recoveryEnvelope: recoveryEnvelope,
            recoveryKey: recoveryKeyString
        )
    }

    public func unlock(masterPassword: String, profile: VaultPasswordProfile,
                       envelope: VaultKeyEnvelope) throws -> Data {
        guard profile.kdfAlgorithm == "Argon2id", profile.profileVersion == 1 else {
            throw VaultLifecycleError.unsupportedAlgorithm
        }
        let parameters = VaultKDFParameters(
            memoryKiB: profile.kdfParameters.memoryKiB,
            iterations: profile.kdfParameters.iterations,
            parallelism: profile.kdfParameters.parallelism
        )
        guard parameters == .recommended,
              let salt = Data(base64Encoded: profile.kdfSaltB64),
              salt.count == 16 else {
            throw VaultLifecycleError.malformedProfile
        }
        var passwordKeyData = try passwordDeriver.derive(
            password: masterPassword,
            salt: salt,
            parameters: parameters
        )
        defer { passwordKeyData.resetBytes(in: 0..<passwordKeyData.count) }
        return try Self.unwrap(
            envelope,
            with: SymmetricKey(data: passwordKeyData),
            aad: Data("privateguard:vault-root:password:v1".utf8)
        )
    }

    public func recover(recoveryKey: String, envelope: VaultKeyEnvelope) throws -> Data {
        guard var keyData = Data(base64Encoded: recoveryKey), keyData.count == 32 else {
            throw VaultLifecycleError.malformedEnvelope
        }
        defer { keyData.resetBytes(in: 0..<keyData.count) }
        return try Self.unwrap(
            envelope,
            with: SymmetricKey(data: keyData),
            aad: Data("privateguard:vault-root:recovery:v1".utf8)
        )
    }

    private static func wrap(_ plaintext: Data, with key: SymmetricKey,
                             aad: Data) throws -> VaultKeyEnvelope {
        let box = try AES.GCM.seal(plaintext, using: key, authenticating: aad)
        let nonce = box.nonce.withUnsafeBytes { Data($0) }
        var ciphertextAndTag = box.ciphertext
        ciphertextAndTag.append(box.tag)
        return VaultKeyEnvelope(
            nonceB64: nonce.base64EncodedString(),
            wrappedKeyB64: ciphertextAndTag.base64EncodedString()
        )
    }

    private static func unwrap(_ envelope: VaultKeyEnvelope, with key: SymmetricKey,
                               aad: Data) throws -> Data {
        guard envelope.algorithm == "AES-256-GCM",
              let nonceData = Data(base64Encoded: envelope.nonceB64),
              nonceData.count == 12,
              let combined = Data(base64Encoded: envelope.wrappedKeyB64),
              combined.count >= 16 else {
            throw VaultLifecycleError.malformedEnvelope
        }
        do {
            let nonce = try AES.GCM.Nonce(data: nonceData)
            let ciphertext = combined.dropLast(16)
            let tag = combined.suffix(16)
            let box = try AES.GCM.SealedBox(
                nonce: nonce,
                ciphertext: Data(ciphertext),
                tag: Data(tag)
            )
            return try AES.GCM.open(box, using: key, authenticating: aad)
        } catch {
            throw VaultLifecycleError.authenticationFailed
        }
    }

    private static func randomData(count: Int) -> Data {
        let key = SymmetricKey(size: count == 16 ? .bits128 : .bits256)
        return key.withUnsafeBytes { Data($0) }
    }
}
