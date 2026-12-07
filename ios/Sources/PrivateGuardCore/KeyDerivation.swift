import Foundation

public enum KeyDerivationError: Error, Equatable {
    case providerNotConfigured
    case invalidSalt
    case invalidParameters
    case invalidPasswordLength
    case invalidOutput
    case sodiumInitializationFailed
    case derivationFailed
}

/// Argon2id is deliberately an injected, audited provider.
/// Do not replace this with a home-grown KDF or silently downgrade to PBKDF2.
public protocol Argon2idKeyDeriving: Sendable {
    func deriveKey(password: Data, salt: Data, memoryKiB: Int, iterations: Int, parallelism: Int) throws -> Data
}

public struct VaultKDFParameters: Codable, Sendable, Equatable {
    public let algorithm = "Argon2id"
    public let memoryKiB: Int
    public let iterations: Int
    public let parallelism: Int

    public static let recommended = VaultKDFParameters(memoryKiB: 65_536, iterations: 3, parallelism: 1)

    public init(memoryKiB: Int, iterations: Int, parallelism: Int) {
        self.memoryKiB = memoryKiB
        self.iterations = iterations
        self.parallelism = parallelism
    }

    /// Reject malformed or attacker-controlled KDF settings before allocating memory.
    public var isWithinSafeBounds: Bool {
        (16_384...262_144).contains(memoryKiB)
            && (1...10).contains(iterations)
            && (1...8).contains(parallelism)
            && memoryKiB >= 8 * parallelism
    }
}

public struct VaultPasswordKeyDeriver: Sendable {
    private let provider: any Argon2idKeyDeriving
    public init(provider: any Argon2idKeyDeriving) { self.provider = provider }

    public func derive(password: String, salt: Data, parameters: VaultKDFParameters = .recommended) throws -> Data {
        guard salt.count >= 16 else { throw KeyDerivationError.invalidSalt }
        guard parameters.isWithinSafeBounds else { throw KeyDerivationError.invalidParameters }
        var passwordData = Data(password.utf8)
        defer { passwordData.resetBytes(in: 0..<passwordData.count) }
        guard !passwordData.isEmpty, passwordData.count <= 1_024 else {
            throw KeyDerivationError.invalidPasswordLength
        }
        let result = try provider.deriveKey(
            password: passwordData,
            salt: salt,
            memoryKiB: parameters.memoryKiB,
            iterations: parameters.iterations,
            parallelism: parameters.parallelism
        )
        guard result.count == 32 else { throw KeyDerivationError.invalidOutput }
        return result
    }
}
