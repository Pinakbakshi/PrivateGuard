import Foundation

public enum KeyDerivationError: Error {
    case providerNotConfigured
    case invalidSalt
}

/// Argon2id is deliberately an injected, audited provider.
/// Do not replace this with a home-grown KDF or silently downgrade to PBKDF2.
public protocol Argon2idKeyDeriving: Sendable {
    func deriveKey(password: Data, salt: Data, memoryKiB: Int, iterations: Int, parallelism: Int) throws -> Data
}

public struct VaultKDFParameters: Codable, Sendable {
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
}

public struct VaultPasswordKeyDeriver: Sendable {
    private let provider: any Argon2idKeyDeriving
    public init(provider: any Argon2idKeyDeriving) { self.provider = provider }

    public func derive(password: String, salt: Data, parameters: VaultKDFParameters = .recommended) throws -> Data {
        guard salt.count >= 16 else { throw KeyDerivationError.invalidSalt }
        let result = try provider.deriveKey(
            password: Data(password.utf8),
            salt: salt,
            memoryKiB: parameters.memoryKiB,
            iterations: parameters.iterations,
            parallelism: parameters.parallelism
        )
        guard result.count == 32 else { throw KeyDerivationError.providerNotConfigured }
        return result
    }
}
