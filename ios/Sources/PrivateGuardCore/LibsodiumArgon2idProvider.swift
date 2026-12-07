import Foundation
import Clibsodium

/// Argon2id v1.3 provider backed by libsodium's maintained C implementation.
/// CryptoKit remains responsible for AES-GCM, HKDF and HMAC; it does not expose Argon2id.
public struct LibsodiumArgon2idProvider: Argon2idKeyDeriving {
    private static let sodiumInitialized: Bool = sodium_init() >= 0

    public init() {}

    public func deriveKey(
        password: Data,
        salt: Data,
        memoryKiB: Int,
        iterations: Int,
        parallelism: Int
    ) throws -> Data {
        guard Self.sodiumInitialized else {
            throw KeyDerivationError.sodiumInitializationFailed
        }
        // libsodium's crypto_pwhash Argon2id interface uses a fixed one-lane
        // configuration. Reject any other lane count rather than silently changing it.
        guard parallelism == 1,
              (16_384...262_144).contains(memoryKiB),
              (1...10).contains(iterations),
              salt.count == Int(crypto_pwhash_saltbytes()),
              !password.isEmpty,
              password.count <= 1_024,
              password.count <= Int(crypto_pwhash_passwd_max()) else {
            throw KeyDerivationError.invalidParameters
        }

        let (memoryBytes, overflow) = memoryKiB.multipliedReportingOverflow(by: 1_024)
        guard !overflow else { throw KeyDerivationError.invalidParameters }

        var output = Data(count: 32)
        let outputCount = output.count
        let status: Int32 = output.withUnsafeMutableBytes { outputBuffer in
            password.withUnsafeBytes { passwordBuffer in
                salt.withUnsafeBytes { saltBuffer in
                    guard
                        let outputBase = outputBuffer.bindMemory(to: UInt8.self).baseAddress,
                        let passwordBase = passwordBuffer.bindMemory(to: CChar.self).baseAddress,
                        let saltBase = saltBuffer.bindMemory(to: UInt8.self).baseAddress
                    else { return -1 }

                    return crypto_pwhash(
                        outputBase,
                        UInt64(outputCount),
                        passwordBase,
                        UInt64(password.count),
                        saltBase,
                        UInt64(iterations),
                        memoryBytes,
                        crypto_pwhash_alg_argon2id13()
                    )
                }
            }
        }

        guard status == 0 else {
            output.resetBytes(in: 0..<output.count)
            throw KeyDerivationError.derivationFailed
        }
        return output
    }
}
