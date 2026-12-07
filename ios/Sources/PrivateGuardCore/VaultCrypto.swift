import Foundation
import CryptoKit

public enum VaultCryptoError: Error {
    case invalidKeyLength
    case unsupportedVersion
    case malformedEnvelope
}

/// AES-256-GCM envelope. Callers must generate and persist unique nonces per key.
public struct SealedEnvelope: Codable, Sendable {
    public let version: Int
    public let nonce: Data
    public let ciphertext: Data
    public let tag: Data

    public init(version: Int = 1, nonce: Data, ciphertext: Data, tag: Data) {
        self.version = version
        self.nonce = nonce
        self.ciphertext = ciphertext
        self.tag = tag
    }
}

public enum VaultCrypto {
    public static func seal(_ plaintext: Data, key: SymmetricKey, aad: Data) throws -> SealedEnvelope {
        guard key.bitCount == 256 else { throw VaultCryptoError.invalidKeyLength }
        let nonce = AES.GCM.Nonce()
        let box = try AES.GCM.seal(plaintext, using: key, nonce: nonce, authenticating: aad)
        return SealedEnvelope(version: 1, nonce: Data(box.nonce), ciphertext: box.ciphertext, tag: box.tag)
    }

    public static func open(_ envelope: SealedEnvelope, key: SymmetricKey, aad: Data) throws -> Data {
        guard envelope.version == 1 else { throw VaultCryptoError.unsupportedVersion }
        guard key.bitCount == 256, envelope.nonce.count == 12, envelope.tag.count == 16 else {
            throw VaultCryptoError.malformedEnvelope
        }
        let nonce = try AES.GCM.Nonce(data: envelope.nonce)
        let box = try AES.GCM.SealedBox(nonce: nonce, ciphertext: envelope.ciphertext, tag: envelope.tag)
        return try AES.GCM.open(box, using: key, authenticating: aad)
    }

    public static func randomVaultRootKey() -> SymmetricKey {
        SymmetricKey(size: .bits256)
    }

    public static func credentialAAD(id: UUID, version: Int = 1) -> Data {
        Data("privateguard:credential:\(id.uuidString.lowercased()):v\(version)".utf8)
    }
}
