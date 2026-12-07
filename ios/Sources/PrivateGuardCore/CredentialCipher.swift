import Foundation
import CryptoKit

public enum CredentialCipherError: Error, Equatable {
    case invalidRootKey
    case invalidCredentialID
    case malformedEnvelope
    case unsupportedAlgorithm
    case authenticationFailed
}

/// JSON wire format mirrors the Python reference implementation.
public struct EncryptedCredentialRecord: Codable, Sendable, Equatable {
    public let cipherAlgorithm: String
    public let cipherVersion: Int
    public let nonceB64: String
    public let ciphertextB64: String
    public let dekEnvelope: VaultKeyEnvelope

    enum CodingKeys: String, CodingKey {
        case cipherAlgorithm = "cipher_algorithm"
        case cipherVersion = "cipher_version"
        case nonceB64 = "nonce_b64"
        case ciphertextB64 = "ciphertext_b64"
        case dekEnvelope = "dek_envelope"
    }

    public init(cipherAlgorithm: String = "AES-256-GCM", cipherVersion: Int = 1,
                nonceB64: String, ciphertextB64: String, dekEnvelope: VaultKeyEnvelope) {
        self.cipherAlgorithm = cipherAlgorithm
        self.cipherVersion = cipherVersion
        self.nonceB64 = nonceB64
        self.ciphertextB64 = ciphertextB64
        self.dekEnvelope = dekEnvelope
    }
}

/// Per-record envelope encryption: random 256-bit DEK, AES-256-GCM payload,
/// and an independently authenticated DEK envelope wrapped by the 256-bit VRK.
public enum CredentialCipher {
    public static func encrypt<Payload: Encodable>(
        _ payload: Payload,
        vaultRootKey: Data,
        credentialID: String
    ) throws -> EncryptedCredentialRecord {
        guard vaultRootKey.count == 32 else { throw CredentialCipherError.invalidRootKey }
        guard !credentialID.isEmpty, credentialID.utf8.count <= 128 else {
            throw CredentialCipherError.invalidCredentialID
        }

        let dek = SymmetricKey(size: .bits256)
        var dekData = dek.withUnsafeBytes { Data($0) }
        defer { dekData.resetBytes(in: 0..<dekData.count) }
        let rootKey = SymmetricKey(data: vaultRootKey)
        let plaintext = try JSONEncoder().encode(payload)

        let payloadAAD = Data("privateguard:credential:\(credentialID):v1".utf8)
        let payloadBox = try AES.GCM.seal(plaintext, using: dek, authenticating: payloadAAD)
        let payloadNonce = payloadBox.nonce.withUnsafeBytes { Data($0) }
        var payloadCiphertextAndTag = payloadBox.ciphertext
        payloadCiphertextAndTag.append(payloadBox.tag)

        let dekAAD = Data("privateguard:credential-dek:\(credentialID):v1".utf8)
        let dekEnvelope = try wrap(dekData, with: rootKey, aad: dekAAD)

        return EncryptedCredentialRecord(
            nonceB64: payloadNonce.base64EncodedString(),
            ciphertextB64: payloadCiphertextAndTag.base64EncodedString(),
            dekEnvelope: dekEnvelope
        )
    }

    public static func decrypt<Payload: Decodable>(
        _ record: EncryptedCredentialRecord,
        vaultRootKey: Data,
        credentialID: String,
        as type: Payload.Type
    ) throws -> Payload {
        guard vaultRootKey.count == 32 else { throw CredentialCipherError.invalidRootKey }
        guard !credentialID.isEmpty, credentialID.utf8.count <= 128 else {
            throw CredentialCipherError.invalidCredentialID
        }
        guard record.cipherAlgorithm == "AES-256-GCM", record.cipherVersion == 1 else {
            throw CredentialCipherError.unsupportedAlgorithm
        }
        guard
            let nonceData = Data(base64Encoded: record.nonceB64),
            nonceData.count == 12,
            let combined = Data(base64Encoded: record.ciphertextB64),
            combined.count >= 16
        else {
            throw CredentialCipherError.malformedEnvelope
        }

        let rootKey = SymmetricKey(data: vaultRootKey)
        let dekAAD = Data("privateguard:credential-dek:\(credentialID):v1".utf8)
        var dekData = try unwrap(record.dekEnvelope, with: rootKey, aad: dekAAD)
        defer { dekData.resetBytes(in: 0..<dekData.count) }
        guard dekData.count == 32 else { throw CredentialCipherError.malformedEnvelope }

        do {
            let nonce = try AES.GCM.Nonce(data: nonceData)
            let box = try AES.GCM.SealedBox(
                nonce: nonce,
                ciphertext: Data(combined.dropLast(16)),
                tag: Data(combined.suffix(16))
            )
            let payloadAAD = Data("privateguard:credential:\(credentialID):v1".utf8)
            let plaintext = try AES.GCM.open(
                box,
                using: SymmetricKey(data: dekData),
                authenticating: payloadAAD
            )
            return try JSONDecoder().decode(type, from: plaintext)
        } catch {
            throw CredentialCipherError.authenticationFailed
        }
    }

    private static func wrap(_ plaintext: Data, with key: SymmetricKey,
                             aad: Data) throws -> VaultKeyEnvelope {
        let box = try AES.GCM.seal(plaintext, using: key, authenticating: aad)
        let nonce = box.nonce.withUnsafeBytes { Data($0) }
        var combined = box.ciphertext
        combined.append(box.tag)
        return VaultKeyEnvelope(
            nonceB64: nonce.base64EncodedString(),
            wrappedKeyB64: combined.base64EncodedString()
        )
    }

    private static func unwrap(_ envelope: VaultKeyEnvelope, with key: SymmetricKey,
                               aad: Data) throws -> Data {
        guard envelope.algorithm == "AES-256-GCM",
              let nonceData = Data(base64Encoded: envelope.nonceB64),
              nonceData.count == 12,
              let combined = Data(base64Encoded: envelope.wrappedKeyB64),
              combined.count >= 16 else {
            throw CredentialCipherError.malformedEnvelope
        }
        do {
            let nonce = try AES.GCM.Nonce(data: nonceData)
            let box = try AES.GCM.SealedBox(
                nonce: nonce,
                ciphertext: Data(combined.dropLast(16)),
                tag: Data(combined.suffix(16))
            )
            return try AES.GCM.open(box, using: key, authenticating: aad)
        } catch {
            throw CredentialCipherError.authenticationFailed
        }
    }
}
