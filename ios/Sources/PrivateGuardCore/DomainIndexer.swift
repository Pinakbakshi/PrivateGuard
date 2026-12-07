import Foundation
import CryptoKit

public enum DomainIndexer {
    /// Derive a separate index key from the vault root key using HKDF-SHA256.
    public static func deriveIndexKey(vaultRootKey: SymmetricKey) -> SymmetricKey {
        HKDF<SHA256>.deriveKey(
            inputKeyMaterial: vaultRootKey,
            salt: Data("privateguard:index-salt:v1".utf8),
            info: Data("privateguard:domain-index:v1".utf8),
            outputByteCount: 32
        )
    }

    /// Exact-host HMAC token. Do not treat this as a public-suffix/subdomain policy.
    public static func lookupToken(host: String, indexKey: SymmetricKey) throws -> String {
        let normalized = host.trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()
            .trimmingCharacters(in: CharacterSet(charactersIn: "."))
        guard !normalized.isEmpty,
              !normalized.contains("/"),
              !normalized.contains("@"),
              !normalized.contains(":") else {
            throw DomainIndexError.invalidHost
        }
        let mac = HMAC<SHA256>.authenticationCode(for: Data(normalized.utf8), using: indexKey)
        return Data(mac).base64EncodedString()
    }
}

public enum DomainIndexError: Error { case invalidHost }
