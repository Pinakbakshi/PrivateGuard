import Foundation

public enum CredentialKind: String, Codable, CaseIterable, Sendable, Identifiable {
    case login, apiKey = "api_key", secureNote = "secure_note"
    case card, identity, sshKey = "ssh_key", wifi, totp
    public var id: String { rawValue }
    public var displayName: String {
        switch self {
        case .login: "Login"
        case .apiKey: "API key"
        case .secureNote: "Secure note"
        case .card: "Card"
        case .identity: "Identity"
        case .sshKey: "SSH key"
        case .wifi: "Wi-Fi"
        case .totp: "TOTP"
        }
    }
}

public struct CredentialPayload: Codable, Sendable {
    public var title: String
    public var username: String?
    public var password: String?
    public var website: String?
    public var notes: String?
    public var customFields: [String: String]
    public init(title: String, username: String? = nil, password: String? = nil,
                website: String? = nil, notes: String? = nil, customFields: [String: String] = [:]) {
        self.title = title; self.username = username; self.password = password
        self.website = website; self.notes = notes; self.customFields = customFields
    }
}

/// Persisted item: encrypted payload plus non-secret lookup metadata only.
public struct VaultStoredCredential: Codable, Sendable, Identifiable {
    public let id: UUID
    public let kind: CredentialKind
    public let encryptedRecord: EncryptedCredentialRecord
    public let domainLookupHMAC: String?
    public init(id: UUID, kind: CredentialKind, encryptedRecord: EncryptedCredentialRecord,
                domainLookupHMAC: String?) {
        self.id = id; self.kind = kind; self.encryptedRecord = encryptedRecord
        self.domainLookupHMAC = domainLookupHMAC
    }
}

public struct VaultCredentialSummary: Identifiable, Sendable {
    public let id: UUID
    public let kind: CredentialKind
    public let title: String
    public let username: String?
    public let website: String?
}
