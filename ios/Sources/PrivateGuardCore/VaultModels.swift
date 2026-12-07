import Foundation

public enum CredentialKind: String, Codable, CaseIterable, Sendable {
    case login, apiKey = "api_key", secureNote = "secure_note"
    case card, identity, sshKey = "ssh_key", wifi, totp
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
        self.title = title
        self.username = username
        self.password = password
        self.website = website
        self.notes = notes
        self.customFields = customFields
    }
}

public struct EncryptedCredentialRecord: Codable, Sendable {
    public let id: UUID
    public let kind: CredentialKind
    public let revision: Int
    public let encryptedPayload: SealedEnvelope
    public let wrappedDEK: SealedEnvelope
    public let domainLookupHMAC: String?

    public init(id: UUID, kind: CredentialKind, revision: Int,
                encryptedPayload: SealedEnvelope, wrappedDEK: SealedEnvelope,
                domainLookupHMAC: String?) {
        self.id = id
        self.kind = kind
        self.revision = revision
        self.encryptedPayload = encryptedPayload
        self.wrappedDEK = wrappedDEK
        self.domainLookupHMAC = domainLookupHMAC
    }
}
