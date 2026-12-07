import Foundation

public enum LocalVaultStoreError: Error { case invalidFileURL }

/// Local cache contains encrypted credential envelopes and keyed domain tokens only.
public actor LocalEncryptedVaultStore {
    private let fileURL: URL
    private let fileManager: FileManager

    public init(fileURL: URL? = nil, fileManager: FileManager = .default) throws {
        self.fileManager = fileManager
        if let fileURL {
            self.fileURL = fileURL
        } else {
            guard let support = fileManager.urls(for: .applicationSupportDirectory,
                                                  in: .userDomainMask).first else {
                throw LocalVaultStoreError.invalidFileURL
            }
            let directory = support.appendingPathComponent("PrivateGuard", isDirectory: true)
            try fileManager.createDirectory(at: directory, withIntermediateDirectories: true)
            self.fileURL = directory.appendingPathComponent("vault-cache.json")
        }
    }

    public func load() throws -> [VaultStoredCredential] {
        guard fileManager.fileExists(atPath: fileURL.path) else { return [] }
        return try JSONDecoder().decode([VaultStoredCredential].self,
                                        from: Data(contentsOf: fileURL, options: .uncached))
    }

    public func upsert(_ item: VaultStoredCredential) throws {
        var items = try load()
        items.removeAll { $0.id == item.id }
        items.append(item)
        try persist(items)
    }

    public func delete(id: UUID) throws {
        var items = try load()
        items.removeAll { $0.id == id }
        try persist(items)
    }

    private func persist(_ items: [VaultStoredCredential]) throws {
        let data = try JSONEncoder().encode(items)
        #if os(iOS)
        try data.write(to: fileURL, options: [.atomic, .completeFileProtection])
        #else
        try data.write(to: fileURL, options: [.atomic])
        #endif
    }
}
