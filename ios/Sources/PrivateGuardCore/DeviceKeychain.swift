import Foundation
import Security
import LocalAuthentication

public enum DeviceKeychainError: Error {
    case keychain(OSStatus)
    case accessControl
}

/// Stores the vault root key as a device-only Keychain item protected by the
/// current biometric set. It is never written to UserDefaults or a file.
public struct DeviceKeychain {
    private let service: String
    private let account: String
    private let accessGroup: String?

    public init(service: String = "app.privateguard.vault",
                account: String = "wrapped-vault-root-key",
                accessGroup: String? = nil) {
        self.service = service; self.account = account; self.accessGroup = accessGroup
    }

    private var baseQuery: [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account
        ]
        if let accessGroup { query[kSecAttrAccessGroup as String] = accessGroup }
        return query
    }

    public func store(_ rootKey: Data) throws {
        var error: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(
            nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.biometryCurrentSet], &error
        ) else { throw DeviceKeychainError.accessControl }
        let query = baseQuery
        SecItemDelete(query as CFDictionary)
        var item = query
        item[kSecValueData as String] = rootKey
        item[kSecAttrAccessControl as String] = access
        let status = SecItemAdd(item as CFDictionary, nil)
        guard status == errSecSuccess else { throw DeviceKeychainError.keychain(status) }
    }

    public func load(context: LAContext) throws -> Data {
        var query = baseQuery
        query[kSecReturnData as String] = true
        query[kSecUseAuthenticationContext as String] = context
        query[kSecUseOperationPrompt as String] = "Unlock PrivateGuard"
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        guard status == errSecSuccess, let data = result as? Data else {
            throw DeviceKeychainError.keychain(status)
        }
        return data
    }

    public func delete() throws {
        let status = SecItemDelete(baseQuery as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw DeviceKeychainError.keychain(status)
        }
    }
}
