import Foundation
import Security
import LocalAuthentication

public enum DeviceKeychainError: Error {
    case keychain(OSStatus)
    case accessControl
}

/// Stores only an encrypted/wrapped vault-root key in the device Keychain.
/// The raw vault root key is never written to a file or UserDefaults.
public struct DeviceKeychain {
    private let service: String
    private let account: String

    public init(service: String = "app.privateguard.vault", account: String = "wrapped-vault-root-key") {
        self.service = service
        self.account = account
    }

    public func store(_ wrappedKey: Data) throws {
        var error: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(
            nil,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            [.biometryCurrentSet, .privateKeyUsage],
            &error
        ) else { throw DeviceKeychainError.accessControl }

        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account
        ]
        SecItemDelete(query as CFDictionary)
        var item = query
        item[kSecValueData as String] = wrappedKey
        item[kSecAttrAccessControl as String] = access
        let status = SecItemAdd(item as CFDictionary, nil)
        guard status == errSecSuccess else { throw DeviceKeychainError.keychain(status) }
    }

    public func load(context: LAContext) throws -> Data {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecUseAuthenticationContext as String: context,
            kSecUseOperationPrompt as String: "Unlock PrivateGuard"
        ]
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        guard status == errSecSuccess, let data = result as? Data else {
            throw DeviceKeychainError.keychain(status)
        }
        return data
    }

    public func delete() throws {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account
        ]
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw DeviceKeychainError.keychain(status)
        }
    }
}
