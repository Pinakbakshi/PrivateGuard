import XCTest
import CryptoKit
@testable import PrivateGuardCore

final class VaultCryptoTests: XCTestCase {
    func testAuthenticatedEncryptionRoundTrip() throws {
        let key = SymmetricKey(size: .bits256)
        let id = UUID()
        let plaintext = Data("fixture-only-password".utf8)
        let aad = VaultCrypto.credentialAAD(id: id)
        let sealed = try VaultCrypto.seal(plaintext, key: key, aad: aad)
        XCTAssertEqual(try VaultCrypto.open(sealed, key: key, aad: aad), plaintext)
    }

    func testWrongAssociatedDataFails() throws {
        let key = SymmetricKey(size: .bits256)
        let sealed = try VaultCrypto.seal(Data("fixture".utf8), key: key, aad: Data("credential-a".utf8))
        XCTAssertThrowsError(try VaultCrypto.open(sealed, key: key, aad: Data("credential-b".utf8)))
    }

    func testCiphertextTamperingFails() throws {
        let key = SymmetricKey(size: .bits256)
        let sealed = try VaultCrypto.seal(Data("fixture".utf8), key: key, aad: Data("aad".utf8))
        let damaged = SealedEnvelope(version: sealed.version, nonce: sealed.nonce,
                                     ciphertext: sealed.ciphertext + Data([0x01]), tag: sealed.tag)
        XCTAssertThrowsError(try VaultCrypto.open(damaged, key: key, aad: Data("aad".utf8)))
    }
}


final class Argon2idProviderTests: XCTestCase {
    func testLibsodiumArgon2idMatchesSharedPythonVector() throws {
        let provider = LibsodiumArgon2idProvider()
        let deriver = VaultPasswordKeyDeriver(provider: provider)
        let password = "PrivateGuard Argon2id provider test vector"
        let salt = Data(0...15)
        let parameters = VaultKDFParameters(memoryKiB: 65_536, iterations: 3, parallelism: 1)

        let derived = try deriver.derive(password: password, salt: salt, parameters: parameters)
        XCTAssertEqual(
            derived.map { String(format: "%02x", $0) }.joined(),
            "683801273db9ca1ef3988fdb135d96028a1b2aae74cf0adb0ecb8ef41c5b50cd"
        )
    }

    func testProviderRejectsUnsupportedParallelism() {
        let provider = LibsodiumArgon2idProvider()
        XCTAssertThrowsError(try provider.deriveKey(
            password: Data("synthetic password".utf8),
            salt: Data(0...15),
            memoryKiB: 65_536,
            iterations: 3,
            parallelism: 2
        ))
    }
}

final class VaultLifecycleTests: XCTestCase {
    func testPasswordAndRecoveryUnlockTheSameRootKey() throws {
        let lifecycle = VaultLifecycle.production()
        let setup = try lifecycle.create(masterPassword: "Synthetic-Only-Passphrase-2026!")

        let passwordUnlocked = try lifecycle.unlock(
            masterPassword: "Synthetic-Only-Passphrase-2026!",
            profile: setup.profile,
            envelope: setup.passwordEnvelope
        )
        let recoveryUnlocked = try lifecycle.recover(
            recoveryKey: setup.recoveryKey,
            envelope: setup.recoveryEnvelope
        )

        XCTAssertEqual(passwordUnlocked, recoveryUnlocked)
        XCTAssertEqual(passwordUnlocked.count, 32)
    }

    func testWrongPasswordCannotUnlockVault() throws {
        let lifecycle = VaultLifecycle.production()
        let setup = try lifecycle.create(masterPassword: "Synthetic-Only-Passphrase-2026!")
        XCTAssertThrowsError(try lifecycle.unlock(
            masterPassword: "Wrong-Synthetic-Passphrase",
            profile: setup.profile,
            envelope: setup.passwordEnvelope
        ))
    }

    func testVaultProfileUsesPythonWireFieldNames() throws {
        let lifecycle = VaultLifecycle.production()
        let setup = try lifecycle.create(masterPassword: "Synthetic-Only-Passphrase-2026!")
        let json = try XCTUnwrap(
            String(data: JSONEncoder().encode(setup.profile), encoding: .utf8)
        )
        XCTAssertTrue(json.contains("kdf_algorithm"))
        XCTAssertTrue(json.contains("kdf_salt_b64"))
        XCTAssertTrue(json.contains("kdf_parameters"))
        XCTAssertTrue(json.contains("memory_kib"))
    }
}
