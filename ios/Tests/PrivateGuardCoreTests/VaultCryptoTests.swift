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
