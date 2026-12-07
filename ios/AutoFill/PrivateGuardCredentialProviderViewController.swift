import AuthenticationServices
import UIKit

/// Add this source to a separate Credential Provider Extension target.
/// Enable the AutoFill Credential Provider capability and configure the shared
/// Keychain access group in the app and extension entitlements.
final class PrivateGuardCredentialProviderViewController: ASCredentialProviderViewController {
    override func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        // TODO: normalize and verify the relying-party identifier.
        // Query encrypted local metadata using keyed domain HMAC.
        // Present matching accounts; never reveal credentials before user selection.
    }

    override func provideCredentialWithoutUserInteraction(for credentialIdentity: ASPasswordCredentialIdentity) {
        // Never silently bypass the vault unlock gate.
        extensionContext.cancelRequest(withError: ASExtensionError(.userInteractionRequired))
    }

    override func prepareInterfaceToProvideCredential(for credentialIdentity: ASPasswordCredentialIdentity) {
        // TODO: require explicit user interaction, unlock via Keychain/Face ID,
        // decrypt only the selected item, and call completeRequest(withSelectedCredential:).
    }

    override func prepareInterfaceForExtensionConfiguration() {
        // TODO: show configuration state and instructions for enabling AutoFill.
    }
}
