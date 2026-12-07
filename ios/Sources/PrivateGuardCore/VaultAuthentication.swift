import Foundation
import Supabase

/// Thin Auth boundary. Credential encryption/decryption remains in PrivateGuardCore
/// and must happen before any vault payload is passed to a remote data API.
public struct VaultAuthentication {
    private let client: SupabaseClient

    public init(client: SupabaseClient) {
        self.client = client
    }

    @discardableResult
    public func signUp(email: String, password: String) async throws -> UUID? {
        let response = try await client.auth.signUp(email: email, password: password)
        return response.user.id
    }

    @discardableResult
    public func signIn(email: String, password: String) async throws -> UUID {
        let session = try await client.auth.signIn(email: email, password: password)
        return session.user.id
    }

    public func signOut() async throws {
        try await client.auth.signOut()
    }

    public func currentUserID() async throws -> UUID {
        let session = try await client.auth.session
        return session.user.id
    }
}
