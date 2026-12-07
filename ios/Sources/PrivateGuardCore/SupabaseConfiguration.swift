import Foundation
import Supabase

public enum SupabaseConfigurationError: Error, Equatable {
    case missingURL
    case invalidURL
    case missingPublishableKey
    case insecureTransport
}

/// Loads only the public Supabase URL and publishable key from the app's Info.plist.
/// Never put a service-role key or database password in an iOS target.
public struct PrivateGuardSupabase {
    public let client: SupabaseClient

    public init(info: [String: Any] = Bundle.main.infoDictionary ?? [:]) throws {
        guard let rawURL = info["PRIVATEGUARD_SUPABASE_URL"] as? String,
              !rawURL.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw SupabaseConfigurationError.missingURL
        }
        guard let url = URL(string: rawURL),
              let scheme = url.scheme?.lowercased(),
              let host = url.host,
              !host.isEmpty else {
            throw SupabaseConfigurationError.invalidURL
        }
        guard scheme == "https" || host == "localhost" || host == "127.0.0.1" else {
            throw SupabaseConfigurationError.insecureTransport
        }
        guard let key = info["PRIVATEGUARD_SUPABASE_PUBLISHABLE_KEY"] as? String,
              !key.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw SupabaseConfigurationError.missingPublishableKey
        }
        self.client = SupabaseClient(supabaseURL: url, supabaseKey: key)
    }
}
