import SwiftUI
import CryptoKit
import LocalAuthentication
import PrivateGuardCore

@main
struct PrivateGuardApp: App {
    var body: some Scene { WindowGroup { VaultRootView() } }
}

@MainActor
final class VaultViewModel: ObservableObject {
    @Published var hasVault = false
    @Published var isUnlocked = false
    @Published var summaries: [VaultCredentialSummary] = []
    @Published var recoveryKey: String?
    @Published var errorMessage: String?
    @Published var notice: String?

    private let defaults = UserDefaults.standard
    private let lifecycle = VaultLifecycle.production()
    private let store: LocalEncryptedVaultStore
    private let keychain: DeviceKeychain
    private var rootKey: Data?
    private var profile: VaultPasswordProfile?
    private var passwordEnvelope: VaultKeyEnvelope?
    private var recoveryEnvelope: VaultKeyEnvelope?

    init() {
        let group = Bundle.main.object(forInfoDictionaryKey: "KEYCHAIN_ACCESS_GROUP") as? String
        keychain = DeviceKeychain(accessGroup: group)
        store = try! LocalEncryptedVaultStore()
        profile = Self.decode(VaultPasswordProfile.self, key: "vault.profile", defaults: defaults)
        passwordEnvelope = Self.decode(VaultKeyEnvelope.self, key: "vault.password-envelope", defaults: defaults)
        recoveryEnvelope = Self.decode(VaultKeyEnvelope.self, key: "vault.recovery-envelope", defaults: defaults)
        hasVault = profile != nil && passwordEnvelope != nil && recoveryEnvelope != nil
    }

    func createVault(password: String) async {
        do {
            let bootstrap = try lifecycle.create(masterPassword: password)
            let key = try lifecycle.unlock(masterPassword: password,
                                           profile: bootstrap.profile,
                                           envelope: bootstrap.passwordEnvelope)
            profile = bootstrap.profile
            passwordEnvelope = bootstrap.passwordEnvelope
            recoveryEnvelope = bootstrap.recoveryEnvelope
            try persistMetadata()
            rootKey = key
            isUnlocked = true
            hasVault = true
            recoveryKey = bootstrap.recoveryKey
            cacheDeviceKey(key)
            await refresh()
        } catch { errorMessage = error.localizedDescription }
    }

    func unlock(password: String) async {
        do {
            guard let profile, let passwordEnvelope else { throw VaultLifecycleError.malformedProfile }
            let key = try lifecycle.unlock(masterPassword: password, profile: profile,
                                           envelope: passwordEnvelope)
            rootKey = key
            isUnlocked = true
            cacheDeviceKey(key)
            await refresh()
        } catch { errorMessage = "Unable to unlock. Check your master password and try again." }
    }

    func unlockWithBiometrics() async {
        do {
            let context = LAContext()
            var error: NSError?
            guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error) else {
                throw error ?? LAError(.biometryNotAvailable)
            }
            rootKey = try keychain.load(context: context)
            isUnlocked = true
            await refresh()
        } catch { errorMessage = "Biometric unlock is unavailable. Use your master password." }
    }

    func saveCredential(title: String, username: String, password: String, website: String) async {
        do {
            guard let rootKey else { throw VaultLifecycleError.authenticationFailed }
            let id = UUID()
            let payload = CredentialPayload(title: title,
                username: username.isEmpty ? nil : username,
                password: password, website: website.isEmpty ? nil : website)
            let encrypted = try CredentialCipher.encrypt(payload, vaultRootKey: rootKey,
                                                           credentialID: id.uuidString)
            var domainToken: String?
            if let website = payload.website, let host = URL(string: website)?.host {
                let indexKey = DomainIndexer.deriveIndexKey(vaultRootKey: SymmetricKey(data: rootKey))
                domainToken = try DomainIndexer.lookupToken(host: host, indexKey: indexKey)
            }
            try await store.upsert(VaultStoredCredential(id: id, kind: .login,
                                                         encryptedRecord: encrypted,
                                                         domainLookupHMAC: domainToken))
            await refresh()
            notice = "Encrypted credential saved on this device."
        } catch { errorMessage = error.localizedDescription }
    }

    func lock() {
        if var key = rootKey { key.resetBytes(in: 0..<key.count) }
        rootKey = nil
        summaries = []
        isUnlocked = false
    }

    func dismissRecoveryKey() { recoveryKey = nil }

    private func refresh() async {
        guard let rootKey else { return }
        do {
            let encrypted = try await store.load()
            summaries = try encrypted.map { item in
                let payload = try CredentialCipher.decrypt(item.encryptedRecord,
                    vaultRootKey: rootKey, credentialID: item.id.uuidString, as: CredentialPayload.self)
                return VaultCredentialSummary(id: item.id, kind: item.kind,
                    title: payload.title, username: payload.username, website: payload.website)
            }.sorted { $0.title.localizedCaseInsensitiveCompare($1.title) == .orderedAscending }
        } catch { errorMessage = "The encrypted local vault could not be opened." }
    }

    private func cacheDeviceKey(_ key: Data) {
        do { try keychain.store(key) }
        catch { notice = "Master-password unlock works; Face ID could not be enabled on this device." }
    }

    private func persistMetadata() throws {
        guard let profile, let passwordEnvelope, let recoveryEnvelope else { return }
        defaults.set(try JSONEncoder().encode(profile), forKey: "vault.profile")
        defaults.set(try JSONEncoder().encode(passwordEnvelope), forKey: "vault.password-envelope")
        defaults.set(try JSONEncoder().encode(recoveryEnvelope), forKey: "vault.recovery-envelope")
    }

    private static func decode<T: Decodable>(_ type: T.Type, key: String,
                                              defaults: UserDefaults) -> T? {
        guard let data = defaults.data(forKey: key) else { return nil }
        return try? JSONDecoder().decode(type, from: data)
    }
}

struct VaultRootView: View {
    @StateObject private var model = VaultViewModel()
    @State private var password = ""
    @State private var showAdd = false

    var body: some View {
        NavigationStack {
            Group {
                if !model.hasVault {
                    passwordGate(title: "Create your vault", button: "Create encrypted vault") {
                        Task { await model.createVault(password: password); password = "" }
                    }
                } else if !model.isUnlocked {
                    passwordGate(title: "Unlock PrivateGuard", button: "Unlock with master password") {
                        Task { await model.unlock(password: password); password = "" }
                    }
                    .safeAreaInset(edge: .bottom) {
                        Button("Use Face ID") { Task { await model.unlockWithBiometrics() } }
                            .padding(.bottom, 18)
                    }
                } else { vaultContent }
            }
            .navigationTitle("PrivateGuard")
            .toolbar {
                if model.isUnlocked {
                    ToolbarItem(placement: .topBarTrailing) {
                        Button("Lock", systemImage: "lock.fill") { model.lock() }
                    }
                }
            }
            .sheet(isPresented: $showAdd) {
                AddCredentialView { title, username, secret, website in
                    Task { await model.saveCredential(title: title, username: username,
                                                      password: secret, website: website) }
                }
            }
            .alert("Recovery key — save it now", isPresented: Binding(
                get: { model.recoveryKey != nil },
                set: { if !$0 { model.dismissRecoveryKey() } }
            )) {
                Button("I saved it", role: .cancel) { model.dismissRecoveryKey() }
            } message: { Text(model.recoveryKey ?? "") }
            .alert("PrivateGuard", isPresented: Binding(
                get: { model.errorMessage != nil || model.notice != nil },
                set: { if !$0 { model.errorMessage = nil; model.notice = nil } }
            )) {
                Button("OK", role: .cancel) { model.errorMessage = nil; model.notice = nil }
            } message: { Text(model.errorMessage ?? model.notice ?? "") }
        }
    }

    private func passwordGate(title: String, button: String, action: @escaping () -> Void) -> some View {
        VStack(spacing: 20) {
            Image(systemName: "lock.shield.fill").font(.system(size: 54)).foregroundStyle(.tint)
            Text(title).font(.largeTitle.bold())
            Text("Your vault is encrypted on this device before anything can be synced.")
                .multilineTextAlignment(.center).foregroundStyle(.secondary)
            SecureField("Master password (12+ characters)", text: $password)
                .textContentType(.newPassword).textFieldStyle(.roundedBorder)
                .textInputAutocapitalization(.never).autocorrectionDisabled()
            Button(button, action: action).buttonStyle(.borderedProminent)
                .disabled(password.isEmpty || (!model.hasVault && password.count < 12))
            Spacer()
        }.padding()
    }

    private var vaultContent: some View {
        List {
            Section {
                HStack {
                    Label("Encrypted on this device", systemImage: "checkmark.shield")
                    Spacer()
                    Text("\(model.summaries.count) items").foregroundStyle(.secondary)
                }
            }
            Section("Credentials") {
                if model.summaries.isEmpty {
                    ContentUnavailableView("Your vault is empty", systemImage: "key",
                        description: Text("Add a login to start building your encrypted vault."))
                } else {
                    ForEach(model.summaries) { item in
                        VStack(alignment: .leading, spacing: 4) {
                            Text(item.title).font(.headline)
                            Text(item.username ?? item.website ?? item.kind.displayName)
                                .font(.subheadline).foregroundStyle(.secondary)
                        }
                    }
                }
            }
        }
        .toolbar {
            ToolbarItem(placement: .topBarTrailing) {
                Button("Add", systemImage: "plus") { showAdd = true }
            }
        }
    }
}

struct AddCredentialView: View {
    @Environment(\.dismiss) private var dismiss
    @State private var title = ""
    @State private var username = ""
    @State private var secret = ""
    @State private var website = ""
    let onSave: (String, String, String, String) -> Void

    var body: some View {
        NavigationStack {
            Form {
                TextField("Title", text: $title)
                TextField("Username or email", text: $username)
                    .textInputAutocapitalization(.never).autocorrectionDisabled()
                SecureField("Password", text: $secret)
                TextField("Website (https://example.com)", text: $website)
                    .textInputAutocapitalization(.never).keyboardType(.URL).autocorrectionDisabled()
            }
            .navigationTitle("New login")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Save") { onSave(title, username, secret, website); dismiss() }
                        .disabled(title.trimmingCharacters(in: .whitespaces).isEmpty || secret.isEmpty)
                }
            }
        }
    }
}
