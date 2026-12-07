import SwiftUI

@main
struct PrivateGuardApp: App {
    var body: some Scene {
        WindowGroup {
            VaultHomeView()
        }
    }
}

struct VaultHomeView: View {
    @State private var isLocked = true

    var body: some View {
        NavigationStack {
            VStack(spacing: 18) {
                Image(systemName: "lock.shield")
                    .font(.system(size: 48))
                Text("PrivateGuard")
                    .font(.largeTitle.bold())
                Text("Your credentials stay encrypted before they leave this device.")
                    .multilineTextAlignment(.center)
                    .foregroundStyle(.secondary)
                if isLocked {
                    Button("Unlock vault") {
                        // TODO: invoke master-password flow, then Face ID / Keychain.
                    }
                    .buttonStyle(.borderedProminent)
                } else {
                    ContentUnavailableView(
                        "Your vault is ready",
                        systemImage: "key.horizontal",
                        description: Text("Credential list and encrypted sync are the next integration step.")
                    )
                }
                Spacer()
            }
            .padding()
            .navigationTitle("Vault")
        }
    }
}
