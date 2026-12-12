import Network
import SwiftUI

/// Settings › Network: being a network admin, and sharing this Mac with one (docs/plans/network.md).
struct NetworkSettings: View {
    @ObservedObject private var network = NetworkModel.shared
    @State private var addingMac = false
    @State private var sharing = false
    @State private var confirmRemove: NetworkPeer?
    @State private var confirmStop: NetworkPeer?
    @State private var error: String?

    var body: some View {
        Form {
            adminSection
            shareSection
        }
        .formStyle(.grouped)
        .frame(width: 520)
        .fixedSize(horizontal: false, vertical: true)
        .sheet(isPresented: $addingMac) { AddMacSheet() }
        .sheet(isPresented: $sharing) { ShareMacSheet() }
        .confirmationDialog(
            "Remove \(confirmRemove?.name ?? "this Mac")?",
            isPresented: Binding(get: { confirmRemove != nil }, set: { if !$0 { confirmRemove = nil } }),
            presenting: confirmRemove
        ) { mac in
            Button("Remove", role: .destructive) { network.remove(mac) }
        } message: { mac in
            Text(
                "D-Patch stops showing \(mac.name). It stays shared with this admin key until someone stops sharing on \(mac.name) itself."
            )
        }
        .confirmationDialog(
            "Stop sharing with \(confirmStop?.name ?? "this admin")?",
            isPresented: Binding(get: { confirmStop != nil }, set: { if !$0 { confirmStop = nil } }),
            presenting: confirmStop
        ) { admin in
            Button("Stop Sharing", role: .destructive) {
                Task {
                    do { try await network.stopSharing(with: admin) } catch SharingError.cancelled {} catch {
                        self.error = error.localizedDescription
                    }
                }
            }
        } message: { admin in
            Text(
                "\(admin.name) won't be able to see this Mac's results any more. macOS asks for an administrator password."
            )
        }
        .alert("Network sharing", isPresented: Binding(get: { error != nil }, set: { if !$0 { error = nil } })) {
            Button("OK", role: .cancel) {}
        } message: {
            Text(error ?? "")
        }
    }

    private var adminSection: some View {
        Section {
            if network.isAdmin {
                if let fp = network.adminFingerprint {
                    LabeledContent("Admin key") {
                        Text(fp).font(.body.monospaced()).textSelection(.enabled)
                    }
                }
                ForEach(network.macs) { mac in
                    HStack {
                        Image(systemName: "desktopcomputer")
                            .foregroundStyle(network.isOnline(mac) ? Color.accentColor : .secondary)
                        VStack(alignment: .leading, spacing: 1) {
                            Text(mac.name)
                            Text(mac.fingerprint).font(.caption.monospaced()).foregroundStyle(.secondary)
                        }
                        Spacer()
                        Button("Remove…") { confirmRemove = mac }
                    }
                }
                if !network.discovered.isEmpty {
                    Text("Found on the network").font(.headline).padding(.top, 4)
                    ForEach(network.discovered.values.sorted { $0.peer.name < $1.peer.name }) { found in
                        HStack {
                            Image(systemName: "desktopcomputer.and.arrow.down").foregroundStyle(Color.accentColor)
                            VStack(alignment: .leading, spacing: 1) {
                                Text(found.peer.name)
                                Text("Shared with you by a configuration profile")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                                Text(found.peer.fingerprint).font(.caption.monospaced()).foregroundStyle(.secondary)
                            }
                            Spacer()
                            Button("Add") { network.add(found) }
                        }
                    }
                }
                HStack {
                    Button("Export Configuration Profile…") { exportProfile() }
                        .disabled(network.adminKey == nil)
                        .help("A profile for your MDM that shares Macs with this admin key, with no pairing")
                    Spacer()
                    if network.discovered.count > 1 {
                        Button("Add All \(network.discovered.count)") {
                            for found in network.discovered.values { network.add(found) }
                        }
                    }
                    Button("Add a Mac…") { addingMac = true }.disabled(FixtureData.isActive)
                }
            } else {
                Text(
                    "A network admin's copy of D-Patch can see the scan and audit results of the Macs that share with it, on the same network. Only this copy can: it holds the admin key."
                )
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
                HStack {
                    Spacer()
                    Button("Become a Network Admin") {
                        do { try network.becomeAdmin() } catch { self.error = error.localizedDescription }
                    }
                }
            }
        } header: {
            Text("Network admin")
        } footer: {
            Footnote(
                "The admin key is kept in your login Keychain. Read-only: an admin can see results, but can't scan, update or change anything on another Mac. Macs given the configuration profile by your MDM appear under Found on the network once they've opened D-Patch."
            )
        }

    }

    /// Saves a configuration profile with this admin key, for an MDM to install on many Macs.
    private func exportProfile() {
        guard let key = network.adminKey else { return }
        let panel = NSSavePanel()
        panel.nameFieldStringValue = "D-Patch network admin.mobileconfig"
        panel.allowedContentTypes = [.init(filenameExtension: "mobileconfig") ?? .xml]
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do {
            let admin = NetworkPeer(
                name: network.adminName, publicKey: key.publicKey.rawRepresentation, addedAt: Date())
            try SharingConfig.profile(admins: [admin], organisation: network.adminName).write(to: url)
        } catch {
            self.error = error.localizedDescription
        }
    }

    private var shareSection: some View {
        Section {
            if network.sharedWith.isEmpty {
                Text("This Mac isn't shared with anyone.").foregroundStyle(.secondary)
            }
            ForEach(network.sharedWith) { admin in
                HStack {
                    Image(systemName: "person.badge.key")
                    VStack(alignment: .leading, spacing: 1) {
                        Text(admin.name)
                        Text(admin.fingerprint).font(.caption.monospaced()).foregroundStyle(.secondary)
                    }
                    Spacer()
                    if admin.managed == true {
                        Text("Set by your organisation").font(.callout).foregroundStyle(.secondary)
                            .help(
                                "A configuration profile shares this Mac with this admin. Your IT admin can remove it.")
                    } else {
                        Button("Stop Sharing…") { confirmStop = admin }
                    }
                }
            }
            HStack {
                Spacer()
                Button("Share This Mac with an Admin…") { sharing = true }
                    .disabled(
                        FixtureData.isActive
                            || network.sharedWith.filter { $0.managed != true }.count >= SharingConfig.maxAdmins)
            }
        } header: {
            Text("Share this Mac")
        } footer: {
            Footnote(
                "An admin it's shared with can see this Mac's last scan and audit while you're logged in, and nothing else. Changing who it's shared with asks for an administrator password."
            )
        }
    }
}

/// Add a Mac, on the admin copy: shows the admin key's fingerprint to type on the other Mac, then
/// asks to confirm the Mac that answers.
private struct AddMacSheet: View {
    @ObservedObject private var network = NetworkModel.shared
    @Environment(\.dismiss) private var dismiss
    @State private var error: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("Add a Mac").font(.title2.weight(.bold))
            if let join = network.pairingRequest {
                Text("“\(join.name)” asks to share its results with you.").fontWeight(.medium)
                LabeledContent("Its key") {
                    Text(NetworkKeys.fingerprint(of: join.publicKey)).font(.title3.monospaced()).textSelection(.enabled)
                }
                Text("Check this matches the key shown on that Mac before adding it.")
                    .foregroundStyle(.secondary)
                HStack {
                    Spacer()
                    Button("Decline") { network.answerPairing(false) }
                    Button("Add Mac") { network.answerPairing(true) }.keyboardShortcut(.defaultAction)
                }
            } else {
                Text(
                    "On the Mac to add, open D-Patch › Settings › Network, choose Share This Mac with an Admin…, pick “\(network.adminName)” and type this code:"
                )
                .fixedSize(horizontal: false, vertical: true)
                Text(network.adminFingerprint ?? "")
                    .font(.system(size: 28, weight: .semibold, design: .monospaced))
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 8)
                HStack(spacing: 8) {
                    ProgressView().controlSize(.small)
                    Text("Waiting for a Mac on this network…").foregroundStyle(.secondary)
                }
                if let error { Label(error, systemImage: "exclamationmark.triangle").foregroundStyle(.orange) }
                HStack {
                    Spacer()
                    Button("Done") { dismiss() }.keyboardShortcut(.cancelAction)
                }
            }
        }
        .padding(22)
        .frame(width: 460)
        .task {
            do { try await network.startPairing() } catch { self.error = error.localizedDescription }
        }
        .onDisappear { network.stopPairing() }
    }
}

/// Share This Mac with an Admin: pick an admin copy that has Add a Mac open, type the code it
/// shows, and wait for the admin to accept.
private struct ShareMacSheet: View {
    @ObservedObject private var network = NetworkModel.shared
    @Environment(\.dismiss) private var dismiss
    @State private var admin: String?
    @State private var code = ""
    @State private var state: ShareState = .idle

    enum ShareState: Equatable {
        case idle, waiting
        case done(String)
        case failed(String)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("Share This Mac with an Admin").font(.title2.weight(.bold))
            Text(
                "The admin opens Settings › Network › Add a Mac… on their copy of D-Patch. It appears below with a code to type here."
            )
            .foregroundStyle(.secondary)
            .fixedSize(horizontal: false, vertical: true)
            if network.adminsNearby.isEmpty {
                HStack(spacing: 8) {
                    ProgressView().controlSize(.small)
                    Text("Looking for an admin on this network…").foregroundStyle(.secondary)
                }
            } else {
                Picker("Admin", selection: $admin) {
                    Text("Choose…").tag(String?.none)
                    ForEach(network.adminsNearby.keys.sorted(), id: \.self) { Text($0).tag(String?.some($0)) }
                }
            }
            TextField("Code shown by the admin", text: $code, prompt: Text("XXXX-XXXX-XXXX-XXXX"))
                .font(.body.monospaced())
            if let fp = network.macFingerprint {
                LabeledContent("This Mac's key") { Text(fp).font(.body.monospaced()).textSelection(.enabled) }
                    .foregroundStyle(.secondary)
            }
            switch state {
            case .idle: EmptyView()
            case .waiting:
                HStack(spacing: 8) {
                    ProgressView().controlSize(.small)
                    Text("Waiting for the admin to accept…").foregroundStyle(.secondary)
                }
            case .done(let message): Label(message, systemImage: "checkmark.circle.fill").foregroundStyle(.green)
            case .failed(let message): Label(message, systemImage: "exclamationmark.triangle").foregroundStyle(.orange)
            }
            HStack {
                Spacer()
                if case .done = state {
                    Button("Done") { dismiss() }.keyboardShortcut(.defaultAction)
                } else {
                    Button("Cancel") { dismiss() }.keyboardShortcut(.cancelAction)
                    Button("Share") { share() }
                        .keyboardShortcut(.defaultAction)
                        .disabled(admin == nil || NetworkKeys.normalise(code) == nil || state == .waiting)
                }
            }
        }
        .padding(22)
        .frame(width: 460)
        .onAppear { network.browseForAdmins() }
        .onDisappear { network.stopBrowsingForAdmins() }
    }

    private func share() {
        guard let admin, let endpoint = network.adminsNearby[admin] else { return }
        state = .waiting
        Task {
            do {
                switch try await network.share(with: endpoint, typedFingerprint: code) {
                case .accepted(let peer): state = .done("Shared with \(peer.name).")
                case .declined: state = .failed("The admin declined.")
                case .wrongFingerprint:
                    state = .failed(
                        "That code doesn't match \(admin)'s key. Check it and try again. Nothing was shared.")
                }
            } catch SharingError.cancelled {
                state = .failed("Cancelled: this Mac isn't shared. The admin can remove it from their list.")
            } catch {
                state = .failed(NetworkModel.explain(error))
            }
        }
    }
}
