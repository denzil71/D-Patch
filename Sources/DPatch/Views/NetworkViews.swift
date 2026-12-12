import SwiftUI

/// The sidebar's Network section on an admin copy: each enrolled Mac, whether it's on the network,
/// and how many CVEs it has to fix.
struct NetworkSidebarSection: View {
    @ObservedObject private var network = NetworkModel.shared

    var body: some View {
        if network.isAdmin {
            Section("Network") {
                if network.macs.isEmpty {
                    Text("No Macs yet. Add one in Settings › Network.")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                }
                ForEach(network.macs) { mac in
                    NetworkMacRow(mac: mac, report: network.reports[mac.id], online: network.isOnline(mac))
                        .tag(SidebarItem.network(mac.id))
                }
                // Macs shared with this admin by a configuration profile, not added yet.
                ForEach(network.discovered.values.sorted { $0.peer.name < $1.peer.name }) { found in
                    HStack {
                        Label {
                            Text(found.peer.name).lineLimit(1).foregroundStyle(.secondary)
                        } icon: {
                            Image(systemName: "desktopcomputer.and.arrow.down").foregroundStyle(.secondary)
                        }
                        Spacer()
                        Button("Add") { network.add(found) }
                            .controlSize(.small)
                            .help(
                                "Found on the network: shared with you by a configuration profile. Add it to your list."
                            )
                    }
                    .selectionDisabled()
                }
            }
        }
    }
}

private struct NetworkMacRow: View {
    var mac: NetworkPeer
    var report: NetworkModel.MacReport?
    var online: Bool

    var body: some View {
        HStack {
            Label {
                Text(mac.name).lineLimit(1)
            } icon: {
                Image(systemName: "desktopcomputer").foregroundStyle(online ? Color.accentColor : .secondary)
            }
            Spacer()
            if let status = report?.status {
                if status.critical + status.exploited > 0 {
                    Text("\(status.fixable)")
                        .font(.caption.weight(.bold).monospacedDigit())
                        .foregroundStyle(.white)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 1)
                        .background(Color.red, in: Capsule())
                        .help("\(status.fixable) fixable; \(status.critical) critical, \(status.exploited) exploited")
                } else {
                    Text("\(status.fixable)").font(.callout.monospacedDigit()).foregroundStyle(.secondary)
                        .help("\(status.fixable) fixable")
                }
            }
        }
        .opacity(online ? 1 : 0.6)
        .help(online ? "On the network" : "Not on the network")
    }
}

/// One enrolled Mac at a glance, with Open Results for its full CVE list and audit.
struct NetworkMacView: View {
    var fingerprint: String
    @ObservedObject private var network = NetworkModel.shared
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        if let mac = network.macs.first(where: { $0.id == fingerprint }) {
            let report = network.reports[mac.id]
            let online = network.isOnline(mac)
            ScrollView {
                VStack(alignment: .leading, spacing: 20) {
                    header(mac, report: report, online: online)
                    if let status = report?.status {
                        HStack(spacing: 12) {
                            StatTile(value: status.cves, label: "CVEs", tint: .primary)
                            StatTile(value: status.fixable, label: "Fixable now", tint: .accentColor)
                            StatTile(value: status.critical, label: "Critical", tint: .red)
                            StatTile(value: status.exploited, label: "Exploited", tint: .orange)
                        }
                        auditSummary(status)
                    } else {
                        Text("\(mac.name) hasn't reported yet.").foregroundStyle(.secondary)
                    }
                    if let error = network.errors[mac.id] {
                        Label(error, systemImage: "exclamationmark.triangle").foregroundStyle(.orange)
                    }
                    HStack(spacing: 10) {
                        Button("Open Results") { openWindow(id: RemoteMacWindow.id, value: mac.id) }
                            .buttonStyle(.borderedProminent)
                            .disabled(!online)
                            .help(
                                online
                                    ? "Show its CVEs and audit in a window, read-only"
                                    : "\(mac.name) isn't on the network")
                        Button("Refresh") { Task { await network.refresh(mac) } }
                            .disabled(!online || network.refreshing.contains(mac.id))
                        if network.refreshing.contains(mac.id) { ProgressView().controlSize(.small) }
                    }
                    Text(
                        "Read-only: D-Patch shows what \(mac.name) saved from its last scan and audit. It can't scan, update or change anything there."
                    )
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                }
                .padding(24)
                .frame(maxWidth: 760, alignment: .leading)
            }
        } else {
            ContentUnavailableView("Mac removed", systemImage: "desktopcomputer")
        }
    }

    private func header(_ mac: NetworkPeer, report: NetworkModel.MacReport?, online: Bool) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(mac.name).font(.largeTitle.weight(.bold))
            if let s = report?.status {
                Text("\(s.model) · \(s.macOS) · D-Patch \(s.dpatchVersion)").foregroundStyle(.secondary)
                Text(scanLine(s)).foregroundStyle(.secondary)
            }
            Label(
                online
                    ? "On the network"
                    : "Not on the network"
                        + (report.map { " · last seen \($0.lastSeen.formatted(.relative(presentation: .named)))" } ?? ""),
                systemImage: online ? "wifi" : "wifi.slash"
            )
            .foregroundStyle(online ? .green : .secondary)
            .font(.callout)
        }
    }

    private func scanLine(_ s: MacStatus) -> String {
        let scan =
            s.scannedAt.map { "Last scan \($0.formatted(date: .abbreviated, time: .shortened))" } ?? "Not scanned yet"
        let audit =
            s.auditedAt.map { "last audit \($0.formatted(date: .abbreviated, time: .shortened))" } ?? "not audited yet"
        return "\(scan) · \(audit)"
    }

    @ViewBuilder private func auditSummary(_ s: MacStatus) -> some View {
        if s.auditedAt != nil {
            VStack(alignment: .leading, spacing: 6) {
                Text("Security audit").font(.headline)
                if s.recommended + s.consider == 0 {
                    Label("Nothing to change.", systemImage: "checkmark.shield").foregroundStyle(.green)
                } else {
                    Text(
                        "\(s.recommended) recommended, \(s.consider) worth considering"
                            + (s.topRecommendation.map { ". Top: \($0)." } ?? ".")
                    )
                    .foregroundStyle(.secondary)
                }
            }
        }
    }
}

private struct StatTile: View {
    var value: Int
    var label: String
    var tint: Color

    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            Text("\(value)").font(.title.weight(.bold).monospacedDigit()).foregroundStyle(
                value == 0 ? .secondary : tint)
            Text(label).font(.callout).foregroundStyle(.secondary)
        }
        .padding(12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(.background.secondary, in: RoundedRectangle(cornerRadius: 10))
    }
}

/// A window with another Mac's results in the usual views, read-only.
struct RemoteMacWindow: View {
    static let id = "network-mac"
    var fingerprint: String
    @ObservedObject private var network = NetworkModel.shared
    @State private var model: AppModel?
    @State private var error: String?

    var body: some View {
        Group {
            if let model {
                ContentView().environmentObject(model)
            } else if let error {
                ContentUnavailableView {
                    Label("Couldn't get the results", systemImage: "exclamationmark.triangle")
                } description: {
                    Text(error)
                } actions: {
                    Button("Try Again") { Task { await load() } }
                }
            } else {
                ProgressView("Getting results…").frame(minWidth: 400, minHeight: 300)
            }
        }
        .task { await load() }
    }

    private func load() async {
        error = nil
        guard let mac = network.macs.first(where: { $0.id == fingerprint }) else {
            error = "This Mac has been removed."
            return
        }
        do {
            let (result, audit) = try await network.fetch(mac)
            let status = network.reports[mac.id]?.status ?? .make(name: mac.name, result: result, audit: audit)
            model = AppModel(remote: RemoteMac(name: mac.name, status: status), result: result, audit: audit)
        } catch {
            self.error = NetworkModel.explain(error)
        }
    }
}

/// On a shared Mac's Overview: who can see its results.
struct SharedWithNote: View {
    @ObservedObject private var network = NetworkModel.shared

    var body: some View {
        if !network.sharedWith.isEmpty {
            Label(
                "Shared with \(network.sharedWith.map(\.name).joined(separator: ", ")): they can see this Mac's scan and audit results. Change it in Settings › Network.",
                systemImage: "person.2.wave.2"
            )
            .font(.callout)
            .foregroundStyle(.secondary)
            .fixedSize(horizontal: false, vertical: true)
        }
    }
}
