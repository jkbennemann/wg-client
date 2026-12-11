import SwiftUI
import Shared

/// "Connect automatically" for one tunnel in Manage Tunnels; for the automatic tunnel also
/// where it stands, the network the Mac is on, and the trusted networks.
struct AutoConnectSection: View {
    @ObservedObject var state: AppState
    let controller: TunnelController
    let info: TunnelInfo

    private var auto: AutoConnectInfo? { state.autoConnect }
    private var isAutomatic: Bool { info.connectsAutomatically ?? (auto?.tunnel == info.name) }
    /// The tunnel that connects automatically now, if another one.
    private var otherAutomatic: String? {
        guard let tunnel = auto?.tunnel, tunnel != info.name else { return nil }
        return tunnel
    }

    var body: some View {
        GroupBox(label: Text("Automatic Connection").bold()) {
            VStack(alignment: .leading, spacing: 8) {
                Toggle("Connect automatically", isOn: Binding(
                    get: { isAutomatic },
                    set: { controller.setAutoConnect(info.name, enabled: $0) }
                ))
                .disabled(info.autoConnectUnavailable != nil && !isAutomatic)

                if let reason = info.autoConnectUnavailable {
                    caption("Not available for this tunnel. " + reason)
                } else if !isAutomatic {
                    caption("Brings this tunnel up when the Mac starts, wakes or joins a network you have not "
                        + "trusted, and again if it drops. Only one tunnel connects automatically"
                        + (otherAutomatic.map { ": turning this on turns it off for “\($0)”." } ?? "."))
                }

                if isAutomatic, let auto {
                    statusRow(auto)
                    Divider()
                    networksView(auto)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(6)
        }
    }

    @ViewBuilder
    private func statusRow(_ auto: AutoConnectInfo) -> some View {
        HStack(alignment: .firstTextBaseline) {
            Text(AutoConnectText.status(auto))
                .fixedSize(horizontal: false, vertical: true)
            Spacer()
            switch auto.state {
            case .paused, .stopped:
                Button("Resume") { controller.resumeAutoConnect() }
            case .retrying, .connecting, .checkingNetwork:
                Button("Pause") { controller.pauseAutoConnect() }
            default:
                EmptyView()
            }
        }
    }

    @ViewBuilder
    private func networksView(_ auto: AutoConnectInfo) -> some View {
        Text("Trusted networks").font(.headline)
        caption("On a trusted network this tunnel stays off; if it connected on its own, it disconnects on "
            + "arrival. A tunnel you connected by hand is left alone.")

        if let network = auto.network {
            HStack(alignment: .firstTextBaseline) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("This network: " + (trustedLabel(network, in: auto) ?? network.suggestedLabel))
                    Text(networkDetail(network))
                        .font(.caption)
                        .foregroundColor(.secondary)
                        .textSelection(.enabled)
                }
                Spacer()
                if network.isTrusted {
                    Text("Trusted").foregroundColor(.secondary)
                } else if network.canBeTrusted {
                    Button("Trust This Network") { controller.trustCurrentNetwork() }
                }
            }
            if !network.canBeTrusted {
                caption("This network's router shows no hardware address, so it cannot be told apart from "
                    + "others and cannot be trusted.")
            }
        } else {
            caption("The Mac is not on a network right now.")
        }

        if auto.trustedNetworks.isEmpty {
            caption("No trusted networks yet.")
        } else {
            ForEach(auto.trustedNetworks) { network in
                TrustedNetworkRow(network: network, isCurrent: auto.network?.trustedID == network.id,
                                  controller: controller)
            }
        }
        caption("A network is recognised by its router's address and hardware address. Someone on a network "
            + "can imitate those, so trusting a network is a convenience, not a security measure. "
            + "Behind a sign-in page (hotel or café Wi-Fi), disconnect the tunnel to sign in: that pauses it "
            + "on that network.")
    }

    private func trustedLabel(_ network: CurrentNetwork, in auto: AutoConnectInfo) -> String? {
        guard let id = network.trustedID else { return nil }
        return auto.trustedNetworks.first { $0.id == id }?.label
    }

    private func networkDetail(_ network: CurrentNetwork) -> String {
        routerText(network.routers) + " on \(network.interface)"
            + (network.trustUndetermined == true ? " (not recognised yet)" : "")
    }

    private func caption(_ text: String) -> some View {
        Text(text)
            .font(.caption)
            .foregroundColor(.secondary)
            .fixedSize(horizontal: false, vertical: true)
    }
}

/// "Router 192.168.2.1 (64:7b:…), fe80::1 (64:7b:…)"
private func routerText(_ routers: [RouterIdentity]) -> String {
    "Router " + routers.map { $0.gateway + " (" + ($0.hardwareAddress ?? "hardware address unknown") + ")" }
        .joined(separator: ", ")
}

/// A trusted network: its label, editable in place, and Remove.
private struct TrustedNetworkRow: View {
    let network: TrustedNetwork
    let isCurrent: Bool
    let controller: TunnelController
    @State private var label: String

    init(network: TrustedNetwork, isCurrent: Bool, controller: TunnelController) {
        self.network = network
        self.isCurrent = isCurrent
        self.controller = controller
        _label = State(initialValue: network.label)
    }

    var body: some View {
        HStack(alignment: .firstTextBaseline) {
            VStack(alignment: .leading, spacing: 2) {
                TextField("Name", text: $label, onCommit: commit)
                    .textFieldStyle(.roundedBorder)
                    .frame(maxWidth: 260)
                Text(routerText(network.routers) + (isCurrent ? " (the Mac is on it now)" : ""))
                    .font(.caption)
                    .foregroundColor(.secondary)
                    .textSelection(.enabled)
            }
            Spacer()
            Button("Remove") { controller.untrustNetwork(id: network.id) }
        }
        .onChange(of: network.label) { label = $0 }
    }

    private func commit() {
        let trimmed = label.trimmingCharacters(in: .whitespaces)
        guard !trimmed.isEmpty else {
            label = network.label
            return
        }
        if trimmed != network.label { controller.renameTrustedNetwork(id: network.id, label: trimmed) }
    }
}
