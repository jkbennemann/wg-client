import Foundation
import Combine
import Shared

enum HelperState {
    case unknown
    case notInstalled
    case versionMismatch
    case ok
}

final class AppState: ObservableObject {
    @Published var helperState: HelperState = .unknown
    @Published var tunnels: [TunnelInfo] = []
    @Published var activeTunnel: String?
    @Published var activeNetworks: [String] = []
    @Published var activeStatus: TunnelStatus?
    /// Helper setting; on by default, so assume so until the helper says otherwise.
    @Published var blockOutsideTunnel: Bool = true
    /// Automatic connection; nil from helpers without it.
    @Published var autoConnect: AutoConnectInfo?

    /// Set the instant the user triggers activate/deactivate so the UI reflects the
    /// in-progress state immediately instead of waiting for the helper round-trip.
    @Published var busy: Bool = false
    @Published var busyLabel: String?

    var isActive: Bool { activeTunnel != nil }
}

/// All helper interactions the UI triggers, funneled through one place so both the
/// menu and the manage window share refresh + error handling behavior.
final class TunnelController {
    let state: AppState
    private let queue = DispatchQueue(label: "tunnel-controller")
    var onError: ((String) -> Void)?
    /// Asks the user for OpenVPN credentials (on the main thread); nil when cancelled.
    var onCredentialsNeeded: ((_ tunnel: String, _ fields: CredentialRequest, _ prefill: TunnelCredentials,
                               _ note: String?, _ rememberDefault: Bool) -> CredentialAnswer?)?

    init(state: AppState) {
        self.state = state
    }

    func refresh(_ completion: (() -> Void)? = nil) {
        queue.async {
            var helperState: HelperState = .notInstalled
            var tunnels: [TunnelInfo] = []
            var active: String?
            var networks: [String] = []
            var status: TunnelStatus?
            var blockOutsideTunnel: Bool?
            var autoConnect: AutoConnectInfo?

            if let hello = try? HelperClient.hello() {
                if hello.version != IPC.protocolVersion || hello.build != IPC.build {
                    helperState = .versionMismatch
                } else {
                    helperState = .ok
                    if let listResponse = try? HelperClient.list() {
                        tunnels = listResponse.tunnels ?? []
                        active = listResponse.activeTunnel
                        networks = listResponse.activeNetworks ?? []
                        blockOutsideTunnel = listResponse.blockOutsideTunnel
                        autoConnect = listResponse.autoConnect
                    }
                    if active != nil, let statusResponse = try? HelperClient.status() {
                        status = statusResponse.status
                    }
                }
            }

            DispatchQueue.main.async {
                self.state.helperState = helperState
                self.state.tunnels = tunnels
                self.state.activeTunnel = active
                self.state.activeNetworks = networks
                self.state.activeStatus = status
                if let blockOutsideTunnel { self.state.blockOutsideTunnel = blockOutsideTunnel }
                self.state.autoConnect = autoConnect
                completion?()
            }
        }
    }

    func activate(_ name: String) {
        guard !state.busy else { return }
        markBusy("Activating \(name)…")
        performInBackground { try self.connect(name) }
    }

    private struct Cancelled: Error {}

    /// `up`, asking for whatever an OpenVPN tunnel needs entered until it connects or the
    /// user cancels. Saved credentials are tried first and silently; ones the server or key
    /// rejects are dropped from the keychain and asked for again. Runs on `queue`.
    private func connect(_ name: String) throws {
        var flow = SignInFlow()
        while true {
            do {
                try HelperClient.up(name, credentials: flow.credentials)
                if let saved = flow.toSave { CredentialStore.save(saved, for: name) }
                return
            } catch let needed as CredentialsNeededError {
                let step = flow.next(after: needed, saved: CredentialStore.load(name),
                                     deleteSaved: { CredentialStore.delete(name) })
                guard case let .ask(fields, prefill, note, rememberDefault) = step else { continue }
                var answer: CredentialAnswer?
                DispatchQueue.main.sync {
                    state.busyLabel = "Waiting for sign-in…"
                    answer = onCredentialsNeeded?(name, fields, prefill, note, rememberDefault)
                    state.busyLabel = "Activating \(name)…"
                }
                guard let answer else { throw Cancelled() }
                flow.answered(answer.credentials, remember: answer.remember, fields: fields)
            }
        }
    }

    func deactivate() {
        guard !state.busy else { return }
        markBusy("Deactivating…")
        performInBackground { try HelperClient.down() }
    }

    /// Must be called on the main thread (menu/SwiftUI actions are). Reflects the
    /// pending operation in the UI right away.
    private func markBusy(_ label: String) {
        state.busy = true
        state.busyLabel = label
    }

    func setBlockOutsideTunnel(_ enabled: Bool) {
        // Optimistic, like delete/rename: the refresh after the call reconciles.
        state.blockOutsideTunnel = enabled
        performInBackground { try HelperClient.setBlockOutsideTunnel(enabled) }
    }

    /// Turns "Connect automatically" on for `name` (off for whichever tunnel had it) or off.
    func setAutoConnect(_ name: String, enabled: Bool) {
        // Optimistic, like the other settings: the refresh after the call reconciles.
        for index in state.tunnels.indices {
            if state.tunnels[index].name == name {
                state.tunnels[index].connectsAutomatically = enabled
            } else if enabled {
                state.tunnels[index].connectsAutomatically = false
            }
        }
        autoConnectRequest { try HelperClient.setAutoConnect(name, enabled: enabled) }
    }

    func resumeAutoConnect() {
        autoConnectRequest { try HelperClient.resumeAutoConnect() }
    }

    func pauseAutoConnect() {
        autoConnectRequest { try HelperClient.pauseAutoConnect() }
    }

    func trustCurrentNetwork() {
        autoConnectRequest { try HelperClient.trustNetwork() }
    }

    func untrustNetwork(id: String) {
        state.autoConnect?.trustedNetworks.removeAll { $0.id == id }
        autoConnectRequest { try HelperClient.untrustNetwork(id: id) }
    }

    func renameTrustedNetwork(id: String, label: String) {
        if let index = state.autoConnect?.trustedNetworks.firstIndex(where: { $0.id == id }) {
            state.autoConnect?.trustedNetworks[index].label = label
        }
        autoConnectRequest { try HelperClient.renameTrustedNetwork(id: id, label: label) }
    }

    /// Runs a request that answers with the automatic-connection state, shows it at once,
    /// then refreshes everything (the active tunnel may change right after).
    private func autoConnectRequest(_ work: @escaping () throws -> AutoConnectInfo?) {
        queue.async {
            var errorMessage: String?
            var info: AutoConnectInfo?
            do {
                info = try work()
            } catch {
                errorMessage = error.localizedDescription
            }
            DispatchQueue.main.async {
                if let info { self.state.autoConnect = info }
                if let errorMessage { self.onError?(errorMessage) }
                self.refresh()
            }
        }
    }

    func toggle(_ name: String) {
        if state.activeTunnel == name {
            deactivate()
        } else {
            activate(name)
        }
    }

    func delete(_ name: String) {
        // Optimistic: drop the row immediately so the button feels instant; the
        // subsequent refresh reconciles (re-adds it if the helper call actually failed).
        state.tunnels.removeAll { $0.name == name }
        performInBackground {
            try HelperClient.delete(name)
            CredentialStore.delete(name)
        }
    }

    /// Renames a tunnel. `completion` receives the new name on success (so the UI can
    /// keep it selected) or nil on failure.
    func rename(_ name: String, to newName: String, completion: ((String?) -> Void)? = nil) {
        let trimmed = newName.trimmingCharacters(in: .whitespaces)
        // Optimistic: reflect the new name in the list right away.
        if TunnelConfig.isValidName(trimmed), let idx = state.tunnels.firstIndex(where: { $0.name == name }) {
            state.tunnels[idx].name = trimmed
            if state.activeTunnel == name { state.activeTunnel = trimmed }
        }
        queue.async {
            var errorMessage: String?
            do {
                guard TunnelConfig.isValidName(trimmed) else {
                    throw ConfigError("“\(trimmed)” is not a valid tunnel name.")
                }
                try HelperClient.rename(name, to: trimmed)
                CredentialStore.rename(from: name, to: trimmed)
            } catch {
                errorMessage = error.localizedDescription
            }
            DispatchQueue.main.async {
                if let errorMessage { self.onError?(errorMessage) }
                completion?(errorMessage == nil ? trimmed : nil)
                self.refresh()
            }
        }
    }

    func saveConfig(name: String, config: String, completion: ((String?) -> Void)? = nil) {
        queue.async {
            var errorMessage: String?
            do {
                try HelperClient.setConfig(name, config: config)
                // Saved credentials belong to the config they were entered for; a changed one
                // (its server, its CA) must not get them unasked.
                CredentialStore.delete(name)
            } catch {
                errorMessage = error.localizedDescription
            }
            DispatchQueue.main.async {
                if let errorMessage { self.onError?(errorMessage) }
                completion?(errorMessage)
                self.refresh()
            }
        }
    }

    /// Imports config files; returns per-file error messages via completion.
    func importFiles(_ urls: [URL], completion: (([String]) -> Void)? = nil) {
        // Optimistic: show a row for each file straight away so the + button feels
        // responsive; the refresh after import reconciles (drops any that failed to parse).
        for url in urls {
            let name = TunnelConfig.sanitizeName(url.lastPathComponent)
            if !name.isEmpty, !state.tunnels.contains(where: { $0.name == name }) {
                let kind: TunnelKind = url.pathExtension.lowercased() == "ovpn" ? .openvpn : .wireguard
                state.tunnels.append(TunnelInfo(name: name, isActive: false, kind: kind))
            }
        }
        state.tunnels.sort { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }

        queue.async {
            var errors: [String] = []
            for url in urls {
                let name = TunnelConfig.sanitizeName(url.lastPathComponent)
                do {
                    guard !name.isEmpty else { throw ConfigError("Cannot derive a tunnel name from \(url.lastPathComponent)") }
                    let text = try String(contentsOf: url, encoding: .utf8)
                    let kind = TunnelKind.detect(fileName: url.lastPathComponent, text: text)
                    try kind.validate(text)
                    try HelperClient.importTunnel(name: name, config: text, kind: kind)
                    // An import may replace a tunnel of the same name: its saved credentials
                    // must not go to the new config's server.
                    CredentialStore.delete(name)
                } catch {
                    errors.append("\(url.lastPathComponent): \(error.localizedDescription)")
                }
            }
            DispatchQueue.main.async {
                if !errors.isEmpty {
                    self.onError?("Some tunnels could not be imported:\n\n" + errors.joined(separator: "\n"))
                }
                completion?(errors)
                self.refresh()
            }
        }
    }

    private func performInBackground(_ work: @escaping () throws -> Void) {
        queue.async {
            var errorMessage: String?
            do {
                try work()
            } catch is Cancelled {
                // The user closed the sign-in prompt: nothing to report.
            } catch {
                errorMessage = error.localizedDescription
            }
            DispatchQueue.main.async {
                self.state.busy = false
                self.state.busyLabel = nil
                if let errorMessage { self.onError?(errorMessage) }
                self.refresh()
            }
        }
    }
}
