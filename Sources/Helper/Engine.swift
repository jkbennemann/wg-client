import Foundation
import Shared

/// Owns the lifecycle of the active tunnel. WireGuard: spawns wireguard-go, pushes the
/// config over UAPI, sets up addresses/routes/DNS. OpenVPN: spawns openvpn, which does its
/// own addresses and routes, and applies the DNS it reports (see `OpenVPN`). Either way it
/// tears everything down again.
/// Exactly one tunnel is active at a time — activating a tunnel switches away from the
/// previous one.

/// Lets a request stop an automatic activation that is under way. The activation checks it
/// where it waits (for wireguard-go's interface, for openvpn to connect) and then throws
/// `ActivationCancelled`, after stopping what it started.
final class ActivationCancel {
    private let lock = NSLock()
    private var cancelled = false

    func cancel() { lock.withLock { cancelled = true } }
    var isCancelled: Bool { lock.withLock { cancelled } }
}

struct ActivationCancelled: LocalizedError {
    var errorDescription: String? { "The connection was cancelled." }
}

final class Engine {
    struct ActiveState: Codable {
        var name: String
        var pid: Int32
        var iface: String
        var networks: [String]
        var hostRoutes: [NetworkSetup.HostRoute]
        var dnsBackup: DNSManager.Backup?
        /// The tunnel's `DNS =` entries, re-applied after network changes. nil in state
        /// written by older helpers; read back from the stored config then.
        var dns: [String]?
        /// What keeps traffic from bypassing the tunnel; nil in state from older helpers.
        var bypass: BypassState?
        /// nil in state written by helpers before OpenVPN support: WireGuard.
        var kind: TunnelKind?
        var openvpn: OpenVPNSession?
        /// WireGuard: the interface addresses ("10.254.0.3/32"), whose TCP connections are
        /// reset when the tunnel goes. nil in state from older helpers; OpenVPN's are in
        /// `openvpn.addresses`.
        var addresses: [String]?
        /// OpenVPN split DNS: the supplemental resolver for the server's `resolve-domains`
        /// (`dns` then holds only search domains). Re-applied after network changes and
        /// removed on teardown; nil without split DNS and in state from older helpers.
        var splitDNS: SupplementalDNS.Resolver?
        /// Brought up by the helper on its own (`AutoConnect`), not by the user. Such a tunnel
        /// is taken down again on a trusted network; one the user connected is left alone.
        /// nil (by hand) in state from older helpers.
        var automatic: Bool?

        var tunnelKind: TunnelKind { kind ?? .wireguard }
        var startedAutomatically: Bool { automatic ?? false }
    }

    /// What openvpn reported when it connected, for the status view.
    struct OpenVPNSession: Codable {
        var addresses: [String]
        var server: String?
        var redirectGateway: Bool
        var connectedSince: Double
        /// The server addresses openvpn may connect to (it was given only these), let
        /// through by the bypass rules. nil from older helpers, whose openvpn may look its
        /// server up by name: no rules for those.
        var endpoints: [String]?
        /// The physical default gateways before openvpn took over (see `OpenVPN.Connection`).
        var netGateways: [String: String]?
        /// What the control channel negotiated, as last reported (see `OpenVPNManagement.controlChannel`);
        /// kept here so it survives a restart of the helper. nil from older helpers.
        var controlChannel: ControlChannelInfo?
    }

    /// The scoped default routes and pf rules managed by `enforceBypassPolicy`.
    struct BypassState: Codable {
        var scopedDefaults: [NetworkSetup.ScopedDefault] = []
        var pfToken: String?
        var pfRules: String?
    }

    static let stateDir = "/var/run/wg-client"
    static let statePath = stateDir + "/active.json"
    static let tunNameFile = stateDir + "/tun.name"

    private let lock = NSLock()
    private var child: Process?
    private var exitWatch: DispatchSourceProcess?
    /// The active OpenVPN tunnel's management connection, which answers openvpn's questions
    /// for credentials while it runs.
    private var management: OpenVPNManagement? {
        get { managementLock.withLock { managementValue } }
        set { managementLock.withLock { managementValue = newValue } }
    }
    private var managementValue: OpenVPNManagement?
    /// Guards `management` alone: `status()` reads it without the engine lock, which an
    /// activation may hold for many seconds.
    private let managementLock = NSLock()
    /// The network the last reconcile saw, so each change is logged once.
    private var lastNetwork: String?
    /// Called when the active tunnel went down without being asked to (its process exited,
    /// or openvpn needed credentials the helper does not have), with the state it had, a
    /// sentence on why, and whether retrying can help. Called with the engine lock held:
    /// it must not call back into the engine synchronously.
    var onTunnelDropped: ((_ state: ActiveState, _ reason: String, _ permanent: Bool) -> Void)?

    /// The helper binary itself; openvpn runs it as its hook.
    private lazy var helperPath: String = {
        URL(fileURLWithPath: CommandLine.arguments[0]).resolvingSymlinksInPath().path
    }()

    /// Directory the helper binary lives in; wireguard-go and openvpn are installed next to it.
    private lazy var helperDir: String = {
        URL(fileURLWithPath: helperPath).deletingLastPathComponent().path
    }()

    func ensureDirectories() throws {
        try FileManager.default.createDirectory(atPath: Self.stateDir, withIntermediateDirectories: true,
                                                attributes: [.posixPermissions: 0o700])
    }

    var activeState: ActiveState? {
        guard let data = FileManager.default.contents(atPath: Self.statePath) else { return nil }
        return try? JSONDecoder().decode(ActiveState.self, from: data)
    }

    var activeName: String? { activeState?.name }
    var activeNetworks: [String] { activeState?.networks ?? [] }

    /// Called at startup: if a previous helper instance left state behind and the
    /// wireguard-go process is gone, undo its DNS/route changes.
    func reconcileOnStartup() {
        StaleConnections.removeLeftoverAliases()
        guard let state = activeState else {
            // Rules left by a helper that died mid-teardown would block the physical network.
            PacketFilter.clear()
            // Likewise a split DNS resolver (its key is the helper's own).
            SupplementalDNS.remove()
            return
        }
        if kill(state.pid, 0) != 0 {
            log("Stale state for tunnel \(state.name) (pid \(state.pid) gone), cleaning up")
            cleanup(state, killProcess: false)
        } else {
            log("Adopted running tunnel \(state.name) on \(state.iface) (pid \(state.pid))")
            watchForExit(pid: state.pid)
            if state.tunnelKind == .openvpn { attachManagement(state) }
            // Whatever replaced the helper may have flushed the pf anchor (the Homebrew cask's
            // uninstall does): have the first reconcile load the rules again.
            var adopted = state
            if adopted.bypass?.pfRules != nil {
                adopted.bypass?.pfRules = nil
                save(adopted)
            }
        }
    }

    /// Brings up the stored tunnel `name`, switching away from the active one if any.
    /// `credentials`: what the user entered for an OpenVPN tunnel that asks for them.
    /// `automatic`: the helper does this on its own (see `ActiveState.automatic`).
    /// `onlyIf`: checked with the active state once the engine lock is held; when it says no,
    /// nothing happens and this returns false. How an automatic activation makes sure that
    /// nothing the user did meanwhile is undone.
    /// `cancel`: lets a user's request stop it while it waits (see `ActivationCancel`).
    /// `onActivated`: called with the time it came up, still under the lock, so it is
    /// recorded before anything that happens to the new tunnel (its process exiting) can be.
    @discardableResult
    func activate(name: String, credentials: TunnelCredentials? = nil, automatic: Bool = false,
                  cancel: ActivationCancel? = nil, onlyIf: ((ActiveState?) -> Bool)? = nil,
                  onActivated: ((Date) -> Void)? = nil) throws -> Bool {
        lock.lock(); defer { lock.unlock() }
        if let onlyIf, !onlyIf(activeState) { return false }
        // Read under the lock: a delete or rename (also under it) is never half seen.
        let (configText, kind) = try TunnelStore.read(name: name)

        // Whatever still has to be entered is asked for before the active tunnel is touched.
        var openvpn: (config: OpenVPNConfig, credentials: TunnelCredentials)?
        if kind == .openvpn {
            openvpn = try prepareOpenVPN(name: name, configText: configText, credentials: credentials)
        }

        // The make-before-break handover needs two tunnels the helper fully controls side
        // by side; openvpn manages its own routes, so a switch involving OpenVPN stops the
        // old tunnel first.
        if let current = activeState, current.tunnelKind == .openvpn || kind == .openvpn {
            log("Switching from \(current.name) to \(name): stopping \(current.name) first")
            cleanup(current, killProcess: true)
        }
        switch kind {
        case .wireguard: try upWireGuard(name: name, configText: configText, automatic: automatic, cancel: cancel)
        case .openvpn:
            guard let openvpn else { return false }
            try upOpenVPN(name: name, config: openvpn.config, credentials: openvpn.credentials, automatic: automatic,
                          cancel: cancel)
        }
        onActivated?(Date())
        return true
    }

    private func upWireGuard(name: String, configText: String, automatic: Bool, cancel: ActivationCancel?) throws {
        let overallStart = DispatchTime.now()
        let config = try TunnelConfig.parse(configText)
        let current = activeState
        let networks = config.peers.flatMap { $0.allowedIPs }.map(UAPI.normalizeCIDR)
        var bypass = current?.bypass ?? BypassState()

        // Bring the NEW tunnel fully onto its own interface first — the old tunnel (if
        // any) is untouched and keeps carrying traffic throughout. This is the only
        // step allowed to throw: if it fails, the old tunnel is never disturbed and its
        // own cleanup runs inside bringUpInterface.
        let (process, iface, pins) = try bringUpInterface(config: config, start: overallStart, cancel: cancel) { pins in
            // The old tunnel's rules only let its own endpoints through; the pins are about
            // to send the new tunnel's handshake out the physical network.
            guard let current, bypass.pfRules != nil else { return }
            enforceBypassPolicy(&bypass, families: NetworkSetup.fullTunnelFamilies(networks: current.networks),
                                endpoints: (current.hostRoutes + pins).map(\.dest))
        }

        // From here the new interface is up and able to carry traffic. Everything below
        // is best-effort finalization: a secondary failure (DNS store, status file)
        // must never abort the switch or tear the working tunnel back down.
        let networkArgs = NetworkSetup.networkRouteArgs(iface: iface, config: config)
        var lastStamp = DispatchTime.now()
        var dnsBackup: DNSManager.Backup?

        if let current {
            // Make-before-break handover: atomically re-point routes from the old
            // interface to the new one (route change), switch DNS, THEN retire the
            // old tunnel. The connectivity gap is just the route-table flip.
            log("Handover: \(current.name) (\(current.iface)) → \(name) (\(iface))")
            NetworkSetup.installNetworkRoutes(networkArgs, replaceExisting: true)
            // Connections opened from here on use the new tunnel. Only older ones are stale,
            // which matters when both tunnels have the same address.
            let staleUpTo = StaleConnections.generation()
            lastStamp = phase("cut routes over to \(iface)", since: lastStamp)

            if !config.interface.dns.isEmpty {
                dnsBackup = (try? DNSManager.apply(config.interface.dns, backup: current.dnsBackup))?.backup
                    ?? current.dnsBackup
            } else if let originalDNS = current.dnsBackup {
                DNSManager.restore(originalDNS)  // new tunnel has no DNS → revert to pre-VPN
            }
            lastStamp = phase("switch DNS", since: lastStamp)

            // Retire the old tunnel. Its interface routes vanish with its utun; we
            // re-assert the new tunnel's routes and endpoint pins afterwards so
            // nothing is left pointing at the interface that just disappeared (and
            // so a shared endpoint pin removed with the old tunnel is restored).
            let retiredAddresses = tunnelAddresses(current, interfaceAlive: true)
            terminateProcess(pid: current.pid)
            // The old tunnel's connections now leave through the new one with a source address
            // its server won't take, or none at all; reset them so apps reconnect at once.
            StaleConnections.reset(addresses: retiredAddresses, createdUpTo: staleUpTo)
            NetworkSetup.removeHostRoutes(current.hostRoutes)
            NetworkSetup.installNetworkRoutes(networkArgs, replaceExisting: false)
            NetworkSetup.installHostRoutes(pins)
            lastStamp = phase("retire \(current.name)", since: lastStamp)
        } else {
            NetworkSetup.installNetworkRoutes(networkArgs, replaceExisting: false)
            lastStamp = phase("add routes", since: lastStamp)
            if !config.interface.dns.isEmpty {
                do {
                    dnsBackup = try DNSManager.apply(config.interface.dns, backup: nil).backup
                } catch {
                    log("Warning: could not set DNS: \(error.localizedDescription)")
                }
                lastStamp = phase("apply DNS", since: lastStamp)
            }
        }

        // Watched before the rules go up: wireguard-go dying from here on is cleaned up
        // once the state below is saved (the handler waits for the lock).
        watchForExit(pid: process.processIdentifier)
        // Only now that the tunnel owns the default route: strict rules loaded earlier
        // would block the physical network's ordinary traffic.
        enforceBypassPolicy(&bypass, families: NetworkSetup.fullTunnelFamilies(networks: networks),
                            endpoints: pins.map(\.dest))
        _ = phase("route connections opened before connecting", since: lastStamp)

        let state = ActiveState(
            name: name,
            pid: process.processIdentifier,
            iface: iface,
            networks: networks,
            hostRoutes: pins,
            dnsBackup: dnsBackup,
            dns: config.interface.dns,
            bypass: bypass,
            kind: .wireguard,
            addresses: config.interface.addresses,
            automatic: automatic ? true : nil
        )
        save(state)
        child = process
        // Connections opened before this (direct, or through the previous tunnel) can't
        // carry traffic anymore; let apps that listen for network changes drop them.
        NetworkMonitor.announceChange()
        _ = phase("total activation", since: overallStart)
        log("Tunnel \(name) is up on \(iface)")
    }

    /// Spawns wireguard-go, waits for its utun + UAPI socket, applies the config, brings
    /// the interface up with its addresses, and pins the peer endpoints via the physical
    /// gateway. Does NOT install network routes, DNS, or persist state — so it never
    /// disturbs an already-active tunnel. Returns the process, interface, and pin routes.
    /// Whatever fails or is cancelled after the spawn stops wireguard-go again (its utun goes
    /// with it) before the error is thrown.
    private func bringUpInterface(config: TunnelConfig, start: DispatchTime, cancel: ActivationCancel?,
                                  beforePinning: ([NetworkSetup.HostRoute]) -> Void) throws -> (Process, String, [NetworkSetup.HostRoute]) {
        let wgGoPath = helperDir + "/wireguard-go"
        guard FileManager.default.isExecutableFile(atPath: wgGoPath) else {
            throw HelperError("wireguard-go not found at \(wgGoPath) — reinstall the helper", permanent: true)
        }

        // Spawn first, then do CPU/network work (endpoint resolution) while wireguard-go
        // creates its utun in parallel, hiding its startup latency.
        try? FileManager.default.removeItem(atPath: Self.tunNameFile)
        let process = Process()
        process.executableURL = URL(fileURLWithPath: wgGoPath)
        process.arguments = ["-f", "utun"]
        var env = ProcessInfo.processInfo.environment
        env["WG_TUN_NAME_FILE"] = Self.tunNameFile
        process.environment = env
        process.standardInput = FileHandle.nullDevice
        try process.run()
        var lastStamp = phase("spawn wireguard-go", since: start)

        return try Self.afterSpawn(process, stop: { if $0.isRunning { self.terminateProcess(pid: $0.processIdentifier) } }) { process in
            // Bounded: this runs under the engine lock, and a lookup that never answers must
            // not hold every other request (and leave wireguard-go waiting) for long.
            let resolvedEndpoints = try Endpoint.resolveAll(config.peers.map(\.endpoint),
                                                            deadline: Endpoint.lookUpDeadline)
            lastStamp = phase("resolve endpoints", since: lastStamp)
            if cancel?.isCancelled == true { throw ActivationCancelled() }

            // Wait for the utun + UAPI socket. Poll at 5ms so we proceed the moment it is
            // ready (usually a few tens of ms), up to a 6s ceiling.
            var iface: String?
            for _ in 0..<1200 {
                if let contents = try? String(contentsOfFile: Self.tunNameFile, encoding: .utf8) {
                    let name = contents.trimmingCharacters(in: .whitespacesAndNewlines)
                    if !name.isEmpty, FileManager.default.fileExists(atPath: UAPI.socketPath(iface: name)) {
                        iface = name
                        break
                    }
                }
                if !process.isRunning || cancel?.isCancelled == true { break }
                usleep(5_000)
            }
            if cancel?.isCancelled == true { throw ActivationCancelled() }
            guard let iface else {
                throw HelperError("wireguard-go failed to start — check /var/log/wg-client-helper.log")
            }
            lastStamp = phase("await utun ready (\(iface))", since: lastStamp)

            try UAPI.applyConfig(iface: iface, config: config, resolvedEndpoints: resolvedEndpoints)
            lastStamp = phase("apply UAPI config", since: lastStamp)
            try NetworkSetup.configureInterface(iface: iface, config: config)
            lastStamp = phase("configure interface", since: lastStamp)
            if cancel?.isCancelled == true { throw ActivationCancelled() }
            // Nothing below throws: the pins, once added, belong to a tunnel that comes up.
            let pins = NetworkSetup.endpointHostRoutes(config: config, resolvedEndpoints: resolvedEndpoints)
            beforePinning(pins)
            NetworkSetup.installHostRoutes(pins)
            _ = phase("pin endpoints", since: lastStamp)
            return (process, iface, pins)
        }
    }

    /// Runs `body` with a process just started; if it throws, `stop` ends the process first,
    /// so no failure after a spawn leaves the process (and what it created) behind.
    static func afterSpawn<P, T>(_ process: P, stop: (P) -> Void, _ body: (P) throws -> T) throws -> T {
        do {
            return try body(process)
        } catch {
            stop(process)
            throw error
        }
    }

    // MARK: - OpenVPN

    /// Checks the config and that everything it asks for has been given: credentials
    /// embedded in the config plus `given`. Throws `CredentialsNeededError` naming what is
    /// missing, so the app can ask before anything is started or stopped.
    private func prepareOpenVPN(name: String, configText: String,
                                credentials given: TunnelCredentials?) throws -> (OpenVPNConfig, TunnelCredentials) {
        let config = try OpenVPNConfig.parse(configText)
        for warning in config.warnings {
            log("\(name): \(warning)")
        }
        do {
            return (config, try Self.credentials(for: config, given: given))
        } catch let needed as CredentialsNeededError {
            log("\(name) needs \(needed.request.summary) to connect; asking")
            throw Self.binding(needed, to: config)
        }
    }

    /// `needed` with the config's server fingerprint, so the app sends saved credentials
    /// unasked only to the config they were saved for.
    static func binding(_ needed: CredentialsNeededError, to config: OpenVPNConfig) -> CredentialsNeededError {
        var request = needed.request
        request.serverFingerprint = config.serverFingerprint
        return CredentialsNeededError(request, message: needed.message)
    }

    /// The credentials openvpn will be answered with, or `CredentialsNeededError` for what
    /// the config asks for and neither it nor `given` provides.
    /// Every value is checked after merging, whichever side it came from: it goes out on a
    /// management command line (see `CredentialLimits`).
    static func credentials(for config: OpenVPNConfig, given: TunnelCredentials?) throws -> TunnelCredentials {
        let credentials = merge(embedded: config.embeddedCredentials, given: given)
        if let problem = credentials.problem { throw HelperError(problem, permanent: true) }
        let missing = config.credentialRequest.missing(given: credentials)
        guard missing.isEmpty else { throw CredentialsNeededError(missing) }
        return credentials
    }

    /// Entered values win over embedded ones (they are only asked for what the config lacks).
    static func merge(embedded: TunnelCredentials?, given: TunnelCredentials?) -> TunnelCredentials {
        var merged = embedded ?? TunnelCredentials()
        guard let given else { return merged }
        merged.username = given.username ?? merged.username
        merged.password = given.password ?? merged.password
        merged.privateKeyPassphrase = given.privateKeyPassphrase
        merged.challengeResponse = given.challengeResponse
        merged.challengeState = given.challengeState
        return merged
    }

    /// Spawns openvpn on the vetted config, answers its questions for credentials, and waits
    /// until its route-up hook reports the tunnel carrying traffic, then applies the DNS it
    /// was given.
    private func upOpenVPN(name: String, config: OpenVPNConfig, credentials: TunnelCredentials,
                           automatic: Bool, cancel: ActivationCancel?) throws {
        let overallStart = DispatchTime.now()
        let binary = helperDir + "/openvpn"
        guard FileManager.default.isExecutableFile(atPath: binary) else {
            throw HelperError("openvpn not found at \(binary) — reinstall the helper", permanent: true)
        }
        let hook: String
        do {
            hook = try OpenVPN.ensureHook(helperPath: helperPath)
        } catch {
            throw HelperError("Could not set up the OpenVPN hook: \(error.localizedDescription)")
        }
        // openvpn splits the route-up command on whitespace.
        guard !hook.contains(where: \.isWhitespace) else {
            throw HelperError("The helper's path contains spaces, which openvpn cannot call back into", permanent: true)
        }

        OpenVPN.removeFiles()
        // Numeric servers, so openvpn needs no DNS to reconnect (see OpenVPN.resolveHosts).
        let resolved = OpenVPN.resolveHosts(config, deadline: OpenVPN.lookUpDeadline)
        for host in config.connectHosts where resolved[host] != [host] {
            if let addresses = resolved[host] { log("  \(host): " + addresses.joined(separator: ", ")) }
        }
        let lookedUp = phase("look up servers", since: overallStart)
        if cancel?.isCancelled == true { throw ActivationCancelled() }
        let runtimeConfig = try config.runtimeConfig(resolvedHosts: resolved)
        let runtime = try OpenVPNConfig.parse(runtimeConfig)
        guard FileManager.default.createFile(atPath: OpenVPN.configPath, contents: Data(runtimeConfig.utf8),
                                             attributes: [.posixPermissions: 0o600]) else {
            throw HelperError("Could not write the OpenVPN config to \(OpenVPN.configPath)")
        }

        let process = Process()
        process.executableURL = URL(fileURLWithPath: binary)
        process.arguments = OpenVPN.arguments(configPath: OpenVPN.configPath, hook: hook,
                                              statusPath: OpenVPN.statusPath,
                                              managementPath: OpenVPN.managementPath)
        process.environment = ["PATH": "/usr/sbin:/sbin:/usr/bin:/bin"]
        process.standardInput = FileHandle.nullDevice
        do {
            try process.run()
        } catch {
            OpenVPN.removeFiles()
            throw HelperError("Could not start openvpn: \(error.localizedDescription)")
        }
        var lastStamp = phase("spawn openvpn", since: lookedUp)

        let server = config.remotes.first?.host ?? "the server"
        let management = OpenVPNManagement(socketPath: OpenVPN.managementPath, credentials: credentials,
                                           usernameOnly: config.asksUsernameOnly)
        let connection: OpenVPN.Connection
        do {
            try management.connect(deadline: Date().addingTimeInterval(5),
                                   isAlive: { process.isRunning && cancel?.isCancelled != true })
            management.start()
            connection = try OpenVPN.awaitConnection(
                process: process, management: management, timeout: OpenVPN.connectTimeout, server: server,
                stop: { terminateProcess(pid: $0, grace: 6) }, connected: { OpenVPN.readConnection() },
                isCancelled: { cancel?.isCancelled == true })
        } catch {
            management.close()
            if process.isRunning { terminateProcess(pid: process.processIdentifier, grace: 6) }
            OpenVPN.removeFiles()
            if cancel?.isCancelled == true { throw ActivationCancelled() }
            if let needed = error as? CredentialsNeededError {
                log("\(name): \(needed.localizedDescription)")
                throw Self.binding(needed, to: config)
            }
            throw error
        }
        // Watched from here, before anything is set up for it: if openvpn dies meanwhile, the
        // handler (waiting for the lock) finds the state saved below and cleans up.
        watchForExit(pid: process.processIdentifier)
        lastStamp = phase("connect to \(connection.server ?? server) (\(connection.iface))", since: lastStamp)

        // openvpn has read the config (it only does again on SIGHUP, which nothing sends),
        // so the copy with the keys can go.
        try? FileManager.default.removeItem(atPath: OpenVPN.configPath)

        // With resolve-domains only those domains go to the tunnel's DNS servers (a
        // supplemental resolver) and its search domains are added to the network's;
        // without, its servers answer everything, like a WireGuard DNS = line.
        let dnsSettings = OpenVPN.readDNS()
        let dns = dnsSettings?.entries ?? []
        let splitDNS = dnsSettings?.resolver
        var dnsBackup: DNSManager.Backup?
        if let splitDNS {
            do {
                try SupplementalDNS.apply(splitDNS)
                log("Split DNS: " + splitDNS.servers.joined(separator: ", ") + " for "
                    + splitDNS.matchDomains.joined(separator: ", "))
            } catch {
                log("Warning: could not set split DNS: \(error.localizedDescription)")
            }
        }
        if !dns.isEmpty {
            do {
                dnsBackup = try DNSManager.apply(dns, backup: nil, searchOnly: splitDNS != nil).backup
            } catch {
                log("Warning: could not set DNS: \(error.localizedDescription)")
            }
        }
        if dnsSettings != nil { _ = phase("apply DNS", since: lastStamp) }

        var state = ActiveState(
            name: name,
            pid: process.processIdentifier,
            iface: connection.iface,
            networks: connection.networks,
            hostRoutes: [],
            dnsBackup: dnsBackup,
            dns: dns,
            bypass: nil,
            kind: .openvpn,
            openvpn: OpenVPNSession(addresses: connection.addresses, server: connection.server,
                                    redirectGateway: connection.redirectGateway,
                                    connectedSince: Date().timeIntervalSince1970,
                                    endpoints: OpenVPN.endpoints(runtime: runtime,
                                                                 connectedTo: connection.serverAddress),
                                    netGateways: connection.netGateways,
                                    controlChannel: management.controlChannel),
            splitDNS: splitDNS,
            automatic: automatic ? true : nil
        )
        // Only now that the tunnel owns the default route, as for WireGuard.
        if connection.redirectGateway {
            let stamp = DispatchTime.now()
            enforceOpenVPNBypass(&state)
            _ = phase("route connections opened before connecting", since: stamp)
        }
        save(state)
        child = process
        keepManagement(management, pid: process.processIdentifier)
        NetworkMonitor.announceChange()
        _ = phase("total activation", since: overallStart)
        log("Tunnel \(name) is up on \(connection.iface)"
            + (connection.addresses.isEmpty ? "" : " with \(connection.addresses.joined(separator: ", "))"))
        if let channel = management.controlChannel {
            log("Control channel: " + [channel.tlsVersion, channel.cipher, channel.keyAgreement.map { "key exchange \($0)" }]
                .compactMap { $0 }.joined(separator: ", "))
        }
    }

    /// Keeps `management` answering openvpn for the tunnel run by `pid`. Something it cannot
    /// answer later (asked again after a restart of the helper, which keeps entered
    /// credentials only in memory) or a repeated rejection ends the tunnel: openvpn would
    /// otherwise wait for an answer forever with the Mac's traffic routed into it.
    private func keepManagement(_ management: OpenVPNManagement, pid: Int32) {
        self.management?.close()
        self.management = management
        management.onProblem { [weak self] problem in
            DispatchQueue.global().async { self?.managementProblem(problem, pid: pid) }
        }
    }

    private func managementProblem(_ problem: OpenVPNManagement.Problem, pid: Int32) {
        lock.lock(); defer { lock.unlock() }
        guard let state = activeState, state.pid == pid else { return }
        let reason: String
        switch problem {
        case .needs(let request):
            reason = AutoConnect.failureMessage(CredentialsNeededError(request))
            log("OpenVPN for \(state.name) asks again for \(request.summary), which the helper no longer has "
                + "(entered credentials are kept in memory only, and the helper was restarted since connecting). "
                + "Disconnecting; connect again to enter them.")
        case .rejected, .challenge:
            reason = AutoConnect.failureMessage(problem.error)
            log("\(state.name): \(problem.error.localizedDescription) Disconnecting; connect again to enter new credentials.")
        case .unsupported(let message):
            reason = message
            log("\(state.name): \(message) Disconnecting.")
        }
        cleanup(state, killProcess: true)
        NetworkMonitor.announceChange()
        log("Tunnel \(state.name) is down")
        // Each of these needs the user: retrying on its own would only fail the same way.
        onTunnelDropped?(state, reason, true)
    }

    /// After a restart of the helper: takes over answering a running openvpn, with the
    /// credentials embedded in its config (what the user entered is gone with the old helper).
    private func attachManagement(_ state: ActiveState) {
        guard FileManager.default.fileExists(atPath: OpenVPN.managementPath) else { return }
        let embedded = (try? TunnelStore.read(name: state.name))
            .flatMap { try? OpenVPNConfig.parse($0.config) }
        let management = OpenVPNManagement(socketPath: OpenVPN.managementPath,
                                           credentials: embedded?.embeddedCredentials ?? TunnelCredentials(),
                                           usernameOnly: embedded?.asksUsernameOnly ?? false,
                                           alreadyConnected: true)
        do {
            try management.connect(deadline: Date().addingTimeInterval(2), isAlive: { kill(state.pid, 0) == 0 })
        } catch {
            log("Warning: could not reach OpenVPN's management interface: \(error.localizedDescription)")
            return
        }
        management.start()
        keepManagement(management, pid: state.pid)
    }

    /// openvpn reconnects on its own (ping-restart, a new network) and may come back on
    /// another interface or with other DNS; its hooks rewrite their files each time.
    private func refreshOpenVPN(_ state: inout ActiveState) {
        if let connection = OpenVPN.readConnection() {
            if connection.iface != state.iface || connection.addresses != state.openvpn?.addresses {
                log("OpenVPN reconnected: \(connection.iface) "
                    + connection.addresses.joined(separator: ", "))
            }
            state.iface = connection.iface
            state.networks = connection.networks
            state.openvpn?.addresses = connection.addresses
            state.openvpn?.server = connection.server
            state.openvpn?.redirectGateway = connection.redirectGateway
            if !connection.netGateways.isEmpty { state.openvpn?.netGateways = connection.netGateways }
            if let channel = management?.controlChannel { state.openvpn?.controlChannel = channel }
            // Connected to an address it was not given (a name it could not be given as
            // an address): still the server, so let it through from now on.
            if let address = connection.serverAddress, var endpoints = state.openvpn?.endpoints,
               !endpoints.contains(address) {
                endpoints.append(address)
                state.openvpn?.endpoints = endpoints
            }
        }
        if let settings = OpenVPN.readDNS() {
            refreshOpenVPNDNS(&state, settings)
        }
    }

    /// The addresses whose TCP connections die with `state`'s tunnel: those recorded for it,
    /// plus whatever is on its interface while its process still holds it (state from older
    /// helpers records none for WireGuard, and openvpn may have reconnected with others).
    private func tunnelAddresses(_ state: ActiveState, interfaceAlive: Bool) -> [String] {
        var addresses = (state.addresses ?? []) + (state.openvpn?.addresses ?? [])
        // Only while the process lives is the utun name still its own.
        if interfaceAlive, kill(state.pid, 0) == 0 {
            addresses += StaleConnections.addresses(onInterface: state.iface)
        }
        return addresses
    }

    /// A reconnect may bring other DNS, even switch between split and full DNS: what the
    /// previous mode set and the new one doesn't is taken back here; `reapplyDNS` sets the rest.
    private func refreshOpenVPNDNS(_ state: inout ActiveState, _ settings: OpenVPN.DNSSettings) {
        if state.splitDNS != nil, settings.resolver == nil {
            SupplementalDNS.remove()
        }
        if settings.entries.isEmpty, let backup = state.dnsBackup {
            DNSManager.restore(backup)
            state.dnsBackup = nil
        }
        state.dns = settings.entries
        state.splitDNS = settings.resolver
    }

    private func terminateProcess(pid: Int32, grace: TimeInterval = 2) {
        kill(pid, SIGTERM)
        // wireguard-go exits within a few tens of ms; openvpn first removes its routes and
        // may tell the server it is leaving (explicit-exit-notify). Poll finely.
        for _ in 0..<Int(grace * 100) {
            if kill(pid, 0) != 0 { break }
            usleep(10_000)
        }
        if kill(pid, 0) == 0 {
            kill(pid, SIGKILL)
            for _ in 0..<50 where kill(pid, 0) == 0 { usleep(10_000) }
        }
    }

    /// The active tunnel counts as connected by hand from now on, unless it is `keeping`:
    /// when automatic connection is turned off for it, or moved to another tunnel, it stays
    /// up but is no longer the helper's to take down.
    func releaseAutomatic(keeping: String?) {
        lock.lock(); defer { lock.unlock() }
        guard var state = activeState, state.startedAutomatically, state.name != keeping else { return }
        state.automatic = nil
        save(state)
    }

    /// Renames a tunnel: `store` renames its config (and whatever else follows the name), then
    /// the active state follows, all under the lock, so an activation never sees one renamed
    /// without the other.
    func renameTunnel(from old: String, to new: String, store: () throws -> Void) throws {
        lock.lock(); defer { lock.unlock() }
        try store()
        guard var state = activeState, state.name == old else { return }
        state.name = new
        save(state)
    }

    /// Deletes a tunnel: takes it down if it is active, then `store` removes its config, under
    /// the lock, so an activation of it either finished first (and is taken down here) or
    /// finds no config.
    func deleteTunnel(name: String, store: () throws -> Void) throws {
        lock.lock(); defer { lock.unlock() }
        if let state = activeState, state.name == name {
            cleanup(state, killProcess: true)
            NetworkMonitor.announceChange()
            log("Tunnel \(name) is down")
        }
        try store()
    }

    /// Re-asserts the active tunnel's endpoint pins and DNS against the network the Mac
    /// is on *now*. Called by `NetworkMonitor` after Wi-Fi roams, sleep/wake, and DHCP or
    /// preference changes; cheap and idempotent, so spurious calls are harmless.
    func reconcileNetwork() {
        lock.lock(); defer { lock.unlock() }
        guard var state = activeState, kill(state.pid, 0) == 0 else { return }

        if state.tunnelKind == .openvpn {
            // openvpn keeps its own routes (and the route to its server) current; only the
            // DNS overlay is the helper's to maintain.
            refreshOpenVPN(&state)
            let network = NetworkMonitor.primaryIPv4Summary() ?? "no IPv4 network"
            if network != lastNetwork {
                log("Network: \(network)")
                lastNetwork = network
            }
            enforceOpenVPNBypass(&state)
            reapplyDNS(&state)
            save(state)
            return
        }

        // Logged on any change of the network itself, not just of the gateway: a new
        // address behind the same router needs the re-pin just as much.
        let network = NetworkMonitor.primaryIPv4Summary() ?? "no IPv4 network"
        let pins = NetworkSetup.refreshHostRoutes(state.hostRoutes)
        if network != lastNetwork || pins != state.hostRoutes {
            let summary = pins.map { "\($0.dest) " + ($0.isOffline ? "to loopback (offline)" : "via \($0.gateway)") }
            log("Network: \(network); endpoint pinned " + (summary.isEmpty ? "nowhere" : summary.joined(separator: ", ")))
            lastNetwork = network
        }
        state.hostRoutes = pins

        var bypass = state.bypass ?? BypassState()
        enforceBypassPolicy(&bypass, families: NetworkSetup.fullTunnelFamilies(networks: state.networks),
                            endpoints: pins.map(\.dest))
        state.bypass = bypass

        if state.dns == nil {
            state.dns = (try? TunnelStore.read(name: state.name))
                .flatMap { try? TunnelConfig.parse($0.config) }?.interface.dns ?? []
        }
        reapplyDNS(&state)
        save(state)
    }

    private func reapplyDNS(_ state: inout ActiveState) {
        if let resolver = state.splitDNS {
            do {
                if try SupplementalDNS.apply(resolver) {
                    log("Network changed: re-applied split DNS for " + resolver.matchDomains.joined(separator: ", "))
                }
            } catch {
                log("Warning: could not re-apply split DNS: \(error.localizedDescription)")
            }
        }
        let dns = state.dns ?? []
        if !dns.isEmpty {
            do {
                let (backup, written) = try DNSManager.apply(dns, backup: state.dnsBackup,
                                                             searchOnly: state.splitDNS != nil)
                state.dnsBackup = backup
                if !written.isEmpty {
                    log("Network changed: re-applied tunnel DNS to " + written.joined(separator: ", "))
                }
            } catch {
                log("Warning: could not re-apply DNS: \(error.localizedDescription)")
            }
        }
    }

    /// Applies a changed `HelperSettings.blockOutsideTunnel` to the active tunnel, if any.
    func applySettings() {
        lock.lock(); defer { lock.unlock() }
        guard var state = activeState, kill(state.pid, 0) == 0 else { return }
        if state.tunnelKind == .openvpn {
            enforceOpenVPNBypass(&state)
            save(state)
            return
        }
        var bypass = state.bypass ?? BypassState()
        enforceBypassPolicy(&bypass, families: NetworkSetup.fullTunnelFamilies(networks: state.networks),
                            endpoints: state.hostRoutes.map(\.dest))
        state.bypass = bypass
        save(state)
    }

    /// Decides what happens to traffic that would leave outside a full tunnel: connections
    /// opened before it came up, and sockets bound to the physical interface. Either way
    /// it gets a route again (see `NetworkSetup.ScopedDefault`); with `blockOutsideTunnel`
    /// pf rejects it on the physical interface so apps reconnect through the tunnel at
    /// once, otherwise it carries on outside the tunnel until it closes. If the rules can't
    /// be loaded no route is added either: that traffic then stalls, but never leaks.
    private func enforceBypassPolicy(_ bypass: inout BypassState, families: Set<String>, endpoints: [String],
                                     fallbackGateways: [String: String] = [:]) {
        let defaults = NetworkSetup.physicalDefaults(families: families, fallbackGateways: fallbackGateways)
        var routed = defaults
        if HelperSettings.blockOutsideTunnel, !defaults.isEmpty {
            let rules = PacketFilter.bypassRules(defaults: defaults, endpoints: endpoints)
            if bypass.pfToken == nil || !PacketFilter.isEnabled {
                // A token is void once pf was switched off with `pfctl -d`.
                if let token = bypass.pfToken { PacketFilter.release(token) }
                bypass.pfToken = PacketFilter.enable()
            }
            if bypass.pfToken != nil, rules == bypass.pfRules || PacketFilter.load(rules) {
                if bypass.pfRules == nil {
                    log("Blocking traffic outside the tunnel on " + Set(defaults.map(\.iface)).sorted().joined(separator: ", "))
                }
                bypass.pfRules = rules
            } else {
                log("Warning: could not set up pf; connections opened before connecting stall until they time out")
                clearBypassRules(&bypass)
                routed = []
            }
        } else if bypass.pfRules != nil || bypass.pfToken != nil {
            clearBypassRules(&bypass)
            if !HelperSettings.blockOutsideTunnel {
                log("No longer blocking traffic outside the tunnel")
            }
        }

        let owned = NetworkSetup.refreshScopedDefaults(bypass.scopedDefaults, desired: routed)
        if owned != bypass.scopedDefaults {
            let summary = owned.map { "\($0.iface) via \($0.gateway)" }
            log("Route for connections opened before connecting: " + (summary.isEmpty ? "none" : summary.joined(separator: ", ")))
        }
        bypass.scopedDefaults = owned
    }

    /// The bypass policy for an OpenVPN tunnel that takes over the default route
    /// (`redirect-gateway`): the servers' addresses are the endpoints let through. openvpn
    /// keeps its own route to the server, so there are no pins to maintain.
    private func enforceOpenVPNBypass(_ state: inout ActiveState) {
        guard let endpoints = state.openvpn?.endpoints else {
            // Started by an older helper: its openvpn may look the server up by name, which
            // the rules would block. Applies from the next connect.
            return
        }
        var bypass = state.bypass ?? BypassState()
        enforceBypassPolicy(&bypass, families: NetworkSetup.fullTunnelFamilies(networks: state.networks),
                            endpoints: endpoints, fallbackGateways: state.openvpn?.netGateways ?? [:])
        state.bypass = bypass
    }

    private func clearBypassRules(_ bypass: inout BypassState) {
        // Also with only a token held: an adopted state forgets its rules (so the first
        // reconcile reloads them), and a teardown before that must still empty the anchor.
        if bypass.pfRules != nil || bypass.pfToken != nil {
            PacketFilter.clear()
        }
        if let token = bypass.pfToken {
            PacketFilter.release(token)
        }
        bypass.pfRules = nil
        bypass.pfToken = nil
    }

    /// wireguard-go dying on its own takes the tunnel's routes with its utun but leaves the
    /// endpoint pins, the DNS override, and the pf rules, which would cut the Mac off the
    /// physical network. Clean up as if the tunnel had been switched off.
    private func watchForExit(pid: Int32) {
        exitWatch?.cancel()
        let source = DispatchSource.makeProcessSource(identifier: pid, eventMask: .exit, queue: .global())
        source.setEventHandler { [weak self] in self?.tunnelProcessExited(pid: pid) }
        source.resume()
        exitWatch = source
    }

    private func tunnelProcessExited(pid: Int32) {
        lock.lock(); defer { lock.unlock() }
        // A tunnel we switched away from or took down ourselves no longer owns the state.
        guard let state = activeState, state.pid == pid else { return }
        let program = state.tunnelKind == .openvpn ? "openvpn" : "wireguard-go"
        log("\(program) for \(state.name) exited unexpectedly; removing its routes, DNS and firewall rules")
        cleanup(state, killProcess: false)
        NetworkMonitor.announceChange()
        onTunnelDropped?(state, "The tunnel stopped unexpectedly (\(program) exited; the log has its last words).", false)
    }

    private func save(_ state: ActiveState) {
        guard let data = try? JSONEncoder().encode(state) else {
            log("Warning: could not persist active-tunnel state")
            return
        }
        try? data.write(to: URL(fileURLWithPath: Self.statePath), options: .atomic)
        try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: Self.statePath)
    }

    /// Logs how long a phase took and returns a fresh timestamp to chain from.
    private func phase(_ label: String, since: DispatchTime) -> DispatchTime {
        let now = DispatchTime.now()
        let ms = Double(now.uptimeNanoseconds &- since.uptimeNanoseconds) / 1_000_000
        log(String(format: "  ↳ %@: %.0f ms", label, ms))
        return now
    }

    private func closeManagement() {
        management?.close()
        management = nil
    }

    /// Takes the active tunnel down; returns the state it had.
    @discardableResult
    func down() throws -> ActiveState {
        lock.lock(); defer { lock.unlock() }
        guard let state = activeState else {
            throw HelperError("No tunnel is active")
        }
        cleanup(state, killProcess: true)
        NetworkMonitor.announceChange()
        log("Tunnel \(state.name) is down")
        return state
    }

    /// Takes down `name` if it is active and the helper brought it up, and `onlyIf` agrees
    /// (checked under the lock); returns whether it did.
    func downAutomatic(name: String, reason: String, onlyIf: () -> Bool) -> Bool {
        lock.lock(); defer { lock.unlock() }
        guard let state = activeState, state.name == name, state.startedAutomatically, onlyIf() else { return false }
        cleanup(state, killProcess: true)
        NetworkMonitor.announceChange()
        log("Tunnel \(name) is down (\(reason))")
        return true
    }

    func status() -> TunnelStatus? {
        guard let state = activeState else { return nil }
        if state.tunnelKind == .openvpn {
            var status = TunnelStatus(name: state.name, interfaceName: state.iface, kind: .openvpn)
            status.addresses = state.openvpn?.addresses
            status.server = state.openvpn?.server
            status.redirectGateway = state.openvpn?.redirectGateway
            status.connectedSince = state.openvpn?.connectedSince
            status.controlChannel = management?.controlChannel ?? state.openvpn?.controlChannel
            status.dns = (state.splitDNS?.servers ?? []) + (state.dns ?? [])
            status.dnsMatchDomains = state.splitDNS?.matchDomains
            if let traffic = OpenVPN.readTraffic() {
                status.rxBytes = traffic.rx
                status.txBytes = traffic.tx
            }
            return status
        }
        guard FileManager.default.fileExists(atPath: UAPI.socketPath(iface: state.iface)) else { return nil }
        return try? UAPI.status(iface: state.iface, tunnelName: state.name)
    }

    private func cleanup(_ state: ActiveState, killProcess: Bool) {
        // Hung up first, so openvpn going away is not taken for a problem to act on.
        closeManagement()
        // Restore DNS first (instant, in-process) so name resolution is never left
        // pointing at the now-gone tunnel, even briefly.
        if let dnsBackup = state.dnsBackup {
            DNSManager.restore(dnsBackup)
        }
        SupplementalDNS.remove()
        // Before the tunnel's routes vanish: from then on the physical network carries all
        // traffic, and the rules would block it.
        var bypass = state.bypass ?? BypassState()
        bypass.scopedDefaults = NetworkSetup.refreshScopedDefaults(bypass.scopedDefaults, desired: [])
        clearBypassRules(&bypass)
        let addresses = tunnelAddresses(state, interfaceAlive: killProcess)
        if killProcess {
            terminateProcess(pid: state.pid, grace: state.tunnelKind == .openvpn ? 6 : 2)
        }
        // Only once the interface is gone: nothing can reach these connections any more, so
        // the sequence numbers the reset is built from stay put, and the routes that would
        // carry an app's immediate reconnect back into the tunnel are gone with it.
        StaleConnections.reset(addresses: addresses)
        if state.tunnelKind == .openvpn {
            OpenVPN.removeFiles()
        }
        // Routes bound to the utun disappear with the interface; only the pinned
        // endpoint host routes survive and must be deleted explicitly.
        NetworkSetup.removeHostRoutes(state.hostRoutes)
        try? FileManager.default.removeItem(atPath: Self.statePath)
        try? FileManager.default.removeItem(atPath: Self.tunNameFile)
        child = nil
    }
}
