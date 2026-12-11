import Foundation
import Shared

/// Brings the automatic tunnel up and down as `AutoConnect.decide` says. Runs inside the
/// helper, so it works with the app closed and before anyone logs in.
///
/// Every decision is triggered by an event: the helper starting (at boot), a network change
/// (`NetworkMonitor`), the Mac waking (`PowerMonitor`), the tunnel dropping, the end of a
/// user's request, or a timer a decision set (a retry, another look at the network).
/// Nothing polls.
///
/// Decisions and the activations they lead to run on `queue`, one at a time, and take the
/// engine lock like any request. A user's request that may change the active tunnel cancels
/// an automatic activation under way (it stops where it waits and cleans up), so the request
/// proceeds promptly; and an activation checks again under the engine lock that no such
/// request is in progress and that the decision still holds (`onlyIf`), so nothing the user
/// did meanwhile is undone. The evaluation after each request decides afresh.
final class AutoConnector {
    /// In the helper's state directory, which a reboot empties (see `AutoConnect.Memory`).
    /// A variable only so tests can point it elsewhere.
    static var memoryPath = Engine.stateDir + "/auto-connect.json"

    private let engine: Engine
    private let queue = DispatchQueue(label: "auto-connect")
    /// Guards the fields below. Held only briefly, and may be taken while the engine lock is
    /// held (in `onlyIf`, `onActivated` and `onTunnelDropped`), never the other way round.
    private let lock = NSLock()
    private var memory = AutoConnect.Memory()
    /// The network the last evaluation saw; nil offline.
    private var network: NetworkInfo?
    /// Requests of the user's (`up`, `down`, `delete`, `rename`) in progress.
    private var userOperations = 0
    /// The automatic activation under way, if any.
    private var inFlight: ActivationCancel?
    private var retryTimer: DispatchWorkItem?
    /// What was last logged, so each change of state is logged once.
    private var loggedState: AutoConnectInfo.State?

    /// Hooks into `engine` at once: create it before the engine adopts a running tunnel,
    /// so a drop right after startup is not missed.
    init(engine: Engine) {
        self.engine = engine
        if let data = FileManager.default.contents(atPath: Self.memoryPath),
           let memory = try? JSONDecoder().decode(AutoConnect.Memory.self, from: data) {
            self.memory = memory
        }
        engine.onTunnelDropped = { [weak self] state, reason, permanent in
            self?.tunnelDropped(state, reason: reason, permanent: permanent)
        }
    }

    func start() {
        evaluate("helper started")
    }

    /// Decides (on the queue) what to do now, and does it.
    func evaluate(_ trigger: String) {
        queue.async { self.run(trigger) }
    }

    // MARK: - Events

    /// Starts the backoff afresh; a pause stays (see `AutoConnect.Memory.wake`).
    func wake() {
        lock.withLock {
            memory.wake()
            saveMemory()
        }
        evaluate("wake")
    }

    /// Runs one of the user's requests that may change the active tunnel. An automatic
    /// activation under way is cancelled, new ones wait until it is done (see `onlyIf`), and
    /// the decision is made again after it.
    @discardableResult
    func userOperation<T>(_ body: () throws -> T) rethrows -> T {
        lock.withLock {
            userOperations += 1
            inFlight?.cancel()
        }
        defer {
            lock.withLock { userOperations -= 1 }
            evaluate("request")
        }
        return try body()
    }

    /// The user connected `name` by hand; called under the engine lock as it comes up. For
    /// the automatic tunnel that also ends a pause or a failure: it works again.
    func userConnected(_ name: String, at time: Date) {
        guard name == HelperSettings.autoConnectTunnel else { return }
        lock.withLock {
            memory.resume()
            memory.connected(at: time)
            saveMemory()
        }
    }

    /// The user disconnected the tunnel that had `state`. Disconnecting the automatic
    /// tunnel by hand pauses automatic connection on this network.
    func userDisconnected(_ state: Engine.ActiveState) {
        guard state.name == HelperSettings.autoConnectTunnel else { return }
        recordPause()
        log("Automatic connection paused: \(state.name) was disconnected by hand. It resumes on another network "
            + "or with Resume")
    }

    /// The config of `name` was replaced or edited: a config error may be fixed now.
    func configChanged(_ name: String) {
        guard name == HelperSettings.autoConnectTunnel else { return }
        lock.withLock {
            memory.configChanged()
            saveMemory()
        }
        evaluate("config changed")
    }

    /// Called by the engine, with its lock held, when the active tunnel went down on its own.
    private func tunnelDropped(_ state: Engine.ActiveState, reason: String, permanent: Bool) {
        if state.name == HelperSettings.autoConnectTunnel {
            lock.withLock {
                memory.dropped(reason, permanent: permanent, at: Date(), on: network?.routers ?? memory.network)
                saveMemory()
            }
        }
        evaluate("tunnel dropped")
    }

    // MARK: - Requests from the app

    /// Turns automatic connection on for `name` (off for any other), or off for it.
    func setTunnel(_ name: String, enabled: Bool) throws {
        let previous = HelperSettings.autoConnectTunnel
        if enabled {
            let (text, kind) = try TunnelStore.read(name: name)
            if case .needsCredentials(let why) = AutoConnect.usability(kind: kind, configText: text) {
                throw HelperError("“\(name)” cannot connect automatically. \(why)")
            }
            HelperSettings.autoConnectTunnel = name
            log("Setting: \(name) connects automatically"
                + (previous.map { $0 != name ? " (instead of \($0))" : "" } ?? ""))
        } else {
            guard previous == name else { return }
            HelperSettings.autoConnectTunnel = nil
            log("Setting: no tunnel connects automatically")
        }
        lock.withLock {
            memory.resume()
            memory.connectedAt = nil
            loggedState = nil
            // An activation of the previous automatic tunnel is no longer wanted.
            if previous != (enabled ? name : nil) { inFlight?.cancel() }
            saveMemory()
        }
        // A tunnel the helper brought up stays up but becomes the user's: it is no longer
        // taken down on a trusted network. On the queue, after any activation in flight,
        // so this request does not wait for one.
        let keeping = enabled ? name : nil
        queue.async { self.engine.releaseAutomatic(keeping: keeping) }
        evaluate("setting changed")
    }

    func resume() {
        lock.withLock {
            memory.resume()
            saveMemory()
        }
        log("Automatic connection resumed")
        evaluate("resume")
    }

    /// Stops automatic connection on this network, like disconnecting by hand: an activation
    /// under way is cancelled, and a tunnel it still brought up is taken down again.
    func pause() {
        lock.withLock { inFlight?.cancel() }
        recordPause()
        log("Automatic connection paused")
        evaluate("pause")
    }

    /// Records a pause on the network the Mac is on, looked up now (with retries, so the
    /// router's hardware address is rarely missing), with what the last evaluation knew
    /// filling in what this lookup missed.
    private func recordPause() {
        let fresh = NetworkIdentity.current()
        lock.withLock {
            var routers = fresh?.routers ?? memory.network
            if let fresh, let known = memory.network, NetworkMatch.compare(known, fresh.routers) != .different {
                routers = NetworkInfo.merge(known, fresh.routers)
            }
            memory.pause(on: routers)
            if let fresh { network = fresh }
            saveMemory()
        }
    }

    /// Adds the network the Mac is on now to the trusted ones.
    func trustCurrentNetwork(label: String?) throws {
        guard let current = NetworkIdentity.current() else {
            throw HelperError("The Mac is not on a network right now.")
        }
        guard current.routers.contains(where: { $0.hardwareAddress != nil }) else {
            throw HelperError("This network's router (\(current.routers.first?.gateway ?? "?")) shows no hardware "
                + "address, so WG Client cannot tell this network apart from others and cannot trust it.")
        }
        var list = HelperSettings.trustedNetworks
        switch current.trust(in: list) {
        case .trusted:
            break
        case .undetermined, .untrusted:
            let entry = TrustedNetwork(label: AutoConnect.cleanLabel(label) ?? current.suggestedLabel,
                                       routers: current.routers)
            list.append(entry)
            HelperSettings.trustedNetworks = list
            log("Trusted network added: \(entry.label), \(current.summary)")
        }
        lock.withLock { network = current }
        evaluate("network trusted")
    }

    func untrustNetwork(id: String) throws {
        var list = HelperSettings.trustedNetworks
        guard let index = list.firstIndex(where: { $0.id == id }) else { throw HelperError("No such trusted network") }
        let removed = list.remove(at: index)
        HelperSettings.trustedNetworks = list
        log("Trusted network removed: \(removed.label)")
        evaluate("network no longer trusted")
    }

    func renameTrustedNetwork(id: String, label: String) throws {
        guard let label = AutoConnect.cleanLabel(label) else { throw HelperError("Enter a name for the network.") }
        var list = HelperSettings.trustedNetworks
        guard let index = list.firstIndex(where: { $0.id == id }) else { throw HelperError("No such trusted network") }
        list[index].label = label
        HelperSettings.trustedNetworks = list
    }

    /// Where automatic connection stands, for the app.
    func info() -> AutoConnectInfo {
        let settings = HelperSettings.load()
        let trusted = settings.trustedNetworks ?? []
        let usability = Self.usability(of: settings.autoConnectTunnel)
        let active = engine.activeState
        return lock.withLock {
            let decision = AutoConnect.decide(inputs(tunnel: settings.autoConnectTunnel, usability: usability,
                                                     trusted: trusted, active: active))
            return AutoConnectInfo(tunnel: settings.autoConnectTunnel, state: decision.state, detail: decision.detail,
                                   retryAt: decision.retryAt?.timeIntervalSince1970,
                                   startedAutomatically: decision.state == .connected ? active?.startedAutomatically : nil,
                                   network: network?.current(trusted: trusted), trustedNetworks: trusted)
        }
    }

    // MARK: - Deciding and acting

    private func run(_ trigger: String) {
        let current = NetworkIdentity.current()
        let settings = HelperSettings.load()
        let trusted = settings.trustedNetworks ?? []
        let usability = Self.usability(of: settings.autoConnectTunnel)
        let active = engine.activeState
        let (decision, previous) = lock.withLock { () -> (AutoConnect.Decision, NetworkInfo?) in
            let previous = network
            network = current
            let decision = AutoConnect.evaluate(inputs(tunnel: settings.autoConnectTunnel, usability: usability,
                                                       trusted: trusted, active: active), memory: &memory)
            saveMemory()
            return (decision, previous)
        }
        if settings.autoConnectTunnel != nil, current != previous {
            var trust = ""
            switch current?.trust(in: trusted) {
            case .trusted(let entry)?: trust = ", trusted as “\(entry.label)”"
            case .undetermined?: trust = ", maybe trusted (hardware address not read yet)"
            default: break
            }
            log("Automatic connection: network " + (current.map { $0.summary + trust } ?? "offline") + " (\(trigger))")
        }
        logIfChanged(decision)

        switch decision.action {
        case .none:
            cancelRetry()
        case .wait(let until):
            scheduleRetry(at: until)
        case .connect(let name):
            cancelRetry()
            connect(name, on: current)
        case .disconnect(let name):
            cancelRetry()
            disconnect(name, paused: decision.state == .paused, label: decision.detail)
        }
    }

    private func connect(_ name: String, on network: NetworkInfo?) {
        log("Connecting \(name) automatically" + (network.map { " on \($0.summary)" } ?? ""))
        let cancel = beginActivation()
        defer { endActivation(cancel) }
        do {
            let started = try engine.activate(name: name, automatic: true, cancel: cancel, onlyIf: { [self] active in
                // Under the engine lock: nothing of the user's in progress, and still wanted.
                guard active == nil, !cancel.isCancelled else { return false }
                let settings = HelperSettings.load()
                guard settings.autoConnectTunnel == name else { return false }
                return lock.withLock {
                    guard userOperations == 0, !memory.isPaused else { return false }
                    // Trusted meanwhile (Trust This Network): no connect only to disconnect.
                    if case .trusted? = self.network?.trust(in: settings.trustedNetworks ?? []) { return false }
                    memory.attempted(at: Date())
                    saveMemory()
                    return true
                }
            }, onActivated: { [self] time in
                lock.withLock {
                    memory.connected(at: time)
                    saveMemory()
                }
            })
            if started {
                // A Pause may have come too late to stop it: the next decision takes it down.
                if cancel.isCancelled { evaluate("cancelled too late") }
            } else {
                log("Automatic connection of \(name) skipped: a request of the user's came first, or it is no longer wanted")
            }
        } catch is ActivationCancelled {
            log("Automatic connection of \(name) cancelled for a request of the user's")
        } catch {
            let permanent = AutoConnect.isPermanent(error)
            let message = AutoConnect.failureMessage(error)
            let retryIn = lock.withLock { () -> TimeInterval in
                memory.failed(message, permanent: permanent, at: Date(), on: network?.routers)
                saveMemory()
                return memory.failure.map { $0.retryAt.timeIntervalSinceNow } ?? 0
            }
            log("Automatic connection of \(name) failed: \(message) "
                + (permanent ? "Not retrying until you resume it, change its config, or connect it by hand."
                             : "Retrying in \(Int(retryIn.rounded())) s."))
            // Sets the retry timer (or stops, for a permanent failure).
            run("failure")
        }
    }

    /// Takes down the tunnel the helper brought up: the user paused it, or the network is
    /// trusted. Checked again under the engine lock.
    private func disconnect(_ name: String, paused: Bool, label: String?) {
        let reason = paused ? "automatic connection paused" : "trusted network “\(label ?? "")”"
        let done = engine.downAutomatic(name: name, reason: reason, onlyIf: { [self] in
            let trusted = HelperSettings.trustedNetworks
            return lock.withLock {
                guard userOperations == 0 else { return false }
                if paused { return memory.isPaused }
                guard memory.trustDisconnects < AutoConnect.maxTrustDisconnects,
                      case .trusted? = network?.trust(in: trusted) else { return false }
                return true
            }
        })
        guard done else { return }
        lock.withLock {
            if paused { memory.connectedAt = nil } else { memory.disconnectedOnTrustedNetwork() }
            saveMemory()
        }
    }

    /// Registers an automatic activation about to start, for user requests to cancel.
    func beginActivation() -> ActivationCancel {
        let cancel = ActivationCancel()
        lock.withLock { inFlight = cancel }
        return cancel
    }

    func endActivation(_ cancel: ActivationCancel) {
        lock.withLock { if inFlight === cancel { inFlight = nil } }
    }

    /// Waits until the evaluations queued so far have run (for tests).
    func waitUntilIdle() {
        queue.sync {}
    }

    /// Must hold `lock`.
    private func inputs(tunnel: String?, usability: AutoConnect.Usability, trusted: [TrustedNetwork],
                        active: Engine.ActiveState?) -> AutoConnect.Inputs {
        AutoConnect.Inputs(tunnel: tunnel, usability: usability, trusted: trusted, network: network,
                           active: active.map { AutoConnect.Active(name: $0.name, automatic: $0.startedAutomatically) },
                           memory: memory, now: Date())
    }

    private static func usability(of name: String?) -> AutoConnect.Usability {
        guard let name, let (text, kind) = try? TunnelStore.read(name: name) else { return .missing }
        return AutoConnect.usability(kind: kind, configText: text)
    }

    private func logIfChanged(_ decision: AutoConnect.Decision) {
        let changed = lock.withLock { () -> Bool in
            defer { loggedState = decision.state }
            return loggedState != decision.state
        }
        guard changed else { return }
        switch decision.state {
        case .trustedNetwork: log("Automatic connection: off on trusted network “\(decision.detail ?? "")”")
        case .checkingNetwork: log("Automatic connection: the router looks like a trusted network's but its hardware "
            + "address could not be read; looking again before connecting")
        case .offline: log("Automatic connection: waiting for a network")
        case .otherTunnelActive: log("Automatic connection: waiting while \(decision.detail ?? "another tunnel") is connected")
        case .unavailable: log("Automatic connection: not possible. \(decision.detail ?? "")")
        case .stopped: log("Automatic connection: stopped. \(decision.detail ?? "")")
        case .connected: if let detail = decision.detail { log("Automatic connection: \(detail)") }
        case .off, .connecting, .paused, .retrying: break
        }
    }

    private func scheduleRetry(at date: Date) {
        cancelRetry()
        let item = DispatchWorkItem { [weak self] in self?.run("timer") }
        lock.withLock { retryTimer = item }
        queue.asyncAfter(deadline: .now() + max(0, date.timeIntervalSinceNow), execute: item)
    }

    private func cancelRetry() {
        lock.withLock {
            retryTimer?.cancel()
            retryTimer = nil
        }
    }

    /// Must hold `lock`.
    private func saveMemory() {
        guard let data = try? JSONEncoder().encode(memory) else { return }
        _ = HelperSettings.writePrivately(data, to: Self.memoryPath)
    }
}
