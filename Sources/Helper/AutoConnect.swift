import Foundation
import Shared

/// Connecting a tunnel on demand: the decisions, without side effects. `AutoConnector`
/// gathers the inputs, applies the decision to the engine and keeps `Memory`.
///
/// The rules, in order:
/// - Only the one tunnel set to connect automatically, and only if it can connect without
///   anyone typing anything (no credentials to enter).
/// - Another tunnel the user connected is never touched; nothing happens while it is up.
/// - A tunnel the helper brought up is taken down when the user paused automatic connection
///   (a Pause that came while it was connecting), and on a trusted network, though at most
///   `maxTrustDisconnects` times per network; one the user connected by hand is left alone.
/// - Offline: wait. Trusted network: stay off. Paused (the user disconnected it): wait for
///   another network or Resume. A trusted network's router address with an unknown hardware
///   address: look again a few times, then treat it as untrusted. After a failure: wait for
///   the backoff, or for good if retrying cannot help.
/// - Otherwise connect.
enum AutoConnect {
    /// Whether the tunnel can be brought up with nobody there.
    enum Usability: Equatable {
        case usable
        /// No such tunnel (any more).
        case missing
        /// It needs something entered when connecting; the sentence says what.
        case needsCredentials(String)
    }

    /// The active tunnel and how it came up.
    struct Active: Equatable {
        var name: String
        var automatic: Bool
    }

    /// The user disconnected the automatic tunnel (or paused it) on `network`. nil when the
    /// helper never saw a network: then only Resume ends it.
    struct Pause: Codable, Equatable {
        var network: [RouterIdentity]?
    }

    struct Failure: Codable, Equatable {
        /// One plain sentence: what went wrong.
        var message: String
        /// Retrying cannot fix it (rejected credentials, a config error).
        var permanent: Bool
        /// When to try again (ignored when permanent).
        var retryAt: Date
        /// When it happened.
        var at: Date?
        /// The network it happened on: another network starts afresh.
        var network: [RouterIdentity]?
    }

    /// Before the first retry after a tunnel that had been up this long drops, the backoff
    /// starts again from the shortest wait; a tunnel that drops sooner keeps climbing it.
    static let stableAfter: TimeInterval = 60
    /// No two automatic attempts closer than this, whatever triggers them.
    static let minimumSpacing: TimeInterval = 5
    /// A trusted network's router address with an unknown hardware address: how often, and
    /// how far apart, to look again before treating the network as untrusted.
    static let maxUndeterminedChecks = 3
    static let undeterminedCheckInterval: TimeInterval = 5
    /// Automatic disconnects on arriving at a trusted network, per network. Lookups that keep
    /// flipping between finding the router and not would otherwise connect and disconnect
    /// over and over (resetting connections each time); after this many the tunnel stays up
    /// on that network, which is the side that keeps traffic protected.
    static let maxTrustDisconnects = 3

    /// Seconds to wait after the `attempt`th failure in a row (1-based).
    static func backoff(attempt: Int) -> TimeInterval {
        let steps: [TimeInterval] = [5, 15, 30, 60, 120, 300]
        return steps[min(max(attempt, 1), steps.count) - 1]
    }

    /// What the helper remembers between decisions. Kept in the helper's state directory,
    /// which a reboot empties: a pause or a failure does not outlive the boot. Every field
    /// may be missing from the file (written by another version): it then has its default.
    struct Memory: Codable, Equatable {
        var pause: Pause?
        var failure: Failure?
        /// Failed attempts and quick drops in a row.
        var attempts = 0
        var lastAttempt: Date?
        var connectedAt: Date?
        /// The network seen last while online.
        var network: [RouterIdentity]?
        /// Looks at an undetermined network so far (see `maxUndeterminedChecks`).
        var undeterminedChecks = 0
        /// Automatic disconnects on this network because it is trusted.
        var trustDisconnects = 0

        init() {}

        init(from decoder: Decoder) throws {
            let c = try decoder.container(keyedBy: CodingKeys.self)
            pause = try? c.decodeIfPresent(Pause.self, forKey: .pause)
            failure = try? c.decodeIfPresent(Failure.self, forKey: .failure)
            attempts = (try? c.decodeIfPresent(Int.self, forKey: .attempts)) ?? 0
            lastAttempt = try? c.decodeIfPresent(Date.self, forKey: .lastAttempt)
            connectedAt = try? c.decodeIfPresent(Date.self, forKey: .connectedAt)
            network = try? c.decodeIfPresent([RouterIdentity].self, forKey: .network)
            undeterminedChecks = (try? c.decodeIfPresent(Int.self, forKey: .undeterminedChecks)) ?? 0
            trustDisconnects = (try? c.decodeIfPresent(Int.self, forKey: .trustDisconnects)) ?? 0
        }

        var isPaused: Bool { pause != nil }

        /// Called before each decision with the network the Mac is on (nil: offline).
        /// Arriving on another network ends a pause and starts the backoff, the checks and the
        /// trust disconnects afresh; going offline and back to the same one does not. Only a
        /// network known to be another counts: one that cannot be told apart (a hardware
        /// address not read) keeps the pause, so the helper never reconnects against the
        /// user's Disconnect on doubt.
        mutating func observe(_ current: [RouterIdentity]?) {
            guard let current else { return }
            if let pause, let pausedOn = pause.network, NetworkMatch.compare(pausedOn, current) == .different {
                self.pause = nil
            }
            if let failure, !failure.permanent,
               failure.network.map({ NetworkMatch.compare($0, current) == .different }) ?? true {
                self.failure = nil
                attempts = 0
            }
            if let network, NetworkMatch.compare(network, current) != .different {
                self.network = NetworkInfo.merge(network, current)
            } else {
                network = current
                attempts = 0
                undeterminedChecks = 0
                trustDisconnects = 0
            }
        }

        /// The Mac woke: the backoff starts afresh. A pause stays (only another network or
        /// Resume ends it: a Mac also wakes on its own, for Power Nap), and so do failures
        /// that need the user.
        mutating func wake() {
            if failure?.permanent != true { failure = nil }
            attempts = 0
            undeterminedChecks = 0
        }

        /// The user asked to resume (or turned automatic connection on): start afresh.
        mutating func resume() {
            pause = nil
            failure = nil
            attempts = 0
            undeterminedChecks = 0
            trustDisconnects = 0
        }

        /// The user disconnected the automatic tunnel (or paused it) on `network`.
        mutating func pause(on network: [RouterIdentity]?) {
            pause = Pause(network: network)
        }

        /// The tunnel's config changed: a config error may be fixed now.
        mutating func configChanged() {
            if failure?.permanent == true { failure = nil }
            attempts = 0
        }

        mutating func attempted(at now: Date) {
            lastAttempt = now
        }

        /// The tunnel came up at `time`. A failure recorded after that (it dropped before
        /// this was recorded) stays, so its backoff holds.
        mutating func connected(at time: Date) {
            if let at = failure?.at, at > time { return }
            failure = nil
            connectedAt = time
        }

        mutating func failed(_ message: String, permanent: Bool, at now: Date, on network: [RouterIdentity]?) {
            attempts += 1
            failure = Failure(message: message, permanent: permanent,
                              retryAt: now.addingTimeInterval(AutoConnect.backoff(attempt: attempts)), at: now,
                              network: network)
        }

        /// The tunnel went down on its own after `connectedAt`.
        mutating func dropped(_ message: String, permanent: Bool, at now: Date, on network: [RouterIdentity]?) {
            if let connectedAt, now.timeIntervalSince(connectedAt) >= AutoConnect.stableAfter { attempts = 0 }
            connectedAt = nil
            failed(message, permanent: permanent, at: now, on: network)
        }

        /// The helper took the tunnel down because the network is trusted.
        mutating func disconnectedOnTrustedNetwork() {
            trustDisconnects += 1
            connectedAt = nil
        }
    }

    struct Inputs {
        /// The tunnel set to connect automatically; nil for none.
        var tunnel: String?
        var usability: Usability
        var trusted: [TrustedNetwork]
        /// nil while offline.
        var network: NetworkInfo?
        var active: Active?
        /// Up to date for `network` (see `Memory.observe`).
        var memory: Memory
        var now: Date
    }

    enum Action: Equatable {
        case none
        case connect(String)
        /// Take down the tunnel the helper brought up (paused, or on a trusted network).
        case disconnect(String)
        /// Decide again then (a retry after a failure, another look at the network).
        case wait(until: Date)
    }

    struct Decision: Equatable {
        var action: Action
        var state: AutoConnectInfo.State
        var detail: String?
        var retryAt: Date?
    }

    static func decide(_ inputs: Inputs) -> Decision {
        guard let tunnel = inputs.tunnel else { return Decision(action: .none, state: .off) }
        switch inputs.usability {
        case .missing:
            return Decision(action: .none, state: .off)
        case .needsCredentials(let why):
            return Decision(action: .none, state: .unavailable, detail: why)
        case .usable:
            break
        }
        let memory = inputs.memory
        let trust = inputs.network?.trust(in: inputs.trusted) ?? .untrusted

        if let active = inputs.active {
            guard active.name == tunnel else {
                return Decision(action: .none, state: .otherTunnelActive, detail: active.name)
            }
            if active.automatic {
                // A Pause that arrived while it was connecting: the user wants it off.
                if memory.isPaused { return Decision(action: .disconnect(tunnel), state: .paused) }
                if case .trusted(let entry) = trust {
                    if memory.trustDisconnects < maxTrustDisconnects {
                        return Decision(action: .disconnect(tunnel), state: .trustedNetwork, detail: entry.label)
                    }
                    return Decision(action: .none, state: .connected,
                                    detail: "It stays up on “\(entry.label)”: the network could not be recognised "
                                        + "reliably, and it was taken down there \(maxTrustDisconnects) times already.")
                }
            }
            return Decision(action: .none, state: .connected)
        }

        guard inputs.network != nil else { return Decision(action: .none, state: .offline) }
        if case .trusted(let entry) = trust {
            return Decision(action: .none, state: .trustedNetwork, detail: entry.label)
        }
        if memory.isPaused { return Decision(action: .none, state: .paused) }
        if trust == .undetermined, memory.undeterminedChecks < maxUndeterminedChecks {
            let next = inputs.now.addingTimeInterval(undeterminedCheckInterval)
            return Decision(action: .wait(until: next), state: .checkingNetwork)
        }
        if let failure = memory.failure {
            if failure.permanent { return Decision(action: .none, state: .stopped, detail: failure.message) }
            if failure.retryAt > inputs.now {
                return Decision(action: .wait(until: failure.retryAt), state: .retrying, detail: failure.message,
                                retryAt: failure.retryAt)
            }
        }
        if let last = memory.lastAttempt, last.addingTimeInterval(minimumSpacing) > inputs.now {
            return Decision(action: .wait(until: last.addingTimeInterval(minimumSpacing)), state: .connecting)
        }
        return Decision(action: .connect(tunnel), state: .connecting)
    }

    /// One evaluation: brings `memory` up to date for the network, decides, and counts a look
    /// at an undetermined network.
    static func evaluate(_ inputs: Inputs, memory: inout Memory) -> Decision {
        memory.observe(inputs.network?.routers)
        var inputs = inputs
        inputs.memory = memory
        let decision = decide(inputs)
        if decision.state == .checkingNetwork {
            memory.undeterminedChecks += 1
        } else if inputs.network.map({ $0.trust(in: inputs.trusted) != .undetermined }) ?? false {
            memory.undeterminedChecks = 0
        }
        return decision
    }

    // MARK: - Classifying

    /// Whether `kind`'s config can connect without anyone entering anything: the same check
    /// `up` makes before it starts openvpn, with nothing given.
    static func usability(kind: TunnelKind, configText: String) -> Usability {
        guard kind == .openvpn else { return .usable }
        // A config that does not parse fails when connecting, as a permanent failure.
        guard let config = try? OpenVPNConfig.parse(configText) else { return .usable }
        do {
            _ = try Engine.credentials(for: config, given: nil)
            return .usable
        } catch let needed as CredentialsNeededError {
            return .needsCredentials(unavailableReason(needed.request))
        } catch {
            return .needsCredentials(error.localizedDescription)
        }
    }

    static func unavailableReason(_ request: CredentialRequest) -> String {
        "It needs \(request.summary) entered when connecting, and nobody is there to type it when it connects on its own."
    }

    /// Whether retrying `error` can help: not when credentials are missing or rejected, the
    /// config is wrong, or the helper itself is broken (see `HelperError.permanent`).
    static func isPermanent(_ error: Error) -> Bool {
        switch error {
        case is CredentialsNeededError, is ConfigError: return true
        case let error as HelperError: return error.permanent
        default: return false
        }
    }

    /// `error` as the reason shown for a failed automatic attempt.
    static func failureMessage(_ error: Error) -> String {
        if let needed = error as? CredentialsNeededError {
            if needed.request.rejected != nil { return needed.message + " Connect it by hand to enter them again." }
            return unavailableReason(needed.request) + " Connect it by hand."
        }
        return error.localizedDescription
    }

    /// A trusted network's label as entered: without control, format or line-separator
    /// characters (it is logged and shown: no bidi overrides, no line breaks), trimmed, and
    /// at most `maxLabelBytes` of UTF-8, cut between characters; nil if nothing is left.
    static func cleanLabel(_ text: String?) -> String? {
        guard let text else { return nil }
        let kept = text.unicodeScalars.filter { scalar in
            switch scalar.properties.generalCategory {
            case .control, .format, .lineSeparator, .paragraphSeparator, .surrogate, .privateUse, .unassigned:
                return false
            default:
                return true
            }
        }
        let trimmed = String(String.UnicodeScalarView(kept)).trimmingCharacters(in: .whitespaces)
        var label = ""
        for character in trimmed {
            guard label.utf8.count + String(character).utf8.count <= maxLabelBytes else { break }
            label.append(character)
        }
        label = label.trimmingCharacters(in: .whitespaces)
        return label.isEmpty ? nil : label
    }

    static let maxLabelBytes = 64
}
