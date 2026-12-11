import XCTest
import Shared
@testable import wireguard_client_helper

/// The decisions of automatic connection (`AutoConnect`), case by case and as sequences of
/// events, without the engine.
final class AutoConnectTests: XCTestCase {
    typealias Memory = AutoConnect.Memory

    static func net(_ v4: (String, String?)? = nil, _ v6: (String, String?)? = nil, iface: String = "en0") -> NetworkInfo {
        let routers = [v4, v6].compactMap { $0 }.map { RouterIdentity(gateway: $0.0, hardwareAddress: $0.1) }
        return NetworkInfo(interface: iface, routers: routers, domain: nil)
    }

    let home = net(("192.168.1.1", "aa:bb:cc:00:00:01"), ("fe80::1", "aa:bb:cc:00:00:01"))
    let homeV6First = net(nil, ("fe80::1", "aa:bb:cc:00:00:01"))
    let homeV4First = net(("192.168.1.1", "aa:bb:cc:00:00:01"))
    /// Home's router address, its hardware address not read.
    let homeUnread = net(("192.168.1.1", nil))
    let cafe = net(("10.0.0.1", "aa:bb:cc:00:00:02"))
    /// Same router address as home, another router.
    let lookalike = net(("192.168.1.1", "aa:bb:cc:00:00:99"))
    lazy var trusted = [TrustedNetwork(id: "h", label: "Home", routers: home.routers)]
    let t0 = Date(timeIntervalSince1970: 1_800_000_000)

    private func inputs(tunnel: String? = "Work", usability: AutoConnect.Usability = .usable, network: NetworkInfo?,
                        active: AutoConnect.Active? = nil, memory: Memory = Memory(), now: Date? = nil) -> AutoConnect.Inputs {
        AutoConnect.Inputs(tunnel: tunnel, usability: usability, trusted: trusted, network: network,
                           active: active, memory: memory, now: now ?? t0)
    }

    private func decide(tunnel: String? = "Work", usability: AutoConnect.Usability = .usable, network: NetworkInfo?,
                        active: AutoConnect.Active? = nil, memory: Memory = Memory(), now: Date? = nil) -> AutoConnect.Decision {
        AutoConnect.decide(inputs(tunnel: tunnel, usability: usability, network: network, active: active,
                                  memory: memory, now: now))
    }

    /// One evaluation as the connector runs it: observe, decide, count.
    private func step(_ memory: inout Memory, _ network: NetworkInfo?, active: AutoConnect.Active? = nil,
                      now: Date? = nil) -> AutoConnect.Decision {
        AutoConnect.evaluate(inputs(network: network, active: active, memory: memory, now: now), memory: &memory)
    }

    private func observed(_ memory: Memory, _ network: NetworkInfo?) -> Memory {
        var memory = memory
        memory.observe(network?.routers)
        return memory
    }

    // MARK: - Single decisions

    func testOffWithoutATunnel() {
        XCTAssertEqual(decide(tunnel: nil, network: cafe), .init(action: .none, state: .off))
        XCTAssertEqual(decide(usability: .missing, network: cafe), .init(action: .none, state: .off))
    }

    func testTunnelThatNeedsCredentialsIsNeverConnected() {
        let decision = decide(usability: .needsCredentials("It needs a password."), network: cafe)
        XCTAssertEqual(decision, .init(action: .none, state: .unavailable, detail: "It needs a password."))
    }

    func testBootOnUntrustedNetworkConnects() {
        XCTAssertEqual(decide(network: cafe), .init(action: .connect("Work"), state: .connecting))
    }

    func testBootOnTrustedNetworkStaysOff() {
        XCTAssertEqual(decide(network: home), .init(action: .none, state: .trustedNetwork, detail: "Home"))
    }

    func testOfflineWaits() {
        XCTAssertEqual(decide(network: nil), .init(action: .none, state: .offline))
        // A tunnel that is up stays up while the network is gone.
        XCTAssertEqual(decide(network: nil, active: .init(name: "Work", automatic: true)),
                       .init(action: .none, state: .connected))
    }

    func testArrivingOnATrustedNetwork() {
        // Brought up by the helper: taken down.
        XCTAssertEqual(decide(network: home, active: .init(name: "Work", automatic: true)),
                       .init(action: .disconnect("Work"), state: .trustedNetwork, detail: "Home"))
        // Connected by hand: left alone.
        XCTAssertEqual(decide(network: home, active: .init(name: "Work", automatic: false)),
                       .init(action: .none, state: .connected))
    }

    func testAnotherTunnelIsNeverTouched() {
        for network in [cafe, home, nil] {
            XCTAssertEqual(decide(network: network, active: .init(name: "Other", automatic: false)),
                           .init(action: .none, state: .otherTunnelActive, detail: "Other"))
        }
        // Even one the helper had started before the setting moved to another tunnel.
        XCTAssertEqual(decide(network: home, active: .init(name: "Other", automatic: true)).action, .none)
        var paused = Memory()
        paused.pause(on: cafe.routers)
        XCTAssertEqual(decide(network: cafe, active: .init(name: "Other", automatic: true), memory: paused).action, .none)
    }

    func testTrustNeedsTheSameRouter() {
        // Same address, another router: not trusted.
        XCTAssertEqual(decide(network: lookalike).action, .connect("Work"))
    }

    // MARK: - Finding 4: one identity for a dual-stack network

    func testDualStackNetworkIsTheSameWhicheverFamilyComesFirst() {
        XCTAssertEqual(NetworkMatch.compare(homeV6First.routers, home.routers), .same)
        XCTAssertEqual(NetworkMatch.compare(homeV4First.routers, home.routers), .same)
        XCTAssertEqual(NetworkMatch.compare(homeV6First.routers, homeV4First.routers), .undetermined)
        // Trusted as dual-stack: trusted however it shows up.
        for network in [homeV6First, homeV4First, home] {
            XCTAssertEqual(decide(network: network).state, .trustedNetwork, network.summary)
        }
        // Trusted while only IPv6 was up: still trusted once IPv4 is there.
        trusted = [TrustedNetwork(id: "h6", label: "Home", routers: homeV6First.routers)]
        XCTAssertEqual(decide(network: home).state, .trustedNetwork)

        // A pause on the IPv6-first view holds once IPv4 arrives, and the backoff too.
        var memory = Memory()
        _ = step(&memory, homeV6First)
        memory.pause(on: homeV6First.routers)
        memory.failed("x", permanent: false, at: t0, on: homeV6First.routers)
        _ = step(&memory, home)
        XCTAssertTrue(memory.isPaused)
        XCTAssertNotNil(memory.failure)
        XCTAssertEqual(memory.network, home.routers)
        // Its guest network on the same router, another subnet: another network.
        XCTAssertEqual(NetworkMatch.compare(home.routers, Self.net(("192.168.2.1", "aa:bb:cc:00:00:01")).routers), .different)
    }

    // MARK: - Pausing (findings 5 and 10)

    func testManualDisconnectPausesUntilTheNetworkChanges() {
        var memory = observed(Memory(), cafe)
        memory.pause(on: cafe.routers)
        XCTAssertEqual(decide(network: cafe, memory: observed(memory, cafe)), .init(action: .none, state: .paused))
        // Offline and back on the same network: still paused.
        memory = observed(memory, nil)
        XCTAssertEqual(decide(network: nil, memory: memory).state, .offline)
        memory = observed(memory, cafe)
        XCTAssertEqual(decide(network: cafe, memory: memory).state, .paused)
        // Another network: connects, and coming back does not bring the pause back.
        memory = observed(memory, lookalike)
        XCTAssertEqual(decide(network: lookalike, memory: memory).action, .connect("Work"))
        memory = observed(memory, cafe)
        XCTAssertEqual(decide(network: cafe, memory: memory).action, .connect("Work"))
    }

    func testPauseHoldsWhenTheNetworkCannotBeToldApart() {
        // Finding 5: a hardware address not read is not a wildcard, but not proof of another
        // network either: the pause stays rather than reconnecting against the user.
        var memory = observed(Memory(), home)
        memory.pause(on: home.routers)
        memory = observed(memory, homeUnread)
        XCTAssertTrue(memory.isPaused)
        // A pause recorded while the lookup missed: another router with the same address is
        // not known to be another network either. Stays paused until Resume.
        var missed = Memory()
        missed.pause(on: homeUnread.routers)
        missed = observed(missed, lookalike)
        XCTAssertTrue(missed.isPaused)
        XCTAssertEqual(decide(network: lookalike, memory: missed).state, .paused)
        // Another router address is another network, MAC or not.
        missed = observed(missed, cafe)
        XCTAssertFalse(missed.isPaused)
        // Paused without ever having seen a network: only Resume ends it.
        var unknown = Memory()
        unknown.pause(on: nil)
        unknown = observed(unknown, cafe)
        XCTAssertTrue(unknown.isPaused)
    }

    func testWakeKeepsAPauseButResetsTheBackoff() {
        // Finding 10.
        var memory = observed(Memory(), cafe)
        memory.pause(on: cafe.routers)
        memory.failed("timeout", permanent: false, at: t0, on: cafe.routers)
        memory.wake()
        XCTAssertTrue(memory.isPaused)
        XCTAssertNil(memory.failure)
        XCTAssertEqual(memory.attempts, 0)
        XCTAssertEqual(decide(network: cafe, memory: observed(memory, cafe)).state, .paused)
        memory.resume()
        XCTAssertEqual(decide(network: cafe, memory: observed(memory, cafe)).action, .connect("Work"))
    }

    func testPauseDuringAnAutomaticConnectTakesItDownAgain() {
        // Finding 2: the activation finished despite the Pause. No stale pause: the tunnel goes.
        var memory = observed(Memory(), cafe)
        memory.pause(on: cafe.routers)
        XCTAssertEqual(decide(network: cafe, active: .init(name: "Work", automatic: true), memory: memory),
                       .init(action: .disconnect("Work"), state: .paused))
        // Connected by hand, it is the user's.
        XCTAssertEqual(decide(network: cafe, active: .init(name: "Work", automatic: false), memory: memory).action, .none)
    }

    // MARK: - Finding 6: an undetermined trusted network

    func testUndeterminedTrustedNetworkIsCheckedThenTreatedAsUntrusted() {
        var memory = Memory()
        var now = t0
        for _ in 0..<AutoConnect.maxUndeterminedChecks {
            let decision = step(&memory, homeUnread, now: now)
            XCTAssertEqual(decision.state, .checkingNetwork)
            guard case .wait(let until) = decision.action else { return XCTFail("expected another look") }
            now = until
        }
        // Never assumed trusted: after the checks it connects.
        XCTAssertEqual(step(&memory, homeUnread, now: now).action, .connect("Work"))
        // Recognised again: the checks start over.
        _ = step(&memory, home, now: now)
        XCTAssertEqual(memory.undeterminedChecks, 0)
    }

    /// Runs the connector's loop over a sequence of lookup results (true: hardware address
    /// read), acting on every decision; returns how often the tunnel was taken down.
    private func cycles(_ found: [Bool], memory: inout Memory, active: inout AutoConnect.Active?) -> Int {
        var now = t0
        var cycles = 0
        for read in found {
            let decision = step(&memory, read ? home : homeUnread, active: active, now: now)
            switch decision.action {
            case .connect:
                memory.attempted(at: now)
                memory.connected(at: now)
                active = .init(name: "Work", automatic: true)
            case .disconnect:
                memory.disconnectedOnTrustedNetwork()
                active = nil
                cycles += 1
            case .wait, .none:
                break
            }
            now = now.addingTimeInterval(6)
        }
        return cycles
    }

    func testFlappingLookupsCannotCycleForever() {
        // Every fifth lookup finds the router: without a cap this would connect and
        // disconnect twelve times.
        var memory = Memory()
        var active: AutoConnect.Active?
        XCTAssertEqual(cycles((0..<60).map { $0 % 5 == 4 }, memory: &memory, active: &active),
                       AutoConnect.maxTrustDisconnects)
        XCTAssertNotNil(active, "stays up, the protected side")
        XCTAssertNotNil(decide(network: home, active: active, memory: memory).detail)
        // Another network starts the count afresh.
        memory.observe(cafe.routers)
        XCTAssertEqual(memory.trustDisconnects, 0)

        // Strict alternation never even connects: three misses in a row are needed first.
        var alternating = Memory()
        var none: AutoConnect.Active?
        XCTAssertEqual(cycles((0..<60).map { $0 % 2 == 1 }, memory: &alternating, active: &none), 0)
        XCTAssertNil(none)

        // Whatever the sequence, no more than the cap.
        var seed: UInt64 = 42
        for _ in 0..<200 {
            let sequence = (0..<80).map { _ -> Bool in
                seed = seed &* 6364136223846793005 &+ 1442695040888963407
                return (seed >> 33) % 3 == 0
            }
            var memory = Memory()
            var active: AutoConnect.Active?
            XCTAssertLessThanOrEqual(cycles(sequence, memory: &memory, active: &active), AutoConnect.maxTrustDisconnects)
        }
    }

    // MARK: - Failures and backoff

    func testBackoffSteps() {
        XCTAssertEqual((1...8).map(AutoConnect.backoff), [5, 15, 30, 60, 120, 300, 300, 300])
        XCTAssertEqual(AutoConnect.backoff(attempt: 0), 5)
    }

    func testFailedAttemptsBackOff() {
        var memory = observed(Memory(), cafe)
        var now = t0
        var waits: [TimeInterval] = []
        for _ in 0..<4 {
            XCTAssertEqual(decide(network: cafe, memory: memory, now: now).action, .connect("Work"))
            memory.attempted(at: now)
            memory.failed("Cannot resolve endpoint", permanent: false, at: now, on: cafe.routers)
            let decision = decide(network: cafe, memory: memory, now: now)
            XCTAssertEqual(decision.state, .retrying)
            XCTAssertEqual(decision.detail, "Cannot resolve endpoint")
            guard case .wait(let until) = decision.action else { return XCTFail("expected a wait") }
            XCTAssertEqual(decision.retryAt, until)
            XCTAssertEqual(decide(network: cafe, memory: memory, now: until.addingTimeInterval(-1)).action, .wait(until: until))
            waits.append(until.timeIntervalSince(now))
            now = until
        }
        XCTAssertEqual(waits, [5, 15, 30, 60])
        // A success, then a drop soon after: the backoff keeps climbing.
        memory.connected(at: now)
        memory.dropped("exited", permanent: false, at: now.addingTimeInterval(10), on: cafe.routers)
        XCTAssertEqual(memory.attempts, 5)
        XCTAssertEqual(memory.failure?.retryAt, now.addingTimeInterval(10 + 120))
    }

    func testADropAfterAStableConnectionRetriesSoon() {
        var memory = observed(Memory(), cafe)
        memory.attempts = 4
        memory.connected(at: t0)
        let later = t0.addingTimeInterval(3600)
        memory.dropped("wireguard-go exited", permanent: false, at: later, on: cafe.routers)
        XCTAssertEqual(memory.attempts, 1)
        XCTAssertEqual(decide(network: cafe, memory: memory, now: later).action, .wait(until: later.addingTimeInterval(5)))
        XCTAssertEqual(decide(network: cafe, memory: memory, now: later.addingTimeInterval(5)).action, .connect("Work"))
    }

    func testADropBeforeTheConnectIsRecordedKeepsItsBackoff() {
        // Finding 9: the tunnel came up at t0 and dropped at t0+1, and the drop got recorded
        // first. Recording the connect (with the time it came up) must not erase the drop.
        var memory = observed(Memory(), cafe)
        memory.attempted(at: t0)
        memory.dropped("exited", permanent: false, at: t0.addingTimeInterval(1), on: cafe.routers)
        memory.connected(at: t0)
        XCTAssertNotNil(memory.failure)
        XCTAssertNil(memory.connectedAt)
        XCTAssertEqual(decide(network: cafe, memory: memory, now: t0.addingTimeInterval(2)).state, .retrying)
        // An older failure is cleared by a newer connect, as before.
        memory.connected(at: t0.addingTimeInterval(30))
        XCTAssertNil(memory.failure)
    }

    func testANewNetworkStartsAfresh() {
        var memory = observed(Memory(), cafe)
        for _ in 0..<5 { memory.failed("timeout", permanent: false, at: t0, on: cafe.routers) }
        XCTAssertEqual(decide(network: cafe, memory: memory, now: t0).state, .retrying)
        memory = observed(memory, lookalike)
        XCTAssertNil(memory.failure)
        XCTAssertEqual(memory.attempts, 0)
        XCTAssertEqual(decide(network: lookalike, memory: memory, now: t0).action, .connect("Work"))
    }

    func testPermanentFailureStopsUntilTheUserActs() {
        var memory = observed(Memory(), cafe)
        memory.failed("The server rejected the username or password.", permanent: true, at: t0, on: cafe.routers)
        let stopped = decide(network: cafe, memory: memory, now: t0.addingTimeInterval(86400))
        XCTAssertEqual(stopped, .init(action: .none, state: .stopped, detail: "The server rejected the username or password."))
        // Neither another network nor a wake helps.
        memory = observed(memory, lookalike)
        memory.wake()
        XCTAssertEqual(decide(network: lookalike, memory: memory).state, .stopped)
        // A changed config, or Resume, does.
        var edited = memory
        edited.configChanged()
        XCTAssertEqual(decide(network: lookalike, memory: edited).action, .connect("Work"))
        var resumed = memory
        resumed.resume()
        XCTAssertEqual(decide(network: lookalike, memory: resumed).action, .connect("Work"))
        // A trusted network still says so first.
        XCTAssertEqual(decide(network: home, memory: observed(memory, home)).state, .trustedNetwork)
    }

    func testAttemptsAreSpacedWhateverTriggersThem() {
        var memory = observed(Memory(), cafe)
        memory.attempted(at: t0)
        XCTAssertEqual(decide(network: cafe, memory: memory, now: t0.addingTimeInterval(1)),
                       .init(action: .wait(until: t0.addingTimeInterval(5)), state: .connecting))
        XCTAssertEqual(decide(network: cafe, memory: memory, now: t0.addingTimeInterval(5)).action, .connect("Work"))
    }

    // MARK: - Classifying

    func testUsability() {
        func usability(_ extra: String) -> AutoConnect.Usability {
            AutoConnect.usability(kind: .openvpn, configText: "client\ndev tun\nremote vpn.example.com 1194\n" + extra)
        }
        XCTAssertEqual(usability(""), .usable)
        XCTAssertEqual(usability("<auth-user-pass>\nalice\nsecret\n</auth-user-pass>\n"), .usable)
        guard case .needsCredentials(let why) = usability("auth-user-pass\n") else { return XCTFail("needs credentials") }
        XCTAssertTrue(why.contains("a username and password"), why)
        guard case .needsCredentials = usability("<auth-user-pass>\nalice\n</auth-user-pass>\n") else {
            return XCTFail("a username alone needs a password")
        }
        guard case .needsCredentials = usability("auth-user-pass\nstatic-challenge \"OTP\" 1\n<auth-user-pass>\nalice\nsecret\n</auth-user-pass>\n") else {
            return XCTFail("a challenge needs someone to answer it")
        }
        XCTAssertEqual(AutoConnect.usability(kind: .wireguard, configText: "anything"), .usable)
    }

    func testWhichFailuresArePermanent() {
        XCTAssertTrue(AutoConnect.isPermanent(CredentialsNeededError(CredentialRequest(password: true))))
        XCTAssertTrue(AutoConnect.isPermanent(ConfigError("bad")))
        XCTAssertTrue(AutoConnect.isPermanent(HelperError("Tunnel x not found", permanent: true)))
        XCTAssertFalse(AutoConnect.isPermanent(HelperError("Cannot resolve endpoint vpn.example.com:51820")))
        XCTAssertFalse(AutoConnect.isPermanent(HelperError("OpenVPN could not connect to x within 20 seconds.")))
        XCTAssertFalse(AutoConnect.isPermanent(ActivationCancelled()))
        XCTAssertTrue(AutoConnect.isPermanent(OpenVPNManagement.Problem.unsupported("no").error))
        XCTAssertTrue(AutoConnect.failureMessage(CredentialsNeededError(CredentialRequest(password: true)))
            .contains("Connect it by hand"))

        // wireguard-go's answers (negated errno): a port in use may free up, EINVAL is the config.
        XCTAssertFalse(UAPI.rejectionIsPermanent(errno: "-\(EADDRINUSE)"))
        XCTAssertFalse(UAPI.rejectionIsPermanent(errno: "-\(EIO)"))
        XCTAssertTrue(UAPI.rejectionIsPermanent(errno: "-\(EINVAL)"))
        XCTAssertTrue(UAPI.rejectionIsPermanent(errno: "-\(EPROTO)"))

        // openvpn's last words: config errors are permanent, giving up on the servers is not.
        XCTAssertTrue(OpenVPN.isConfigError(fatal: "Cannot load inline certificate file"))
        XCTAssertTrue(OpenVPN.isConfigError(fatal: "Private key does not match the certificate"))
        XCTAssertTrue(OpenVPN.isConfigError(fatal: "Failed to set allowed TLS group list: nope"))
        XCTAssertFalse(OpenVPN.isConfigError(fatal: "All connections have been connect-retry-max (3) times unsuccessful, exiting"))
        XCTAssertFalse(OpenVPN.isConfigError(fatal: nil))
    }

    // MARK: - Labels

    func testLabelCleaning() {
        XCTAssertEqual(AutoConnect.cleanLabel("  Home\n Wi-Fi "), "Home Wi-Fi")
        XCTAssertNil(AutoConnect.cleanLabel("   "))
        XCTAssertNil(AutoConnect.cleanLabel(nil))
        // C1 controls, line and paragraph separators, bidi overrides and other format characters.
        XCTAssertEqual(AutoConnect.cleanLabel("a\u{85}b\u{2028}c\u{2029}d\u{202E}e\u{2066}f\u{200B}g\u{7F}h"), "abcdefgh")
        // Bytes, not characters: 64 bytes of UTF-8 at most, cut between characters.
        let long = String(repeating: "é", count: 100)  // two bytes each
        XCTAssertEqual(AutoConnect.cleanLabel(long)?.utf8.count, 64)
        let emoji = String(repeating: "🏠", count: 30)  // four bytes each
        XCTAssertEqual(AutoConnect.cleanLabel(emoji), String(repeating: "🏠", count: 16))
        XCTAssertEqual(AutoConnect.cleanLabel(String(repeating: "x", count: 100))?.count, 64)
    }
}
