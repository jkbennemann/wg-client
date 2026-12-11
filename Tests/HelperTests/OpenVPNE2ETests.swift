import XCTest
import Shared
@testable import wireguard_client_helper

/// Logins against a real openvpn server, driven through the helper's own code: the policy
/// and runtime config (`OpenVPNConfig`), the credential check before starting
/// (`Engine.credentials(for:given:)`), the command line and wait (`OpenVPN.arguments`,
/// `OpenVPN.awaitConnection`) and the management client (`OpenVPNManagement`).
///
/// Needs the test server and PKI from scripts/dev/openvpn-e2e/run.sh, which runs these;
/// skipped otherwise. Client and server use `--dev null`, so nothing needs root.
final class OpenVPNE2ETests: XCTestCase {
    private var dir = ""
    private var openvpn = ""
    private var port = ""
    private var running: [(Process, OpenVPNManagement)] = []

    override func setUpWithError() throws {
        let env = ProcessInfo.processInfo.environment
        guard let dir = env["WG_E2E_DIR"], let openvpn = env["WG_E2E_OPENVPN"], let port = env["WG_E2E_PORT"] else {
            throw XCTSkip("Run scripts/dev/openvpn-e2e/run.sh for the end-to-end OpenVPN tests")
        }
        self.dir = dir
        self.openvpn = openvpn
        self.port = port
    }

    override func tearDown() {
        for (process, management) in running {
            management.close()
            stop(process.processIdentifier)
        }
        running = []
    }

    // MARK: - Cases

    func testUsernameAndPassword() throws {
        let ovpn = config(extra: "auth-user-pass")
        // Nothing starts without them, and the helper says what to ask for.
        XCTAssertEqual(try neededBeforeStart(ovpn, given: nil), CredentialRequest(username: true, password: true))

        let good = TunnelCredentials(username: "alice", password: #"correct "horse" \ battery"#)
        let up = try connect(ovpn, given: good)
        XCTAssertEqual(up.management.answeredCount, 1)

        let wrong = TunnelCredentials(username: "alice", password: "wrong")
        let failure = try XCTUnwrap(failedLogin(ovpn, given: wrong))
        XCTAssertEqual(failure.rejected, .credentials)
        XCTAssertTrue(failure.username && failure.password)
    }

    func testEmbeddedCredentialsAreAnsweredByTheHelper() throws {
        // openvpn gets a bare auth-user-pass and asks; the block never reaches its config.
        let ovpn = config(extra: "<auth-user-pass>\nalice\ncorrect \"horse\" \\ battery\n</auth-user-pass>")
        XCTAssertFalse(try OpenVPNConfig.parse(ovpn).runtimeConfig().contains("battery"))
        XCTAssertEqual(try neededBeforeStart(ovpn, given: nil), nil)
        let up = try connect(ovpn, given: nil)
        XCTAssertEqual(up.management.answeredCount, 1)

        // Username only in the block: the password is asked for.
        let half = config(extra: "<auth-user-pass>\nalice\n</auth-user-pass>")
        XCTAssertEqual(try neededBeforeStart(half, given: nil), CredentialRequest(password: true))
    }

    func testEncryptedPrivateKey() throws {
        for keyFile in ["client-pkcs8.key", "client-traditional.key"] {
            let ovpn = config(key: keyFile, extra: "auth-user-pass")
            XCTAssertEqual(try neededBeforeStart(ovpn, given: TunnelCredentials(username: "alice", password: "x")),
                           CredentialRequest(privateKeyPassphrase: true), keyFile)

            var good = TunnelCredentials(username: "alice", password: #"correct "horse" \ battery"#,
                                         privateKeyPassphrase: "key pass phrase")
            let up = try connect(ovpn, given: good)
            XCTAssertEqual(up.management.answeredCount, 2, keyFile)

            good.privateKeyPassphrase = "not it"
            let failure = try XCTUnwrap(failedLogin(ovpn, given: good), keyFile)
            XCTAssertEqual(failure.rejected, .privateKeyPassphrase, keyFile)
            XCTAssertTrue(failure.privateKeyPassphrase, keyFile)
        }
    }

    func testStaticChallenge() throws {
        let ovpn = config(extra: "auth-user-pass\nstatic-challenge \"Enter your PIN\" 1")
        let needed = try XCTUnwrap(try neededBeforeStart(ovpn, given: TunnelCredentials(username: "carol", password: "carol pass")))
        XCTAssertEqual(needed.challenge, CredentialRequest.Challenge(text: "Enter your PIN", echo: true))

        var answer = TunnelCredentials(username: "carol", password: "carol pass", challengeResponse: "424242")
        _ = try connect(ovpn, given: answer)

        answer.challengeResponse = "000000"
        let failure = try XCTUnwrap(failedLogin(ovpn, given: answer))
        XCTAssertEqual(failure.rejected, .credentials)
        XCTAssertEqual(failure.challenge?.text, "Enter your PIN", "asked again with the password")

        // "concat": the response is appended to the password.
        let concat = config(extra: "auth-user-pass\nstatic-challenge \"Code\" 0 concat")
        _ = try connect(concat, given: TunnelCredentials(username: "dave", password: "dave pass", challengeResponse: "987654"))
    }

    func testDynamicChallenge() throws {
        let ovpn = config(extra: "auth-user-pass")
        var credentials = TunnelCredentials(username: "bob", password: "bob pass")
        let asked = try XCTUnwrap(failedLogin(ovpn, given: credentials))
        let challenge = try XCTUnwrap(asked.challenge)
        XCTAssertEqual(challenge.text, "Enter the code from your token")
        XCTAssertEqual(challenge.state, "e2e-state-1")
        XCTAssertEqual(challenge.username, "bob")
        XCTAssertTrue(challenge.echo)
        XCTAssertNil(asked.rejected)

        credentials.challengeResponse = "777888"
        credentials.challengeState = challenge.state
        _ = try connect(ovpn, given: credentials)
    }

    func testHostileChallengeUsernameIsRefused() throws {
        // The server's CRV1 challenge carries a 300-byte username ending in " verb 11 ;": it
        // must end the attempt as malformed, and no management line may carry it.
        let (run, result) = try start(config(extra: "auth-user-pass"),
                                      given: TunnelCredentials(username: "mallory", password: "mallory pass"))
        guard case .failure(let error) = result else { return XCTFail("expected the login to fail") }
        XCTAssertFalse(error is CredentialsNeededError, "no prompt for a malformed challenge")
        XCTAssertTrue(error.localizedDescription.contains("malformed"), error.localizedDescription)
        XCTAssertFalse(run.process.isRunning)
        let log = clientLog(run)
        XCTAssertTrue(log.contains("e2e-state-2"), "the server did send the challenge")
        let commands = log.components(separatedBy: "\n").filter { $0.contains("MANAGEMENT: CMD") }
        XCTAssertFalse(commands.contains { $0.contains("AAAAAAAAAA") || $0.contains("verb") }, commands.joined(separator: "\n"))
        XCTAssertTrue(commands.allSatisfy { $0.utf8.count < 200 })
    }

    func testRuntimeQuestionWithoutAnswer() throws {
        // What the config check cannot foresee (an encrypted <pkcs12>, say) is reported when
        // openvpn asks: here the check is skipped to make openvpn ask for a password.
        let ovpn = config(extra: "auth-user-pass")
        let failure = try XCTUnwrap(failedLogin(ovpn, given: TunnelCredentials(), skipCheck: true))
        XCTAssertEqual(failure, CredentialRequest(username: true, password: true))
    }

    func testReconnectsAreAnsweredFromMemory() throws {
        // auth-nocache: openvpn forgets the password after each use and asks again on restart.
        let ovpn = config(extra: "auth-user-pass")
        let up = try connect(ovpn, given: TunnelCredentials(username: "alice", password: #"correct "horse" \ battery"#))
        XCTAssertEqual(up.management.answeredCount, 1)
        try restartAndWait(up, untilAnswered: 2)
        XCTAssertNil(up.management.problem)
        XCTAssertTrue(up.process.isRunning)
    }

    func testRestartedHelperCannotAnswerEnteredCredentials() throws {
        // The helper restarts (its management connection drops) while openvpn runs on; a new
        // helper attaches without what the user entered. When openvpn asks again, that is a
        // problem the engine acts on (by disconnecting) instead of leaving openvpn waiting.
        let ovpn = config(extra: "auth-user-pass")
        let up = try connect(ovpn, given: TunnelCredentials(username: "alice", password: #"correct "horse" \ battery"#))
        up.management.close()
        let adopted = OpenVPNManagement(socketPath: up.managementPath, credentials: TunnelCredentials(),
                                        alreadyConnected: true)
        try adopted.connect(deadline: Date().addingTimeInterval(5), isAlive: { up.process.isRunning })
        adopted.start()
        running.append((up.process, adopted))
        var reported: OpenVPNManagement.Problem?
        let gotProblem = expectation(description: "problem reported")
        adopted.onProblem { problem in
            reported = problem
            gotProblem.fulfill()
        }
        kill(up.process.processIdentifier, SIGUSR1)
        wait(for: [gotProblem], timeout: 20)
        XCTAssertEqual(reported, .needs(CredentialRequest(username: true, password: true)))
    }

    func testServerNamesAreWrittenAsAddresses() throws {
        // What "Block Traffic Outside the Tunnel" relies on: openvpn gets the server as the
        // address the helper looked up and connects there, the address the rules let through.
        let ovpn = config(server: "localhost", extra: "proto udp4\nauth-user-pass")
        let up = try connect(ovpn, given: TunnelCredentials(username: "alice", password: #"correct "horse" \ battery"#))
        let runtime = try String(contentsOfFile: up.runDir + "/openvpn.conf", encoding: .utf8)
        XCTAssertTrue(runtime.contains("\nremote 127.0.0.1 \(port)\n"))
        XCTAssertFalse(runtime.contains("localhost"))
        let routeUp = try String(contentsOfFile: up.runDir + "/route-up.env", encoding: .utf8)
        XCTAssertTrue(routeUp.contains("trusted_ip=127.0.0.1"))
        // Only what openvpn was given (udp4: no ::1 for localhost).
        XCTAssertEqual(OpenVPN.endpoints(runtime: try OpenVPNConfig.parse(runtime), connectedTo: "127.0.0.1"),
                       ["127.0.0.1"])
    }

    func testPushedSplitDNSReachesTheHook() throws {
        // The test server pushes `dns server 1 … resolve-domains`; what openvpn's dns-up hook
        // gets must come out as split DNS.
        let up = try connect(config(extra: "auth-user-pass"),
                             given: TunnelCredentials(username: "alice", password: #"correct "horse" \ battery"#))
        let envPath = up.runDir + "/dns-up.env"
        for _ in 0..<200 where !FileManager.default.fileExists(atPath: envPath) { usleep(10_000) }
        let text = try String(contentsOfFile: envPath, encoding: .utf8)
        var vars: [String: String] = [:]
        for line in text.split(separator: "\n") {
            let parts = line.split(separator: "=", maxSplits: 1).map(String.init)
            if parts.count == 2 { vars[parts[0]] = parts[1] }
        }
        let settings = try XCTUnwrap(OpenVPN.dnsSettings(from: vars))
        XCTAssertEqual(settings.resolver, .init(servers: ["10.99.0.53"], matchDomains: ["corp.e2e.test", "lab.e2e.test"]))
        XCTAssertEqual(settings.searchDomains, ["corp.e2e.test"])
    }

    func testControlChannelKeyExchangeIsRead() throws {
        // Both ends are the bundled openvpn with OpenSSL 3.5, which offers X25519MLKEM768 first.
        let alice = TunnelCredentials(username: "alice", password: #"correct "horse" \ battery"#)
        let hybrid = try connect(config(extra: "auth-user-pass"), given: alice)
        let channel = try XCTUnwrap(waitForControlChannel(hybrid.management), clientLog(hybrid))
        XCTAssertEqual(channel.tlsVersion, "TLSv1.3")
        XCTAssertEqual(channel.keyAgreement, "X25519MLKEM768")
        XCTAssertEqual(channel.keyExchange, .postQuantumHybrid)
        XCTAssertNotNil(channel.cipher)

        // A client that allows only a classic group.
        let classic = try connect(config(extra: "auth-user-pass\ntls-groups X25519"), given: alice)
        let classicChannel = try XCTUnwrap(waitForControlChannel(classic.management), clientLog(classic))
        XCTAssertEqual(classicChannel.keyExchange, .classic, classicChannel.keyAgreement ?? "no group")

        // Below verb 2 openvpn does not print it: unknown, not a guess.
        let quiet = try connect(config(extra: "auth-user-pass\nverb 1"), given: alice)
        XCTAssertNil(waitForControlChannel(quiet.management, timeout: 1))
    }

    private func waitForControlChannel(_ management: OpenVPNManagement, timeout: TimeInterval = 5) -> ControlChannelInfo? {
        let deadline = Date().addingTimeInterval(timeout)
        while Date() < deadline {
            if let channel = management.controlChannel { return channel }
            usleep(20_000)
        }
        return nil
    }

    // MARK: - Driving openvpn like the helper does

    private struct Running {
        let process: Process
        let management: OpenVPNManagement
        let managementPath: String
        let runDir: String
    }

    private func config(key: String = "client.key", server: String = "127.0.0.1", extra: String) -> String {
        func pem(_ file: String) -> String {
            (try? String(contentsOfFile: dir + "/" + file, encoding: .utf8))?
                .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        }
        return """
        client
        dev tun
        proto udp
        remote \(server) \(port)
        nobind
        remote-cert-tls server
        verify-x509-name e2e-server name
        auth-nocache
        connect-retry 1
        verb 3
        <ca>
        \(pem("ca.crt"))
        </ca>
        <cert>
        \(pem("client.crt"))
        </cert>
        <key>
        \(pem(key))
        </key>
        \(extra)
        """
    }

    /// What the helper would answer `up` with before starting anything; nil if nothing is missing.
    private func neededBeforeStart(_ ovpn: String, given: TunnelCredentials?) throws -> CredentialRequest? {
        do {
            _ = try Engine.credentials(for: OpenVPNConfig.parse(ovpn), given: given)
            return nil
        } catch let needed as CredentialsNeededError {
            return needed.request
        }
    }

    /// Starts openvpn the way `Engine.upOpenVPN` does (plus `--dev null`), waits for it.
    private func start(_ ovpn: String, given: TunnelCredentials?, skipCheck: Bool = false) throws -> (Running, Result<Void, Error>) {
        let parsed = try OpenVPNConfig.parse(ovpn)
        let credentials = skipCheck ? (given ?? TunnelCredentials()) : try Engine.credentials(for: parsed, given: given)
        // Short: openvpn cuts the management socket path at 104 bytes (sun_path).
        let runDir = dir + "/r-" + UUID().uuidString.prefix(8)
        try FileManager.default.createDirectory(atPath: runDir, withIntermediateDirectories: true)
        let configPath = runDir + "/openvpn.conf"
        // Servers written as looked-up addresses, as the helper does.
        try parsed.runtimeConfig(resolvedHosts: OpenVPN.resolveHosts(parsed, deadline: 4))
            .write(toFile: configPath, atomically: true, encoding: .utf8)
        // The hook records each call's environment, as the helper's hook does in JSON.
        let hook = runDir + "/hook.sh"
        // Written whole and renamed into place, so a check never reads a half-written file.
        try "#!/bin/sh\nenv > \"\(runDir)/$script_type.env.tmp\" && mv \"\(runDir)/$script_type.env.tmp\" \"\(runDir)/$script_type.env\"\n"
            .write(toFile: hook, atomically: true, encoding: .utf8)
        chmod(hook, 0o755)
        let managementPath = runDir + "/mgmt"

        let process = Process()
        process.executableURL = URL(fileURLWithPath: openvpn)
        process.arguments = OpenVPN.arguments(configPath: configPath, hook: hook, statusPath: runDir + "/status",
                                              managementPath: managementPath) + ["--dev", "null"]
        let log = FileHandle(forWritingAtPath: runDir + "/client.log")
            ?? { FileManager.default.createFile(atPath: runDir + "/client.log", contents: nil)
                 return FileHandle(forWritingAtPath: runDir + "/client.log")! }()
        process.standardOutput = log
        process.standardError = log
        process.standardInput = FileHandle.nullDevice
        try process.run()

        let management = OpenVPNManagement(socketPath: managementPath, credentials: credentials,
                                           usernameOnly: parsed.asksUsernameOnly)
        running.append((process, management))
        let handle = Running(process: process, management: management, managementPath: managementPath, runDir: runDir)
        do {
            try management.connect(deadline: Date().addingTimeInterval(5), isAlive: { process.isRunning })
            management.start()
            _ = try OpenVPN.awaitConnection(process: process, management: management, timeout: 20,
                                            server: "the test server", stop: stop,
                                            connected: { FileManager.default.fileExists(atPath: runDir + "/route-up.env") ? true : nil })
            return (handle, .success(()))
        } catch {
            return (handle, .failure(error))
        }
    }

    private func connect(_ ovpn: String, given: TunnelCredentials?, file: StaticString = #filePath,
                         line: UInt = #line) throws -> Running {
        let (run, result) = try start(ovpn, given: given)
        if case .failure(let error) = result {
            XCTFail("expected to connect: \(error.localizedDescription)\n\(clientLog(run))", file: file, line: line)
            throw error
        }
        return run
    }

    /// The request a failed login reports; nil (and a test failure) if it connected.
    private func failedLogin(_ ovpn: String, given: TunnelCredentials?, skipCheck: Bool = false,
                             file: StaticString = #filePath, line: UInt = #line) throws -> CredentialRequest? {
        let (run, result) = try start(ovpn, given: given, skipCheck: skipCheck)
        switch result {
        case .success:
            XCTFail("expected the login to fail", file: file, line: line)
            return nil
        case .failure(let error as CredentialsNeededError):
            XCTAssertFalse(run.process.isRunning, "openvpn is stopped", file: file, line: line)
            return error.request
        case .failure(let error):
            XCTFail("unexpected error: \(error.localizedDescription)\n\(clientLog(run))", file: file, line: line)
            return nil
        }
    }

    /// SIGUSR1 makes openvpn reconnect from scratch; waits for its next route-up.
    private func restartAndWait(_ run: Running, untilAnswered count: Int) throws {
        try? FileManager.default.removeItem(atPath: run.runDir + "/route-up.env")
        kill(run.process.processIdentifier, SIGUSR1)
        _ = try OpenVPN.awaitConnection(process: run.process, management: run.management, timeout: 20,
                                        server: "the test server", stop: stop,
                                        connected: { FileManager.default.fileExists(atPath: run.runDir + "/route-up.env") ? true : nil })
        XCTAssertEqual(run.management.answeredCount, count)
    }

    private func stop(_ pid: Int32) {
        kill(pid, SIGTERM)
        for _ in 0..<300 where kill(pid, 0) == 0 { usleep(10_000) }
        if kill(pid, 0) == 0 { kill(pid, SIGKILL) }
    }

    private func clientLog(_ run: Running) -> String {
        (try? String(contentsOfFile: run.runDir + "/client.log", encoding: .utf8)) ?? ""
    }
}
