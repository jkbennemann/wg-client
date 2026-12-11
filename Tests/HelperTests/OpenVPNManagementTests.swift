import XCTest
import Shared
@testable import wireguard_client_helper

/// The management protocol as `OpenVPNManagement` reads and answers it, without openvpn
/// (the end-to-end run in scripts/dev/openvpn-e2e covers the real thing).
final class OpenVPNManagementTests: XCTestCase {
    typealias Message = OpenVPNManagement.Message
    typealias Responder = OpenVPNManagement.Responder

    func testParse() {
        XCTAssertEqual(Message.parse(">PASSWORD:Need 'Auth' username/password"),
                       .need(type: "Auth", what: "username/password", staticChallenge: nil))
        XCTAssertEqual(Message.parse(">PASSWORD:Need 'Auth' username/password UN:YWxpY2U= SC:3,Enter PIN, then OK"),
                       .need(type: "Auth", what: "username/password", staticChallenge: (3, "Enter PIN, then OK")))
        XCTAssertEqual(Message.parse(">PASSWORD:Need 'Private Key' password"),
                       .need(type: "Private Key", what: "password", staticChallenge: nil))
        XCTAssertEqual(Message.parse(">PASSWORD:Verification Failed: 'Auth'"),
                       .verificationFailed(type: "Auth", reason: nil))
        XCTAssertEqual(Message.parse(">PASSWORD:Verification Failed: 'Auth' ['CRV1:R,E:abc:Ym9i:Code?']"),
                       .verificationFailed(type: "Auth", reason: "CRV1:R,E:abc:Ym9i:Code?"))
        XCTAssertEqual(Message.parse(">STATE:1708,CONNECTED,SUCCESS,10.8.0.2,1.2.3.4,1194,,"), .state("CONNECTED"))
        XCTAssertEqual(Message.parse(">FATAL:Cannot load private key"), .fatal("Cannot load private key"))
        XCTAssertEqual(Message.parse(">PASSWORD:Auth-Token:secret"), .other)
        XCTAssertEqual(Message.parse("ERROR: password too long"), .error("password too long"))
    }

    private let userPass = Message.need(type: "Auth", what: "username/password", staticChallenge: nil)
    private let usernameAccepted = Message.success("'Auth' username entered, but not yet verified")

    /// Answers `need`, then openvpn's acceptance of the username; all commands sent.
    private func login(_ responder: inout Responder, _ need: Message) -> [String] {
        responder.respond(to: need).commands + responder.respond(to: usernameAccepted).commands
    }

    /// The value of `password "<type>" "<value>"`, unescaped.
    private func passwordValue(_ command: String) -> String? {
        guard command.hasPrefix("password "), let open = command.dropFirst(9).firstIndex(of: " ") else { return nil }
        let quoted = command[command.index(after: open)...]
        guard quoted.hasPrefix("\""), quoted.hasSuffix("\"") else { return nil }
        return String(quoted.dropFirst().dropLast())
            .replacingOccurrences(of: "\\\"", with: "\"").replacingOccurrences(of: "\\\\", with: "\\")
    }

    func testPasswordFollowsTheAcceptedUsername() {
        var responder = Responder(credentials: TunnelCredentials(username: #"a "b" \c"#, password: #"p "w" \x"#),
                                  usernameOnly: false, connected: false)
        // The username alone first: nothing openvpn did not ask for goes out yet.
        let first = responder.respond(to: userPass)
        XCTAssertEqual(first.commands, [#"username "Auth" "a \"b\" \\c""#])
        XCTAssertNil(first.problem)
        XCTAssertEqual(responder.answered, 1)
        XCTAssertEqual(responder.respond(to: usernameAccepted).commands, [#"password "Auth" "p \"w\" \\x""#])
        XCTAssertTrue(responder.respond(to: usernameAccepted).commands.isEmpty, "sent once")

        // A refused username: no password, and a problem.
        var refused = Responder(credentials: TunnelCredentials(username: "u", password: "p"), usernameOnly: false, connected: false)
        _ = refused.respond(to: userPass)
        let error = refused.respond(to: .error("no username is currently needed at this time"))
        XCTAssertTrue(error.commands.isEmpty)
        XCTAssertNotNil(error.problem)
        XCTAssertTrue(refused.respond(to: usernameAccepted).commands.isEmpty)
    }

    func testStaticChallengeFormats() {
        let credentials = TunnelCredentials(username: "u", password: "bar", challengeResponse: "8675309")
        var scrv1 = Responder(credentials: credentials, usernameOnly: false, connected: false)
        let packed = login(&scrv1, .need(type: "Auth", what: "username/password", staticChallenge: (1, "PIN")))
        // The example from management-notes.txt.
        XCTAssertEqual(passwordValue(packed[1]), "SCRV1:YmFy:ODY3NTMwOQ==")
        var concat = Responder(credentials: credentials, usernameOnly: false, connected: false)
        let joined = login(&concat, .need(type: "Auth", what: "username/password", staticChallenge: (2, "PIN")))
        XCTAssertEqual(passwordValue(joined[1]), "bar8675309")

        var unanswered = Responder(credentials: TunnelCredentials(username: "u", password: "bar"),
                                   usernameOnly: false, connected: false)
        let missing = unanswered.respond(to: .need(type: "Auth", what: "username/password", staticChallenge: (0, "PIN")))
        XCTAssertEqual(missing.problem, .needs(CredentialRequest(challenge: .init(text: "PIN", echo: false))))
        XCTAssertTrue(missing.commands.isEmpty)
    }

    func testValuesBeyondTheLimitsAreNeverSent() {
        // Whatever the source (a server's CRV1 username, an embedded block, a typed value),
        // nothing goes out that is too long or holds a control character, so no command line
        // can overflow openvpn's 1024-byte buffer into a second command.
        let overlong = String(repeating: "A", count: 1008) + "\nverb 11 ;"
        for credentials in [TunnelCredentials(username: overlong, password: "p"),
                            TunnelCredentials(username: String(repeating: "\"", count: 128), password: "p"),
                            TunnelCredentials(username: "u", password: String(repeating: "x", count: 128)),
                            TunnelCredentials(username: "u\tv", password: "p"),
                            TunnelCredentials(username: "u", password: "p\u{7F}")] {
            var responder = Responder(credentials: credentials, usernameOnly: false, connected: false)
            let commands = login(&responder, userPass)
            XCTAssertTrue(commands.isEmpty, "\(commands)")
            XCTAssertNotNil(responder.respond(to: userPass).problem)
        }
        var key = Responder(credentials: TunnelCredentials(privateKeyPassphrase: String(repeating: "k", count: 200)),
                            usernameOnly: false, connected: false)
        XCTAssertTrue(key.respond(to: .need(type: "Private Key", what: "password", staticChallenge: nil)).commands.isEmpty)
        // SCRV1 packing can push a value over the limit; then nothing goes out either.
        var packed = Responder(credentials: TunnelCredentials(username: "u", password: String(repeating: "p", count: 95),
                                                             challengeResponse: "123456"),
                               usernameOnly: false, connected: false)
        XCTAssertTrue(login(&packed, .need(type: "Auth", what: "username/password", staticChallenge: (0, "PIN"))).isEmpty)

        // The longest values allowed stay far below the line buffer, even fully escaped.
        let longest = String(repeating: "\"", count: CredentialLimits.maxBytes)
        let command = Responder.command("password", type: "Private Key", longest)
        XCTAssertNotNil(command)
        XCTAssertLessThan(command!.utf8.count + 1, 1024)
    }

    func testMissingAnswersAreProblems() {
        var responder = Responder(credentials: TunnelCredentials(), usernameOnly: false, connected: true)
        XCTAssertEqual(responder.respond(to: .need(type: "Private Key", what: "password", staticChallenge: nil)).problem,
                       .needs(CredentialRequest(privateKeyPassphrase: true)))
        XCTAssertEqual(responder.respond(to: .need(type: "Auth", what: "username", staticChallenge: nil)).problem,
                       .needs(CredentialRequest(username: true)))
        if case .unsupported? = responder.respond(to: .need(type: "HTTP Proxy", what: "username/password", staticChallenge: nil)).problem {
        } else { XCTFail("proxy credentials are not answered") }
        if case .unsupported? = responder.respond(to: .needOther(">NEED-OK:Need 'token-insertion-request' confirmation")).problem {
        } else { XCTFail("NEED-OK is not answered") }
    }

    func testUsernameOnly() {
        var responder = Responder(credentials: TunnelCredentials(username: "u"), usernameOnly: true, connected: false)
        XCTAssertEqual(responder.respond(to: .need(type: "Auth", what: "username", staticChallenge: nil)).commands,
                       [#"username "Auth" "u""#])
        // Asked before the version handshake, openvpn wants a password too: an empty one.
        let both = login(&responder, userPass)
        XCTAssertEqual(passwordValue(both[1]), "[[BLANK]]")
    }

    func testRejections() {
        var connecting = Responder(credentials: TunnelCredentials(username: "u", password: "p"),
                                   usernameOnly: false, connected: false)
        XCTAssertEqual(connecting.respond(to: .verificationFailed(type: "Auth", reason: "account locked")).problem,
                       .rejected(CredentialRequest(username: true, password: true, rejected: .credentials,
                                                   serverMessage: "account locked")))
        XCTAssertEqual(connecting.respond(to: .verificationFailed(type: "Private Key", reason: nil)).problem,
                       .rejected(CredentialRequest(privateKeyPassphrase: true, rejected: .privateKeyPassphrase)))
        XCTAssertNil(connecting.respond(to: .verificationFailed(type: "Auth", reason: "TEMP try later")).problem)

        // openvpn's fatal error for an undecodable key counts as a wrong passphrase once one
        // was sent, and only that exact message (no server text can make it up).
        let fatal = Message.fatal("Error: private key password verification failed")
        var noKey = Responder(credentials: TunnelCredentials(privateKeyPassphrase: "k"), usernameOnly: false, connected: false)
        XCTAssertNil(noKey.respond(to: fatal).problem)
        _ = noKey.respond(to: .need(type: "Private Key", what: "password", staticChallenge: nil))
        XCTAssertNil(noKey.respond(to: .fatal("Options error: Error: private key password verification failed")).problem)
        XCTAssertNil(noKey.respond(to: .fatal("AUTH: Error: private key password verification failed!")).problem)
        _ = noKey.respond(to: .need(type: "Private Key", what: "password", staticChallenge: nil))
        XCTAssertEqual(noKey.respond(to: fatal).problem,
                       .rejected(CredentialRequest(privateKeyPassphrase: true, rejected: .privateKeyPassphrase)))

        // Once connected, one rejection is an expired auth token; a second in a row is not.
        var connected = Responder(credentials: TunnelCredentials(username: "u", password: "p"),
                                  usernameOnly: false, connected: true)
        XCTAssertNil(connected.respond(to: .verificationFailed(type: "Auth", reason: nil)).problem)
        XCTAssertFalse(connected.respond(to: .need(type: "Auth", what: "username/password", staticChallenge: nil)).commands.isEmpty)
        _ = connected.respond(to: .state("CONNECTED"))
        XCTAssertNil(connected.respond(to: .verificationFailed(type: "Auth", reason: nil)).problem, "reset by the login")
        XCTAssertNotNil(connected.respond(to: .verificationFailed(type: "Auth", reason: nil)).problem)
    }

    func testDynamicChallenge() throws {
        let challenge = try XCTUnwrap(Responder.dynamicChallenge("CRV1:R,E:Om01u7Fh4LrGBS7uh0SWmzwabUiGiW6l:Y3Ix:Please enter token PIN: now"))
        XCTAssertEqual(challenge, .init(text: "Please enter token PIN: now", echo: true,
                                        state: "Om01u7Fh4LrGBS7uh0SWmzwabUiGiW6l", username: "cr1"))
        XCTAssertNil(Responder.dynamicChallenge("CRV1:R"))

        var responder = Responder(credentials: TunnelCredentials(username: "cr1", password: "p", challengeResponse: "8675309",
                                                                 challengeState: "Om01u7Fh4LrGBS7uh0SWmzwabUiGiW6l"),
                                  usernameOnly: false, connected: false)
        let first = login(&responder, userPass)
        XCTAssertEqual(first[0], #"username "Auth" "cr1""#)
        XCTAssertEqual(passwordValue(first[1]), "CRV1::Om01u7Fh4LrGBS7uh0SWmzwabUiGiW6l::8675309")
        // Later questions (a reconnect) get the password; the response was for one login.
        let later = login(&responder, userPass)
        XCTAssertEqual(passwordValue(later[1]), "p")

        // The server picks the username and state that go back on a command line: an
        // overlong or odd one makes the challenge malformed, never a command.
        let overlong = Data((String(repeating: "A", count: 1008) + "\nverb 11 ;").utf8).base64EncodedString()
        XCTAssertNil(Responder.dynamicChallenge("CRV1:R,E:s1:\(overlong):Code?"))
        XCTAssertNil(Responder.dynamicChallenge("CRV1:R,E:s1:\(Data("a\tb".utf8).base64EncodedString()):Code?"))
        XCTAssertNil(Responder.dynamicChallenge("CRV1:R,E:\(String(repeating: "s", count: 65)):Y3Ix:Code?"))
        XCTAssertNil(Responder.dynamicChallenge("CRV1:R,E:s\"1:Y3Ix:Code?"))
        var malformed = Responder(credentials: TunnelCredentials(username: "u", password: "p"), usernameOnly: false, connected: false)
        let outcome = malformed.respond(to: .verificationFailed(type: "Auth", reason: "CRV1:R,E:s1:\(overlong):Code?"))
        if case .unsupported? = outcome.problem {} else { XCTFail("a malformed challenge ends the attempt") }
        XCTAssertTrue(outcome.commands.isEmpty)
    }

    func testErrorsAreNotLoggedVerbatim() {
        // openvpn echoes an unknown command in its ERROR reply.
        var responder = Responder(credentials: TunnelCredentials(), usernameOnly: false, connected: false)
        let outcome = responder.respond(to: .error("unknown command [s3cret], enter 'help' for more options"))
        XCTAssertFalse(outcome.log?.contains("s3cret") ?? false)
        XCTAssertEqual(Responder.describe(error: "password too long"), "password too long")
        XCTAssertEqual(Responder.sanitized("a\u{1B}[31mb\nc", limit: 4), "a[31")
    }

    func testCloseNeverTouchesAReusedDescriptor() throws {
        // The reader closes the socket when openvpn hangs up; a close() after that must not
        // shut down whatever now has the same descriptor number.
        var pair: [Int32] = [0, 0]
        XCTAssertEqual(socketpair(AF_UNIX, SOCK_STREAM, 0, &pair), 0)
        let management = OpenVPNManagement(socketPath: "/nonexistent", credentials: TunnelCredentials())
        management.attach(pair[0])
        management.start()
        Darwin.close(pair[1])  // openvpn goes away
        management.drain(timeout: 2)
        var reused: [Int32] = [0, 0]
        XCTAssertEqual(socketpair(AF_UNIX, SOCK_STREAM, 0, &reused), 0)
        defer { Darwin.close(reused[0]); Darwin.close(reused[1]) }
        management.close()
        // Still usable both ways, whether or not it got the old number.
        XCTAssertEqual(send(reused[0], "x", 1, 0), 1)
        var byte: UInt8 = 0
        XCTAssertEqual(recv(reused[1], &byte, 1, 0), 1)
        XCTAssertEqual(send(reused[1], "y", 1, 0), 1)
        XCTAssertEqual(recv(reused[0], &byte, 1, 0), 1)
    }

    func testCredentialCheckBeforeStarting() throws {
        let config = try OpenVPNConfig.parse("client\ndev tun\nremote x 1\nauth-user-pass\n<auth-user-pass>\nalice\n</auth-user-pass>\n")
        XCTAssertThrowsError(try Engine.credentials(for: config, given: nil)) { error in
            XCTAssertEqual((error as? CredentialsNeededError)?.request, CredentialRequest(password: true))
        }
        let merged = try Engine.credentials(for: config, given: TunnelCredentials(password: "pw"))
        XCTAssertEqual(merged, TunnelCredentials(username: "alice", password: "pw"))
        XCTAssertThrowsError(try Engine.credentials(for: config, given: TunnelCredentials(password: "a\nb")))
    }
}

/// Reading the control channel's key exchange from openvpn's real-time log.
final class OpenVPNControlChannelTests: XCTestCase {
    func testParseLogLines() {
        XCTAssertEqual(OpenVPNManagement.Message.parse(">LOG:1800000000,,Control Channel: TLSv1.3, key agreement: x25519"),
                       .log("Control Channel: TLSv1.3, key agreement: x25519"))
        XCTAssertEqual(OpenVPNManagement.Message.parse(">LOG:1800000000,I,Initialization Sequence Completed"),
                       .log("Initialization Sequence Completed"))
        XCTAssertEqual(OpenVPNManagement.Message.parse(">LOG:garbage"), .other)
    }

    func testLatestHandshakeWins() throws {
        var pair: [Int32] = [0, 0]
        XCTAssertEqual(socketpair(AF_UNIX, SOCK_STREAM, 0, &pair), 0)
        defer { Darwin.close(pair[1]) }
        let management = OpenVPNManagement(socketPath: "/nonexistent", credentials: TunnelCredentials())
        management.attach(pair[0])
        management.start()
        defer { management.close() }

        // Real-time log lines are asked for on attach.
        var received = [UInt8](repeating: 0, count: 256)
        let count = recv(pair[1], &received, received.count, 0)
        XCTAssertEqual(String(decoding: received[0..<max(count, 0)], as: UTF8.self), "version 6\nstate on\nlog on\n")

        func feed(_ lines: [String]) {
            let data = Array(lines.map { $0 + "\r\n" }.joined().utf8)
            XCTAssertEqual(send(pair[1], data, data.count, 0), data.count)
        }
        func waitFor(_ group: String?) {
            for _ in 0..<200 where management.controlChannel?.keyAgreement != group { usleep(5_000) }
        }

        XCTAssertNil(management.controlChannel, "nothing before a handshake (or at verb 1)")
        feed([">LOG:1800000000,,Control Channel: TLSv1.3, cipher TLSv1.3 TLS_AES_256_GCM_SHA384, peer certificate: "
              + "384 bits ECsecp384r1, signature: ecdsa-with-SHA384, peer temporary key: 253 bits X25519, peer signing "
              + "digest/type: ecdsa_secp384r1_sha384 ECDSA, key agreement: x25519"])
        waitFor("x25519")
        XCTAssertEqual(management.controlChannel?.keyExchange, .classic)

        // A renegotiation that got a hybrid group, then lines that are not openvpn's own:
        // a continuation line of a logged message has no ">LOG:" prefix, and history (log all)
        // is not asked for.
        feed([">LOG:1800003600,,Control Channel: TLSv1.3, cipher TLSv1.3 TLS_AES_256_GCM_SHA384, peer certificate: "
              + "384 bits ECsecp384r1, signature: ecdsa-with-SHA384, peer signing digest/type: ecdsa_secp384r1_sha384 "
              + "ECDSA, key agreement: X25519MLKEM768",
              "1800003601,,Control Channel: TLSv1.3, cipher TLSv1.3 TLS_AES_128_GCM_SHA256, key agreement: ffdhe2048",
              ">LOG:1800003602,I,PUSH: Received control message: 'Control Channel: TLSv1.3, key agreement: ffdhe2048'"])
        waitFor("X25519MLKEM768")
        usleep(50_000)
        XCTAssertEqual(management.controlChannel,
                       ControlChannelInfo(tlsVersion: "TLSv1.3", cipher: "TLS_AES_256_GCM_SHA384", keyAgreement: "X25519MLKEM768"))
        XCTAssertEqual(management.controlChannel?.keyExchange, .postQuantumHybrid)
    }
}
