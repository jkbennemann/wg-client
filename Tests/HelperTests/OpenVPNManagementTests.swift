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

    func testAnswersPasswordsBase64EncodedAndUsernamesQuoted() {
        var responder = Responder(credentials: TunnelCredentials(username: #"a "b" \c"#, password: "pw"),
                                  usernameOnly: false, connected: false)
        let outcome = responder.respond(to: .need(type: "Auth", what: "username/password", staticChallenge: nil))
        XCTAssertEqual(outcome.commands, [#"username "Auth" "a \"b\" \\c""#, #"password "Auth""#, "cHc=", "END"])
        XCTAssertNil(outcome.problem)
        XCTAssertEqual(responder.answered, 1)

        // Long values are split into lines openvpn reads (at most 1024 bytes each).
        let long = Responder.password(type: "Private Key", String(repeating: "x", count: 200))
        XCTAssertEqual(long.first, #"password "Private Key""#)
        XCTAssertEqual(long.last, "END")
        XCTAssertTrue(long.dropFirst().dropLast().allSatisfy { $0.count <= 64 })
        XCTAssertEqual(Data(base64Encoded: long.dropFirst().dropLast().joined()), Data(String(repeating: "x", count: 200).utf8))
    }

    func testStaticChallengeFormats() {
        let credentials = TunnelCredentials(username: "u", password: "bar", challengeResponse: "8675309")
        var scrv1 = Responder(credentials: credentials, usernameOnly: false, connected: false)
        let packed = scrv1.respond(to: .need(type: "Auth", what: "username/password", staticChallenge: (1, "PIN")))
        // The example from management-notes.txt: SCRV1:YmFy:ODY3NTMwOQ==
        XCTAssertEqual(Data(base64Encoded: packed.commands[2]).map { String(decoding: $0, as: UTF8.self) },
                       "SCRV1:YmFy:ODY3NTMwOQ==")
        var concat = Responder(credentials: credentials, usernameOnly: false, connected: false)
        let joined = concat.respond(to: .need(type: "Auth", what: "username/password", staticChallenge: (2, "PIN")))
        XCTAssertEqual(Data(base64Encoded: joined.commands[2]).map { String(decoding: $0, as: UTF8.self) }, "bar8675309")

        var unanswered = Responder(credentials: TunnelCredentials(username: "u", password: "bar"),
                                   usernameOnly: false, connected: false)
        let missing = unanswered.respond(to: .need(type: "Auth", what: "username/password", staticChallenge: (0, "PIN")))
        XCTAssertEqual(missing.problem, .needs(CredentialRequest(challenge: .init(text: "PIN", echo: false))))
        XCTAssertTrue(missing.commands.isEmpty)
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
        let both = responder.respond(to: .need(type: "Auth", what: "username/password", staticChallenge: nil))
        XCTAssertEqual(Data(base64Encoded: both.commands[2]).map { String(decoding: $0, as: UTF8.self) }, "[[BLANK]]")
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

        // openvpn's fatal error for an undecodable key counts as a wrong passphrase once one was sent.
        let fatal = Message.fatal("Error: private key password verification failed")
        var noKey = Responder(credentials: TunnelCredentials(privateKeyPassphrase: "k"), usernameOnly: false, connected: false)
        XCTAssertNil(noKey.respond(to: fatal).problem)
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
        let first = responder.respond(to: .need(type: "Auth", what: "username/password", staticChallenge: nil))
        XCTAssertEqual(Data(base64Encoded: first.commands[2]).map { String(decoding: $0, as: UTF8.self) },
                       "CRV1::Om01u7Fh4LrGBS7uh0SWmzwabUiGiW6l::8675309")
        // Later questions (a reconnect) get the password; the response was for one login.
        let later = responder.respond(to: .need(type: "Auth", what: "username/password", staticChallenge: nil))
        XCTAssertEqual(later.commands[2], "cA==")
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
