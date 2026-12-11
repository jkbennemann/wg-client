import XCTest
@testable import Shared

/// Saved credentials bound to the config they were entered for, the app's sign-in steps,
/// and the limits on what reaches openvpn's management interface from a config.
final class SignInTests: XCTestCase {
    private let ca = "<ca>\n-----BEGIN CERTIFICATE-----\nMIIBszCCAVmgAwIBAgIUQ0FBQUFB\n-----END CERTIFICATE-----\n</ca>"

    private func config(_ body: String) throws -> OpenVPNConfig {
        try OpenVPNConfig.parse("client\ndev tun\n" + body + "\n")
    }

    func testFingerprintFollowsTheServerNotTheClient() throws {
        let base = try config("remote vpn.example.test 1194\nverify-x509-name vpn.example.test name\nauth-user-pass\n" + ca)
        let print = base.serverFingerprint
        XCTAssertEqual(print.count, 64)
        // The client side, logging and the like do not count.
        XCTAssertEqual(try config("remote vpn.example.test 1194\nverify-x509-name vpn.example.test name\nauth-user-pass\nverb 4\n"
            + ca + "\n<cert>\n-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n</cert>").serverFingerprint, print)
        // Another server, CA, name check or proxy does.
        for changed in ["remote evil.example.test 1194\nverify-x509-name vpn.example.test name\nauth-user-pass\n" + ca,
                        "remote vpn.example.test 1195\nverify-x509-name vpn.example.test name\nauth-user-pass\n" + ca,
                        "remote vpn.example.test 1194\nverify-x509-name evil name\nauth-user-pass\n" + ca,
                        "remote vpn.example.test 1194\nverify-x509-name vpn.example.test name\nauth-user-pass\n"
                            + ca.replacingOccurrences(of: "QUFB", with: "QkJC"),
                        "remote vpn.example.test 1194\nverify-x509-name vpn.example.test name\nauth-user-pass\nhttp-proxy p.test 3128\n" + ca,
                        "remote vpn.example.test 1194\nverify-x509-name vpn.example.test name\nauth-user-pass\n" + ca
                            + "\n<tls-crypt>\n-----BEGIN OpenVPN Static key V1-----\nAB\n-----END OpenVPN Static key V1-----\n</tls-crypt>"] {
            XCTAssertNotEqual(try config(changed).serverFingerprint, print, changed)
        }
    }

    func testEmbeddedCredentialsWithinLimits() throws {
        let overlong = String(repeating: "A", count: 1008) + " verb 11 ;"
        XCTAssertThrowsError(try config("remote a.test\n<auth-user-pass>\n\(overlong)\npw\n</auth-user-pass>"))
        XCTAssertThrowsError(try config("remote a.test\n<auth-user-pass>\nalice\n\(String(repeating: "p", count: 128))\n</auth-user-pass>"))
        XCTAssertThrowsError(try config("remote a.test\n<auth-user-pass>\nali\tce\npw\n</auth-user-pass>"))
        XCTAssertThrowsError(try config("remote a.test\n<auth-user-pass>\n\npw\n</auth-user-pass>"))
        XCTAssertNoThrow(try config("remote a.test\n<auth-user-pass>\n\(String(repeating: "u", count: 127))\npw\n</auth-user-pass>"))
    }

    func testServerCountIsCapped() throws {
        let many = (1...OpenVPNConfig.maxConnectHosts).map { "remote s\($0).example.test 1194" }.joined(separator: "\n")
        XCTAssertNoThrow(try config(many + "\nremote s1.example.test 443"), "the same name twice counts once")
        XCTAssertThrowsError(try config(many + "\nremote one-more.example.test")) { error in
            XCTAssertTrue(error.localizedDescription.contains("at most"))
        }
    }

    // MARK: - SignInFlow

    private let needsLogin = CredentialsNeededError(CredentialRequest(username: true, password: true, serverFingerprint: "F1"))

    func testSavedCredentialsAreUsedOnlyForTheirConfig() {
        let saved = SavedCredentials(username: "alice", password: "pw", serverFingerprint: "F1")
        var flow = SignInFlow()
        XCTAssertEqual(flow.next(after: needsLogin, saved: saved, deleteSaved: { XCTFail("kept") }), .retry)
        XCTAssertEqual(flow.credentials, TunnelCredentials(username: "alice", password: "pw"))
        XCTAssertNil(flow.toSave, "already saved")

        // The config changed (another server or CA): asked, with the username filled in, never sent unasked.
        var changed = SignInFlow()
        let other = CredentialsNeededError(CredentialRequest(username: true, password: true, serverFingerprint: "F2"))
        guard case let .ask(fields, prefill, note, rememberDefault) = changed.next(after: other, saved: saved, deleteSaved: {}) else {
            return XCTFail("must ask")
        }
        XCTAssertTrue(fields.username && fields.password)
        XCTAssertEqual(prefill, TunnelCredentials(username: "alice"))
        XCTAssertTrue(note?.contains("changed") ?? false)
        XCTAssertTrue(rememberDefault)
        XCTAssertNil(changed.credentials, "the saved password is not sent")

        // Items saved without a fingerprint are never used unasked either.
        var legacy = SignInFlow()
        if case .retry = legacy.next(after: needsLogin, saved: SavedCredentials(username: "a", password: "p"), deleteSaved: {}) {
            XCTFail("an item without a fingerprint was used")
        }
    }

    func testRejectedCredentialsAreDroppedAndAskedAgain() {
        var flow = SignInFlow()
        _ = flow.next(after: needsLogin, saved: SavedCredentials(username: "alice", password: "old", serverFingerprint: "F1"),
                      deleteSaved: {})
        var deleted = false
        let rejected = CredentialsNeededError(CredentialRequest(username: true, password: true, rejected: .credentials,
                                                                serverFingerprint: "F1"))
        guard case let .ask(fields, prefill, note, _) = flow.next(after: rejected, saved: nil, deleteSaved: { deleted = true }) else {
            return XCTFail("must ask")
        }
        XCTAssertTrue(deleted)
        XCTAssertTrue(fields.username && fields.password)
        XCTAssertEqual(prefill, TunnelCredentials(username: "alice"))
        XCTAssertNotNil(note)
    }

    func testRememberSurvivesAChallengeOnlyPrompt() {
        // CRV1: the password prompt offers "Remember", the server's question that follows does not.
        var flow = SignInFlow()
        guard case let .ask(fields, _, _, _) = flow.next(after: needsLogin, saved: nil, deleteSaved: {}) else { return XCTFail() }
        flow.answered(TunnelCredentials(username: "bob", password: "pw"), remember: true, fields: fields)
        let challenge = CredentialsNeededError(CredentialRequest(
            challenge: .init(text: "Code?", echo: true, state: "s1", username: "bob"), serverFingerprint: "F1"))
        guard case let .ask(challengeFields, _, note, _) = flow.next(after: challenge, saved: nil, deleteSaved: {}) else {
            return XCTFail()
        }
        XCTAssertTrue(note?.contains("bob") ?? false, "the server's username is shown")
        var answer = flow.credentials!
        answer.challengeResponse = "123"
        answer.challengeState = "s1"
        flow.answered(answer, remember: false, fields: challengeFields)
        XCTAssertTrue(flow.remember)
        XCTAssertEqual(flow.toSave, SavedCredentials(username: "bob", password: "pw", serverFingerprint: "F1"),
                       "saved without the response, bound to the config")
    }
}
