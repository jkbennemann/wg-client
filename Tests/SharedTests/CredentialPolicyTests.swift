import XCTest
@testable import Shared

/// What a config asks to have entered (`credentialRequest`), what reaches openvpn's copy,
/// and how entered values are matched against a request.
final class CredentialPolicyTests: XCTestCase {
    private let base = """
    client
    dev tun
    remote vpn.example.test 1194
    <ca>
    -----BEGIN CERTIFICATE-----
    MIIBszCCAVmgAwIBAgIUQ0FBQUFB
    -----END CERTIFICATE-----
    </ca>
    """

    private func parse(_ extra: String) throws -> OpenVPNConfig {
        try OpenVPNConfig.parse(base + "\n" + extra + "\n")
    }

    func testNothingToEnter() throws {
        XCTAssertTrue(try parse("").credentialRequest.isEmpty)
        XCTAssertNil(try parse("").embeddedCredentials)
        // static-challenge alone means nothing: openvpn only asks it with a password.
        XCTAssertTrue(try parse("static-challenge \"PIN\" 1").credentialRequest.isEmpty)
    }

    func testPasswordPrompt() throws {
        let config = try parse("auth-user-pass")
        XCTAssertEqual(config.credentialRequest, CredentialRequest(username: true, password: true))
        XCTAssertTrue(try config.runtimeConfig().contains("\nauth-user-pass\n"))

        let usernameOnly = try parse("auth-user-pass username-only")
        XCTAssertEqual(usernameOnly.credentialRequest, CredentialRequest(username: true))
        XCTAssertTrue(usernameOnly.asksUsernameOnly)
        XCTAssertTrue(try usernameOnly.runtimeConfig().contains("\nauth-user-pass username-only\n"))
    }

    func testEmbeddedCredentialsStayOutOfTheRuntimeConfig() throws {
        let config = try parse("<auth-user-pass>\nalice\ns3cret pass\n</auth-user-pass>\nauth-nocache")
        XCTAssertTrue(config.credentialRequest.isEmpty)
        XCTAssertEqual(config.embeddedCredentials, TunnelCredentials(username: "alice", password: "s3cret pass"))
        let runtime = try config.runtimeConfig()
        XCTAssertFalse(runtime.contains("s3cret"))
        XCTAssertFalse(runtime.contains("<auth-user-pass>"))
        XCTAssertEqual(runtime.components(separatedBy: "auth-user-pass").count, 2, "exactly one auth-user-pass line")
        XCTAssertEqual(try OpenVPNConfig.parse(runtime).runtimeConfig(), runtime, "still a fixed point")

        // Username only: the password is asked for.
        let half = try parse("<auth-user-pass>\nalice\n</auth-user-pass>")
        XCTAssertEqual(half.credentialRequest, CredentialRequest(password: true))
        XCTAssertEqual(half.embeddedCredentials, TunnelCredentials(username: "alice", password: nil))

        // The last of option and block wins, as in openvpn.
        let promptLast = try parse("<auth-user-pass>\nalice\npw\n</auth-user-pass>\nauth-user-pass")
        XCTAssertEqual(promptLast.credentialRequest, CredentialRequest(username: true, password: true))
        XCTAssertNil(promptLast.embeddedCredentials)
    }

    func testPrivateKeyPassphrase() throws {
        func key(_ header: String) -> String {
            "<key>\n\(header)\nMIIBszCCAVmgAwIBAgIUQ0FBQUFB\n-----END X-----\n</key>"
        }
        XCTAssertFalse(try parse(key("-----BEGIN PRIVATE KEY-----")).credentialRequest.privateKeyPassphrase)
        XCTAssertTrue(try parse(key("-----BEGIN ENCRYPTED PRIVATE KEY-----")).credentialRequest.privateKeyPassphrase)
        XCTAssertTrue(try parse(key("-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,00"))
            .credentialRequest.privateKeyPassphrase)
        // askpass without a file asks even for a plain key, as openvpn does.
        XCTAssertEqual(try parse("askpass").credentialRequest, CredentialRequest(privateKeyPassphrase: true))
        XCTAssertTrue(try parse("askpass").runtimeConfig().contains("\naskpass\n"))
        XCTAssertThrowsError(try parse("askpass /etc/passphrase"))
    }

    func testStaticChallenge() throws {
        let config = try parse("auth-user-pass\nstatic-challenge \"Enter your PIN\" 1")
        XCTAssertEqual(config.credentialRequest.challenge, .init(text: "Enter your PIN", echo: true))
        XCTAssertTrue(try config.runtimeConfig().contains("static-challenge \"Enter your PIN\" 1"))
        XCTAssertEqual(try parse("auth-user-pass\nstatic-challenge Code 0 concat").credentialRequest.challenge,
                       .init(text: "Code", echo: false))

        // With embedded credentials only the response is asked for (openvpn would want it on a console).
        let embedded = try parse("<auth-user-pass>\nalice\npw\n</auth-user-pass>\nstatic-challenge PIN 0")
        XCTAssertEqual(embedded.credentialRequest, CredentialRequest(challenge: .init(text: "PIN", echo: false)))

        for bad in ["static-challenge", "static-challenge PIN", "static-challenge PIN yes",
                    "static-challenge PIN 2", "static-challenge PIN 1 base64"] {
            XCTAssertThrowsError(try parse("auth-user-pass\n" + bad), bad)
        }
        XCTAssertThrowsError(try parse("auth-user-pass username-only\nstatic-challenge PIN 1"))
    }

    func testAuthRetryInteractBecomesNointeract() throws {
        let config = try parse("auth-user-pass\nauth-retry interact")
        XCTAssertTrue(try config.runtimeConfig().contains("auth-retry nointeract"))
        XCTAssertEqual(config.warnings.count, 1)
    }

    func testMissing() {
        let request = CredentialRequest(username: true, password: true, privateKeyPassphrase: true,
                                        challenge: .init(text: "PIN", echo: false))
        XCTAssertEqual(request.missing(given: nil), request)
        let all = TunnelCredentials(username: "u", password: "", privateKeyPassphrase: "k", challengeResponse: "1")
        XCTAssertTrue(request.missing(given: all).isEmpty, "an empty password is an answer")
        var noUser = all
        noUser.username = ""
        XCTAssertEqual(request.missing(given: noUser), CredentialRequest(username: true))

        // A server's challenge is only answered by a response to that very challenge.
        let dynamic = CredentialRequest(challenge: .init(text: "Code", echo: true, state: "s1", username: "bob"))
        XCTAssertFalse(dynamic.missing(given: TunnelCredentials(challengeResponse: "1")).isEmpty)
        XCTAssertTrue(dynamic.missing(given: TunnelCredentials(challengeResponse: "1", challengeState: "s1")).isEmpty)
    }

    func testMessagesAndTransmittable() {
        XCTAssertEqual(CredentialRequest(username: true, password: true).summary, "a username and password")
        XCTAssertEqual(CredentialRequest(password: true, privateKeyPassphrase: true).summary,
                       "a password and the private key's passphrase")
        XCTAssertTrue(CredentialsNeededError(CredentialRequest(rejected: .credentials, serverMessage: "locked"))
            .message.contains("locked"))
        XCTAssertNotNil(TunnelCredentials(password: "a\nb").problem)
        XCTAssertNotNil(TunnelCredentials(password: "a\tb").problem)
        XCTAssertNotNil(TunnelCredentials(username: "a\u{7F}").problem)
        XCTAssertNotNil(TunnelCredentials(username: String(repeating: "u", count: 128)).problem)
        XCTAssertNil(TunnelCredentials(username: String(repeating: "ü", count: 63), password: #"a "b" \ c"#).problem)
        XCTAssertNotNil(TunnelCredentials(username: String(repeating: "ü", count: 64)).problem, "bytes, not characters")
        XCTAssertNotNil(TunnelCredentials(challengeResponse: "1", challengeState: "a:b").problem)
    }

    func testIPCStaysCompatible() throws {
        // Requests and responses from before credentials decode, and new fields round-trip.
        let old = try JSONDecoder().decode(IPCRequest.self, from: Data(#"{"cmd":"up","name":"x"}"#.utf8))
        XCTAssertNil(old.credentials)
        var response = IPCResponse(ok: false, error: "needs")
        response.credentialsNeeded = CredentialRequest(username: true, challenge: .init(text: "PIN", echo: true))
        let decoded = try JSONDecoder().decode(IPCResponse.self, from: JSONEncoder().encode(response))
        XCTAssertEqual(decoded.credentialsNeeded, response.credentialsNeeded)
    }
}
