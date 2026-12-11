import Foundation

/// What an OpenVPN tunnel needs entered before it can connect: whatever the config leaves
/// to a prompt (`auth-user-pass` without credentials, an encrypted private key,
/// `static-challenge`), or what the server or the key asked for on the last attempt.
///
/// The helper answers a failed `up` with one of these (`IPCResponse.credentialsNeeded`)
/// before it starts anything, and the app asks the user and tries again with
/// `IPCRequest.credentials`.
public struct CredentialRequest: Codable, Equatable {
    public var username: Bool
    public var password: Bool
    public var privateKeyPassphrase: Bool
    /// A question to answer besides the password: `static-challenge` from the config, or a
    /// challenge the server sent after the password was accepted (CRV1).
    public var challenge: Challenge?
    /// What the last attempt got wrong. A saved copy of it is stale.
    public var rejected: Rejection?
    /// The server's reason for rejecting the credentials, if it gave one.
    public var serverMessage: String?

    public enum Rejection: String, Codable {
        /// Username or password (or the challenge response sent with them).
        case credentials
        case privateKeyPassphrase
    }

    public struct Challenge: Codable, Equatable {
        public var text: String
        /// Whether the answer may be shown while typing (an OTP, unlike a PIN).
        public var echo: Bool
        /// Set for a challenge the server sent (CRV1): it identifies the login being
        /// completed and goes back with the response, together with `username`.
        public var state: String?
        public var username: String?

        public init(text: String, echo: Bool, state: String? = nil, username: String? = nil) {
            self.text = text
            self.echo = echo
            self.state = state
            self.username = username
        }

        public var isDynamic: Bool { state != nil }
    }

    public init(username: Bool = false, password: Bool = false, privateKeyPassphrase: Bool = false,
                challenge: Challenge? = nil, rejected: Rejection? = nil, serverMessage: String? = nil) {
        self.username = username
        self.password = password
        self.privateKeyPassphrase = privateKeyPassphrase
        self.challenge = challenge
        self.rejected = rejected
        self.serverMessage = serverMessage
    }

    public var isEmpty: Bool { !username && !password && !privateKeyPassphrase && challenge == nil }

    /// What is still missing once `credentials` are given. A challenge always needs a
    /// response; the response to a server's challenge must answer that very challenge.
    public func missing(given credentials: TunnelCredentials?) -> CredentialRequest {
        let given = credentials ?? TunnelCredentials()
        var rest = CredentialRequest()
        rest.username = username && given.username.isBlank
        // An empty password is a legitimate answer; only an absent one is missing.
        rest.password = password && given.password == nil
        rest.privateKeyPassphrase = privateKeyPassphrase && given.privateKeyPassphrase == nil
        if let challenge {
            let answered = given.challengeResponse != nil && given.challengeState == challenge.state
            if !answered { rest.challenge = challenge }
        }
        return rest
    }

    /// One plain sentence for logs and for apps that don't know this field.
    public var summary: String {
        var parts: [String] = []
        if username && password {
            parts.append("a username and password")
        } else if username {
            parts.append("a username")
        } else if password {
            parts.append("a password")
        }
        if privateKeyPassphrase { parts.append("the private key's passphrase") }
        if challenge != nil { parts.append("an answer to the server's challenge") }
        switch parts.count {
        case 0: return "nothing"
        case 1: return parts[0]
        default: return parts.dropLast().joined(separator: ", ") + " and " + parts.last!
        }
    }
}

/// Credentials sent with `up` for an OpenVPN tunnel. The helper keeps them in memory for
/// the tunnel's lifetime (openvpn asks again on reconnects) and never writes them anywhere.
public struct TunnelCredentials: Codable, Equatable {
    public var username: String?
    public var password: String?
    public var privateKeyPassphrase: String?
    public var challengeResponse: String?
    /// The `state` of the server challenge `challengeResponse` answers; nil for a static one.
    public var challengeState: String?

    public init(username: String? = nil, password: String? = nil, privateKeyPassphrase: String? = nil,
                challengeResponse: String? = nil, challengeState: String? = nil) {
        self.username = username
        self.password = password
        self.privateKeyPassphrase = privateKeyPassphrase
        self.challengeResponse = challengeResponse
        self.challengeState = challengeState
    }

    /// Values openvpn's management protocol cannot carry: line breaks end a command, and a
    /// NUL ends the string openvpn copies it into.
    public var isTransmittable: Bool {
        [username, password, privateKeyPassphrase, challengeResponse, challengeState].allSatisfy { value in
            guard let value else { return true }
            return !value.contains(where: { $0 == "\n" || $0 == "\r" || $0 == "\0" })
        }
    }
}

/// `up` failed because something has to be entered first; carries what.
public struct CredentialsNeededError: LocalizedError {
    public let request: CredentialRequest
    public let message: String

    public init(_ request: CredentialRequest, message: String? = nil) {
        self.request = request
        self.message = message ?? Self.message(for: request)
    }

    public var errorDescription: String? { message }

    public static func message(for request: CredentialRequest) -> String {
        switch request.rejected {
        case .credentials?:
            var text = "The server rejected the username or password."
            if let reason = request.serverMessage, !reason.isEmpty { text += " It said: \(reason)" }
            return text
        case .privateKeyPassphrase?:
            return "The passphrase for the private key is wrong."
        case nil:
            if let challenge = request.challenge, challenge.isDynamic {
                return "The server asks a further question to complete the login: \(challenge.text)"
            }
            return "This tunnel needs \(request.summary) to connect."
        }
    }
}

extension Optional where Wrapped == String {
    var isBlank: Bool { self?.isEmpty ?? true }
}
