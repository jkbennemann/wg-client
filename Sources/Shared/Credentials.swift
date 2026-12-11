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
    /// `OpenVPNConfig.serverFingerprint` of the tunnel's config: credentials saved for
    /// another one (the config was replaced, its server or CA changed) are not sent unasked.
    public var serverFingerprint: String?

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
                challenge: Challenge? = nil, rejected: Rejection? = nil, serverMessage: String? = nil,
                serverFingerprint: String? = nil) {
        self.serverFingerprint = serverFingerprint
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
/// the tunnel's lifetime (openvpn asks again on reconnects) and never writes them to disk.
/// Passwords, passphrases and responses are never logged; openvpn logs the username
/// (`MANAGEMENT: CMD 'username …'`) to the helper's log, which is root-only.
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

    /// Why these cannot be sent to openvpn, or nil if they can (see `CredentialLimits`).
    public var problem: String? {
        let fields: [(String, String?)] = [("username", username), ("password", password),
                                           ("private key passphrase", privateKeyPassphrase),
                                           ("challenge response", challengeResponse)]
        for (label, value) in fields {
            if let reason = CredentialLimits.problem(with: value ?? "") { return "The \(label) \(reason)." }
        }
        if let state = challengeState, !CredentialLimits.isValidChallengeState(state) {
            return "The server's challenge is malformed."
        }
        return nil
    }
}

/// What openvpn's management interface can carry. Each value goes out on one command line
/// (`username "Auth" "…"`, `password "Auth" "…"`), which openvpn collects in a 1024-byte
/// buffer: on overflow it empties the buffer and reads the rest of the line as a new
/// command (command_line_add in manage.c), and it drops control characters silently. And
/// it copies the value into a buffer of USER_PASS_LEN, 128 bytes in the bundled build (no
/// PKCS#11; misc.h), cutting longer ones off without a word. So values are refused unless
/// they fit both: at most 127 bytes, which escaped stays far below the line limit, and no
/// control characters (C0, DEL).
public enum CredentialLimits {
    public static let maxBytes = 127

    /// Why `value` cannot be sent, as the end of a sentence ("is too long …"); nil if it can.
    public static func problem(with value: String) -> String? {
        if value.utf8.count > maxBytes { return "is longer than OpenVPN accepts (\(maxBytes) bytes)" }
        if value.unicodeScalars.contains(where: { $0.value < 0x20 || $0.value == 0x7F }) {
            return "contains a control character (such as a tab or line break), which OpenVPN cannot take"
        }
        return nil
    }

    public static func isValid(_ value: String) -> Bool { problem(with: value) == nil }

    /// A CRV1 state id: opaque to the client, sent back inside the password
    /// (`CRV1::<state>::<response>`), and without colons by the protocol. Printable ASCII
    /// without quotes or backslashes, at most 64 bytes: a token, never anything to escape.
    public static func isValidChallengeState(_ state: String) -> Bool {
        !state.isEmpty && state.utf8.count <= 64
            && state.unicodeScalars.allSatisfy { $0.value > 0x20 && $0.value < 0x7F && !":\"'\\".unicodeScalars.contains($0) }
    }
}

/// Credentials the app keeps in the Keychain for a tunnel, with the fingerprint of the
/// config they were entered for.
public struct SavedCredentials: Codable, Equatable {
    public var username: String?
    public var password: String?
    public var privateKeyPassphrase: String?
    public var serverFingerprint: String?

    public init(username: String? = nil, password: String? = nil, privateKeyPassphrase: String? = nil,
                serverFingerprint: String? = nil) {
        self.username = username
        self.password = password
        self.privateKeyPassphrase = privateKeyPassphrase
        self.serverFingerprint = serverFingerprint
    }
}

/// The app's side of connecting an OpenVPN tunnel that asks for credentials, without the
/// UI: after each failed `up`, whether to retry with saved credentials or ask, and what to
/// save once it connects.
///
/// Saved credentials are sent unasked only to the config they were saved for (same
/// `serverFingerprint`); otherwise the user is asked, and told why. Rejected ones are
/// dropped. Challenge responses are never saved.
public struct SignInFlow {
    public enum Step: Equatable {
        case retry
        case ask(fields: CredentialRequest, prefill: TunnelCredentials, note: String?, rememberDefault: Bool)
    }

    public private(set) var credentials: TunnelCredentials?
    /// "Remember in Keychain", as last chosen in a prompt that offered it.
    public private(set) var remember = false
    private var triedSaved = false
    private var fingerprint: String?

    public init() {}

    /// What to do after `up` failed with `needed`. `saved` is the Keychain item, if any;
    /// `deleteSaved` drops it.
    public mutating func next(after needed: CredentialsNeededError, saved: SavedCredentials?,
                              deleteSaved: () -> Void) -> Step {
        let request = needed.request
        if let print = request.serverFingerprint { fingerprint = print }
        var current = credentials ?? TunnelCredentials()
        var note: String?
        var askAll = false
        if let rejected = request.rejected {
            deleteSaved()
            switch rejected {
            case .credentials: current.password = nil
            case .privateKeyPassphrase: current.privateKeyPassphrase = nil
            }
            current.challengeResponse = nil
            current.challengeState = nil
            note = needed.message
            askAll = true
        } else if let challenge = request.challenge, challenge.isDynamic {
            note = "The server accepted the password and asks one more question to complete the login"
                + (challenge.username.map { " (signing in as “\($0)”)." } ?? ".")
        }
        if !triedSaved, request.rejected == nil, let saved {
            triedSaved = true
            current.username = current.username ?? saved.username
            if let print = saved.serverFingerprint, print == request.serverFingerprint {
                current.password = current.password ?? saved.password
                current.privateKeyPassphrase = current.privateKeyPassphrase ?? saved.privateKeyPassphrase
                if request.missing(given: current).isEmpty {
                    credentials = current
                    return .retry
                }
            } else {
                note = "This tunnel's server settings changed since its sign-in was saved. "
                    + "Enter it again to use it with the new settings."
                askAll = true
            }
        }
        var fields = askAll ? request : request.missing(given: current)
        if fields.isEmpty { fields = request }
        return .ask(fields: fields, prefill: current, note: note, rememberDefault: triedSaved || remember)
    }

    /// The user answered a prompt for `fields`. A prompt that offered no "Remember in
    /// Keychain" (a server's challenge alone) keeps the earlier choice.
    public mutating func answered(_ answer: TunnelCredentials, remember: Bool, fields: CredentialRequest) {
        credentials = answer
        if fields.username || fields.password || fields.privateKeyPassphrase {
            self.remember = remember
        }
    }

    /// What to keep in the Keychain once the tunnel connected; nil for nothing.
    public var toSave: SavedCredentials? {
        guard remember, let credentials else { return nil }
        let saved = SavedCredentials(username: credentials.username, password: credentials.password,
                                     privateKeyPassphrase: credentials.privateKeyPassphrase,
                                     serverFingerprint: fingerprint)
        return saved.username == nil && saved.password == nil && saved.privateKeyPassphrase == nil ? nil : saved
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
