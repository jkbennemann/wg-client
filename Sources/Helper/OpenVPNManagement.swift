import Foundation
import Shared

/// The helper's side of openvpn's management interface (doc/management-notes.txt in the
/// OpenVPN sources), used for one thing: answering openvpn's questions for credentials.
///
/// openvpn runs with `--management <socket> unix --management-query-passwords`, the socket
/// in the helper's root-only state directory, so it asks here instead of on a console
/// whenever it needs a username, password, private-key passphrase or challenge response:
/// when connecting, and again on reconnects and renegotiations (`auth-nocache`, an
/// expired auth token, a key reloaded without `persist-key`). The answers come from
/// credentials held in memory for the tunnel's lifetime; they are never written to disk
/// or logged. What cannot be answered, or what openvpn reports as rejected, becomes the
/// `problem` the caller acts on.
///
/// No `--management-hold`: openvpn already waits for a management client before it asks
/// anything, and repeats a pending question to each client that connects, so a hold would
/// only add a round-trip (and stall every restart while the helper is away).
final class OpenVPNManagement {
    /// Why the tunnel cannot go on with what the helper holds.
    enum Problem: Equatable {
        /// openvpn asks for something that was not given (or no longer is, after a restart of the helper).
        case needs(CredentialRequest)
        /// openvpn or the server rejected what was given; `request` says what to ask for again.
        case rejected(CredentialRequest)
        /// The server accepted the password and asks a further question (CRV1).
        case challenge(CredentialRequest)
        case unsupported(String)

        var request: CredentialRequest? {
            switch self {
            case .needs(let request), .rejected(let request), .challenge(let request): return request
            case .unsupported: return nil
            }
        }

        var error: Error {
            switch self {
            case .needs(let request), .rejected(let request), .challenge(let request):
                return CredentialsNeededError(request)
            case .unsupported(let message):
                return HelperError(message)
            }
        }
    }

    let socketPath: String
    private let lock = NSLock()
    private var fd: Int32 = -1
    private var closed = false
    private var readerRunning = false
    private var responder: Responder
    private var problemValue: Problem?
    private var problemHandler: ((Problem) -> Void)?
    private var fatalValue: String?
    private var readerDone = DispatchSemaphore(value: 0)

    /// - Parameters:
    ///   - credentials: what the user entered, merged with credentials embedded in the config.
    ///   - usernameOnly: the config says `auth-user-pass username-only`.
    ///   - alreadyConnected: attaching to a tunnel that is up (after a restart of the helper).
    init(socketPath: String, credentials: TunnelCredentials, usernameOnly: Bool = false,
         alreadyConnected: Bool = false) {
        self.socketPath = socketPath
        responder = Responder(credentials: credentials, usernameOnly: usernameOnly, connected: alreadyConnected)
    }

    /// The first problem reported, if any.
    var problem: Problem? {
        lock.lock(); defer { lock.unlock() }
        return problemValue
    }

    /// How many questions for credentials have been answered (for tests and the log).
    var answeredCount: Int {
        lock.lock(); defer { lock.unlock() }
        return responder.answered
    }

    /// openvpn's last `>FATAL:` message, the reason it is about to exit.
    var fatalMessage: String? {
        lock.lock(); defer { lock.unlock() }
        return fatalValue
    }

    /// Calls `handler` on the reader thread for a problem; at once for one already reported.
    func onProblem(_ handler: @escaping (Problem) -> Void) {
        lock.lock()
        problemHandler = handler
        let pending = problemValue
        lock.unlock()
        if let pending { handler(pending) }
    }

    // MARK: - Connection

    /// Connects to openvpn's socket, which appears a moment after it starts. Gives up when
    /// `isAlive` turns false or at `deadline`.
    func connect(deadline: Date, isAlive: () -> Bool) throws {
        var lastError: Error?
        while Date() < deadline {
            if FileManager.default.fileExists(atPath: socketPath),
               let socket = try? UnixSocket.connect(path: socketPath, timeout: 5) {
                var on: Int32 = 1
                setsockopt(socket, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size))
                // Blocking reads from here on: the reader waits for openvpn as long as it runs.
                var forever = timeval(tv_sec: 0, tv_usec: 0)
                setsockopt(socket, SOL_SOCKET, SO_RCVTIMEO, &forever, socklen_t(MemoryLayout<timeval>.size))
                lock.lock()
                fd = socket
                lock.unlock()
                // Version 6: usernames-only prompts, and passwords sent base64-encoded over
                // several lines, which needs no escaping and reports one that is too long
                // instead of cutting it off. State changes tell when a login went through.
                send(["version 6", "state on"])
                return
            }
            guard isAlive() else {
                throw HelperError("OpenVPN stopped before its management interface came up. The log (View Log) shows why.")
            }
            lastError = HelperError("no socket at \(socketPath)")
            usleep(5_000)
        }
        throw HelperError("Could not reach OpenVPN's management interface (\(lastError?.localizedDescription ?? "timed out"))")
    }

    /// Starts answering openvpn on a thread of its own.
    func start() {
        lock.lock()
        let socket = fd
        readerRunning = socket >= 0
        lock.unlock()
        guard socket >= 0 else { return }
        let thread = Thread { [self] in readLoop(socket) }
        thread.name = "openvpn-management"
        thread.start()
    }

    /// Hangs up. openvpn keeps running and listens for the next client.
    func close() {
        lock.lock()
        closed = true
        let socket = fd
        let running = readerRunning
        lock.unlock()
        guard socket >= 0 else { return }
        if running {
            // Wakes the reader, which closes the descriptor itself.
            shutdown(socket, SHUT_RDWR)
        } else {
            Darwin.close(socket)
            lock.lock(); fd = -1; lock.unlock()
        }
    }

    /// Waits up to `timeout` for the reader to finish after openvpn went away, so the last
    /// messages it sent (why it is exiting) have been handled.
    func drain(timeout: TimeInterval) {
        lock.lock()
        let running = readerRunning
        lock.unlock()
        guard running else { return }
        if readerDone.wait(timeout: .now() + timeout) == .success { readerDone.signal() }
    }

    private func readLoop(_ socket: Int32) {
        var pending = Data()
        var chunk = [UInt8](repeating: 0, count: 4096)
        while true {
            let count = recv(socket, &chunk, chunk.count, 0)
            if count < 0, errno == EINTR { continue }
            guard count > 0 else { break }
            pending.append(contentsOf: chunk[0..<count])
            while let newline = pending.firstIndex(of: 0x0A) {
                let lineData = pending[pending.startIndex..<newline]
                pending.removeSubrange(pending.startIndex...newline)
                var line = String(decoding: lineData, as: UTF8.self)
                if line.hasSuffix("\r") { line.removeLast() }
                handle(line)
            }
        }
        lock.lock()
        let wasClosed = closed
        readerRunning = false
        fd = -1
        lock.unlock()
        Darwin.close(socket)
        readerDone.signal()
        if !wasClosed { log("OpenVPN closed its management connection") }
    }

    private func handle(_ line: String) {
        let message = Message.parse(line)
        if case .fatal(let text) = message {
            lock.lock(); fatalValue = text; lock.unlock()
        }
        lock.lock()
        let isClosed = closed
        let outcome = responder.respond(to: message)
        lock.unlock()
        guard !isClosed else { return }
        if let note = outcome.log { log(note) }
        if !outcome.commands.isEmpty { send(outcome.commands) }
        if let problem = outcome.problem { report(problem) }
    }

    private func report(_ problem: Problem) {
        lock.lock()
        let first = problemValue == nil
        if first { problemValue = problem }
        let handler = problemHandler
        lock.unlock()
        if first { handler?(problem) }
    }

    private func send(_ commands: [String]) {
        lock.lock()
        let socket = fd
        lock.unlock()
        guard socket >= 0 else { return }
        let payload = Data(commands.map { $0 + "\n" }.joined().utf8)
        try? UnixSocket.sendAll(socket, payload)
    }

    // MARK: - Protocol

    /// One line from openvpn, as far as the helper cares.
    enum Message: Equatable {
        /// `>PASSWORD:Need '<type>' <what> [UN:<b64>] [SC:<flags>,<text>]`
        case need(type: String, what: String, staticChallenge: (flags: Int, text: String)?)
        /// `>PASSWORD:Verification Failed: '<type>' ['<reason>']`
        case verificationFailed(type: String, reason: String?)
        case state(String)
        case fatal(String)
        case hold
        case needOther(String)
        case error(String)
        case other

        static func == (a: Message, b: Message) -> Bool {
            switch (a, b) {
            case let (.need(t1, w1, s1), .need(t2, w2, s2)):
                return t1 == t2 && w1 == w2 && s1?.flags == s2?.flags && s1?.text == s2?.text
            case let (.verificationFailed(t1, r1), .verificationFailed(t2, r2)): return t1 == t2 && r1 == r2
            case let (.state(x), .state(y)), let (.fatal(x), .fatal(y)), let (.needOther(x), .needOther(y)),
                 let (.error(x), .error(y)):
                return x == y
            case (.hold, .hold), (.other, .other): return true
            default: return false
            }
        }

        static func parse(_ line: String) -> Message {
            if line.hasPrefix(">PASSWORD:Need ") {
                let rest = line.dropFirst(">PASSWORD:Need ".count)
                guard let (type, afterType) = quoted(rest) else { return .other }
                var words = afterType.drop(while: { $0 == " " })
                let what = String(words.prefix { $0 != " " })
                words = words.dropFirst(what.count)
                var challenge: (Int, String)?
                if let range = words.range(of: " SC:") {
                    let sc = words[range.upperBound...]
                    if let comma = sc.firstIndex(of: ","), let flags = Int(sc[..<comma]) {
                        challenge = (flags, String(sc[sc.index(after: comma)...]))
                    }
                }
                return .need(type: type, what: what, staticChallenge: challenge)
            }
            if line.hasPrefix(">PASSWORD:Verification Failed: ") {
                let rest = line.dropFirst(">PASSWORD:Verification Failed: ".count)
                guard let (type, afterType) = quoted(rest) else { return .other }
                var reason: String?
                let tail = afterType.trimmingCharacters(in: .whitespaces)
                if tail.hasPrefix("['"), tail.hasSuffix("']") {
                    reason = String(tail.dropFirst(2).dropLast(2))
                }
                return .verificationFailed(type: type, reason: reason)
            }
            if line.hasPrefix(">STATE:") {
                // >STATE:<time>,<state>,<detail>,…
                let fields = line.dropFirst(">STATE:".count).split(separator: ",", omittingEmptySubsequences: false)
                return fields.count > 1 ? .state(String(fields[1])) : .other
            }
            if line.hasPrefix(">FATAL:") { return .fatal(String(line.dropFirst(">FATAL:".count))) }
            if line.hasPrefix(">HOLD:") { return .hold }
            if line.hasPrefix(">NEED-OK:") || line.hasPrefix(">NEED-STR:") { return .needOther(line) }
            if line.hasPrefix("ERROR:") { return .error(String(line.dropFirst("ERROR:".count)).trimmingCharacters(in: .whitespaces)) }
            return .other
        }

        /// `'Auth' rest` → ("Auth", " rest")
        private static func quoted(_ text: Substring) -> (String, Substring)? {
            guard text.first == "'", let close = text.dropFirst().firstIndex(of: "'") else { return nil }
            return (String(text[text.index(after: text.startIndex)..<close]), text[text.index(after: close)...])
        }
    }

    /// Decides what to send back. Pure apart from its own state, so it is tested without openvpn.
    struct Responder {
        struct Outcome {
            var commands: [String] = []
            var problem: Problem?
            /// A line for the helper log; never holds a secret.
            var log: String?
        }

        var credentials: TunnelCredentials
        let usernameOnly: Bool
        /// Whether a login has gone through since the last rejection: a rejection after one
        /// is usually an expired auth token, which openvpn recovers from by asking again.
        var connected: Bool
        private(set) var answered = 0
        private var rejectionsSinceConnected = 0
        private var dynamicAnswered = false
        private var answeredPrivateKey = false
        /// The static challenge last asked, to ask it again with a rejected password.
        private var lastStaticChallenge: CredentialRequest.Challenge?

        init(credentials: TunnelCredentials, usernameOnly: Bool, connected: Bool) {
            self.credentials = credentials
            self.usernameOnly = usernameOnly
            self.connected = connected
        }

        mutating func respond(to message: Message) -> Outcome {
            switch message {
            case let .need(type, what, staticChallenge):
                let outcome = answer(type: type, what: what, staticChallenge: staticChallenge)
                if !outcome.commands.isEmpty { answered += 1 }
                return outcome
            case let .verificationFailed(type, reason):
                return verificationFailed(type: type, reason: reason)
            case .state(let state):
                if state == "CONNECTED" {
                    connected = true
                    rejectionsSinceConnected = 0
                }
                return Outcome()
            case .hold:
                // Not asked for, but a held openvpn would wait forever.
                return Outcome(commands: ["hold release"])
            case .needOther(let line):
                return Outcome(problem: .unsupported("OpenVPN asks for a confirmation WG Client cannot give (\(line.prefix(80)))."))
            case .error(let text):
                if text.contains("password too long") {
                    return Outcome(problem: .unsupported("The password is longer than OpenVPN accepts (127 characters)."))
                }
                return Outcome(log: "OpenVPN management: \(text)")
            case .fatal(let text):
                // A wrong passphrase is reported as "Verification Failed" only when OpenSSL
                // says "bad decrypt"; now and then a wrong key decrypts to garbage that
                // fails later, and openvpn just gives up with this.
                if answeredPrivateKey, text.contains("private key password verification failed") {
                    return Outcome(problem: .rejected(CredentialRequest(privateKeyPassphrase: true,
                                                                        rejected: .privateKeyPassphrase)))
                }
                return Outcome()
            case .other:
                return Outcome()
            }
        }

        private mutating func answer(type: String, what: String,
                                     staticChallenge: (flags: Int, text: String)?) -> Outcome {
            switch (type, what) {
            case ("Private Key", "password"):
                guard let passphrase = credentials.privateKeyPassphrase else {
                    return Outcome(problem: .needs(CredentialRequest(privateKeyPassphrase: true)),
                                   log: "OpenVPN asks for the private key's passphrase")
                }
                answeredPrivateKey = true
                return Outcome(commands: Self.password(type: type, passphrase))

            case ("Auth", "username"):
                guard let username = credentials.username, !username.isEmpty else {
                    return Outcome(problem: .needs(CredentialRequest(username: true)),
                                   log: "OpenVPN asks for a username")
                }
                return Outcome(commands: ["username \"Auth\" \(Self.quote(username))"])

            case ("Auth", "username/password"):
                // The answer to a server's challenge goes out once, with the username it was
                // issued for, in place of the password.
                if let state = credentials.challengeState, !dynamicAnswered,
                   let username = credentials.username {
                    dynamicAnswered = true
                    let response = credentials.challengeResponse ?? ""
                    return Outcome(commands: ["username \"Auth\" \(Self.quote(username))"]
                                   + Self.password(type: type, "CRV1::\(state)::\(response)"))
                }
                lastStaticChallenge = staticChallenge.map { .init(text: $0.text, echo: $0.flags & 1 != 0) }
                var missing = CredentialRequest()
                missing.username = (credentials.username ?? "").isEmpty
                missing.password = credentials.password == nil && !usernameOnly
                if credentials.challengeResponse == nil { missing.challenge = lastStaticChallenge }
                guard missing.isEmpty, let username = credentials.username else {
                    return Outcome(problem: .needs(missing), log: "OpenVPN asks for \(missing.summary)")
                }
                // username-only configs are asked for a password too when openvpn put the
                // question before this client said it understands username-only ones;
                // "[[BLANK]]" is openvpn's marker for an empty password.
                var password = credentials.password ?? "[[BLANK]]"
                if let staticChallenge, let response = credentials.challengeResponse {
                    if staticChallenge.flags & 2 != 0 {
                        password += response
                    } else {
                        password = "SCRV1:\(Self.base64(password)):\(Self.base64(response))"
                    }
                }
                return Outcome(commands: ["username \"Auth\" \(Self.quote(username))"] + Self.password(type: type, password))

            default:
                return Outcome(problem: .unsupported("OpenVPN asks for a “\(type)” \(what), which WG Client cannot answer."))
            }
        }

        private mutating func verificationFailed(type: String, reason: String?) -> Outcome {
            switch type {
            case "Private Key":
                return Outcome(problem: .rejected(CredentialRequest(privateKeyPassphrase: true, rejected: .privateKeyPassphrase)),
                               log: "OpenVPN could not unlock the private key with the passphrase given")
            case "Auth":
                if let reason, reason.hasPrefix("CRV1:"), let challenge = Self.dynamicChallenge(reason) {
                    // A first factor accepted; the server wants a response to `challenge`.
                    // Answering takes a new connection, with the user's response.
                    return Outcome(problem: .challenge(CredentialRequest(challenge: challenge)),
                                   log: "The server asks a further question to complete the login")
                }
                if let reason, reason.hasPrefix("TEMP") {
                    return Outcome(log: "The server rejected the login for now and asks to try again later")
                }
                rejectionsSinceConnected += 1
                let message = reason.flatMap { $0.isEmpty ? nil : $0 }
                if connected, rejectionsSinceConnected < 2 {
                    // Probably an expired auth token; openvpn asks again and gets the real credentials.
                    return Outcome(log: "The server rejected the login (\(message ?? "no reason given")); trying the credentials again")
                }
                // Asked again as a whole, the static challenge's response included.
                let request = CredentialRequest(username: true, password: !usernameOnly,
                                                challenge: lastStaticChallenge,
                                                rejected: .credentials, serverMessage: message)
                return Outcome(problem: .rejected(request),
                               log: "The server rejected the username or password" + (message.map { ": \($0)" } ?? ""))
            default:
                return Outcome(problem: .unsupported("OpenVPN reports that the “\(type)” credentials were rejected."))
            }
        }

        /// `CRV1:<flags>:<state_id>:<username_base64>:<challenge_text>`
        static func dynamicChallenge(_ reason: String) -> CredentialRequest.Challenge? {
            let parts = reason.split(separator: ":", maxSplits: 4, omittingEmptySubsequences: false)
            guard parts.count == 5, parts[0] == "CRV1", !parts[2].isEmpty else { return nil }
            let flags = parts[1].split(separator: ",")
            let username = Data(base64Encoded: String(parts[3])).map { String(decoding: $0, as: UTF8.self) }
            return CredentialRequest.Challenge(text: String(parts[4]), echo: flags.contains("E"),
                                               state: String(parts[2]), username: username)
        }

        /// The password command in its multi-line base64 form (management version 5+).
        static func password(type: String, _ value: String) -> [String] {
            let encoded = base64(value)
            var lines = ["password \(quote(type))"]
            var index = encoded.startIndex
            while index < encoded.endIndex {
                let end = encoded.index(index, offsetBy: 64, limitedBy: encoded.endIndex) ?? encoded.endIndex
                lines.append(String(encoded[index..<end]))
                index = end
            }
            lines.append("END")
            return lines
        }

        static func base64(_ text: String) -> String { Data(text.utf8).base64EncodedString() }

        /// Quoted as openvpn's command parser reads it back (the same rules as config files).
        static func quote(_ text: String) -> String {
            "\"" + text.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"") + "\""
        }
    }
}
