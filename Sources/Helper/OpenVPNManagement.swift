import Foundation
import Shared

/// The helper's side of openvpn's management interface (doc/management-notes.txt in the
/// OpenVPN sources), used for answering openvpn's questions for credentials, and for
/// reading what its control channel negotiated (`controlChannel`).
///
/// openvpn runs with `--management <socket> unix --management-query-passwords`, the socket
/// in the helper's root-only state directory, so it asks here instead of on a console
/// whenever it needs a username, password, private-key passphrase or challenge response:
/// when connecting, and again on reconnects and renegotiations (`auth-nocache`, an
/// expired auth token, a key reloaded without `persist-key`). The answers come from
/// credentials held in memory for the tunnel's lifetime and are never written to disk.
/// Passwords, passphrases and responses are never logged; openvpn itself logs the
/// username command (`MANAGEMENT: CMD 'username …'`) to the helper's log, which is
/// root-only. What cannot be answered, or what openvpn reports as rejected, becomes the
/// `problem` the caller acts on.
///
/// Every answer is one command line, and every value in it is checked against
/// `CredentialLimits` first: openvpn reads a line into a 1024-byte buffer and, when it
/// overflows, parses the rest as a new command. The password goes out only after openvpn
/// accepted the username, so nothing is sent that openvpn did not ask for.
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
                return HelperError(message, permanent: true)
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
    private var controlChannelValue: ControlChannelInfo?
    private let readerDone = DispatchSemaphore(value: 0)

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

    /// What the control channel negotiated at the last TLS handshake (connect or
    /// renegotiation) since this client attached; nil before one, or when openvpn's `verb`
    /// is below 2 and it does not print it.
    var controlChannel: ControlChannelInfo? {
        lock.lock(); defer { lock.unlock() }
        return controlChannelValue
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
                attach(socket)
                return
            }
            guard isAlive() else {
                // openvpn reads and checks all its options before it opens the management
                // interface (openvpn.c): exiting first means it refused the config.
                throw HelperError("OpenVPN refused the config before it started. The log (View Log) shows which option.",
                                  permanent: true)
            }
            lastError = HelperError("no socket at \(socketPath)")
            usleep(5_000)
        }
        throw HelperError("Could not reach OpenVPN's management interface (\(lastError?.localizedDescription ?? "timed out"))")
    }

    /// Takes over a connected socket (also how tests hand one in).
    func attach(_ socket: Int32) {
        var on: Int32 = 1
        setsockopt(socket, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size))
        // Blocking reads from here on: the reader waits for openvpn as long as it runs.
        var forever = timeval(tv_sec: 0, tv_usec: 0)
        setsockopt(socket, SOL_SOCKET, SO_RCVTIMEO, &forever, socklen_t(MemoryLayout<timeval>.size))
        lock.lock()
        fd = socket
        lock.unlock()
        // Version 6: username-only questions. State changes tell when a login went through.
        // Log lines in real time: the only place openvpn says which key exchange its control
        // channel negotiated (see `ControlChannelInfo`). A server cannot forge that line:
        // every message openvpn logs starts with its own fixed text, and what a server sends
        // cannot carry a line break into one, since control messages with CR, LF or other
        // unprintable bytes are dropped (extract_command_buffer in ssl_pkt.c) and certificate
        // names and usernames have them replaced (string_mod … CC_CRLF in ssl_verify*.c). Only
        // lines with the ">LOG:" prefix count, which openvpn puts at the start of each
        // message, and only real-time ones: history (`log all`) comes without it.
        send(["version 6", "state on", "log on"])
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
    ///
    /// The descriptor belongs to the reader once it runs: it closes it, under the lock and
    /// setting `fd` to -1, when its loop ends. Here it is only shut down (which wakes the
    /// reader), under the same lock and only while `fd` is still set, so a descriptor the
    /// reader already closed, and whose number the process may have reused, is never touched.
    func close() {
        lock.lock(); defer { lock.unlock() }
        closed = true
        guard fd >= 0 else { return }
        if readerRunning {
            shutdown(fd, SHUT_RDWR)
        } else {
            Darwin.close(fd)
            fd = -1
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
        Darwin.close(socket)
        lock.unlock()
        readerDone.signal()
        if !wasClosed { log("OpenVPN closed its management connection") }
    }

    private func handle(_ line: String) {
        let message = Message.parse(line)
        lock.lock()
        if case .fatal(let text) = message { fatalValue = Responder.sanitized(text) }
        if case .log(let text) = message, let info = ControlChannelInfo.parse(logMessage: text) {
            controlChannelValue = info
        }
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

    /// Sends on the reader thread (or before it starts), the only one that closes the
    /// descriptor, so it stays valid while in use.
    private func send(_ commands: [String]) {
        lock.lock()
        let socket = fd
        let isClosed = closed
        lock.unlock()
        guard socket >= 0, !isClosed else { return }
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
        /// `>LOG:<time>,<flags>,<message>` (real-time log, `log on`): the message.
        case log(String)
        case hold
        case needOther(String)
        case error(String)
        /// `SUCCESS: …` to a command.
        case success(String)
        case other

        static func == (a: Message, b: Message) -> Bool {
            switch (a, b) {
            case let (.need(t1, w1, s1), .need(t2, w2, s2)):
                return t1 == t2 && w1 == w2 && s1?.flags == s2?.flags && s1?.text == s2?.text
            case let (.verificationFailed(t1, r1), .verificationFailed(t2, r2)): return t1 == t2 && r1 == r2
            case let (.state(x), .state(y)), let (.fatal(x), .fatal(y)), let (.log(x), .log(y)),
                 let (.needOther(x), .needOther(y)),
                 let (.error(x), .error(y)), let (.success(x), .success(y)):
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
            if line.hasPrefix(">LOG:") {
                let fields = line.dropFirst(">LOG:".count).split(separator: ",", maxSplits: 2,
                                                                  omittingEmptySubsequences: false)
                return fields.count == 3 ? .log(String(fields[2])) : .other
            }
            if line.hasPrefix(">HOLD:") { return .hold }
            if line.hasPrefix(">NEED-OK:") || line.hasPrefix(">NEED-STR:") { return .needOther(line) }
            if line.hasPrefix("ERROR:") { return .error(String(line.dropFirst("ERROR:".count)).trimmingCharacters(in: .whitespaces)) }
            if line.hasPrefix("SUCCESS:") { return .success(String(line.dropFirst("SUCCESS:".count)).trimmingCharacters(in: .whitespaces)) }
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
        /// The password command, held back until openvpn accepted the username.
        private var pendingPassword: String?

        init(credentials: TunnelCredentials, usernameOnly: Bool, connected: Bool) {
            self.credentials = credentials
            self.usernameOnly = usernameOnly
            self.connected = connected
        }

        mutating func respond(to message: Message) -> Outcome {
            switch message {
            case let .need(type, what, staticChallenge):
                pendingPassword = nil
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
            case .needOther:
                return Outcome(problem: .unsupported("OpenVPN asks for a confirmation WG Client cannot give."))
            case .success(let text):
                // "'Auth' username entered, but not yet verified": now the password.
                if let password = pendingPassword, text.hasPrefix("'Auth' username entered") {
                    pendingPassword = nil
                    return Outcome(commands: [password])
                }
                return Outcome()
            case .error(let text):
                if pendingPassword != nil {
                    pendingPassword = nil
                    return Outcome(problem: .unsupported("OpenVPN did not take the username."),
                                   log: "OpenVPN management: the username was refused (\(Self.describe(error: text)))")
                }
                return Outcome(log: "OpenVPN management: a command was refused (\(Self.describe(error: text)))")
            case .fatal(let text):
                // A wrong passphrase is reported as "Verification Failed" only when OpenSSL
                // says "bad decrypt"; now and then a wrong key decrypts to garbage that fails
                // later, and openvpn gives up with exactly this message (init.c). Matched
                // whole: no server text can make it up.
                if answeredPrivateKey, text == "Error: private key password verification failed" {
                    return Outcome(problem: .rejected(CredentialRequest(privateKeyPassphrase: true,
                                                                        rejected: .privateKeyPassphrase)))
                }
                return Outcome()
            case .log, .other:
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
                guard let command = Self.command("password", type: type, passphrase) else {
                    return Self.unsendable("private key passphrase")
                }
                answeredPrivateKey = true
                return Outcome(commands: [command])

            case ("Auth", "username"):
                guard let username = credentials.username, !username.isEmpty else {
                    return Outcome(problem: .needs(CredentialRequest(username: true)),
                                   log: "OpenVPN asks for a username")
                }
                guard let command = Self.command("username", type: type, username) else {
                    return Self.unsendable("username")
                }
                return Outcome(commands: [command])

            case ("Auth", "username/password"):
                var username: String
                var password: String
                if let state = credentials.challengeState, !dynamicAnswered, let issuedTo = credentials.username {
                    // The answer to a server's challenge goes out once, with the username it
                    // was issued for, in place of the password.
                    guard CredentialLimits.isValidChallengeState(state) else { return Self.unsendable("challenge") }
                    dynamicAnswered = true
                    username = issuedTo
                    password = "CRV1::\(state)::\(credentials.challengeResponse ?? "")"
                } else {
                    lastStaticChallenge = staticChallenge.map {
                        .init(text: Self.sanitized($0.text), echo: $0.flags & 1 != 0)
                    }
                    var missing = CredentialRequest()
                    missing.username = (credentials.username ?? "").isEmpty
                    missing.password = credentials.password == nil && !usernameOnly
                    if credentials.challengeResponse == nil { missing.challenge = lastStaticChallenge }
                    guard missing.isEmpty, let name = credentials.username else {
                        return Outcome(problem: .needs(missing), log: "OpenVPN asks for \(missing.summary)")
                    }
                    username = name
                    // username-only configs are asked for a password too when openvpn put the
                    // question before this client said it understands username-only ones;
                    // "[[BLANK]]" is openvpn's marker for an empty password.
                    password = credentials.password ?? "[[BLANK]]"
                    if let staticChallenge, let response = credentials.challengeResponse {
                        if staticChallenge.flags & 2 != 0 {
                            password += response
                        } else {
                            password = "SCRV1:\(Self.base64(password)):\(Self.base64(response))"
                        }
                    }
                }
                guard let userCommand = Self.command("username", type: type, username) else {
                    return Self.unsendable("username")
                }
                guard let passwordCommand = Self.command("password", type: type, password) else {
                    return Self.unsendable("password (with the challenge response, if any)")
                }
                pendingPassword = passwordCommand
                return Outcome(commands: [userCommand])

            default:
                return Outcome(problem: .unsupported("OpenVPN asks for a “\(Self.sanitized(type, limit: 40))” \(Self.sanitized(what, limit: 40)), which WG Client cannot answer."))
            }
        }

        private mutating func verificationFailed(type: String, reason: String?) -> Outcome {
            switch type {
            case "Private Key":
                return Outcome(problem: .rejected(CredentialRequest(privateKeyPassphrase: true, rejected: .privateKeyPassphrase)),
                               log: "OpenVPN could not unlock the private key with the passphrase given")
            case "Auth":
                if let reason, reason.hasPrefix("CRV1:") {
                    // A first factor accepted; the server wants a response to a question.
                    // Answering takes a new connection, with the user's response.
                    guard let challenge = Self.dynamicChallenge(reason) else {
                        return Outcome(problem: .unsupported("The server sent a malformed challenge (its username or state is not usable)."),
                                       log: "The server sent a malformed challenge; disconnecting")
                    }
                    return Outcome(problem: .challenge(CredentialRequest(challenge: challenge)),
                                   log: "The server asks a further question to complete the login")
                }
                if let reason, reason.hasPrefix("TEMP") {
                    return Outcome(log: "The server rejected the login for now and asks to try again later")
                }
                rejectionsSinceConnected += 1
                let message = reason.map { Self.sanitized($0) }.flatMap { $0.isEmpty ? nil : $0 }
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
                return Outcome(problem: .unsupported("OpenVPN reports that the “\(Self.sanitized(type, limit: 40))” credentials were rejected."))
            }
        }

        /// `CRV1:<flags>:<state_id>:<username_base64>:<challenge_text>`. The server chooses the
        /// username and state, which go back on a command line: refused unless within
        /// `CredentialLimits`.
        static func dynamicChallenge(_ reason: String) -> CredentialRequest.Challenge? {
            let parts = reason.split(separator: ":", maxSplits: 4, omittingEmptySubsequences: false)
            guard parts.count == 5, parts[0] == "CRV1" else { return nil }
            let state = String(parts[2])
            guard CredentialLimits.isValidChallengeState(state),
                  let data = Data(base64Encoded: String(parts[3])),
                  let username = String(data: data, encoding: .utf8),
                  !username.isEmpty, CredentialLimits.isValid(username) else { return nil }
            let flags = parts[1].split(separator: ",")
            return CredentialRequest.Challenge(text: sanitized(String(parts[4])), echo: flags.contains("E"),
                                               state: state, username: username)
        }

        /// `username "Auth" "<value>"` / `password "Auth" "<value>"`; nil if the value is
        /// outside `CredentialLimits` (and so could be cut off or split into another command).
        static func command(_ verb: String, type: String, _ value: String) -> String? {
            guard CredentialLimits.isValid(value), CredentialLimits.isValid(type) else { return nil }
            return "\(verb) \(quote(type)) \(quote(value))"
        }

        private static func unsendable(_ what: String) -> Outcome {
            Outcome(problem: .unsupported("The \(what) is too long for OpenVPN (at most \(CredentialLimits.maxBytes) bytes) "
                                          + "or contains a control character."),
                    log: "Not sending the \(what) to OpenVPN: it is outside what one management command can carry")
        }

        /// A fixed description of a management `ERROR:` reply. openvpn echoes an unknown
        /// command in it, so its text is not logged beyond a few known, harmless forms.
        static func describe(error text: String) -> String {
            for known in ["no username is currently needed", "no password is currently needed",
                          "password too long", "entered, but we need one of type"] where text.contains(known) {
                return known
            }
            return text.hasPrefix("unknown command") ? "unknown command" : "unrecognized error"
        }

        /// Server or openvpn text for logs and prompts: no control characters, bounded length.
        static func sanitized(_ text: String, limit: Int = 200) -> String {
            String(String.UnicodeScalarView(text.unicodeScalars.filter { $0.value >= 0x20 && $0.value != 0x7F }).prefix(limit))
        }

        static func base64(_ text: String) -> String { Data(text.utf8).base64EncodedString() }

        /// Quoted as openvpn's command parser reads it back (the same rules as config files).
        static func quote(_ text: String) -> String {
            "\"" + text.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"") + "\""
        }
    }
}
