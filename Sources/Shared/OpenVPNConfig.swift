import Foundation
import CryptoKit

/// An OpenVPN client config (`.ovpn`), validated for running under the root helper.
///
/// The helper runs `openvpn` as root, and an `.ovpn` can name scripts to execute (`up`,
/// `route-up`, `tls-verify`, …), plugins to load, and files to read or write anywhere.
/// So only options known to be safe pass: scripts, plugins and logging/daemon options
/// are dropped with a warning (like `PostUp` in WireGuard configs), anything unknown is
/// refused, and certificates and keys must be embedded (`<ca>…</ca>`) rather than point
/// at other files. `runtimeConfig()` then writes the vetted options back out in a form
/// whose parse by openvpn is the same as ours, and that is the only text openvpn reads.
///
/// Parsing follows openvpn's own `parse_line` / `read_inline_file` (options_parse.c in
/// OpenVPN 2.7): whitespace-separated tokens, `"…"` with backslash escapes, `'…'` taken
/// literally, `#` or `;` at the start of a token begins a comment, and `<tag>` alone on a
/// line opens an embedded block that ends at the first line starting with `</tag>`.
public struct OpenVPNConfig {
    public struct Remote: Hashable {
        public var host: String
        public var port: Int?
        public var proto: String?

        public var description: String {
            var text = host
            if let port { text += " port \(port)" }
            if let proto { text += " (\(proto.uppercased()))" }
            return text
        }
    }

    enum Item {
        case option(name: String, args: [String])
        case block(name: String, lines: [String])
        case connection([Item])
    }

    private(set) var items: [Item] = []
    public private(set) var remotes: [Remote] = []
    public private(set) var proto: String?
    public private(set) var port: Int?
    public private(set) var device: String?
    public private(set) var dataCiphers: [String] = []
    /// The server certificate name the client insists on (`verify-x509-name`).
    public private(set) var serverName: String?
    /// Names of the embedded blocks, e.g. ["ca", "cert", "key", "tls-crypt-v2"]. Never contents.
    public private(set) var embedded: [String] = []
    /// Routes set by the config itself (CIDR where possible); servers usually push more.
    public private(set) var routes: [String] = []
    public private(set) var redirectGateway = false
    /// Host names and addresses openvpn connects to directly: every `remote`, and proxies.
    public private(set) var connectHosts: [String] = []
    /// `remote-random-hostname`: openvpn puts a random label in front of names it resolves.
    public private(set) var randomizesHostnames = false
    public private(set) var dns: [String] = []
    public private(set) var warnings: [String] = []

    /// How `auth-user-pass` gets its credentials; the last of the option or block wins, as in openvpn.
    enum Auth {
        case prompt
        case usernameOnly
        case embedded(username: String, password: String?)
    }
    private(set) var auth: Auth?
    /// `askpass` without a file: the private key's passphrase is asked for at startup.
    private(set) var asksKeyPassphrase = false
    /// The embedded `<key>` is encrypted, so openvpn asks for its passphrase when loading it.
    private(set) var hasEncryptedKey = false
    private(set) var staticChallenge: CredentialRequest.Challenge?

    /// Longest line openvpn reads in one piece (OPTION_LINE_SIZE is 256 including the
    /// newline); longer lines are split, and the rest is parsed as a line of its own.
    static let maxLineLength = 250
    /// openvpn reads at most MAX_PARMS (16) tokens per line and drops the rest silently.
    static let maxTokens = 15
    /// Distinct `remote` and proxy hosts a config may name.
    public static let maxConnectHosts = 32

    // MARK: - Option policy

    /// Kept as written (args checked where noted in `apply`).
    static let allowed: Set<String> = [
        "client", "tls-client", "pull", "nobind", "bind", "local", "lport", "rport", "port",
        "proto", "proto-force", "remote", "remote-random", "remote-random-hostname",
        "resolv-retry", "float", "persist-key", "persist-tun", "persist-remote-ip",
        "persist-local-ip", "auth-nocache", "mute", "mute-replay-warnings", "replay-window",
        "verb", "dev", "dev-type", "topology", "connect-retry", "connect-retry-max",
        "connect-timeout", "server-poll-timeout", "explicit-exit-notify", "keepalive", "ping",
        "ping-restart", "ping-exit", "ping-timer-rem", "hand-window", "tran-window", "inactive",
        "single-session", "tls-exit", "reneg-sec", "reneg-bytes", "reneg-pkts",
        "remote-cert-tls", "verify-x509-name", "remote-cert-ku", "remote-cert-eku",
        "ns-cert-type", "verify-hash", "peer-fingerprint", "x509-track", "tls-version-min",
        "tls-version-max", "tls-cipher", "tls-ciphersuites", "tls-groups", "tls-cert-profile",
        "ecdh-curve", "data-ciphers", "data-ciphers-fallback", "ncp-ciphers", "ncp-disable",
        "cipher", "auth", "key-direction", "tls-timeout", "tun-mtu", "tun-mtu-extra",
        "tun-mtu-max", "link-mtu", "mssfix", "fragment", "mtu-disc", "mtu-test", "sndbuf",
        "rcvbuf", "txqueuelen", "fast-io", "route", "route-ipv6", "route-gateway",
        "route-metric", "route-delay", "route-nopull", "redirect-gateway", "redirect-private",
        "block-ipv6", "allow-pull-fqdn", "allow-recursive-routing", "pull-filter",
        "dhcp-option", "dns", "compress", "comp-lzo", "allow-compression", "auth-retry",
        "push-peer-info", "setenv-safe", "ifconfig", "ifconfig-ipv6", "ifconfig-nowarn",
        "up-delay", "http-proxy", "http-proxy-option", "socks-proxy", "echo", "disable-dco",
    ]

    /// Dropped with a warning: they run programs as root, or manage things the helper owns
    /// (logging, privileges, the process itself), or only mean something on Windows.
    static let dropped: [String: String] = {
        var reasons: [String: String] = [:]
        for name in ["up", "down", "route-up", "route-pre-down", "ipchange", "up-restart",
                     "down-pre", "script-security", "plugin", "dns-updown"] {
            reasons[name] = "scripts and plugins are not run (the helper runs as root)"
        }
        for name in ["log", "log-append", "status", "status-version", "writepid", "daemon",
                     "syslog", "user", "group", "cd", "chroot", "tmp-dir", "machine-readable-output",
                     "suppress-timestamps", "route-noexec", "ifconfig-noexec", "management",
                     "management-hold", "management-query-passwords", "management-client",
                     "management-signal", "management-forget-disconnect", "management-up-down",
                     "management-log-cache", "management-client-user", "management-client-group",
                     "management-external-key", "management-external-cert", "auth-user-pass-optional"] {
            reasons[name] = "the helper manages this itself"
        }
        for name in ["block-outside-dns", "register-dns", "ip-win32", "route-method", "dhcp-renew",
                     "dhcp-release", "dhcp-pre-release", "tap-sleep", "show-net-up", "windows-driver",
                     "allow-nonadmin", "service", "pause-exit", "win-sys"] {
            reasons[name] = "Windows only"
        }
        for name in ["tun-ipv6", "max-routes", "key-method"] {
            reasons[name] = "obsolete"
        }
        return reasons
    }()

    /// Options whose argument names a file. Only the embedded form is accepted.
    static let fileOptions: Set<String> = [
        "ca", "cert", "key", "tls-auth", "tls-crypt", "tls-crypt-v2", "extra-certs",
        "crl-verify", "pkcs12", "dh", "secret", "capath", "http-proxy-user-pass",
    ]

    /// Embedded blocks accepted (besides `<connection>`).
    static let allowedBlocks: Set<String> = [
        "ca", "cert", "key", "tls-auth", "tls-crypt", "tls-crypt-v2", "extra-certs",
        "crl-verify", "pkcs12", "peer-fingerprint", "auth-user-pass", "http-proxy-user-pass",
    ]

    // MARK: - Parsing

    public static func parse(_ text: String) throws -> OpenVPNConfig {
        guard !text.contains("\0") else { throw ConfigError("The file contains NUL bytes; not an OpenVPN config") }
        var lines = text.replacingOccurrences(of: "\r\n", with: "\n")
            .replacingOccurrences(of: "\r", with: "\n")
            .components(separatedBy: "\n")
        if let first = lines.first, first.hasPrefix("\u{FEFF}") {
            lines[0] = String(first.dropFirst())
        }

        var config = OpenVPNConfig()
        var ignorable = Set<String>()
        var index = 0
        config.items = try config.parseItems(lines: lines, index: &index, lineOffset: 0,
                                             inConnection: false, ignorable: &ignorable)

        guard config.items.contains(where: {
            if case .option(let name, _) = $0 { return name == "client" || name == "tls-client" }
            return false
        }) else {
            throw ConfigError("Not an OpenVPN client config (no “client” line)")
        }
        guard !config.remotes.isEmpty else {
            throw ConfigError("The config names no server (no “remote” line)")
        }
        // Each name is looked up when connecting (OpenVPN.resolveHosts), and every address of
        // a listed server is let through "Block Traffic Outside the Tunnel".
        guard config.connectHosts.count <= maxConnectHosts else {
            throw ConfigError("The config names \(config.connectHosts.count) different servers; "
                + "at most \(maxConnectHosts) are supported")
        }
        if config.staticChallenge != nil, case .usernameOnly? = config.auth {
            throw ConfigError("“static-challenge” cannot be combined with “auth-user-pass username-only”")
        }
        // Whatever openvpn could not read back as written (overlong lines) fails at import.
        _ = try config.runtimeConfig()
        return config
    }

    private mutating func parseItems(lines: [String], index: inout Int, lineOffset: Int,
                                     inConnection: Bool, ignorable: inout Set<String>) throws -> [Item] {
        var items: [Item] = []
        while index < lines.count {
            let lineNumber = lineOffset + index + 1
            let line = lines[index]
            index += 1
            let tokens = try Self.tokenize(line, lineNumber: lineNumber)
            guard var name = tokens.first else { continue }
            if name.count >= 3, name.hasPrefix("--") { name.removeFirst(2) }

            // `<tag>` alone on a line: an embedded block.
            if tokens.count == 1, name.count > 2, name.hasPrefix("<"), name.hasSuffix(">") {
                let tag = String(name.dropFirst().dropLast())
                var content: [String] = []
                var closed = false
                while index < lines.count {
                    let blockLine = lines[index]
                    index += 1
                    if blockLine.drop(while: { $0 == " " || $0 == "\t" }).hasPrefix("</\(tag)>") {
                        closed = true
                        break
                    }
                    // PEM, base64 and hex never contain "<". Refusing it means no line inside
                    // a block can end it early or open another one, however openvpn splits lines.
                    guard !blockLine.contains("<") else {
                        throw ConfigError("Unexpected “<” inside <\(tag)> (line \(lineOffset + index))")
                    }
                    content.append(blockLine)
                }
                guard closed else { throw ConfigError("<\(tag)> is never closed (missing </\(tag)>)") }

                if tag == "connection" {
                    guard !inConnection else { throw ConfigError("Nested <connection> blocks (line \(lineNumber))") }
                    var innerIndex = 0
                    let inner = try parseItems(lines: content, index: &innerIndex, lineOffset: lineNumber,
                                               inConnection: true, ignorable: &ignorable)
                    items.append(.connection(inner))
                } else {
                    guard !inConnection, Self.allowedBlocks.contains(tag) else {
                        throw ConfigError("Embedded <\(tag)> blocks are not supported (line \(lineNumber))")
                    }
                    guard content.contains(where: { !$0.trimmingCharacters(in: .whitespaces).isEmpty }) else {
                        throw ConfigError("<\(tag)> is empty (line \(lineNumber))")
                    }
                    if !embedded.contains(tag) { embedded.append(tag) }
                    try noteCredentials(inBlock: tag, lines: content, lineNumber: lineNumber)
                    items.append(.block(name: tag, lines: content))
                }
                continue
            }

            if let item = try apply(name: name, args: Array(tokens.dropFirst()), lineNumber: lineNumber,
                                    ignorable: &ignorable) {
                items.append(item)
            }
        }
        return items
    }

    /// Checks one option against the policy and records what the UI shows about it.
    /// Returns the item to keep, or nil when the option is dropped.
    private mutating func apply(name: String, args: [String], lineNumber: Int,
                                ignorable: inout Set<String>) throws -> Item? {
        let line = "line \(lineNumber)"
        guard args.count < Self.maxTokens else {
            throw ConfigError("Too many arguments for “\(name)” (\(line))")
        }

        if let reason = Self.dropped[name] {
            warnings.append("Ignored “\(name)” (\(line)): \(reason)")
            return nil
        }

        switch name {
        case "setenv":
            // `setenv opt X …` marks X as optional: openvpn runs it if it knows it, so it
            // gets the same scrutiny as a plain X, except that an unknown X is skipped.
            if args.first == "opt", args.count >= 2 {
                var optional = ignorable
                optional.insert(args[1])
                return try apply(name: args[1], args: Array(args.dropFirst(2)), lineNumber: lineNumber,
                                 ignorable: &optional)
            }
            // Other variables only reach scripts, and none run.
            if args.first != "FORWARD_COMPATIBLE" {
                warnings.append("Ignored “setenv” (\(line)): scripts are not run")
            }
            return nil
        case "ignore-unknown-option":
            ignorable.formUnion(args)
            return nil
        case "config":
            throw ConfigError("“config” includes another file (\(line)); merge it into this one")
        case "tls-verify", "auth-user-pass-verify", "client-connect", "client-disconnect", "learn-address":
            throw ConfigError("“\(name)” runs a command (\(line)), which is not supported")
        case "auth-user-pass":
            // Asked for when connecting; the helper answers openvpn from what was entered.
            switch args.first {
            case nil:
                auth = .prompt
            case "username-only"?:
                auth = .usernameOnly
            default:
                throw ConfigError("“auth-user-pass” points to a file (\(line)). Remove the file name to be asked "
                    + "when connecting, or embed the file as an <auth-user-pass> block")
            }
            return .option(name: name, args: args)
        case "askpass":
            guard args.isEmpty else {
                throw ConfigError("“askpass” points to a file (\(line)). Remove the file name to be asked "
                    + "for the passphrase when connecting")
            }
            asksKeyPassphrase = true
            return .option(name: name, args: args)
        case "static-challenge":
            guard args.count >= 2, args.count <= 3, let echo = Int(args[1]), echo == 0 || echo == 1,
                  args.count == 2 || ["scrv1", "concat"].contains(args[2]) else {
                throw ConfigError("“static-challenge” needs a question, 0 or 1, and optionally scrv1 or concat (\(line))")
            }
            staticChallenge = CredentialRequest.Challenge(text: args[0], echo: echo == 1)
            return .option(name: name, args: args)
        case _ where Self.fileOptions.contains(name):
            throw ConfigError("“\(name)” points to a file (\(line)). Embed its contents in the config "
                + "instead: <\(name)> … </\(name)>")
        default:
            break
        }

        guard Self.allowed.contains(name) else {
            if ignorable.contains(name) {
                warnings.append("Ignored “\(name)” (\(line)): marked optional and not supported")
                return nil
            }
            throw ConfigError("Unsupported OpenVPN option “\(name)” (\(line))")
        }

        var args = args
        switch name {
        case "dev":
            guard let dev = args.first, dev.hasPrefix("tun") || dev.hasPrefix("utun") else {
                throw ConfigError("Only routed tunnels (dev tun) are supported on macOS; this config uses “dev \(args.first ?? "")” (\(line))")
            }
            device = dev
        case "dev-type":
            guard args.first == "tun" else {
                throw ConfigError("Only routed tunnels (dev-type tun) are supported on macOS (\(line))")
            }
        case "verb":
            // Above 4 openvpn logs packet and key details, and the log is readable by all.
            if let level = Int(args.first ?? ""), level > 4 { args = ["4"] }
        case "auth-retry":
            // With "interact" openvpn asks again after a rejection, and the helper would only
            // repeat what was rejected; the app asks on the next connect instead.
            if args.first == "interact" {
                warnings.append("“auth-retry interact” changed to “nointeract” (\(line)): "
                    + "after a rejected password, WG Client asks again when connecting")
                args = ["nointeract"]
            }
        case "http-proxy", "socks-proxy":
            guard args.count <= 2 else {
                throw ConfigError("Proxy credentials for “\(name)” are not supported (\(line))")
            }
            if let host = args.first, !connectHosts.contains(host) { connectHosts.append(host) }
        case "remote":
            guard let host = args.first else { throw ConfigError("“remote” without a server (\(line))") }
            remotes.append(Remote(host: host, port: args.count > 1 ? Int(args[1]) : nil,
                                  proto: args.count > 2 ? args[2] : nil))
            if !connectHosts.contains(host) { connectHosts.append(host) }
        case "remote-random-hostname":
            randomizesHostnames = true
        case "proto":
            proto = args.first
        case "port", "rport":
            port = args.first.flatMap { Int($0) }
        case "data-ciphers", "ncp-ciphers":
            dataCiphers = (args.first ?? "").split(separator: ":").map(String.init)
        case "cipher":
            if dataCiphers.isEmpty, let cipher = args.first { dataCiphers = [cipher] }
        case "verify-x509-name":
            serverName = args.first
        case "route":
            if let network = args.first {
                routes.append(Self.cidr(network: network, netmask: args.count > 1 ? args[1] : nil))
            }
        case "route-ipv6":
            if let network = args.first { routes.append(network) }
        case "redirect-gateway":
            redirectGateway = true
        case "dhcp-option":
            if args.count >= 2, ["DNS", "DNS6", "DOMAIN", "DOMAIN-SEARCH"].contains(args[0].uppercased()) {
                dns.append(args[1])
            }
        case "dns":
            if args.count >= 4, args[0] == "server", args[2] == "address" {
                dns.append(contentsOf: args.dropFirst(3))
            } else if args.first == "search-domains" {
                dns.append(contentsOf: args.dropFirst())
            }
        default:
            break
        }
        return .option(name: name, args: args)
    }

    private mutating func noteCredentials(inBlock tag: String, lines: [String], lineNumber: Int) throws {
        switch tag {
        case "auth-user-pass":
            // As openvpn reads it: the username is the first line, the password the second;
            // without a password openvpn asks for one.
            let password = lines.count > 1 && !lines[1].isEmpty ? lines[1] : nil
            // The helper sends both over openvpn's management interface (see CredentialLimits).
            for (label, value) in [("username", lines[0]), ("password", password ?? "")] {
                if let reason = CredentialLimits.problem(with: value) {
                    throw ConfigError("The \(label) in <auth-user-pass> (line \(lineNumber)) \(reason)")
                }
            }
            guard !lines[0].isEmpty else {
                throw ConfigError("<auth-user-pass> has no username on its first line (line \(lineNumber))")
            }
            auth = .embedded(username: lines[0], password: password)
        case "key":
            // PKCS#8 ("BEGIN ENCRYPTED PRIVATE KEY") and the traditional PEM header
            // ("Proc-Type: 4,ENCRYPTED") both say so in the clear.
            if lines.contains(where: { $0.contains("ENCRYPTED") }) { hasEncryptedKey = true }
        default:
            break
        }
    }

    // MARK: - Credentials

    /// What has to be entered to connect with this config, as far as the config tells. An
    /// encrypted `<pkcs12>` only shows when openvpn opens it; the helper asks then.
    public var credentialRequest: CredentialRequest {
        var request = CredentialRequest()
        switch auth {
        case .prompt?:
            request.username = true
            request.password = true
        case .usernameOnly?:
            request.username = true
        case .embedded(_, let password)?:
            request.password = password == nil
        case nil:
            break
        }
        request.privateKeyPassphrase = asksKeyPassphrase || hasEncryptedKey
        // openvpn only uses the challenge when it asks for the username and password.
        if auth != nil { request.challenge = staticChallenge }
        return request
    }

    /// Identifies the server(s) this config connects to and trusts: its remotes and proxies,
    /// how it verifies the server (`verify-x509-name`, `remote-cert-tls`, pinned
    /// fingerprints) and the keys it trusts (`<ca>`, `<peer-fingerprint>`, `<tls-auth>`,
    /// `<tls-crypt>`, `<tls-crypt-v2>`, `<pkcs12>`, which can hold the CA). A SHA-256 over
    /// those options and blocks in order; the client's own certificate and key and other
    /// options do not count. Saved credentials are only sent unasked while it is unchanged.
    public var serverFingerprint: String {
        var hash = SHA256()
        func feed(_ items: [Item]) {
            for item in items {
                switch item {
                case let .option(name, args) where Self.fingerprintOptions.contains(name):
                    hash.update(data: Data((["o", name] + args).joined(separator: "\u{1F}").utf8 + [0x1E]))
                case let .block(name, lines) where Self.fingerprintBlocks.contains(name):
                    hash.update(data: Data((["b", name] + lines).joined(separator: "\u{1F}").utf8 + [0x1E]))
                case .connection(let inner):
                    hash.update(data: Data("c{".utf8))
                    feed(inner)
                    hash.update(data: Data("}".utf8))
                default:
                    break
                }
            }
        }
        feed(items)
        return hash.finalize().map { String(format: "%02x", $0) }.joined()
    }

    static let fingerprintOptions: Set<String> = [
        "remote", "proto", "port", "rport", "http-proxy", "socks-proxy", "verify-x509-name",
        "remote-cert-tls", "remote-cert-ku", "remote-cert-eku", "ns-cert-type", "verify-hash",
        "peer-fingerprint",
    ]
    static let fingerprintBlocks: Set<String> = [
        "ca", "peer-fingerprint", "tls-auth", "tls-crypt", "tls-crypt-v2", "pkcs12",
    ]

    /// `auth-user-pass username-only`: openvpn sends a username and no password.
    public var asksUsernameOnly: Bool {
        if case .usernameOnly? = auth { return true }
        return false
    }

    /// Username and password from an `<auth-user-pass>` block. openvpn never sees the block
    /// (see `runtimeConfig()`); the helper answers its question with these instead.
    public var embeddedCredentials: TunnelCredentials? {
        guard case .embedded(let username, let password)? = auth else { return nil }
        return TunnelCredentials(username: username, password: password)
    }

    /// Splits one line the way openvpn's `parse_line` does.
    static func tokenize(_ line: String, lineNumber: Int) throws -> [String] {
        enum State { case initial, unquoted, doubleQuoted, singleQuoted }
        var tokens: [String] = []
        var current = ""
        var state = State.initial
        var backslash = false

        func isSpace(_ c: Character) -> Bool { c == " " || c == "\t" || c == "\n" || c == "\u{0B}" || c == "\u{0C}" }

        scan: for c in line {
            if !backslash, c == "\\", state != .singleQuoted {
                backslash = true
                continue
            }
            var out: Character?
            var done = false
            switch state {
            case .initial:
                if !isSpace(c) {
                    if c == "#" || c == ";" { break scan }
                    if !backslash, c == "\"" {
                        state = .doubleQuoted
                    } else if !backslash, c == "'" {
                        state = .singleQuoted
                    } else {
                        out = c
                        state = .unquoted
                    }
                }
            case .unquoted:
                if !backslash, isSpace(c) { done = true } else { out = c }
            case .doubleQuoted:
                if !backslash, c == "\"" { done = true } else { out = c }
            case .singleQuoted:
                if c == "'" { done = true } else { out = c }
            }
            if done {
                tokens.append(current)
                current = ""
                state = .initial
            }
            if backslash, let out, !(out == "\\" || out == "\"" || isSpace(out)) {
                throw ConfigError("Bad backslash (\\) on line \(lineNumber)")
            }
            backslash = false
            if let out {
                guard !out.isNewline, out.asciiValue.map({ $0 >= 0x20 || $0 == 0x09 }) ?? true else {
                    throw ConfigError("Control character on line \(lineNumber)")
                }
                current.append(out)
            }
        }
        switch state {
        case .unquoted: tokens.append(current)
        case .doubleQuoted, .singleQuoted: throw ConfigError("Unclosed quote on line \(lineNumber)")
        case .initial: break
        }
        return tokens
    }

    // MARK: - Output

    /// The config openvpn actually reads: the kept options and blocks, one token form
    /// openvpn parses back to exactly the tokens checked here.
    ///
    /// `auth-user-pass` always comes out without credentials, so openvpn asks the helper
    /// over its management interface: credentials embedded in an `<auth-user-pass>` block
    /// are answered from the stored config. That way the copy openvpn reads holds no
    /// password, and a `static-challenge` works with embedded credentials too (openvpn
    /// itself would ask for the response on the console then).
    ///
    /// `resolvedHosts` maps host names (of `connectHosts`) to their addresses: each
    /// `remote` naming one is written once per address (a `<connection>` block once per
    /// address of its remote), a proxy with its first address, so openvpn never has to
    /// look a server up itself. Addresses of the wrong family for a `proto` ending in 4 or
    /// 6 are left out; a remote left with none keeps its name.
    public func runtimeConfig(resolvedHosts: [String: [String]] = [:]) throws -> String {
        // `proto` outside <connection> blocks; the parsed `proto` may be a block's.
        var topProto: String?
        for case let .option("proto", args) in items { topProto = args.first }
        var writer = Writer(resolved: resolvedHosts, topProto: topProto)
        switch auth {
        case .usernameOnly?: writer.authLine = ["auth-user-pass", "username-only"]
        case .some: writer.authLine = ["auth-user-pass"]
        case nil: break
        }
        try writer.write(items)
        return writer.lines.joined(separator: "\n") + "\n"
    }

    private struct Writer {
        var lines = ["# Written by WG Client from a validated .ovpn; do not edit."]
        let resolved: [String: [String]]
        let topProto: String?
        /// Written in place of the first `auth-user-pass` option or block, then set to nil;
        /// later ones are left out.
        var authLine: [String]?

        init(resolved: [String: [String]], topProto: String?) {
            self.resolved = resolved
            self.topProto = topProto
        }

        mutating func write(_ items: [Item], blockProto: String? = nil, pinned: [String: String] = [:]) throws {
            for item in items {
                switch item {
                case .option("auth-user-pass", _), .block("auth-user-pass", _):
                    if let line = authLine {
                        lines.append(line.joined(separator: " "))
                        authLine = nil
                    }
                case let .option("remote", args):
                    let host = args[0]
                    if let address = pinned[host] {
                        try option("remote", [address] + args.dropFirst())
                        continue
                    }
                    let addresses = self.addresses(for: host, proto: args.count > 2 ? args[2] : blockProto ?? topProto)
                    if addresses.isEmpty {
                        try option("remote", args)
                    }
                    for address in addresses {
                        try option("remote", [address] + args.dropFirst())
                    }
                case let .option(name, args) where name == "http-proxy" || name == "socks-proxy":
                    if let host = args.first, let address = resolved[host]?.first {
                        try option(name, [address] + args.dropFirst())
                    } else {
                        try option(name, args)
                    }
                case let .option(name, args):
                    try option(name, args)
                case let .block(name, content):
                    lines.append("<\(name)>")
                    lines.append(contentsOf: content)
                    lines.append("</\(name)>")
                case let .connection(inner):
                    // A block holds one remote: repeated for each of its addresses.
                    var proto = blockProto ?? topProto
                    var remote: [String]?
                    for case let .option(name, args) in inner {
                        if name == "proto" { proto = args.first }
                        if name == "remote", remote == nil { remote = args }
                    }
                    var addresses: [String] = []
                    if let remote {
                        addresses = self.addresses(for: remote[0], proto: remote.count > 2 ? remote[2] : proto)
                    }
                    for pin in addresses.isEmpty ? [nil] : addresses.map(Optional.some) {
                        lines.append("<connection>")
                        try write(inner, blockProto: proto, pinned: pin.map { [remote![0]: $0] } ?? [:])
                        lines.append("</connection>")
                    }
                }
            }
        }

        private func addresses(for host: String, proto: String?) -> [String] {
            let all = resolved[host] ?? []
            switch proto?.lowercased().prefix(4) {
            case "udp4"?, "tcp4"?: return all.filter { !$0.contains(":") }
            case "udp6"?, "tcp6"?: return all.filter { $0.contains(":") }
            default: return all
            }
        }

        private mutating func option(_ name: String, _ args: [String]) throws {
            let line = ([name] + args).map(OpenVPNConfig.quote).joined(separator: " ")
            guard line.utf8.count <= OpenVPNConfig.maxLineLength else {
                throw ConfigError("The “\(name)” line is too long for openvpn (\(line.utf8.count) characters)")
            }
            lines.append(line)
        }
    }

    private static let plainCharacters = CharacterSet(charactersIn:
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._:/@+=,-[]%!*?^~$&()")

    static func quote(_ token: String) -> String {
        if !token.isEmpty, token.unicodeScalars.allSatisfy({ plainCharacters.contains($0) }) {
            return token
        }
        let escaped = token.replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
        return "\"\(escaped)\""
    }

    /// "10.0.0.0" + "255.255.255.0" → "10.0.0.0/24"; anything unparsable as given.
    public static func cidr(network: String, netmask: String?) -> String {
        var address = in_addr()
        guard inet_pton(AF_INET, network, &address) == 1 else { return network }
        guard let netmask else { return network + "/32" }
        var mask = in_addr()
        guard inet_pton(AF_INET, netmask, &mask) == 1 else { return "\(network) \(netmask)" }
        let bits = UInt32(bigEndian: mask.s_addr).nonzeroBitCount
        return "\(network)/\(bits)"
    }
}
