import Foundation
import Shared

/// The files an OpenVPN tunnel uses under the helper's root-only state directory, and the
/// hook openvpn calls back into.
///
/// openvpn does its own ifconfig and routing (pushed routes, `redirect-gateway`, the host
/// route to the server); the helper adds what it does for WireGuard tunnels too: DNS
/// through the SystemConfiguration store, and keeping it there across network changes.
/// openvpn reports in through two hooks that run this same binary under the name
/// `openvpn-hook` (a symlink next to it; openvpn runs the dns-updown command as one path,
/// without arguments): `--route-up` once the tunnel carries traffic (also after each
/// reconnect), and `--dns-updown` with the DNS servers and domains it was given. Each
/// writes the variables the helper needs to a file here; the helper never runs any
/// other script.
enum OpenVPN {
    static let hookName = "openvpn-hook"

    /// Whether this process was started by openvpn as its hook.
    static var isHookInvocation: Bool {
        URL(fileURLWithPath: CommandLine.arguments[0]).lastPathComponent == hookName
    }

    /// Points `<dir>/openvpn-hook` at the helper binary, fixing it up if needed.
    static func ensureHook(helperPath: String) throws -> String {
        let dir = URL(fileURLWithPath: helperPath).deletingLastPathComponent().path
        let hook = dir + "/" + hookName
        let target = URL(fileURLWithPath: helperPath).lastPathComponent
        let fm = FileManager.default
        if (try? fm.destinationOfSymbolicLink(atPath: hook)) != target {
            try? fm.removeItem(atPath: hook)
            try fm.createSymbolicLink(atPath: hook, withDestinationPath: target)
        }
        return hook
    }

    static let configPath = Engine.stateDir + "/openvpn.conf"
    static let statusPath = Engine.stateDir + "/openvpn.status"
    static let routeUpPath = Engine.stateDir + "/openvpn-route-up.json"
    static let dnsPath = Engine.stateDir + "/openvpn-dns.json"
    /// openvpn's management socket (see `OpenVPNManagement`); root-only like the directory.
    static let managementPath = Engine.stateDir + "/openvpn.mgmt"

    /// How long `up` waits for the first route-up before giving up on the server.
    static let connectTimeout: TimeInterval = 20

    static func removeFiles() {
        for path in [configPath, statusPath, routeUpPath, dnsPath, managementPath] {
            try? FileManager.default.removeItem(atPath: path)
        }
    }

    // MARK: - Running openvpn

    /// The command line the helper runs openvpn with. Options given after `--config` win over
    /// the config's own; none of these can appear in it anyway (OpenVPNConfig drops them).
    static func arguments(configPath: String, hook: String, statusPath: String,
                          managementPath: String) -> [String] {
        [
            "--config", configPath,
            "--script-security", "2",
            "--route-up", hook,
            "--dns-updown", hook,
            "--status", statusPath, "2",
            // Questions for credentials come to the helper; a unix socket in a root-only
            // directory, never a TCP port, which any local user could connect to.
            "--management", managementPath, "unix",
            "--management-query-passwords",
        ]
    }

    /// Waits until `connected` reports the tunnel up. Fails, after stopping openvpn with
    /// `stop`, when openvpn asks for credentials it was not given or reports them rejected
    /// (a `CredentialsNeededError`), exits, or takes longer than `timeout`.
    /// `isCancelled`: checked on every round; when it turns true openvpn is stopped and
    /// `ActivationCancelled` thrown.
    static func awaitConnection<T>(process: Process, management: OpenVPNManagement, timeout: TimeInterval,
                                   server: String, stop: (Int32) -> Void, connected: () -> T?,
                                   isCancelled: () -> Bool = { false }) throws -> T {
        let deadline = Date().addingTimeInterval(timeout)
        while true {
            if let result = connected() { return result }
            if isCancelled() {
                stop(process.processIdentifier)
                throw ActivationCancelled()
            }
            if let problem = management.problem {
                stop(process.processIdentifier)
                throw problem.error
            }
            if !process.isRunning {
                // Its last words (a rejected passphrase, a fatal error) may still be in flight.
                management.drain(timeout: 0.5)
                if let problem = management.problem { throw problem.error }
                let fatal = management.fatalMessage
                let reason = fatal.map { ": \($0)" } ?? ". The log (View Log) shows why, e.g. a rejected certificate."
                throw HelperError("OpenVPN stopped before it connected to \(server)\(reason)",
                                  permanent: isConfigError(fatal: fatal))
            }
            if Date() > deadline {
                stop(process.processIdentifier)
                throw HelperError("OpenVPN could not connect to \(server) within \(Int(timeout)) seconds. "
                    + "The log (View Log) shows how far it got.")
            }
            usleep(20_000)
        }
    }

    /// Whether openvpn's last fatal message says the config (its certificates, keys, ciphers
    /// or options) is wrong, which retrying cannot fix. Network trouble is never fatal to
    /// openvpn before it gives up on all servers (`connect-retry-max`), which may pass.
    static func isConfigError(fatal: String?) -> Bool {
        guard let fatal else { return false }
        let configErrors = [
            "Cannot load", "Cannot use", "Cannot pre-load", "Cipher ", "Failed to set", "HMAC ",
            "Private key does not match", "Error reading", "Error opening file", "Key #", "ERROR: invalid",
            "ERROR: Invalid", "ERROR: not enough data", "ERROR: --tls-crypt", "Footer text not found",
            "No usable connection profiles", "Options error", "X509 name was missing",
        ]
        return configErrors.contains { fatal.hasPrefix($0) }
    }

    // MARK: - Hook (runs inside openvpn's child process)

    /// Variables kept from openvpn's route-up environment. The rest (certificate subjects,
    /// pushed options, …) is not needed and is not written anywhere.
    private static let routeUpKeys: Set<String> = [
        "dev", "ifconfig_local", "ifconfig_netmask", "ifconfig_remote", "ifconfig_ipv6_local",
        "ifconfig_ipv6_netbits", "redirect_gateway", "trusted_ip", "trusted_ip6", "trusted_port",
        "route_vpn_gateway", "route_redirect_gateway_ipv6", "route_net_gateway", "net_gateway_ipv6",
    ]

    private static func keepRouteUpKey(_ key: String) -> Bool {
        routeUpKeys.contains(key) || key.hasPrefix("route_network_") || key.hasPrefix("route_netmask_")
            || key.hasPrefix("route_ipv6_network_")
    }

    /// Entry point when started as `openvpn-hook`. Always exits 0: a failing hook would
    /// only make openvpn log a warning.
    static func runHook() -> Int32 {
        let env = ProcessInfo.processInfo.environment
        switch env["script_type"] {
        case "route-up":
            write(env.filter { keepRouteUpKey($0.key) }, to: routeUpPath)
        case "dns-up":
            write(env.filter { $0.key == "dev" || $0.key.hasPrefix("dns_") }, to: dnsPath)
        case "dns-down":
            try? FileManager.default.removeItem(atPath: dnsPath)
            return 0
        default:
            return 0
        }
        // A reconnect can bring a new interface, address or DNS: have the helper reconcile.
        NetworkMonitor.announceChange()
        return 0
    }

    private static func write(_ vars: [String: String], to path: String) {
        guard let data = try? JSONEncoder().encode(vars) else { return }
        let temp = path + ".tmp"
        FileManager.default.createFile(atPath: temp, contents: data, attributes: [.posixPermissions: 0o600])
        _ = rename(temp, path)
    }

    // MARK: - Reading what the hooks wrote

    struct Connection: Equatable {
        var iface: String
        var addresses: [String]
        var networks: [String]
        var redirectGateway: Bool
        var server: String?
        /// The address openvpn is connected to (`trusted_ip`/`trusted_ip6`).
        var serverAddress: String?
        /// The physical default gateways openvpn saw before taking over ("inet"/"inet6"):
        /// without `def1` it replaces the default route, and this is how to find the network.
        var netGateways: [String: String] = [:]
    }

    static func readConnection() -> Connection? {
        read(routeUpPath).flatMap(connection)
    }

    /// The tunnel as openvpn's route-up hook describes it.
    static func connection(from vars: [String: String]) -> Connection? {
        guard let dev = vars["dev"], dev.hasPrefix("utun") || dev.hasPrefix("tun") else {
            return nil
        }
        var addresses: [String] = []
        if let local = vars["ifconfig_local"] {
            // In subnet topology ifconfig_netmask is the mask; in net30/p2p it is absent.
            if let mask = vars["ifconfig_netmask"] {
                addresses.append(OpenVPNConfig.cidr(network: local, netmask: mask))
            } else {
                addresses.append(local)
            }
        }
        if let local6 = vars["ifconfig_ipv6_local"] {
            addresses.append(local6 + (vars["ifconfig_ipv6_netbits"].map { "/\($0)" } ?? ""))
        }

        var networks: [String] = []
        // IPv4: redirect_gateway says whether openvpn redirected (def1 /1 routes or a new
        // default). IPv6 has no such flag: `redirect-gateway ipv6` shows as
        // route_redirect_gateway_ipv6 and four routes covering all routable IPv6 space,
        // added only with an IPv6 tunnel address (init.c).
        let redirect4 = (vars["redirect_gateway"].flatMap { Int($0) } ?? 0) != 0
        let redirect6 = (vars["route_redirect_gateway_ipv6"].flatMap { Int($0) } ?? 0) != 0
            && vars["ifconfig_ipv6_local"] != nil
        if redirect4 { networks.append("0.0.0.0/0") }
        if redirect6 { networks.append("::/0") }
        for index in 1... {
            guard let network = vars["route_network_\(index)"] else { break }
            networks.append(OpenVPNConfig.cidr(network: network, netmask: vars["route_netmask_\(index)"]))
        }
        for index in 1... {
            guard let network = vars["route_ipv6_network_\(index)"] else { break }
            if redirect6, ipv6RedirectRoutes.contains(network) { continue }
            networks.append(network)
        }

        var server: String?
        // Validated like every other value from the hook: it ends up in the pf table text.
        let serverAddress = [vars["trusted_ip"], vars["trusted_ip6"]].compactMap { $0 }.first(where: isIPAddress)
        if let ip = serverAddress {
            let host = ip.contains(":") ? "[\(ip)]" : ip
            server = host + (vars["trusted_port"].map { ":\($0)" } ?? "")
        }
        var netGateways: [String: String] = [:]
        if let gateway = vars["route_net_gateway"], isIPAddress(gateway) { netGateways["inet"] = gateway }
        if let gateway = vars["net_gateway_ipv6"], isIPAddress(gateway) { netGateways["inet6"] = gateway }
        return Connection(iface: dev, addresses: addresses, networks: networks,
                          redirectGateway: redirect4 || redirect6, server: server,
                          serverAddress: serverAddress, netGateways: netGateways)
    }

    /// What `redirect-gateway ipv6` routes into the tunnel instead of a default route.
    static let ipv6RedirectRoutes: Set<String> = ["::/3", "2000::/4", "3000::/4", "fc00::/7"]

    // MARK: - Servers

    /// How long looking up the servers may take in all. `up` runs under the engine lock in
    /// the helper's single request loop, so a config full of names under an unanswering
    /// domain must not stall it.
    static let lookUpDeadline: TimeInterval = 4
    /// Addresses kept per name, and for all servers together: every one is let through
    /// "Block Traffic Outside the Tunnel", so a config must not exempt an arbitrary list.
    static let maxAddressesPerHost = 4
    static let maxAddresses = 48

    /// Looks up every host the config makes openvpn connect to (remotes, proxies), before
    /// the tunnel takes over the network's DNS, for `OpenVPNConfig.runtimeConfig(resolvedHosts:)`.
    ///
    /// openvpn then only ever connects to these addresses, so it needs no DNS to reconnect:
    /// with "Block Traffic Outside the Tunnel" lookups on the physical network are blocked,
    /// and during a reconnect the routes (persist-tun) and the DNS overlay still point into
    /// the tunnel that is down, so its own lookups of the server would fail either way. A
    /// server whose address changes is picked up on the next connect.
    ///
    /// All names are looked up at once, and whatever has not answered by `deadline` (or
    /// does not resolve, or falls outside the address budget) is left to openvpn as a name:
    /// a slow resolver for one of several servers should not fail the connect, openvpn can
    /// still use the name for its first connection (no rules are up yet), and the rules only
    /// ever let through addresses openvpn was given or is connected to. Such a server cannot
    /// be reconnected to while the rules block DNS, which is logged.
    static func resolveHosts(_ config: OpenVPNConfig, deadline: TimeInterval,
                             lookUp: @escaping (String) -> [String] = lookUp) -> [String: [String]] {
        let hosts = config.connectHosts
        let lock = NSLock()
        var answers: [String: [String]] = [:]
        let group = DispatchGroup()
        for host in hosts where !isIPAddress(host) {
            // As openvpn would with remote-random-hostname: a random label in front, for
            // servers spread over a wildcard DNS name.
            let name = config.randomizesHostnames ? randomLabel() + "." + host : host
            group.enter()
            DispatchQueue.global().async {
                // getaddrinfo cannot be cancelled; a late answer is simply dropped.
                let addresses = lookUp(name)
                lock.lock()
                answers[host] = addresses
                lock.unlock()
                group.leave()
            }
        }
        _ = group.wait(timeout: .now() + deadline)
        lock.lock()
        let answered = answers
        lock.unlock()

        // Numeric servers are let through as they are and count against the budget first.
        var budget = maxAddresses - hosts.filter(isIPAddress).count
        var resolved: [String: [String]] = [:]
        for host in hosts where !isIPAddress(host) {
            guard let addresses = answered[host] else {
                log("Warning: \(host) did not resolve within \(Int(deadline)) s; OpenVPN will look it up itself, "
                    + "and cannot reconnect to it while traffic outside the tunnel is blocked")
                continue
            }
            let kept = Array(addresses.filter(isIPAddress).prefix(min(maxAddressesPerHost, max(budget, 0))))
            if kept.isEmpty {
                log(addresses.isEmpty ? "Warning: could not look up \(host); OpenVPN will try itself"
                                      : "Warning: too many server addresses; \(host) is left to OpenVPN")
                continue
            }
            budget -= kept.count
            resolved[host] = kept
        }
        return resolved
    }

    /// The addresses traffic to the VPN server may leave the physical network for: every
    /// address in the config openvpn was given (`runtime`, as written with the looked-up
    /// addresses), and the one it is connected to. A server left as a name is covered once
    /// openvpn connects to it.
    static func endpoints(runtime: OpenVPNConfig, connectedTo server: String?) -> [String] {
        var endpoints: [String] = []
        for address in runtime.connectHosts.filter(isIPAddress) + [server].compactMap({ $0 })
            where !endpoints.contains(address) {
            endpoints.append(address)
        }
        return endpoints
    }

    /// Numeric addresses for `name`, each once, of the families this Mac has addresses in
    /// (AI_ADDRCONFIG), at most `maxAddressesPerHost`.
    static func lookUp(_ name: String) -> [String] {
        var hints = addrinfo()
        hints.ai_family = AF_UNSPEC
        hints.ai_socktype = SOCK_DGRAM
        hints.ai_flags = AI_ADDRCONFIG
        var result: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(name, nil, &hints, &result) == 0, let first = result else { return [] }
        defer { freeaddrinfo(result) }
        var addresses: [String] = []
        for entry in sequence(first: first, next: { $0.pointee.ai_next }) {
            var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            guard getnameinfo(entry.pointee.ai_addr, entry.pointee.ai_addrlen, &host, socklen_t(host.count),
                              nil, 0, NI_NUMERICHOST) == 0 else { continue }
            let address = String(cString: host)
            if !addresses.contains(address) { addresses.append(address) }
            if addresses.count == maxAddressesPerHost { break }
        }
        return addresses
    }

    private static func randomLabel() -> String {
        (0..<6).map { _ in String(format: "%02x", UInt8.random(in: 0...255)) }.joined()
    }

    /// DNS openvpn was given, as its dns-up hook reported it.
    struct DNSSettings: Equatable {
        var servers: [String]
        var searchDomains: [String]
        /// The server's `resolve-domains`: only lookups in these go to `servers` (split DNS).
        /// Empty: all lookups do, like a WireGuard `DNS =` line.
        var matchDomains: [String]

        var isSplit: Bool { !matchDomains.isEmpty }

        /// The `DNS =`-style entries for `DNSManager`: servers and search domains, or in
        /// split mode only the search domains (the servers go to `SupplementalDNS`).
        var entries: [String] { isSplit ? searchDomains : servers + searchDomains }

        var resolver: SupplementalDNS.Resolver? {
            isSplit ? SupplementalDNS.Resolver(servers: servers, matchDomains: matchDomains) : nil
        }
    }

    /// The DNS from the last dns-up; nil if openvpn reported none macOS can use.
    static func readDNS() -> DNSSettings? {
        read(dnsPath).flatMap(dnsSettings)
    }

    /// Picks the DNS server profile to use from the dns-up variables
    /// (`dns_server_<n>_address_<m>`, `dns_server_<n>_resolve_domain_<m>`,
    /// `dns_search_domain_<n>`, …; dns.c in the OpenVPN sources). macOS takes one resolver
    /// per scope, so the first profile, in openvpn's priority order, that it can use as plain
    /// DNS wins, as in OpenVPN's own macOS script: skipped are DNS over TLS or HTTPS,
    /// required DNSSEC (which macOS would not enforce) and ports other than 53 (which a
    /// resolver configuration cannot name per address).
    static func dnsSettings(from vars: [String: String]) -> DNSSettings? {
        let indexes = Set(vars.keys.compactMap { key -> Int? in
            guard key.hasPrefix("dns_server_") else { return nil }
            return Int(key.dropFirst("dns_server_".count).prefix { $0.isNumber })
        }).sorted()
        var searchDomains: [String] = []
        for index in 1... {
            guard let domain = vars["dns_search_domain_\(index)"] else { break }
            if isDomain(domain), !searchDomains.contains(domain) { searchDomains.append(domain) }
        }
        for n in indexes {
            if let transport = vars["dns_server_\(n)_transport"], transport.lowercased() != "plain" { continue }
            if vars["dns_server_\(n)_dnssec"] == "yes" { continue }
            var servers: [String] = []
            var standardPorts = true
            for m in 1... {
                guard let address = vars["dns_server_\(n)_address_\(m)"] else { break }
                if let port = vars["dns_server_\(n)_port_\(m)"], port != "53" { standardPorts = false }
                if isIPAddress(address) { servers.append(address) }
            }
            guard standardPorts, !servers.isEmpty else { continue }
            var matchDomains: [String] = []
            for m in 1... {
                guard let domain = vars["dns_server_\(n)_resolve_domain_\(m)"] else { break }
                if isDomain(domain), !matchDomains.contains(domain) { matchDomains.append(domain) }
            }
            return DNSSettings(servers: servers, searchDomains: searchDomains, matchDomains: matchDomains)
        }
        return nil
    }

    /// Bytes received and sent through the tunnel, from openvpn's `--status` file.
    static func readTraffic() -> (rx: UInt64, tx: UInt64)? {
        guard let text = try? String(contentsOfFile: statusPath, encoding: .utf8) else { return nil }
        var rx: UInt64?
        var tx: UInt64?
        for line in text.components(separatedBy: .newlines) {
            let parts = line.split(separator: ",", maxSplits: 1).map(String.init)
            guard parts.count == 2, let value = UInt64(parts[1]) else { continue }
            switch parts[0] {
            case "TUN/TAP write bytes": rx = value  // written to the tunnel = delivered to this Mac
            case "TUN/TAP read bytes": tx = value
            default: break
            }
        }
        guard let rx, let tx else { return nil }
        return (rx, tx)
    }

    private static func read(_ path: String) -> [String: String]? {
        guard let data = FileManager.default.contents(atPath: path) else { return nil }
        return try? JSONDecoder().decode([String: String].self, from: data)
    }

    private static func isIPAddress(_ value: String) -> Bool {
        var v4 = in_addr()
        var v6 = in6_addr()
        return inet_pton(AF_INET, value, &v4) == 1 || inet_pton(AF_INET6, value, &v6) == 1
    }

    private static let domainCharacters = CharacterSet(charactersIn:
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-.")

    private static func isDomain(_ value: String) -> Bool {
        !value.isEmpty && value.count <= 253 && !value.hasPrefix("-")
            && value.unicodeScalars.allSatisfy(domainCharacters.contains)
    }
}
