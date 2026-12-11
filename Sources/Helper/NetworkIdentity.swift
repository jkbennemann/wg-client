import Foundation
import SystemConfiguration
import Shared

/// The network the Mac is on, identified by its routers: the primary default gateway of
/// each address family the network has, with that router's hardware (MAC) address.
///
/// A root daemon cannot read the Wi-Fi name (it needs Location permission, which only an app
/// the user approves can have), and the router is what tells networks apart anyway: home and
/// office both may be "192.168.1.1", but not with the same hardware address. IPv4 from the
/// ARP table, IPv6 (the router's link-local address, which many routers share, such as
/// fe80::1) from the neighbor table. Both are kept, so a dual-stack network is the same
/// network whichever family came up first (see `NetworkMatch`).
struct NetworkInfo: Equatable {
    var interface: String
    /// IPv4 router first, then IPv6; at least one.
    var routers: [RouterIdentity]
    /// The network's DNS domain (DHCP), for a recognisable default label.
    var domain: String?

    enum Trust: Equatable {
        case trusted(TrustedNetwork)
        /// A trusted network's router address, but a hardware address the helper could not
        /// read: not trusted (never assumed), not known to be another network either.
        case undetermined
        case untrusted
    }

    func trust(in list: [TrustedNetwork]) -> Trust {
        var undetermined = false
        for entry in list {
            switch entry.match(routers) {
            case .same: return .trusted(entry)
            case .undetermined: undetermined = true
            case .different: break
            }
        }
        return undetermined ? .undetermined : .untrusted
    }

    var suggestedLabel: String {
        let gateway = routers.first?.gateway ?? "?"
        return domain.map { "\($0) (\(gateway))" } ?? "Router \(gateway)"
    }

    func current(trusted list: [TrustedNetwork]) -> CurrentNetwork {
        let trust = trust(in: list)
        var trustedID: String?
        if case .trusted(let entry) = trust { trustedID = entry.id }
        return CurrentNetwork(interface: interface, routers: routers, suggestedLabel: suggestedLabel,
                              trustedID: trustedID, trustUndetermined: trust == .undetermined ? true : nil)
    }

    /// "en0 via 192.168.2.1 (64:7b:1e:85:d0:4c), fe80::1 (64:7b:…)" for the log.
    var summary: String {
        "\(interface) via " + routers.map { $0.gateway + " (" + ($0.hardwareAddress ?? "no hardware address") + ")" }
            .joined(separator: ", ")
    }

    /// `newer`'s routers, keeping from `older` what `newer` does not know: a router family it
    /// lacks, or a hardware address its lookup missed for the same router address. Only for
    /// observations that are not `.different`.
    static func merge(_ older: [RouterIdentity], _ newer: [RouterIdentity]) -> [RouterIdentity] {
        [false, true].compactMap { ipv6 -> RouterIdentity? in
            let old = older.first { $0.isIPv6 == ipv6 }
            guard var new = newer.first(where: { $0.isIPv6 == ipv6 }) else { return old }
            if new.hardwareAddress == nil, let old, old.gateway == new.gateway { new.hardwareAddress = old.hardwareAddress }
            return new
        }
    }
}

enum NetworkIdentity {
    /// How often a router missing from the ARP or neighbor table is nudged and looked up
    /// again before its hardware address counts as unknown.
    static let lookUpTries = 3

    /// The primary network now; nil while offline (no primary service with a router).
    /// Runs `arp`/`ndp`, and when a router is not in the table yet sends it one empty UDP
    /// packet and looks again, up to `lookUpTries` times (about a second at most per router).
    static func current() -> NetworkInfo? {
        guard let store = SCDynamicStoreCreate(nil, "com.github.jkbennemann.wg-client" as CFString, nil, nil) else {
            return nil
        }
        func value(_ key: String) -> [String: Any]? {
            SCDynamicStoreCopyValue(store, key as CFString) as? [String: Any]
        }
        let global4 = value("State:/Network/Global/IPv4")
        let global6 = value("State:/Network/Global/IPv6")
        let primary = (global4?["Router"] != nil ? global4 : global6)
        var domain: String?
        if let service = primary?["PrimaryService"] as? String {
            let dns = value("State:/Network/Service/\(service)/DNS")
            let dhcp = value("State:/Network/Service/\(service)/DHCP")
            domain = [dns?["DomainName"] as? String, (dns?["SearchDomains"] as? [String])?.first,
                      (dhcp?["Option_15"] as? Data).map { String(decoding: $0, as: UTF8.self) }]
                .compactMap { $0.flatMap(cleanDomain) }.first
        }
        return identify(router4: (global4?["Router"] as? String, global4?["PrimaryInterface"] as? String),
                        router6: (global6?["Router"] as? String, global6?["PrimaryInterface"] as? String),
                        domain: domain, neighbor: lookUpNeighbor)
    }

    /// The network from the global state's routers and their interfaces. `neighbor(family,
    /// router, interface)` returns a router's hardware address, or nil.
    static func identify(router4: (String?, String?), router6: (String?, String?), domain: String?,
                         neighbor: (_ family: Int32, _ router: String, _ interface: String) -> String?) -> NetworkInfo? {
        var routers: [RouterIdentity] = []
        var interface: String?
        for (family, (router, iface)) in [(AF_INET, router4), (AF_INET6, router6)] {
            guard let router, let iface, !iface.isEmpty, isAddress(router, family: family) else { continue }
            let gateway = family == AF_INET6 ? stripScope(router) : router
            routers.append(RouterIdentity(gateway: gateway, hardwareAddress: neighbor(family, gateway, iface)))
            interface = interface ?? iface
        }
        guard let interface, !routers.isEmpty else { return nil }
        return NetworkInfo(interface: interface, routers: routers, domain: domain)
    }

    /// The router's hardware address from `arp`/`ndp`, nudging it into the table when it is
    /// not there yet (the table fills from traffic; right after joining a network or at boot
    /// there may have been none to the router).
    private static func lookUpNeighbor(family: Int32, router: String, interface: String) -> String? {
        func look() -> String? {
            if family == AF_INET {
                let output = (try? Shell.run("/usr/sbin/arp", ["-n", router]))?.stdout ?? ""
                return parseARP(output, gateway: router, interface: interface)
            }
            let output = (try? Shell.run("/usr/sbin/ndp", ["-n", router + "%" + interface]))?.stdout ?? ""
            return parseNDP(output, gateway: router, interface: interface)
        }
        return lookUp(tries: lookUpTries, look: look, nudge: {
            nudge(family: family, router: router, interface: interface)
            usleep(300_000)
        })
    }

    /// `look`, and while it finds nothing `nudge` then `look` again, `tries` times in all.
    static func lookUp(tries: Int, look: () -> String?, nudge: () -> Void) -> String? {
        for attempt in 0..<max(tries, 1) {
            if attempt > 0 { nudge() }
            if let found = look() { return found }
        }
        return nil
    }

    /// One empty UDP datagram to the router's discard port, out of `interface`: resolving
    /// its next hop puts the router into the ARP or neighbor table.
    private static func nudge(family: Int32, router: String, interface: String) {
        let fd = socket(family, SOCK_DGRAM, IPPROTO_UDP)
        guard fd >= 0 else { return }
        defer { close(fd) }
        var index = if_nametoindex(interface)
        guard index != 0 else { return }
        if family == AF_INET {
            setsockopt(fd, IPPROTO_IP, IP_BOUND_IF, &index, socklen_t(MemoryLayout<UInt32>.size))
            var address = sockaddr_in()
            address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            address.sin_family = sa_family_t(AF_INET)
            address.sin_port = UInt16(9).bigEndian
            guard inet_pton(AF_INET, router, &address.sin_addr) == 1 else { return }
            _ = withUnsafePointer(to: &address) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    sendto(fd, nil, 0, 0, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
        } else {
            setsockopt(fd, IPPROTO_IPV6, IPV6_BOUND_IF, &index, socklen_t(MemoryLayout<UInt32>.size))
            var address = sockaddr_in6()
            address.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
            address.sin6_family = sa_family_t(AF_INET6)
            address.sin6_port = UInt16(9).bigEndian
            address.sin6_scope_id = index
            guard inet_pton(AF_INET6, router, &address.sin6_addr) == 1 else { return }
            _ = withUnsafePointer(to: &address) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    sendto(fd, nil, 0, 0, $0, socklen_t(MemoryLayout<sockaddr_in6>.size))
                }
            }
        }
    }

    // MARK: - Parsing

    /// The hardware address in `arp -n <gateway>` output on `interface`:
    /// `? (192.168.2.1) at 64:7b:1e:85:d0:4c on en0 ifscope [ethernet]`. nil for
    /// "(incomplete)", "-- no entry", or an entry on another interface.
    static func parseARP(_ output: String, gateway: String, interface: String) -> String? {
        for line in output.split(separator: "\n") {
            let words = line.split(separator: " ").map(String.init)
            guard let at = words.firstIndex(of: "at"), at > 0, words[at - 1] == "(\(gateway))",
                  at + 1 < words.count else { continue }
            if let on = words.firstIndex(of: "on"), on + 1 < words.count, words[on + 1] != interface { continue }
            if let address = normalizeHardwareAddress(words[at + 1]) { return address }
        }
        return nil
    }

    /// The hardware address in `ndp -n <gateway>%<interface>` output:
    /// `fe80::1%en0   64:7b:1e:85:d0:4c   en0 25s  R  R` under a header line.
    static func parseNDP(_ output: String, gateway: String, interface: String) -> String? {
        for line in output.split(separator: "\n") {
            let words = line.split(separator: " ").map(String.init)
            guard words.count >= 3, stripScope(words[0]) == gateway, words[2] == interface else { continue }
            if let address = normalizeHardwareAddress(words[1]) { return address }
        }
        return nil
    }

    /// "64:7b:1e:85:d0:4c" from arp's form, which drops leading zeros ("0:1b:2:…"); nil for
    /// anything but six hex bytes, and for the all-zero and broadcast addresses.
    static func normalizeHardwareAddress(_ text: String) -> String? {
        let parts = text.split(separator: ":", omittingEmptySubsequences: false)
        guard parts.count == 6 else { return nil }
        var bytes: [String] = []
        for part in parts {
            guard (1...2).contains(part.count), let byte = UInt8(part, radix: 16) else { return nil }
            bytes.append(String(format: "%02x", byte))
        }
        let address = bytes.joined(separator: ":")
        guard address != "00:00:00:00:00:00", address != "ff:ff:ff:ff:ff:ff" else { return nil }
        return address
    }

    private static func stripScope(_ address: String) -> String {
        address.split(separator: "%", maxSplits: 1).first.map(String.init) ?? address
    }

    private static func isAddress(_ text: String, family: Int32) -> Bool {
        if family == AF_INET {
            var v4 = in_addr()
            return inet_pton(AF_INET, text, &v4) == 1
        }
        var v6 = in6_addr()
        return inet_pton(AF_INET6, stripScope(text), &v6) == 1
    }

    /// A DNS domain fit for a label: letters, digits, dots and hyphens, not too long.
    static func cleanDomain(_ text: String) -> String? {
        let domain = text.trimmingCharacters(in: CharacterSet(charactersIn: ". \0\n"))
        let allowed = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-")
        guard !domain.isEmpty, domain.count <= 63, domain.unicodeScalars.allSatisfy(allowed.contains) else { return nil }
        return domain.lowercased()
    }
}
