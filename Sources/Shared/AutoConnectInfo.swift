import Foundation

/// One of a network's routers: the default gateway of one address family, and its hardware
/// (MAC) address when the helper could read it.
public struct RouterIdentity: Codable, Hashable {
    /// "192.168.2.1"; for IPv6 the router's link-local address ("fe80::1").
    public var gateway: String
    /// "64:7b:1e:85:d0:4c": lower case, two digits per byte. nil when unknown.
    public var hardwareAddress: String?

    public init(gateway: String, hardwareAddress: String?) {
        self.gateway = gateway
        self.hardwareAddress = hardwareAddress
    }

    public var isIPv6: Bool { gateway.contains(":") }
}

/// How two observations of a network's routers compare.
public enum NetworkMatch: Equatable {
    /// A router of one family is the same on both sides (address and hardware address),
    /// and no router of the other contradicts it.
    case same
    /// A router of the same family differs: another address, or another hardware address.
    case different
    /// Nothing contradicts, but nothing proves it either: a hardware address is unknown, or
    /// the two share no address family (one saw only IPv4, the other only IPv6).
    case undetermined

    /// Compares router by router, per address family. A network seen first with only its
    /// IPv6 router and later with both is one network either way, and a lookup that missed
    /// a hardware address never counts as the same router, nor as another.
    public static func compare(_ a: [RouterIdentity], _ b: [RouterIdentity]) -> NetworkMatch {
        var agreed = false
        for ipv6 in [false, true] {
            guard let x = a.first(where: { $0.isIPv6 == ipv6 }), let y = b.first(where: { $0.isIPv6 == ipv6 }) else {
                continue
            }
            guard x.gateway == y.gateway else { return .different }
            if let mx = x.hardwareAddress, let my = y.hardwareAddress {
                guard mx == my else { return .different }
                agreed = true
            }
        }
        return agreed ? .same : .undetermined
    }
}

/// A network on which the automatic tunnel stays off. A root daemon cannot read Wi-Fi
/// names without Location permission, so a network is known by its routers: the default
/// gateway's address together with its hardware (MAC) address, for IPv4 and for IPv6 as far
/// as the network had them when it was trusted. Anyone on a network can make a router
/// answer with those, so this is a convenience, not a security boundary.
public struct TrustedNetwork: Codable, Equatable, Identifiable {
    public var id: String
    public var label: String
    /// Only routers whose hardware address was known.
    public var routers: [RouterIdentity]

    public init(id: String = UUID().uuidString, label: String, routers: [RouterIdentity]) {
        self.id = id
        self.label = label
        self.routers = routers.filter { $0.hardwareAddress != nil }
    }

    public func match(_ routers: [RouterIdentity]) -> NetworkMatch {
        NetworkMatch.compare(self.routers, routers)
    }
}

/// The network the Mac is on, as the helper identifies it.
public struct CurrentNetwork: Codable, Equatable {
    public var interface: String
    /// IPv4 router first, then IPv6, as far as the network has them.
    public var routers: [RouterIdentity]
    /// What "Trust This Network" names it: the network's domain and the router's address.
    public var suggestedLabel: String
    /// The trusted entry it matches, if any.
    public var trustedID: String?
    /// Its router address matches a trusted network, but its hardware address could not be
    /// read: not trusted (that is never assumed), and checked again.
    public var trustUndetermined: Bool?

    public init(interface: String, routers: [RouterIdentity], suggestedLabel: String, trustedID: String? = nil,
                trustUndetermined: Bool? = nil) {
        self.interface = interface
        self.routers = routers
        self.suggestedLabel = suggestedLabel
        self.trustedID = trustedID
        self.trustUndetermined = trustUndetermined
    }

    /// A network without a single router hardware address cannot be told apart from others.
    public var canBeTrusted: Bool { routers.contains { $0.hardwareAddress != nil } }
    public var isTrusted: Bool { trustedID != nil }
}

/// Where automatic connection stands, for the app (`IPCResponse.autoConnect`).
public struct AutoConnectInfo: Codable, Equatable {
    public enum State: String, Codable {
        /// No tunnel is set to connect automatically.
        case off
        /// The automatic tunnel is up (`startedAutomatically` says how it came up).
        case connected
        /// It is being brought up.
        case connecting
        /// The user disconnected it; waits for another network or Resume.
        case paused
        /// The Mac is on a trusted network.
        case trustedNetwork
        /// The router looks like a trusted network's, but its hardware address could not be
        /// read yet; checked again a few times before the tunnel connects.
        case checkingNetwork
        /// No network; waits for one.
        case offline
        /// The last attempt failed or the tunnel dropped; tries again at `retryAt`.
        case retrying
        /// Failed in a way that retrying will not fix (rejected credentials, a config
        /// error); waits for Resume or a changed config.
        case stopped
        /// Another tunnel is up, connected by hand; nothing happens while it is.
        case otherTunnelActive
        /// The tunnel needs credentials entered when connecting, so it cannot be automatic.
        case unavailable
    }

    /// The tunnel set to connect automatically.
    public var tunnel: String?
    public var state: State
    /// One plain sentence on why, for `retrying`, `stopped`, `unavailable` and some others.
    public var detail: String?
    /// `retrying`: when (seconds since 1970).
    public var retryAt: Double?
    /// `connected`: whether the helper brought it up rather than the user.
    public var startedAutomatically: Bool?
    /// nil while offline.
    public var network: CurrentNetwork?
    public var trustedNetworks: [TrustedNetwork]

    public init(tunnel: String? = nil, state: State = .off, detail: String? = nil, retryAt: Double? = nil,
                startedAutomatically: Bool? = nil, network: CurrentNetwork? = nil,
                trustedNetworks: [TrustedNetwork] = []) {
        self.tunnel = tunnel
        self.state = state
        self.detail = detail
        self.retryAt = retryAt
        self.startedAutomatically = startedAutomatically
        self.network = network
        self.trustedNetworks = trustedNetworks
    }
}
