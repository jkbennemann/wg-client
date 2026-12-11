import Foundation

public enum IPC {
    public static let socketPath = "/var/run/wg-client.sock"
    public static let logPath = "/var/log/wg-client-helper.log"
    public static let protocolVersion = 1
    /// Bumped whenever the helper binary's behavior changes without a wire-protocol
    /// break. The app compares the running helper's reported build against its own
    /// and offers to reinstall on a mismatch, so rebuilds actually take effect.
    public static let build = "0.0.5"
}

public struct IPCRequest: Codable {
    public var cmd: String
    public var name: String?
    public var newName: String?
    public var config: String?
    /// Value for on/off settings (`setBlockOutsideTunnel`).
    public var enabled: Bool?
    /// Protocol of the config sent with `import`; nil means the helper detects it.
    public var kind: TunnelKind?
    /// Entered or saved credentials for an OpenVPN `up` (see `CredentialRequest`).
    public var credentials: TunnelCredentials?
    /// A trusted network (`untrustNetwork`, `renameTrustedNetwork`): its `TrustedNetwork.id`.
    public var networkID: String?
    /// A trusted network's label (`trustNetwork`, `renameTrustedNetwork`).
    public var label: String?

    public init(cmd: String, name: String? = nil, newName: String? = nil, config: String? = nil,
                enabled: Bool? = nil, kind: TunnelKind? = nil, credentials: TunnelCredentials? = nil,
                networkID: String? = nil, label: String? = nil) {
        self.cmd = cmd
        self.name = name
        self.newName = newName
        self.config = config
        self.enabled = enabled
        self.kind = kind
        self.credentials = credentials
        self.networkID = networkID
        self.label = label
    }
}

public struct TunnelInfo: Codable, Hashable {
    public var name: String
    public var isActive: Bool
    /// nil from helpers before OpenVPN support, which only knew WireGuard.
    public var kind: TunnelKind?
    /// Whether this is the tunnel that connects automatically; nil from older helpers.
    public var connectsAutomatically: Bool?
    /// Why this tunnel cannot connect automatically (it needs credentials entered), in one
    /// sentence; nil if it can.
    public var autoConnectUnavailable: String?

    public init(name: String, isActive: Bool, kind: TunnelKind? = nil, connectsAutomatically: Bool? = nil,
                autoConnectUnavailable: String? = nil) {
        self.name = name
        self.isActive = isActive
        self.kind = kind
        self.connectsAutomatically = connectsAutomatically
        self.autoConnectUnavailable = autoConnectUnavailable
    }

    public var tunnelKind: TunnelKind { kind ?? .wireguard }
}

public struct PeerStatus: Codable {
    public var publicKey: String
    public var endpoint: String?
    public var allowedIPs: [String]
    public var lastHandshake: Double?
    public var rxBytes: UInt64
    public var txBytes: UInt64

    public init(publicKey: String, endpoint: String? = nil, allowedIPs: [String] = [],
                lastHandshake: Double? = nil, rxBytes: UInt64 = 0, txBytes: UInt64 = 0) {
        self.publicKey = publicKey
        self.endpoint = endpoint
        self.allowedIPs = allowedIPs
        self.lastHandshake = lastHandshake
        self.rxBytes = rxBytes
        self.txBytes = txBytes
    }
}

public struct TunnelStatus: Codable {
    public var name: String
    public var interfaceName: String?
    public var listenPort: Int?
    public var peers: [PeerStatus]
    public var kind: TunnelKind?
    /// OpenVPN: the tunnel addresses the server assigned ("10.8.0.6/24", "fd00::1000/64").
    public var addresses: [String]?
    /// OpenVPN: the server it is connected to ("198.51.100.7:1194").
    public var server: String?
    /// OpenVPN: whether the server took over the default route (redirect-gateway).
    public var redirectGateway: Bool?
    /// OpenVPN: DNS servers and search domains in use.
    public var dns: [String]?
    /// OpenVPN split DNS: the only domains the servers in `dns` answer for.
    public var dnsMatchDomains: [String]?
    /// OpenVPN: bytes through the tunnel, and when it connected (seconds since 1970).
    public var rxBytes: UInt64?
    public var txBytes: UInt64?
    public var connectedSince: Double?
    /// OpenVPN: what the control channel negotiated at the last handshake; nil before one is
    /// seen or when the config's `verb` is below 2 (openvpn does not report it then).
    public var controlChannel: ControlChannelInfo?

    public init(name: String, interfaceName: String? = nil, listenPort: Int? = nil, peers: [PeerStatus] = [],
                kind: TunnelKind? = nil) {
        self.name = name
        self.interfaceName = interfaceName
        self.listenPort = listenPort
        self.peers = peers
        self.kind = kind
    }
}

public struct IPCResponse: Codable {
    public var ok: Bool
    public var error: String?
    public var version: Int?
    public var build: String?
    public var activeTunnel: String?
    public var activeNetworks: [String]?
    public var tunnels: [TunnelInfo]?
    public var status: TunnelStatus?
    public var config: String?
    /// Protocol of `config` (`get`).
    public var kind: TunnelKind?
    public var log: String?
    /// Whether traffic that would bypass an active full tunnel is blocked (helper setting).
    public var blockOutsideTunnel: Bool?
    /// With ok=false from `up`: what has to be entered before the tunnel can connect.
    public var credentialsNeeded: CredentialRequest?
    /// Automatic connection: its setting, where it stands, the current and trusted networks
    /// (`list` and the commands that change it).
    public var autoConnect: AutoConnectInfo?

    public init(ok: Bool, error: String? = nil, version: Int? = nil, build: String? = nil,
                activeTunnel: String? = nil, activeNetworks: [String]? = nil,
                tunnels: [TunnelInfo]? = nil, status: TunnelStatus? = nil, config: String? = nil,
                kind: TunnelKind? = nil, log: String? = nil, blockOutsideTunnel: Bool? = nil) {
        self.ok = ok
        self.error = error
        self.version = version
        self.build = build
        self.activeTunnel = activeTunnel
        self.activeNetworks = activeNetworks
        self.tunnels = tunnels
        self.status = status
        self.config = config
        self.kind = kind
        self.log = log
        self.blockOutsideTunnel = blockOutsideTunnel
    }
}
