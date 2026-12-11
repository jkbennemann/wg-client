import Foundation

/// The VPN protocol a stored tunnel speaks. Stored configs keep their native format:
/// `wg-quick` style `.conf` for WireGuard, `.ovpn` for OpenVPN.
public enum TunnelKind: String, Codable, CaseIterable {
    case wireguard
    case openvpn

    public var fileExtension: String {
        switch self {
        case .wireguard: return "conf"
        case .openvpn: return "ovpn"
        }
    }

    public var displayName: String {
        switch self {
        case .wireguard: return "WireGuard"
        case .openvpn: return "OpenVPN"
        }
    }

    /// The kind of an imported file. `.ovpn` is always OpenVPN; a `.conf` may be either
    /// (OpenVPN on Linux keeps client configs as `.conf` too), so its content decides.
    public static func detect(fileName: String, text: String) -> TunnelKind {
        if fileName.lowercased().hasSuffix(".ovpn") { return .openvpn }
        var sawOpenVPN = false
        for raw in text.components(separatedBy: .newlines) {
            let line = raw.trimmingCharacters(in: .whitespaces).lowercased()
            if line == "[interface]" || line == "[peer]" { return .wireguard }
            if line == "client" || line.hasPrefix("remote ") || line == "<ca>" || line.hasPrefix("dev tun") {
                sawOpenVPN = true
            }
        }
        return sawOpenVPN ? .openvpn : .wireguard
    }

    /// Validates `text` as a config of this kind; throws a `ConfigError` explaining why not.
    public func validate(_ text: String) throws {
        switch self {
        case .wireguard: _ = try TunnelConfig.parse(text)
        case .openvpn: _ = try OpenVPNConfig.parse(text)
        }
    }
}
