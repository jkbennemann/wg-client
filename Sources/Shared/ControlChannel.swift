import Foundation

/// What an OpenVPN tunnel's control channel (the TLS session that authenticates the server
/// and agrees the keys for the data channel) negotiated, as openvpn reports it.
///
/// openvpn has no query for this: it prints one line when a TLS session becomes active
/// (`print_details` in ssl_openssl.c, at `verb` 2 and above), on connect and on every
/// renegotiation:
///
///     Control Channel: TLSv1.3, cipher TLSv1.3 TLS_AES_256_GCM_SHA384, peer certificate: …,
///     peer temporary key: 253 bits X25519, peer signing digest/type: …, key agreement: x25519
///
/// The helper reads it from openvpn's management interface (`log on`), so only lines of
/// the tunnel's own openvpn count, and the latest one wins.
public struct ControlChannelInfo: Codable, Equatable {
    /// "TLSv1.3"
    public var tlsVersion: String?
    /// "TLS_AES_256_GCM_SHA384"
    public var cipher: String?
    /// The key-exchange group, as OpenSSL names it: "x25519", "X25519MLKEM768", "secp384r1".
    /// nil when openvpn could not tell (`key agreement: (error fetching group)`, a TLS 1.2
    /// RSA key exchange).
    public var keyAgreement: String?

    public init(tlsVersion: String? = nil, cipher: String? = nil, keyAgreement: String? = nil) {
        self.tlsVersion = tlsVersion
        self.cipher = cipher
        self.keyAgreement = keyAgreement
    }

    public enum KeyExchange: Equatable {
        /// ML-KEM combined with a classic curve (X25519MLKEM768, SecP256r1MLKEM768, …):
        /// secure as long as either part is.
        case postQuantumHybrid
        /// ML-KEM alone.
        case postQuantum
        /// Elliptic curves or finite-field Diffie-Hellman only.
        case classic
    }

    /// nil if openvpn did not report the group.
    public var keyExchange: KeyExchange? {
        guard let group = keyAgreement?.lowercased(), !group.isEmpty else { return nil }
        // OpenSSL 3.5 names its ML-KEM groups "MLKEM…" and the hybrids "X25519MLKEM768",
        // "SecP256r1MLKEM768", "SecP384r1MLKEM1024"; pre-standard Kyber drafts carry "kyber".
        guard group.contains("mlkem") || group.contains("kyber") else { return .classic }
        return group.hasPrefix("mlkem") ? .postQuantum : .postQuantumHybrid
    }

    /// The values in one log message, or nil if it is not openvpn's control-channel line.
    /// `message` is the text after any timestamp or management prefix.
    public static func parse(logMessage message: String) -> ControlChannelInfo? {
        let prefix = "Control Channel: "
        guard message.hasPrefix(prefix) else { return nil }
        // "TLSv1.3, cipher TLSv1.3 TLS_AES_256_GCM_SHA384, peer certificate: …, key agreement: x25519"
        let parts = message.dropFirst(prefix.count).components(separatedBy: ", ")
        guard let version = parts.first, version.hasPrefix("TLS") || version.hasPrefix("SSL") else { return nil }
        var info = ControlChannelInfo(tlsVersion: token(version))
        for part in parts.dropFirst() {
            if part.hasPrefix("cipher ") {
                // "cipher TLSv1.3 TLS_AES_256_GCM_SHA384": the cipher's own version, then its name.
                info.cipher = part.split(separator: " ").last.map(String.init).flatMap(token)
            } else if part.hasPrefix("key agreement: ") {
                info.keyAgreement = token(String(part.dropFirst("key agreement: ".count)))
            }
        }
        return info
    }

    /// A value as it may appear in the line: letters, digits, `_`, `-`, `.`; anything else
    /// (openvpn's "(error fetching group)") counts as unknown.
    private static func token(_ text: String) -> String? {
        let value = text.trimmingCharacters(in: .whitespaces)
        guard !value.isEmpty, value.count <= 64, value.unicodeScalars.allSatisfy(tokenCharacters.contains) else { return nil }
        return value
    }

    private static let tokenCharacters = CharacterSet(charactersIn:
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-.")
}
