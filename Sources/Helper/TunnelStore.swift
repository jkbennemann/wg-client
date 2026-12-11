import Foundation
import Shared

/// Stores tunnel configs (which contain private keys) in a root-only directory, each in its
/// native format: `<name>.conf` for WireGuard, `<name>.ovpn` for OpenVPN. Names are unique
/// across both kinds, since the menu and every request address a tunnel by name alone.
enum TunnelStore {
    static let configDir = "/Library/Application Support/WGClient/tunnels"

    struct Stored {
        var name: String
        var kind: TunnelKind
    }

    static func ensureDirectories() throws {
        let fm = FileManager.default
        try fm.createDirectory(atPath: configDir, withIntermediateDirectories: true,
                               attributes: [.posixPermissions: 0o700])
        try? fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: configDir)
    }

    static func list() -> [Stored] {
        let fm = FileManager.default
        let entries = (try? fm.contentsOfDirectory(atPath: configDir)) ?? []
        var seen = Set<String>()
        return entries
            .compactMap { entry -> Stored? in
                for kind in TunnelKind.allCases where entry.hasSuffix("." + kind.fileExtension) {
                    let name = String(entry.dropLast(kind.fileExtension.count + 1))
                    guard TunnelConfig.isValidName(name) else { return nil }
                    return Stored(name: name, kind: kind)
                }
                return nil
            }
            .sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
            .filter { seen.insert($0.name).inserted }
    }

    private static func path(for name: String, kind: TunnelKind) throws -> String {
        guard TunnelConfig.isValidName(name) else {
            throw HelperError("Invalid tunnel name: \(name)", permanent: true)
        }
        return configDir + "/" + name + "." + kind.fileExtension
    }

    /// The kind of the stored tunnel `name`, nil if there is none.
    static func kind(of name: String) -> TunnelKind? {
        TunnelKind.allCases.first { kind in
            (try? path(for: name, kind: kind)).map(FileManager.default.fileExists) ?? false
        }
    }

    static func read(name: String) throws -> (config: String, kind: TunnelKind) {
        guard let kind = kind(of: name),
              let text = try? String(contentsOfFile: try path(for: name, kind: kind), encoding: .utf8) else {
            throw HelperError("Tunnel \(name) not found", permanent: true)
        }
        return (text, kind)
    }

    /// Creates or replaces a tunnel. Replacing only works within a kind: an OpenVPN import
    /// must not silently take the name of a WireGuard tunnel, or the other way round.
    static func write(name: String, kind: TunnelKind, config: String) throws {
        if let existing = self.kind(of: name), existing != kind {
            throw HelperError("A \(existing.displayName) tunnel named “\(name)” already exists")
        }
        let p = try path(for: name, kind: kind)
        try config.write(toFile: p, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: p)
    }

    static func exists(name: String) -> Bool {
        kind(of: name) != nil
    }

    static func delete(name: String) throws {
        guard let kind = kind(of: name) else {
            throw HelperError("Tunnel \(name) not found")
        }
        try FileManager.default.removeItem(atPath: try path(for: name, kind: kind))
    }

    static func rename(from old: String, to new: String) throws {
        guard TunnelConfig.isValidName(new) else {
            throw HelperError("Invalid tunnel name: \(new)")
        }
        guard let kind = kind(of: old) else {
            throw HelperError("Tunnel \(old) not found")
        }
        if old == new { return }
        guard self.kind(of: new) == nil else {
            throw HelperError("A tunnel named “\(new)” already exists")
        }
        try FileManager.default.moveItem(atPath: try path(for: old, kind: kind),
                                         toPath: try path(for: new, kind: kind))
    }
}
