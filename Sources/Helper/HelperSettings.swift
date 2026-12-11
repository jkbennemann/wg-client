import Foundation
import Shared

/// Machine-wide options set from the app, kept next to the tunnel configs so they apply
/// to tunnels brought up, adopted, or reconciled while the app isn't running.
///
/// Written only from the request loop (one request at a time), so a read-modify-write here
/// cannot lose another's change; other threads only read.
enum HelperSettings {
    /// A variable only so tests can point it elsewhere.
    static var path = "/Library/Application Support/WGClient/settings.json"

    /// The file's contents. Every field is optional: a file written by an older helper lacks
    /// the newer ones, and a missing field means its default.
    struct Stored: Codable, Equatable {
        var blockOutsideTunnel: Bool?
        /// The tunnel the helper brings up on its own (see `AutoConnect`); at most one.
        var autoConnectTunnel: String?
        var trustedNetworks: [TrustedNetwork]?
    }

    /// While a full tunnel is up, cut traffic that would leave outside it (connections
    /// opened before connecting, sockets bound to the physical interface) instead of
    /// letting it through. On unless turned off.
    static var blockOutsideTunnel: Bool {
        get { load().blockOutsideTunnel ?? true }
        set { update { $0.blockOutsideTunnel = newValue } }
    }

    /// The tunnel that connects automatically, nil for none. A single value, so turning it
    /// on for one tunnel turns it off for the previous one.
    static var autoConnectTunnel: String? {
        get { load().autoConnectTunnel }
        set { update { $0.autoConnectTunnel = newValue } }
    }

    /// Networks on which the automatic tunnel stays off.
    static var trustedNetworks: [TrustedNetwork] {
        get { load().trustedNetworks ?? [] }
        set { update { $0.trustedNetworks = newValue } }
    }

    /// Keeps the automatic tunnel's name in step with a rename (`to`) or delete (`to` nil).
    static func tunnelRenamed(from old: String, to new: String?) {
        guard autoConnectTunnel == old else { return }
        autoConnectTunnel = new
    }

    static func load() -> Stored {
        guard let data = FileManager.default.contents(atPath: path) else { return Stored() }
        return decode(data)
    }

    /// Unreadable contents count as defaults rather than failing the helper.
    static func decode(_ data: Data) -> Stored {
        (try? JSONDecoder().decode(Stored.self, from: data)) ?? Stored()
    }

    private static func update(_ change: (inout Stored) -> Void) {
        var stored = load()
        change(&stored)
        save(stored)
    }

    private static func save(_ stored: Stored) {
        guard let data = try? JSONEncoder().encode(stored) else { return }
        // Root-only like the configs next to it (trusted networks say where the Mac goes).
        if !writePrivately(data, to: path) {
            log("Warning: could not save settings to \(path)")
        }
    }

    /// Replaces `path` with `data` in one step, through a temporary file that is created
    /// 0600 (never readable by others, not even for a moment) and exclusively (`O_EXCL`,
    /// `O_NOFOLLOW`: never a file or link someone else put there).
    static func writePrivately(_ data: Data, to path: String) -> Bool {
        let temp = path + ".tmp"
        unlink(temp)
        let fd = open(temp, O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else { return false }
        let written = data.withUnsafeBytes { raw -> Bool in
            guard var next = raw.baseAddress else { return true }
            var left = raw.count
            while left > 0 {
                let count = write(fd, next, left)
                if count < 0 {
                    if errno == EINTR { continue }
                    return false
                }
                next += count
                left -= count
            }
            return true
        }
        close(fd)
        guard written, rename(temp, path) == 0 else {
            unlink(temp)
            return false
        }
        return true
    }
}
