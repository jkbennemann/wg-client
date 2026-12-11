import Foundation
import Shared

/// The words for where automatic connection stands, shared by the menu and Manage Tunnels.
enum AutoConnectText {
    /// One short line for the menu-bar menu; nil when there is nothing worth a line (off, or
    /// another tunnel connected by hand, which the menu shows already).
    static func menuLine(_ info: AutoConnectInfo, now: Date = Date()) -> String? {
        guard let tunnel = info.tunnel else { return nil }
        switch info.state {
        case .off, .otherTunnelActive:
            return nil
        case .connected:
            return info.startedAutomatically == true ? "Connected Automatically: \(tunnel)" : nil
        case .connecting:
            return "Connecting \(tunnel) Automatically…"
        case .paused:
            return "Automatic Connection Paused"
        case .trustedNetwork:
            return "Trusted Network: \(tunnel) Stays Off"
        case .checkingNetwork:
            return "Automatic Connection: Checking the Network…"
        case .offline:
            return "Automatic Connection: Waiting for a Network"
        case .retrying:
            return "Automatic Connection: Retrying" + (info.retryAt.map { " " + inWords($0, now: now) } ?? "")
        case .stopped:
            return "Automatic Connection Stopped"
        case .unavailable:
            return "\(tunnel) Can't Connect Automatically"
        }
    }

    /// A sentence or two for Manage Tunnels.
    static func status(_ info: AutoConnectInfo, now: Date = Date()) -> String {
        let tunnel = info.tunnel ?? "The tunnel"
        switch info.state {
        case .off:
            return "Off."
        case .connected:
            let how = info.startedAutomatically == true
                ? "Connected automatically."
                : "Connected by hand. It stays up on trusted networks until you disconnect it."
            return how + (info.detail.map { " " + $0 } ?? "")
        case .connecting:
            return "Connecting…"
        case .paused:
            return "Paused because you disconnected \(tunnel). It connects again on another network "
                + "or when you resume."
        case .trustedNetwork:
            return "Off on this trusted network" + (info.detail.map { " (“\($0)”)" } ?? "") + "."
        case .checkingNetwork:
            return "This network's router has a trusted network's address, but its hardware address could not "
                + "be read yet. Looking again before connecting; it is not treated as trusted until it is recognised."
        case .offline:
            return "Waiting for a network."
        case .retrying:
            return (info.detail.map { $0 + " " } ?? "") + "Trying again"
                + (info.retryAt.map { " " + inWords($0, now: now) } ?? " soon") + "."
        case .stopped:
            return (info.detail.map { $0 + " " } ?? "") + "Not trying again until you resume, edit the tunnel or connect it by hand."
        case .otherTunnelActive:
            return "Waiting while “\(info.detail ?? "another tunnel")” is connected."
        case .unavailable:
            return info.detail ?? "This tunnel cannot connect automatically."
        }
    }

    /// "in 30 s", "in 2 min".
    static func inWords(_ epochSeconds: Double, now: Date) -> String {
        let seconds = max(0, Int((epochSeconds - now.timeIntervalSince1970).rounded()))
        if seconds < 60 { return "in \(seconds) s" }
        return "in \((seconds + 30) / 60) min"
    }
}
