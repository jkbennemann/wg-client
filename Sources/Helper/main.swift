import Foundation
import Shared

// wireguard-client-helper — privileged launchd daemon.
// Listens on a unix socket and manages WireGuard and OpenVPN tunnels on behalf of the
// menu bar app. Requests are only accepted from root or the current console user.

setbuf(stdout, nil)
signal(SIGPIPE, SIG_IGN)

guard geteuid() == 0 else {
    FileHandle.standardError.write("wireguard-client-helper must run as root\n".data(using: .utf8)!)
    exit(1)
}

// Called back by openvpn (route-up / dns-updown): record what it reports, then exit.
if OpenVPN.isHookInvocation {
    exit(OpenVPN.runHook())
}

// Development aid for scripts/dev/stale-reset-lab.sh: resets the TCP connections bound to the
// given addresses as a teardown would, then exits. Touches nothing of the running helper.
if CommandLine.arguments.count > 1, CommandLine.arguments[1] == "--reset-connections" {
    exit(StaleConnections.runCommandLine(Array(CommandLine.arguments.dropFirst(2))))
}

// Before this run logs anything, so no startup line can land between the trim's read
// and its truncate; later trims run on a timer.
secureLog()
trimLog()

let engine = Engine()

do {
    try engine.ensureDirectories()
    try TunnelStore.ensureDirectories()
} catch {
    log("Failed to create directories: \(error.localizedDescription)")
    exit(1)
}

engine.reconcileOnStartup()

// Keeps the active tunnel's endpoint pin and DNS following the physical network.
let networkMonitor = NetworkMonitor { engine.reconcileNetwork() }
networkMonitor.start()

let logTrimTimer = DispatchSource.makeTimerSource(queue: DispatchQueue(label: "log-trim"))
logTrimTimer.schedule(deadline: .now() + .seconds(15 * 60), repeating: .seconds(15 * 60))
logTrimTimer.setEventHandler { trimLog() }
logTrimTimer.resume()

/// Returns the tail of the helper's log file (the daemon's own StandardOutPath).
/// Reading it here — as root — avoids any permission ambiguity on the client side.
func readLogTail(maxBytes: UInt64 = 256 * 1024) -> String {
    guard let handle = FileHandle(forReadingAtPath: IPC.logPath) else { return "" }
    defer { try? handle.close() }
    let end = (try? handle.seekToEnd()) ?? 0
    let start = end > maxBytes ? end - maxBytes : 0
    try? handle.seek(toOffset: start)
    var data = (try? handle.readToEnd()) ?? Data()
    // A tail cut at an arbitrary byte starts mid-line, often mid-character (the log is
    // full of "…" and "↳"); strict UTF-8 decoding then failed and the viewer showed an
    // empty log. Start at the first complete line and decode leniently.
    if start > 0, let newline = data.firstIndex(of: 0x0A) {
        data = data[data.index(after: newline)...]
    }
    return String(decoding: data, as: UTF8.self)
}

/// The log is root-only: openvpn writes usernames and server challenge text to it
/// (`MANAGEMENT: CMD 'username …'`, `AUTH_FAILED,CRV1:…`). launchd creates it with its
/// default mode (world-readable) and keeps writing through its open descriptor, so the mode
/// is set here, on every start and trim; install-helper.sh creates it 0600 to begin with.
/// The app reads it through the helper (`log`).
func secureLog() {
    chown(IPC.logPath, 0, 0)
    chmod(IPC.logPath, 0o600)
}

/// launchd appends the helper's (and wireguard-go's) output to the log file forever.
/// Once it passes `limit`, keep only the newest `keep` bytes. Every writer has the file
/// open with O_APPEND, so truncating in place is safe: their next line lands at the new end.
func trimLog(limit: UInt64 = 4 * 1024 * 1024, keep: UInt64 = 1024 * 1024) {
    guard let handle = FileHandle(forUpdatingAtPath: IPC.logPath) else { return }
    defer { try? handle.close() }
    guard let size = try? handle.seekToEnd(), size > limit else { return }
    try? handle.seek(toOffset: size - keep)
    var kept = (try? handle.readToEnd()) ?? Data()
    if let newline = kept.firstIndex(of: 0x0A) {
        kept = kept[kept.index(after: newline)...]
    }
    try? handle.truncate(atOffset: 0)
    try? handle.write(contentsOf: kept)
    secureLog()
    log("Trimmed log from \(size / 1024) KiB to the newest \(kept.count / 1024) KiB")
}

func peerAllowed(_ fd: Int32) -> Bool {
    var uid: uid_t = 0
    var gid: gid_t = 0
    guard getpeereid(fd, &uid, &gid) == 0 else { return false }
    if uid == 0 { return true }
    var consoleStat = stat()
    if stat("/dev/console", &consoleStat) == 0, consoleStat.st_uid == uid { return true }
    return false
}

func dispatch(_ request: IPCRequest) -> IPCResponse {
    do {
        switch request.cmd {
        case "hello":
            return IPCResponse(ok: true, version: IPC.protocolVersion, build: IPC.build,
                               activeTunnel: engine.activeName,
                               activeNetworks: engine.activeNetworks,
                               blockOutsideTunnel: HelperSettings.blockOutsideTunnel)

        case "list":
            let active = engine.activeName
            let tunnels = TunnelStore.list().map {
                TunnelInfo(name: $0.name, isActive: $0.name == active, kind: $0.kind)
            }
            return IPCResponse(ok: true, activeTunnel: active,
                               activeNetworks: engine.activeNetworks, tunnels: tunnels,
                               blockOutsideTunnel: HelperSettings.blockOutsideTunnel)

        case "import":
            guard let name = request.name, let config = request.config else {
                throw HelperError("import requires name and config")
            }
            let kind = request.kind ?? TunnelKind.detect(fileName: name, text: config)
            try kind.validate(config)
            try TunnelStore.write(name: name, kind: kind, config: config)
            log("Imported \(kind.displayName) tunnel \(name)")
            return IPCResponse(ok: true)

        case "get":
            guard let name = request.name else { throw HelperError("get requires name") }
            let (config, kind) = try TunnelStore.read(name: name)
            return IPCResponse(ok: true, config: config, kind: kind)

        case "set":
            guard let name = request.name, let config = request.config else {
                throw HelperError("set requires name and config")
            }
            guard let kind = TunnelStore.kind(of: name) else { throw HelperError("Tunnel \(name) not found") }
            try kind.validate(config)
            try TunnelStore.write(name: name, kind: kind, config: config)
            log("Updated tunnel \(name)")
            return IPCResponse(ok: true)

        case "rename":
            guard let name = request.name, let newName = request.newName else {
                throw HelperError("rename requires name and newName")
            }
            try TunnelStore.rename(from: name, to: newName)
            engine.renameActive(from: name, to: newName)
            log("Renamed tunnel \(name) to \(newName)")
            return IPCResponse(ok: true)

        case "delete":
            guard let name = request.name else { throw HelperError("delete requires name") }
            if engine.activeName == name { try engine.down() }
            try TunnelStore.delete(name: name)
            log("Deleted tunnel \(name)")
            return IPCResponse(ok: true)

        case "up":
            guard let name = request.name else { throw HelperError("up requires name") }
            try engine.activate(name: name, credentials: request.credentials)
            return IPCResponse(ok: true, activeTunnel: engine.activeName,
                               activeNetworks: engine.activeNetworks)

        case "down":
            try engine.down()
            return IPCResponse(ok: true)

        case "status":
            return IPCResponse(ok: true, activeTunnel: engine.activeName,
                               activeNetworks: engine.activeNetworks, status: engine.status())

        case "log":
            return IPCResponse(ok: true, log: readLogTail())

        case "setBlockOutsideTunnel":
            guard let enabled = request.enabled else { throw HelperError("setBlockOutsideTunnel requires enabled") }
            HelperSettings.blockOutsideTunnel = enabled
            log("Setting: block traffic outside the tunnel \(enabled ? "on" : "off")")
            engine.applySettings()
            return IPCResponse(ok: true, blockOutsideTunnel: HelperSettings.blockOutsideTunnel)

        default:
            throw HelperError("Unknown command: \(request.cmd)")
        }
    } catch let needed as CredentialsNeededError {
        var response = IPCResponse(ok: false, error: needed.localizedDescription)
        response.credentialsNeeded = needed.request
        return response
    } catch {
        return IPCResponse(ok: false, error: error.localizedDescription)
    }
}

func handle(_ fd: Int32) {
    defer { close(fd) }
    UnixSocket.setTimeout(fd, 30)

    var response: IPCResponse
    if !peerAllowed(fd) {
        response = IPCResponse(ok: false, error: "Permission denied")
    } else {
        do {
            let data = try UnixSocket.recvUntil(fd, terminator: Data([0x0A]), maxBytes: 1024 * 1024)
            let request = try JSONDecoder().decode(IPCRequest.self, from: data)
            response = dispatch(request)
        } catch {
            response = IPCResponse(ok: false, error: "Bad request: \(error.localizedDescription)")
        }
    }

    if var payload = try? JSONEncoder().encode(response) {
        payload.append(0x0A)
        try? UnixSocket.sendAll(fd, payload)
    }
}

let serverFD: Int32
do {
    // World-connectable socket; access control happens per-request via getpeereid.
    serverFD = try UnixSocket.bindListen(path: IPC.socketPath, mode: 0o666)
} catch {
    log("Failed to listen on \(IPC.socketPath): \(error.localizedDescription)")
    exit(1)
}

log("wireguard-client-helper v\(IPC.protocolVersion) listening on \(IPC.socketPath)")

while true {
    let client = accept(serverFD, nil, nil)
    if client < 0 {
        if errno == EINTR { continue }
        log("accept failed: \(String(cString: strerror(errno)))")
        usleep(200_000)
        continue
    }
    handle(client)
}
