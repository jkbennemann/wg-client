import XCTest
import Shared
@testable import wireguard_client_helper

/// Settings and state files: what this helper writes reads back, and what older helpers
/// wrote still decodes.
final class PersistedStateTests: XCTestCase {
    private var savedPath = ""
    private var dir = ""

    override func setUpWithError() throws {
        savedPath = HelperSettings.path
        dir = NSTemporaryDirectory() + "wg-settings-" + UUID().uuidString
        try FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
        HelperSettings.path = dir + "/settings.json"
    }

    override func tearDown() {
        HelperSettings.path = savedPath
        try? FileManager.default.removeItem(atPath: dir)
    }

    func testSettingsFromAnOlderHelper() throws {
        try Data(#"{"blockOutsideTunnel":false}"#.utf8).write(to: URL(fileURLWithPath: HelperSettings.path))
        XCTAssertFalse(HelperSettings.blockOutsideTunnel)
        XCTAssertNil(HelperSettings.autoConnectTunnel)
        XCTAssertEqual(HelperSettings.trustedNetworks, [])
        // Changing a new setting keeps the old one.
        HelperSettings.autoConnectTunnel = "Work"
        XCTAssertFalse(HelperSettings.blockOutsideTunnel)
    }

    func testSettingsDefaults() throws {
        XCTAssertTrue(HelperSettings.blockOutsideTunnel, "no file")
        try Data("not json".utf8).write(to: URL(fileURLWithPath: HelperSettings.path))
        XCTAssertTrue(HelperSettings.blockOutsideTunnel, "unreadable file")
        XCTAssertNil(HelperSettings.autoConnectTunnel)
    }

    func testSettingsRoundTrip() throws {
        let network = TrustedNetwork(id: "n1", label: "Home",
                                     routers: [RouterIdentity(gateway: "192.168.2.1", hardwareAddress: "64:7b:1e:85:d0:4c")])
        HelperSettings.blockOutsideTunnel = false
        HelperSettings.autoConnectTunnel = "Work"
        HelperSettings.trustedNetworks = [network]
        XCTAssertEqual(HelperSettings.load(), HelperSettings.Stored(blockOutsideTunnel: false, autoConnectTunnel: "Work",
                                                                     trustedNetworks: [network]))
        let mode = try FileManager.default.attributesOfItem(atPath: HelperSettings.path)[.posixPermissions] as? Int
        XCTAssertEqual(mode, 0o600)
        XCTAssertFalse(FileManager.default.fileExists(atPath: HelperSettings.path + ".tmp"))
    }

    func testRenameAndDeleteKeepTheSettingInStep() {
        HelperSettings.autoConnectTunnel = "Work"
        HelperSettings.tunnelRenamed(from: "Other", to: "Else")
        XCTAssertEqual(HelperSettings.autoConnectTunnel, "Work")
        HelperSettings.tunnelRenamed(from: "Work", to: "Office")
        XCTAssertEqual(HelperSettings.autoConnectTunnel, "Office")
        HelperSettings.tunnelRenamed(from: "Office", to: nil)
        XCTAssertNil(HelperSettings.autoConnectTunnel)
    }

    func testActiveStateFromAnOlderHelper() throws {
        let json = #"""
        {"name":"Work","pid":4242,"iface":"utun4","networks":["0.0.0.0/0"],
         "hostRoutes":[{"family":"inet","dest":"198.51.100.7","gateway":"192.168.2.1"}],
         "kind":"openvpn","openvpn":{"addresses":["10.8.0.6/24"],"redirectGateway":true,"connectedSince":1800000000}}
        """#
        let state = try JSONDecoder().decode(Engine.ActiveState.self, from: Data(json.utf8))
        XCTAssertNil(state.automatic)
        XCTAssertFalse(state.startedAutomatically)
        XCTAssertNil(state.openvpn?.controlChannel)

        var automatic = state
        automatic.automatic = true
        automatic.openvpn?.controlChannel = ControlChannelInfo(tlsVersion: "TLSv1.3", keyAgreement: "X25519MLKEM768")
        let decoded = try JSONDecoder().decode(Engine.ActiveState.self, from: JSONEncoder().encode(automatic))
        XCTAssertTrue(decoded.startedAutomatically)
        XCTAssertEqual(decoded.openvpn?.controlChannel?.keyAgreement, "X25519MLKEM768")
    }

    func testAutoConnectMemoryRoundTrip() throws {
        var memory = AutoConnect.Memory()
        memory.observe([RouterIdentity(gateway: "10.0.0.1", hardwareAddress: nil)])
        // A pause on an unknown network must survive the file (not decode as "not paused").
        memory.pause(on: nil)
        memory.failed("timeout", permanent: false, at: Date(timeIntervalSince1970: 1_800_000_000), on: memory.network)
        let decoded = try JSONDecoder().decode(AutoConnect.Memory.self, from: JSONEncoder().encode(memory))
        XCTAssertEqual(decoded, memory)
        XCTAssertTrue(decoded.isPaused)
    }

    func testAutoConnectMemoryFromAnotherVersionDecodes() throws {
        // Missing fields take their defaults; a field of another shape is dropped, not fatal.
        XCTAssertEqual(try JSONDecoder().decode(AutoConnect.Memory.self, from: Data("{}".utf8)), AutoConnect.Memory())
        let odd = #"{"attempts":"many","pause":{},"failure":{"message":"x"},"trustDisconnects":2,"future":true}"#
        let decoded = try JSONDecoder().decode(AutoConnect.Memory.self, from: Data(odd.utf8))
        XCTAssertEqual(decoded.attempts, 0)
        XCTAssertTrue(decoded.isPaused)
        XCTAssertNil(decoded.failure)
        XCTAssertEqual(decoded.trustDisconnects, 2)
    }

    func testPrivateWritesAreNeverReadableByOthers() throws {
        let path = dir + "/private.json"
        // A stale temporary file (a crash mid-write) or a link planted there is not followed.
        try Data("stale".utf8).write(to: URL(fileURLWithPath: path + ".tmp"))
        XCTAssertTrue(HelperSettings.writePrivately(Data("one".utf8), to: path))
        XCTAssertEqual(try String(contentsOfFile: path, encoding: .utf8), "one")
        let mode = try FileManager.default.attributesOfItem(atPath: path)[.posixPermissions] as? Int
        XCTAssertEqual(mode, 0o600)
        XCTAssertFalse(FileManager.default.fileExists(atPath: path + ".tmp"))
        let elsewhere = dir + "/elsewhere"
        try FileManager.default.createSymbolicLink(atPath: path + ".tmp", withDestinationPath: elsewhere)
        XCTAssertTrue(HelperSettings.writePrivately(Data("two".utf8), to: path))
        XCTAssertFalse(FileManager.default.fileExists(atPath: elsewhere))
        XCTAssertTrue(HelperSettings.writePrivately(Data(), to: path), "empty is fine")
    }
}
