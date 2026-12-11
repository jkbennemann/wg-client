import XCTest
@testable import Shared

/// `runtimeConfig(resolvedHosts:)`: servers written as the addresses the helper looked up,
/// so openvpn connects only where the bypass rules let it.
final class NumericRemotesTests: XCTestCase {
    private func parse(_ body: String) throws -> OpenVPNConfig {
        try OpenVPNConfig.parse("client\ndev tun\n" + body + "\n")
    }

    private func remoteLines(_ text: String) -> [String] {
        text.components(separatedBy: "\n").filter { $0.hasPrefix("remote ") }
    }

    func testConnectHosts() throws {
        let config = try parse("""
        remote vpn.example.test 1194
        remote 198.51.100.7 443 tcp
        remote vpn.example.test 1195
        http-proxy proxy.example.test 3128
        remote-random-hostname
        """)
        XCTAssertEqual(config.connectHosts, ["vpn.example.test", "198.51.100.7", "proxy.example.test"])
        XCTAssertTrue(config.randomizesHostnames)
        XCTAssertFalse(try parse("remote a.test").randomizesHostnames)
    }

    func testRemotesExpandToTheirAddresses() throws {
        let config = try parse("""
        remote-random
        remote vpn.example.test 1194 udp
        remote other.example.test
        remote unresolved.example.test 1194
        """)
        let text = try config.runtimeConfig(resolvedHosts: [
            "vpn.example.test": ["198.51.100.7", "2001:db8::7"],
            "other.example.test": ["203.0.113.9"],
        ])
        XCTAssertEqual(remoteLines(text), [
            "remote 198.51.100.7 1194 udp",
            "remote 2001:db8::7 1194 udp",
            "remote 203.0.113.9",
            // Not looked up: left to openvpn.
            "remote unresolved.example.test 1194",
        ])
        XCTAssertTrue(text.contains("remote-random"), "random order still applies, now over addresses")
        // Written as it parses back: a fixed point like the plain runtime config.
        XCTAssertEqual(try OpenVPNConfig.parse(text).runtimeConfig(), text)
        // Without lookups nothing changes.
        XCTAssertTrue(try config.runtimeConfig().contains("remote vpn.example.test 1194 udp"))
    }

    func testProtocolFamilyFiltersAddresses() throws {
        let addresses = ["vpn.example.test": ["198.51.100.7", "2001:db8::7"]]
        let v4 = try parse("proto udp4\nremote vpn.example.test 1194").runtimeConfig(resolvedHosts: addresses)
        XCTAssertEqual(remoteLines(v4), ["remote 198.51.100.7 1194"])
        let v6 = try parse("remote vpn.example.test 443 tcp6-client").runtimeConfig(resolvedHosts: addresses)
        XCTAssertEqual(remoteLines(v6), ["remote 2001:db8::7 443 tcp6-client"])
        // No address of the family: the name stays.
        let none = try parse("proto udp6\nremote vpn.example.test").runtimeConfig(resolvedHosts: ["vpn.example.test": ["198.51.100.7"]])
        XCTAssertEqual(remoteLines(none), ["remote vpn.example.test"])
    }

    func testConnectionBlocksRepeatPerAddress() throws {
        let config = try parse("""
        <connection>
        remote vpn.example.test 1194
        proto tcp4-client
        connect-timeout 5
        </connection>
        <connection>
        remote backup.example.test 1194 udp
        </connection>
        """)
        let text = try config.runtimeConfig(resolvedHosts: [
            "vpn.example.test": ["198.51.100.7", "198.51.100.8", "2001:db8::7"],
            "backup.example.test": ["203.0.113.9"],
        ])
        XCTAssertEqual(text.components(separatedBy: "<connection>").count - 1, 3)
        XCTAssertTrue(text.contains("<connection>\nremote 198.51.100.7 1194\nproto tcp4-client\nconnect-timeout 5\n</connection>"))
        XCTAssertTrue(text.contains("<connection>\nremote 198.51.100.8 1194\nproto tcp4-client\nconnect-timeout 5\n</connection>"))
        XCTAssertFalse(text.contains("2001:db8::7"), "tcp4 block skips IPv6")
        XCTAssertTrue(text.contains("<connection>\nremote 203.0.113.9 1194 udp\n</connection>"))
        XCTAssertEqual(try OpenVPNConfig.parse(text).runtimeConfig(), text)
    }

    func testProxyTakesItsFirstAddress() throws {
        let text = try parse("remote vpn.example.test 443 tcp\nhttp-proxy proxy.example.test 3128")
            .runtimeConfig(resolvedHosts: ["proxy.example.test": ["192.0.2.10", "192.0.2.11"]])
        XCTAssertTrue(text.contains("\nhttp-proxy 192.0.2.10 3128\n"))
        XCTAssertTrue(text.contains("\nremote vpn.example.test 443 tcp\n"))
    }
}
