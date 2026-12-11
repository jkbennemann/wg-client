import XCTest
import Shared
@testable import wireguard_client_helper

/// "Block Traffic Outside the Tunnel" for OpenVPN: what openvpn's route-up hook tells about
/// the default route, which addresses count as the server's, which physical route the
/// rules and the scoped default go to, and the rules themselves. Loading them needs root.
final class OpenVPNBypassTests: XCTestCase {
    private let base = ["dev": "utun6", "ifconfig_local": "10.8.0.6", "ifconfig_netmask": "255.255.255.0",
                        "trusted_ip": "198.51.100.7", "trusted_port": "1194", "route_net_gateway": "192.168.2.1"]

    func testIPv4Redirect() throws {
        var vars = base
        vars["redirect_gateway"] = "1"
        vars["route_network_1"] = "10.10.0.0"
        vars["route_netmask_1"] = "255.255.0.0"
        let connection = try XCTUnwrap(OpenVPN.connection(from: vars))
        XCTAssertEqual(connection.networks, ["0.0.0.0/0", "10.10.0.0/16"])
        XCTAssertTrue(connection.redirectGateway)
        XCTAssertEqual(connection.serverAddress, "198.51.100.7")
        XCTAssertEqual(connection.server, "198.51.100.7:1194")
        XCTAssertEqual(connection.netGateways, ["inet": "192.168.2.1"])
        XCTAssertEqual(NetworkSetup.fullTunnelFamilies(networks: connection.networks), ["inet"])
    }

    func testIPv6Redirect() throws {
        // redirect-gateway ipv6 !ipv4: no redirect_gateway flag, four covering routes.
        var vars = base
        vars["redirect_gateway"] = "0"
        vars["route_redirect_gateway_ipv6"] = "1"
        vars["ifconfig_ipv6_local"] = "fd00:8::1000"
        vars["ifconfig_ipv6_netbits"] = "64"
        vars["net_gateway_ipv6"] = "fe80::1"
        vars["route_ipv6_network_1"] = "::/3"
        vars["route_ipv6_network_2"] = "2000::/4"
        vars["route_ipv6_network_3"] = "3000::/4"
        vars["route_ipv6_network_4"] = "fc00::/7"
        vars["route_ipv6_network_5"] = "fd00:99::/64"
        let connection = try XCTUnwrap(OpenVPN.connection(from: vars))
        XCTAssertEqual(connection.networks, ["::/0", "fd00:99::/64"])
        XCTAssertTrue(connection.redirectGateway)
        XCTAssertEqual(NetworkSetup.fullTunnelFamilies(networks: connection.networks), ["inet6"])
        XCTAssertEqual(connection.netGateways["inet6"], "fe80::1")

        // Without an IPv6 tunnel address openvpn adds no IPv6 routes: not a full tunnel.
        vars["ifconfig_ipv6_local"] = nil
        XCTAssertFalse(OpenVPN.connection(from: vars)!.networks.contains("::/0"))
    }

    func testNoRedirect() throws {
        let connection = try XCTUnwrap(OpenVPN.connection(from: base))
        XCTAssertFalse(connection.redirectGateway)
        XCTAssertTrue(NetworkSetup.fullTunnelFamilies(networks: connection.networks).isEmpty)
        XCTAssertNil(OpenVPN.connection(from: ["dev": "null"]))
    }

    func testEndpoints() throws {
        let config = try OpenVPNConfig.parse("client\ndev tun\nproto udp4\nremote vpn.example.test 1194\n"
            + "remote backup.example.test 1194\nremote unresolved.example.test 1194\n")
        let written = try OpenVPNConfig.parse(config.runtimeConfig(resolvedHosts: [
            "vpn.example.test": ["198.51.100.7", "2001:db8::7"], "backup.example.test": ["203.0.113.9"],
        ]))
        // The addresses openvpn was given (no IPv6 with udp4), not the name left to it.
        XCTAssertEqual(OpenVPN.endpoints(runtime: written, connectedTo: "198.51.100.7"),
                       ["198.51.100.7", "203.0.113.9"])
        // Connected somewhere it was not given (that name): let through too.
        XCTAssertEqual(OpenVPN.endpoints(runtime: written, connectedTo: "192.0.2.44"),
                       ["198.51.100.7", "203.0.113.9", "192.0.2.44"])
    }

    func testLookUp() {
        XCTAssertEqual(OpenVPN.lookUp("127.0.0.1"), ["127.0.0.1"])
        XCTAssertEqual(OpenVPN.lookUp("localhost").first(where: { !$0.contains(":") }), "127.0.0.1")
        XCTAssertEqual(OpenVPN.lookUp("no-such-host.invalid"), [])
    }

    func testPhysicalRouteChoice() {
        let wifi = { (_: String) -> String? in "en0" }
        // def1: the default route is still the physical one.
        XCTAssertEqual(NetworkSetup.physicalDefault(family: "inet", defaultRoute: ("192.168.2.1", "en0"),
                                                    fallbackGateway: "192.168.2.1", interfaceTo: wifi),
                       .init(family: "inet", iface: "en0", gateway: "192.168.2.1"))
        // Without def1 openvpn replaced it: found again through the gateway it reported.
        XCTAssertEqual(NetworkSetup.physicalDefault(family: "inet", defaultRoute: ("10.8.0.1", "utun6"),
                                                    fallbackGateway: "192.168.2.1", interfaceTo: wifi),
                       .init(family: "inet", iface: "en0", gateway: "192.168.2.1"))
        XCTAssertNil(NetworkSetup.physicalDefault(family: "inet", defaultRoute: ("10.8.0.1", "utun6"),
                                                  fallbackGateway: nil, interfaceTo: wifi))
        XCTAssertNil(NetworkSetup.physicalDefault(family: "inet", defaultRoute: nil, fallbackGateway: "10.8.0.1",
                                                  interfaceTo: { _ in "utun6" }))
    }

    func testRulesLetTheServersThrough() {
        let rules = PacketFilter.bypassRules(
            defaults: [.init(family: "inet", iface: "en0", gateway: "192.168.2.1"),
                       .init(family: "inet6", iface: "en0", gateway: "fe80::1")],
            endpoints: ["198.51.100.7", "2001:db8::7"])
        let table = rules.components(separatedBy: "\n").first ?? ""
        XCTAssertTrue(table.hasPrefix("table <wg_direct> const {"))
        XCTAssertTrue(table.contains("198.51.100.7") && table.contains("2001:db8::7"))
        XCTAssertTrue(rules.contains("block return out quick on en0 inet proto tcp to ! <wg_direct>"))
        XCTAssertTrue(rules.contains("block return out quick on en0 inet6 proto udp from any port != 546 to ! <wg_direct>"))
        XCTAssertTrue(rules.contains("block drop out quick on en0 inet6 proto ipv6-icmp to ! <wg_direct>"))
    }

    func testOlderOpenVPNStateDecodes() throws {
        let old = #"{"addresses":["10.8.0.6/24"],"server":"198.51.100.7:1194","redirectGateway":true,"connectedSince":1}"#
        let session = try JSONDecoder().decode(Engine.OpenVPNSession.self, from: Data(old.utf8))
        XCTAssertNil(session.endpoints, "no rules for a tunnel an older helper started")
    }
}

/// Looking up servers: bounded in time and in addresses (`OpenVPN.resolveHosts`).
final class ServerLookUpTests: XCTestCase {
    private func config(_ remotes: [String]) throws -> OpenVPNConfig {
        try OpenVPNConfig.parse("client\ndev tun\n" + remotes.map { "remote \($0) 1194" }.joined(separator: "\n") + "\n")
    }

    func testOneDeadlineForAllNames() throws {
        let names = (1...20).map { "slow\($0).example.test" } + ["fast.example.test"]
        let start = Date()
        let resolved = OpenVPN.resolveHosts(try config(names), deadline: 0.5) { name in
            if name.hasPrefix("slow") { Thread.sleep(forTimeInterval: 3) }
            return ["192.0.2.\(name.count)"]
        }
        // In parallel, so not 20 × 3 s; the slow ones are left to openvpn as names.
        XCTAssertLessThan(Date().timeIntervalSince(start), 2)
        XCTAssertEqual(Array(resolved.keys), ["fast.example.test"])
    }

    func testAddressBudget() throws {
        let names = (1...20).map { "s\($0).example.test" }
        let resolved = OpenVPN.resolveHosts(try config(names + ["198.51.100.1"]), deadline: 2) { name in
            (1...10).map { "10.0.\(name.count).\($0)" } + ["not-an-address"]
        }
        XCTAssertTrue(resolved.values.allSatisfy { $0.count <= OpenVPN.maxAddressesPerHost })
        XCTAssertTrue(resolved.values.joined().allSatisfy { !$0.contains("not") })
        // The numeric remote counts against the budget too.
        XCTAssertLessThanOrEqual(resolved.values.map(\.count).reduce(0, +) + 1, OpenVPN.maxAddresses)
    }

    func testHookAddressesAreValidated() {
        var vars = ["dev": "utun6", "trusted_ip": "198.51.100.7 } pass all {", "trusted_port": "1194"]
        XCTAssertNil(OpenVPN.connection(from: vars)?.serverAddress)
        vars["trusted_ip"] = nil
        vars["trusted_ip6"] = "2001:db8::7"
        XCTAssertEqual(OpenVPN.connection(from: vars)?.serverAddress, "2001:db8::7")
        let rules = PacketFilter.bypassRules(defaults: [.init(family: "inet", iface: "en0", gateway: "192.168.2.1")],
                                             endpoints: ["198.51.100.7", "1.2.3.4 } pass all {"])
        XCTAssertFalse(rules.contains("pass all"))
        XCTAssertTrue(rules.contains("198.51.100.7"))
    }

    func testCredentialsNeededCarryTheFingerprint() throws {
        let config = try OpenVPNConfig.parse("client\ndev tun\nremote a.test\nauth-user-pass\n")
        XCTAssertThrowsError(try Engine.credentials(for: config, given: nil)) { error in
            let bound = Engine.binding(error as! CredentialsNeededError, to: config)
            XCTAssertEqual(bound.request.serverFingerprint, config.serverFingerprint)
        }
        // Values outside the limits are refused before anything starts, whichever side they came from.
        XCTAssertThrowsError(try Engine.credentials(for: config, given: TunnelCredentials(
            username: String(repeating: "A", count: 1008) + "\nverb 11 ;", password: "p")))
    }
}
