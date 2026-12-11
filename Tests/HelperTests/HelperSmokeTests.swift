import XCTest
@testable import wireguard_client_helper

/// Tests for helper logic that needs no root: rule text, parsing, packet building.
final class HelperSmokeTests: XCTestCase {
    func testBypassRulesNameTheirInterfaces() {
        let rules = PacketFilter.bypassRules(
            defaults: [NetworkSetup.ScopedDefault(family: "inet", iface: "en0", gateway: "192.0.2.1")],
            endpoints: ["198.51.100.7"])
        XCTAssertTrue(rules.contains("block return out quick on en0 inet proto tcp to ! <wg_direct>"))
        XCTAssertTrue(rules.contains("198.51.100.7"))
    }
}
