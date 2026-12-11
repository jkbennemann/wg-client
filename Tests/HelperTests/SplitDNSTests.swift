import XCTest
@testable import wireguard_client_helper

/// Reading openvpn's dns-up variables and building what goes into the dynamic store for
/// split DNS (applying it needs root: scripts/dev/split-dns-lab.sh).
final class SplitDNSTests: XCTestCase {
    func testResolveDomainsMakeSplitDNS() throws {
        // As the e2e test server's push arrives in the hook (dns server 1 … resolve-domains).
        let vars = [
            "dev": "utun7",
            "dns_search_domain_1": "corp.e2e.test",
            "dns_server_1_address_1": "10.99.0.53",
            "dns_server_1_address_2": "fd00::53",
            "dns_server_1_resolve_domain_1": "corp.e2e.test",
            "dns_server_1_resolve_domain_2": "lab.e2e.test",
        ]
        let settings = try XCTUnwrap(OpenVPN.dnsSettings(from: vars))
        XCTAssertEqual(settings.servers, ["10.99.0.53", "fd00::53"])
        XCTAssertEqual(settings.matchDomains, ["corp.e2e.test", "lab.e2e.test"])
        XCTAssertEqual(settings.searchDomains, ["corp.e2e.test"])
        XCTAssertTrue(settings.isSplit)
        // The servers go to the supplemental resolver, only the search domains to the overlay.
        XCTAssertEqual(settings.entries, ["corp.e2e.test"])
        XCTAssertEqual(settings.resolver, .init(servers: ["10.99.0.53", "fd00::53"],
                                                matchDomains: ["corp.e2e.test", "lab.e2e.test"]))
    }

    func testWithoutResolveDomainsEverythingGoesToTheServer() throws {
        // dhcp-option DNS / DOMAIN arrive as server 1 and a search domain.
        let settings = try XCTUnwrap(OpenVPN.dnsSettings(from: [
            "dns_server_1_address_1": "10.99.0.1", "dns_search_domain_1": "lab.test",
        ]))
        XCTAssertFalse(settings.isSplit)
        XCTAssertNil(settings.resolver)
        XCTAssertEqual(settings.entries, ["10.99.0.1", "lab.test"])
    }

    func testProfileSelection() throws {
        // Profiles macOS cannot use as plain DNS are skipped; the next one wins, with its own
        // resolve-domains only.
        let vars = [
            "dns_server_1_address_1": "10.0.0.1", "dns_server_1_transport": "DoT",
            "dns_server_1_resolve_domain_1": "tls.test",
            "dns_server_2_address_1": "10.0.0.2", "dns_server_2_port_1": "5353",
            "dns_server_3_address_1": "10.0.0.3", "dns_server_3_dnssec": "yes",
            "dns_server_4_address_1": "not-an-address",
            "dns_server_5_address_1": "10.0.0.5", "dns_server_5_port_1": "53", "dns_server_5_dnssec": "optional",
            "dns_server_5_resolve_domain_1": "five.test", "dns_server_5_resolve_domain_2": "bad domain",
            "dns_server_6_address_1": "10.0.0.6", "dns_server_6_resolve_domain_1": "six.test",
        ]
        let settings = try XCTUnwrap(OpenVPN.dnsSettings(from: vars))
        XCTAssertEqual(settings.servers, ["10.0.0.5"])
        XCTAssertEqual(settings.matchDomains, ["five.test"])
        // Ordered numerically, not as strings ("10" after "9").
        let many = Dictionary(uniqueKeysWithValues: (2...10).map { ("dns_server_\($0)_address_1", "10.0.0.\($0)") })
        XCTAssertEqual(OpenVPN.dnsSettings(from: many)?.servers, ["10.0.0.2"])
        XCTAssertNil(OpenVPN.dnsSettings(from: ["dns_server_1_address_1": "10.0.0.1", "dns_server_1_transport": "DoH"]))
        XCTAssertNil(OpenVPN.dnsSettings(from: ["dns_search_domain_1": "only.search"]))
    }

    func testSupplementalDictionary() {
        let dict = SupplementalDNS.dictionary(for: .init(servers: ["10.99.0.53"], matchDomains: ["corp.e2e.test"]))
        XCTAssertEqual(dict["ServerAddresses"] as? [String], ["10.99.0.53"])
        XCTAssertEqual(dict["SupplementalMatchDomains"] as? [String], ["corp.e2e.test"])
        XCTAssertEqual(dict["SupplementalMatchDomainsNoSearch"] as? Int, 1)
        XCTAssertEqual(dict.count, 3)
        XCTAssertEqual(SupplementalDNS.key, "State:/Network/Service/wg-client-split-dns/DNS")
    }

    func testSearchDomainOverlay() {
        // Added in front of the network's own; its servers are not touched (no ServerAddresses).
        let network: [String: Any] = ["ServerAddresses": ["192.168.2.1"], "SearchDomains": ["fritz.box", "Corp.E2E.test"]]
        let overlay = DNSManager.searchOnlyOverlay(prior: nil, network: network, search: ["corp.e2e.test"])
        XCTAssertEqual(overlay["SearchDomains"] as? [String], ["corp.e2e.test", "fritz.box"])
        XCTAssertNil(overlay["ServerAddresses"])
        // A network with only a domain name keeps it searched.
        XCTAssertEqual(DNSManager.searchOnlyOverlay(prior: nil, network: ["DomainName": "home.lan"], search: ["a.test"])["SearchDomains"] as? [String],
                       ["a.test", "home.lan"])
        // A manual setting is kept as it is, with the search domains in front of its own.
        let manual: [String: Any] = ["ServerAddresses": ["9.9.9.9"], "SearchDomains": ["manual.test"]]
        let onManual = DNSManager.searchOnlyOverlay(prior: manual, network: network, search: ["a.test"])
        XCTAssertEqual(onManual["ServerAddresses"] as? [String], ["9.9.9.9"])
        XCTAssertEqual(onManual["SearchDomains"] as? [String], ["a.test", "manual.test"])
    }

    func testStateFromOlderHelpersDecodes() throws {
        let old = #"""
        {"name":"t","pid":1,"iface":"utun4","networks":["0.0.0.0/0"],"hostRoutes":[],"dns":["10.0.0.1"],
         "kind":"openvpn","openvpn":{"addresses":[],"redirectGateway":true,"connectedSince":0}}
        """#
        let state = try JSONDecoder().decode(Engine.ActiveState.self, from: Data(old.utf8))
        XCTAssertNil(state.splitDNS)
        var withSplit = state
        withSplit.splitDNS = .init(servers: ["10.0.0.1"], matchDomains: ["corp.test"])
        let again = try JSONDecoder().decode(Engine.ActiveState.self, from: JSONEncoder().encode(withSplit))
        XCTAssertEqual(again.splitDNS, withSplit.splitDNS)
    }
}
