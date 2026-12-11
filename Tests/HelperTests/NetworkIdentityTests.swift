import XCTest
import Shared
@testable import wireguard_client_helper

/// Telling networks apart by their router, from sample `arp` and `ndp` output.
final class NetworkIdentityTests: XCTestCase {
    func testARP() {
        let output = "? (192.168.2.1) at 64:7b:1e:85:d0:4c on en0 ifscope [ethernet]\n"
        XCTAssertEqual(NetworkIdentity.parseARP(output, gateway: "192.168.2.1", interface: "en0"), "64:7b:1e:85:d0:4c")
        // Another interface's entry for the same address is another network's router.
        XCTAssertNil(NetworkIdentity.parseARP(output, gateway: "192.168.2.1", interface: "en5"))
        XCTAssertNil(NetworkIdentity.parseARP(output, gateway: "192.168.2.10", interface: "en0"))
        // arp drops leading zeros.
        XCTAssertEqual(NetworkIdentity.parseARP("router.lan (10.0.0.1) at 0:1b:2:c:d4:5 on en0 ifscope [ethernet]",
                                                gateway: "10.0.0.1", interface: "en0"), "00:1b:02:0c:d4:05")
        XCTAssertNil(NetworkIdentity.parseARP("? (10.0.0.1) at (incomplete) on en0 ifscope [ethernet]",
                                              gateway: "10.0.0.1", interface: "en0"))
        XCTAssertNil(NetworkIdentity.parseARP("10.0.0.1 (10.0.0.1) -- no entry", gateway: "10.0.0.1", interface: "en0"))
        XCTAssertNil(NetworkIdentity.parseARP("", gateway: "10.0.0.1", interface: "en0"))
        // Scoped entries on several interfaces: the one on the primary interface.
        let two = "? (10.0.0.1) at aa:aa:aa:aa:aa:aa on en5 ifscope [ethernet]\n? (10.0.0.1) at bb:bb:bb:bb:bb:bb on en0 ifscope [ethernet]"
        XCTAssertEqual(NetworkIdentity.parseARP(two, gateway: "10.0.0.1", interface: "en0"), "bb:bb:bb:bb:bb:bb")
    }

    func testNDP() {
        let output = """
        Neighbor                                Linklayer Address  Netif Expire    St Flgs Prbs
        fe80::1%en0                             64:7b:1e:85:d0:4c    en0 25s       R  R

        """
        XCTAssertEqual(NetworkIdentity.parseNDP(output, gateway: "fe80::1", interface: "en0"), "64:7b:1e:85:d0:4c")
        XCTAssertNil(NetworkIdentity.parseNDP(output, gateway: "fe80::1", interface: "en1"))
        XCTAssertNil(NetworkIdentity.parseNDP("Neighbor  Linklayer Address  Netif Expire St Flgs Prbs\n"
            + "fe80::1%en0  (incomplete)  en0 expired N", gateway: "fe80::1", interface: "en0"))
    }

    func testHardwareAddresses() {
        XCTAssertEqual(NetworkIdentity.normalizeHardwareAddress("64:7B:1E:85:D0:4C"), "64:7b:1e:85:d0:4c")
        XCTAssertNil(NetworkIdentity.normalizeHardwareAddress("0:0:0:0:0:0"))
        XCTAssertNil(NetworkIdentity.normalizeHardwareAddress("ff:ff:ff:ff:ff:ff"))
        XCTAssertNil(NetworkIdentity.normalizeHardwareAddress("64:7b:1e:85:d0"))
        XCTAssertNil(NetworkIdentity.normalizeHardwareAddress("64:7b:1e:85:d0:4c:00"))
        XCTAssertNil(NetworkIdentity.normalizeHardwareAddress("64:7b:1e:85:d0:4g"))
        XCTAssertNil(NetworkIdentity.normalizeHardwareAddress("(incomplete)"))
    }

    func testIdentify() {
        var asked: [(Int32, String, String)] = []
        func neighbor(_ family: Int32, _ router: String, _ interface: String) -> String? {
            asked.append((family, router, interface))
            return "aa:bb:cc:dd:ee:ff"
        }
        // Both routers of a dual-stack network, IPv4 first.
        let dual = NetworkIdentity.identify(router4: ("192.168.2.1", "en0"), router6: ("fe80::1%en0", "en0"),
                                            domain: "speedport.ip", neighbor: neighbor)
        XCTAssertEqual(dual?.routers, [RouterIdentity(gateway: "192.168.2.1", hardwareAddress: "aa:bb:cc:dd:ee:ff"),
                                       RouterIdentity(gateway: "fe80::1", hardwareAddress: "aa:bb:cc:dd:ee:ff")])
        XCTAssertEqual(asked.map(\.0), [AF_INET, AF_INET6])
        XCTAssertEqual(asked.last?.1, "fe80::1", "looked up without the scope, on its interface")
        XCTAssertEqual(dual?.suggestedLabel, "speedport.ip (192.168.2.1)")

        // IPv6 only.
        let v6 = NetworkIdentity.identify(router4: (nil, nil), router6: ("fe80::1", "en0"), domain: nil, neighbor: neighbor)
        XCTAssertEqual(v6?.routers.map(\.gateway), ["fe80::1"])
        XCTAssertEqual(v6?.suggestedLabel, "Router fe80::1")

        // No router or no interface: offline.
        XCTAssertNil(NetworkIdentity.identify(router4: (nil, "en0"), router6: (nil, nil), domain: nil, neighbor: neighbor))
        XCTAssertNil(NetworkIdentity.identify(router4: ("10.0.0.1", nil), router6: (nil, nil), domain: nil, neighbor: neighbor))
        XCTAssertNil(NetworkIdentity.identify(router4: ("not an address", "en0"), router6: (nil, nil), domain: nil,
                                              neighbor: neighbor))

        // A router without a hardware address is a network, but one that cannot be trusted.
        let tether = NetworkIdentity.identify(router4: ("172.20.10.1", "en8"), router6: (nil, nil), domain: nil,
                                              neighbor: { _, _, _ in nil })
        XCTAssertNotNil(tether)
        let list = [TrustedNetwork(label: "x", routers: [RouterIdentity(gateway: "172.20.10.1", hardwareAddress: "aa:bb:cc:dd:ee:ff")])]
        XCTAssertEqual(tether?.trust(in: list), .undetermined, "never trusted on an unknown hardware address")
        XCTAssertEqual(tether?.current(trusted: list).canBeTrusted, false)
        XCTAssertEqual(tether?.current(trusted: list).trustUndetermined, true)
    }

    func testLookUpRetriesABoundedNumberOfTimes() {
        var looks = 0
        var nudges = 0
        XCTAssertNil(NetworkIdentity.lookUp(tries: 3, look: { looks += 1; return nil }, nudge: { nudges += 1 }))
        XCTAssertEqual(looks, 3)
        XCTAssertEqual(nudges, 2)
        looks = 0
        XCTAssertEqual(NetworkIdentity.lookUp(tries: 3, look: { looks += 1; return looks == 2 ? "found" : nil }, nudge: {}),
                       "found")
        XCTAssertEqual(looks, 2)
    }

    func testTrust() {
        let router = RouterIdentity(gateway: "192.168.2.1", hardwareAddress: "64:7b:1e:85:d0:4c")
        let network = NetworkInfo(interface: "en0", routers: [router], domain: nil)
        let entry = TrustedNetwork(id: "1", label: "Home", routers: [router])
        XCTAssertEqual(network.trust(in: [entry]), .trusted(entry))
        XCTAssertEqual(network.current(trusted: [entry]).trustedID, "1")
        let otherRouter = TrustedNetwork(id: "2", label: "Office",
                                         routers: [RouterIdentity(gateway: "192.168.2.1", hardwareAddress: "64:7b:1e:85:d0:4d")])
        XCTAssertEqual(network.trust(in: [otherRouter]), .untrusted)
        // Only routers with a hardware address are kept in a trusted entry.
        XCTAssertEqual(TrustedNetwork(label: "x", routers: [RouterIdentity(gateway: "10.0.0.1", hardwareAddress: nil)]).routers, [])
    }

    func testMerge() {
        let a = [RouterIdentity(gateway: "192.168.2.1", hardwareAddress: "aa:aa:aa:aa:aa:aa"),
                 RouterIdentity(gateway: "fe80::1", hardwareAddress: "aa:aa:aa:aa:aa:aa")]
        let missed = [RouterIdentity(gateway: "192.168.2.1", hardwareAddress: nil)]
        XCTAssertEqual(NetworkInfo.merge(a, missed), a, "a missed lookup and a missing family are filled in")
    }

    func testDomains() {
        XCTAssertEqual(NetworkIdentity.cleanDomain("Speedport.IP."), "speedport.ip")
        XCTAssertEqual(NetworkIdentity.cleanDomain("fritz.box\0"), "fritz.box")
        XCTAssertNil(NetworkIdentity.cleanDomain("evil\u{1B}[31m"))
        XCTAssertNil(NetworkIdentity.cleanDomain(""))
    }
}
