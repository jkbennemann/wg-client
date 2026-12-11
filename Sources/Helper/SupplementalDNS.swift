import Foundation
import SystemConfiguration

/// Split DNS: a supplemental resolver that sends lookups for some domains (and their
/// subdomains) to the tunnel's DNS servers, while everything else stays with the
/// system's resolvers.
///
/// macOS builds its resolver configuration (`scutil --dns`) from the DNS entity of every
/// network service in the dynamic store; one carrying `SupplementalMatchDomains` becomes a
/// resolver used only for those domains, whichever service is primary. The helper owns
/// one such entity under a fixed service ID of its own, which no network service uses, so
/// configd never rewrites it and a teardown (or a restarted helper) removes it by name.
/// `SupplementalMatchDomainsNoSearch` keeps the domains off the search list: they are
/// where names resolve, not names to append. This is what OpenVPN's own macOS dns-updown
/// script does (distro/dns-scripts/macos-dns-updown.sh in its sources).
enum SupplementalDNS {
    static let serviceID = "wg-client-split-dns"
    static let key = "State:/Network/Service/\(serviceID)/DNS"

    /// The tunnel's resolver and the domains it answers for.
    struct Resolver: Codable, Equatable {
        var servers: [String]
        var matchDomains: [String]
    }

    /// The DNS entity written for `resolver`.
    static func dictionary(for resolver: Resolver) -> [String: Any] {
        // configd's key names; NoSearch has no public constant in the SDK.
        [
            "ServerAddresses": resolver.servers,
            "SupplementalMatchDomains": resolver.matchDomains,
            "SupplementalMatchDomainsNoSearch": 1,
        ]
    }

    private static func makeStore() -> SCDynamicStore? {
        SCDynamicStoreCreate(nil, "com.github.jkbennemann.wg-client" as CFString, nil, nil)
    }

    /// Writes the entity unless it already holds exactly this; returns whether it wrote.
    /// Idempotent, so it is re-asserted on every network change.
    @discardableResult
    static func apply(_ resolver: Resolver) throws -> Bool {
        guard let store = makeStore() else {
            throw HelperError("Unable to open the SystemConfiguration dynamic store")
        }
        let desired = dictionary(for: resolver) as NSDictionary
        if let current = SCDynamicStoreCopyValue(store, key as CFString), CFEqual(current, desired) {
            return false
        }
        guard SCDynamicStoreSetValue(store, key as CFString, desired) else {
            throw HelperError("Could not set the split DNS resolver: \(String(cString: SCErrorString(SCError())))")
        }
        return true
    }

    /// Removes the entity if present. Safe to call when there is none: the key is the helper's.
    static func remove() {
        guard let store = makeStore(), SCDynamicStoreCopyValue(store, key as CFString) != nil else { return }
        SCDynamicStoreRemoveValue(store, key as CFString)
    }
}
