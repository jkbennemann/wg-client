import Foundation
import Security
import Shared

/// OpenVPN credentials the user chose to remember, in their login keychain: one generic
/// password item per tunnel (service = the app's bundle id, account = the tunnel name),
/// holding username, password and private-key passphrase, and the fingerprint of the
/// config they were entered for (see `SignInFlow`). Challenge responses are never stored;
/// they are good for one login. Replacing or editing a tunnel's config drops its item.
enum CredentialStore {
    private static var service: String { Bundle.main.bundleIdentifier ?? "com.github.jkbennemann.wg-client" }

    private static func query(_ name: String) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecAttrService as String: service,
         kSecAttrAccount as String: name]
    }

    /// The saved item; its `serverFingerprint` says which config it was entered for (nil in
    /// items saved before fingerprints, which are therefore never used unasked).
    static func load(_ name: String) -> SavedCredentials? {
        var query = query(name)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess,
              let data = result as? Data else { return nil }
        return try? JSONDecoder().decode(SavedCredentials.self, from: data)
    }

    static func save(_ saved: SavedCredentials, for name: String) {
        guard let data = try? JSONEncoder().encode(saved) else { return }
        let update: [String: Any] = [kSecValueData as String: data]
        if SecItemUpdate(query(name) as CFDictionary, update as CFDictionary) == errSecItemNotFound {
            var item = query(name)
            item[kSecValueData as String] = data
            item[kSecAttrLabel as String] = "WG Client: \(name)"
            item[kSecAttrDescription as String] = "VPN credentials"
            SecItemAdd(item as CFDictionary, nil)
        }
    }

    static func delete(_ name: String) {
        SecItemDelete(query(name) as CFDictionary)
    }

    /// Follows a tunnel rename; an item already saved under the new name is stale and goes.
    static func rename(from old: String, to new: String) {
        guard old != new else { return }
        let attributes: [String: Any] = [kSecAttrAccount as String: new, kSecAttrLabel as String: "WG Client: \(new)"]
        let status = SecItemUpdate(query(old) as CFDictionary, attributes as CFDictionary)
        if status == errSecDuplicateItem {
            delete(new)
            SecItemUpdate(query(old) as CFDictionary, attributes as CFDictionary)
        }
    }
}
