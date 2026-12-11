import Foundation
import Security
import Shared

/// OpenVPN credentials the user chose to remember, in their login keychain: one generic
/// password item per tunnel (service = the app's bundle id, account = the tunnel name),
/// holding username, password and private-key passphrase. Challenge responses are never
/// stored; they are good for one login.
enum CredentialStore {
    private static var service: String { Bundle.main.bundleIdentifier ?? "com.github.jkbennemann.wg-client" }

    private struct Stored: Codable {
        var username: String?
        var password: String?
        var privateKeyPassphrase: String?
    }

    private static func query(_ name: String) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecAttrService as String: service,
         kSecAttrAccount as String: name]
    }

    static func load(_ name: String) -> TunnelCredentials? {
        var query = query(name)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess,
              let data = result as? Data,
              let stored = try? JSONDecoder().decode(Stored.self, from: data) else { return nil }
        return TunnelCredentials(username: stored.username, password: stored.password,
                                 privateKeyPassphrase: stored.privateKeyPassphrase)
    }

    static func save(_ credentials: TunnelCredentials, for name: String) {
        let stored = Stored(username: credentials.username, password: credentials.password,
                            privateKeyPassphrase: credentials.privateKeyPassphrase)
        guard stored.username != nil || stored.password != nil || stored.privateKeyPassphrase != nil,
              let data = try? JSONEncoder().encode(stored) else { return }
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
