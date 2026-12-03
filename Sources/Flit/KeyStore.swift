import Foundation
import Security

/// Somewhere to keep two small strings. Reading and writing can fail (a
/// locked device, a missing entitlement) and that is never fatal: without a
/// stored key FLIT still recognises the device from its signals.
protocol KeyStore {
    func read(_ name: String) -> String?
    @discardableResult func write(_ value: String, for name: String) -> Bool
}

/// The Keychain, because it outlives the app being deleted. An item here is
/// readable only by this app, only on this device, after the first unlock.
struct KeychainStore: KeyStore {
    let service = "com.agentflit.sdk"

    private func query(_ name: String) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: name,
        ]
    }

    func read(_ name: String) -> String? {
        var query = self.query(name)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne

        var found: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &found) == errSecSuccess,
              let data = found as? Data
        else { return nil }
        return String(data: data, encoding: .utf8)
    }

    @discardableResult
    func write(_ value: String, for name: String) -> Bool {
        let data = Data(value.utf8)
        let update = SecItemUpdate(query(name) as CFDictionary, [kSecValueData as String: data] as CFDictionary)
        if update == errSecSuccess { return true }
        guard update == errSecItemNotFound else { return false }

        var item = query(name)
        item[kSecValueData as String] = data
        item[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        return SecItemAdd(item as CFDictionary, nil) == errSecSuccess
    }
}
