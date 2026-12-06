import Foundation
import CryptoKit
import Security

/// Where private key bytes live. Keychain in the app, memory in tests.
public protocol SecretStore: AnyObject {
    func get(_ id: String) -> Data?
    func set(_ data: Data, for id: String) throws
    func delete(_ id: String)
    /// Every item this store holds ("Delete all data").
    func deleteAll()
    var allIDs: [String] { get }
}

public final class MemorySecretStore: SecretStore {
    private var items: [String: Data] = [:]
    public init() {}
    public func get(_ id: String) -> Data? { items[id] }
    public func set(_ data: Data, for id: String) throws { items[id] = data }
    public func delete(_ id: String) { items[id] = nil }
    public func deleteAll() { items.removeAll() }
    public var allIDs: [String] { Array(items.keys) }
}

/// Generic-password Keychain items, this device only, after first unlock
/// (so reconnects work while the phone is locked in a pocket).
public final class KeychainSecretStore: SecretStore {
    let service: String
    public init(service: String = "app.vshell.keys") { self.service = service }
    private func base(_ id: String) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecAttrService as String: service,
         kSecAttrAccount as String: id]
    }
    public func get(_ id: String) -> Data? {
        var q = base(id); q[kSecReturnData as String] = true; q[kSecMatchLimit as String] = kSecMatchLimitOne
        var out: AnyObject?
        return SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess ? out as? Data : nil
    }
    public func set(_ data: Data, for id: String) throws {
        SecItemDelete(base(id) as CFDictionary)
        var q = base(id)
        q[kSecValueData as String] = data
        q[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        let st = SecItemAdd(q as CFDictionary, nil)
        guard st == errSecSuccess else { throw NSError(domain: NSOSStatusErrorDomain, code: Int(st)) }
    }
    public func delete(_ id: String) { SecItemDelete(base(id) as CFDictionary) }

    /// All items of this service, in every state (synced or not). No access group is named, so the
    /// query covers each group the app is entitled to; the app has only its own.
    private var allQuery: [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecAttrService as String: service,
         kSecAttrSynchronizable as String: kSecAttrSynchronizableAny]
    }
    public func deleteAll() {
        // macOS deletes one match per call unless told otherwise; iOS deletes all. Loop for both.
        for _ in 0..<64 where SecItemDelete(allQuery as CFDictionary) == errSecSuccess {}
    }
    public var allIDs: [String] {
        var q = allQuery
        q[kSecReturnAttributes as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitAll
        var out: AnyObject?
        guard SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess, let items = out as? [[String: Any]] else { return [] }
        return items.compactMap { $0[kSecAttrAccount as String] as? String }
    }
}

public enum SSHWire {
    public static func string(_ d: Data) -> Data {
        var len = UInt32(d.count).bigEndian
        return Data(bytes: &len, count: 4) + d
    }
    public static func string(_ s: String) -> Data { string(Data(s.utf8)) }
}

/// ed25519 device keys. One default key per device; hosts reference it by id.
public final class KeyManager {
    public static let defaultKeyID = "device"
    let store: SecretStore
    public init(store: SecretStore) { self.store = store }

    public func hasKey(_ id: String = defaultKeyID) -> Bool { store.get(id) != nil }

    public struct NotADeviceKey: Error, LocalizedError {
        public var errorDescription: String? { "This computer signs in with a key you imported, so there is no device key to add." }
    }

    /// Returns the existing key or makes one. Never overwrites a secret it can't read as its own
    /// key: an imported provider key under this id would be lost (QA-13 2026-12-06).
    @discardableResult
    public func ensureKey(_ id: String = defaultKeyID) throws -> Curve25519.Signing.PrivateKey {
        if let k = privateKey(id) { return k }
        if store.get(id) != nil { throw NotADeviceKey() }
        let k = Curve25519.Signing.PrivateKey()
        try store.set(k.rawRepresentation, for: id)
        return k
    }

    public func privateKey(_ id: String = defaultKeyID) -> Curve25519.Signing.PrivateKey? {
        store.get(id).flatMap { try? Curve25519.Signing.PrivateKey(rawRepresentation: $0) }
    }

    public func deleteKey(_ id: String) { store.delete(id) }

    /// `ssh-ed25519 AAAA... comment`, ready for authorized_keys.
    public func publicKeyLine(_ id: String = defaultKeyID, comment: String = "v-shell") -> String? {
        guard let k = privateKey(id) else { return nil }
        return Self.openSSHPublicKey(k.publicKey, comment: comment)
    }

    public static func openSSHPublicKey(_ pub: Curve25519.Signing.PublicKey, comment: String) -> String {
        let blob = SSHWire.string("ssh-ed25519") + SSHWire.string(pub.rawRepresentation)
        return "ssh-ed25519 \(blob.base64EncodedString()) \(comment)"
    }

    /// A command that removes a public key from ~/.ssh/authorized_keys on a computer (macOS and
    /// Linux sed). It matches the key itself, so the comment and options on the line do not matter.
    /// nil unless the line is `type base64 [comment]` with a plain base64 key.
    public static func removalCommand(forOpenSSHLine line: String) -> String? {
        let parts = line.split(separator: " ")
        guard parts.count >= 2 else { return nil }
        let blob = String(parts[1])
        let base64 = Set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=")
        guard blob.count >= 40, blob.allSatisfy(base64.contains), Data(base64Encoded: blob) != nil else { return nil }
        return "sed -i.bak '\\|\(blob)|d' ~/.ssh/authorized_keys && rm ~/.ssh/authorized_keys.bak"
    }

    /// OpenSSH-style SHA256 fingerprint of any `type base64 [comment]` line.
    public static func fingerprint(ofOpenSSHLine line: String) -> String? {
        let parts = line.split(separator: " ")
        guard parts.count >= 2, let blob = Data(base64Encoded: String(parts[1])) else { return nil }
        let digest = SHA256.hash(data: blob)
        return "SHA256:" + Data(digest).base64EncodedString().replacingOccurrences(of: "=", with: "")
    }
}
