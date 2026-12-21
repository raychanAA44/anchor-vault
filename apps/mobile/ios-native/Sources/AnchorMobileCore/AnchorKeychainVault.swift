import Foundation
import LocalAuthentication
import Security

public enum AnchorKeychainVaultError: Error {
    case invalidKeyLength
    case invalidVaultId
    case emptyAutofillIndex
    case autofillIndexTooLarge
    case missingAppGroupContainer
    case invalidUtf8
    case keychainItemNotFound
    case keychainFailure(OSStatus)
    case accessControlFailure(CFError?)
}

/// Device-only sealing of the 32-byte `autofill_index_key` plus App Group
/// storage of the encrypted `autofill_index.enc` (hard limit `<= 10 MiB`) and
/// the non-secret `vault_id.txt` metadata.
///
/// Security invariants:
/// - Keychain items only use `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`;
///   no synchronizable attribute is ever set, so secrets never sync to iCloud.
/// - Optional biometric binding uses `SecAccessControlCreateWithFlags(...,
///   .biometryCurrentSet, ...)`.
/// - App Group files are written atomically with Data Protection classes:
///   `autofill_index.enc` uses `.completeFileProtectionUnlessOpen`,
///   `vault_id.txt` uses `.completeFileProtection`.
/// - Temporary key copies are wiped in place with `resetBytes(in:)`.
public enum AnchorKeychainVault {
    public static let appGroupIdentifier = "group.local.anchorvault.shared"
    public static let keychainService = "local.anchorvault.ios.autofill"
    public static let keychainAccount = "autofill_index_key"
    public static let autofillIndexFileName = "autofill_index.enc"
    public static let vaultIdFileName = "vault_id.txt"
    public static let autofillKeyBytes = 32
    public static let maxAutofillIndexBytes = 10 * 1024 * 1024
    public static let maxVaultIdBytes = 128

    private static var baseKeychainQuery: [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: keychainService,
            kSecAttrAccount as String: keychainAccount,
        ]
    }

    // MARK: - Keychain (device-only, zero iCloud sync)

    public static func storeAutofillIndexKey(_ key: Data, requireBiometric: Bool = false) throws {
        guard key.count == autofillKeyBytes else {
            throw AnchorKeychainVaultError.invalidKeyLength
        }
        var workKey = Data(key)
        defer { wipe(&workKey) }

        let deleteStatus = SecItemDelete(baseKeychainQuery as CFDictionary)
        guard deleteStatus == errSecSuccess || deleteStatus == errSecItemNotFound else {
            throw AnchorKeychainVaultError.keychainFailure(deleteStatus)
        }

        var attributes = baseKeychainQuery
        attributes[kSecValueData as String] = workKey
        if requireBiometric {
            var accessError: Unmanaged<CFError>?
            guard let accessControl = SecAccessControlCreateWithFlags(
                nil,
                kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                .biometryCurrentSet,
                &accessError
            ) else {
                throw AnchorKeychainVaultError.accessControlFailure(accessError?.takeRetainedValue())
            }
            attributes[kSecAttrAccessControl as String] = accessControl
        } else {
            attributes[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        }

        let addStatus = SecItemAdd(attributes as CFDictionary, nil)
        guard addStatus == errSecSuccess else {
            throw AnchorKeychainVaultError.keychainFailure(addStatus)
        }
    }

    public static func loadAutofillIndexKey(authenticationContext: LAContext? = nil) throws -> Data {
        var query = baseKeychainQuery
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        if let authenticationContext {
            query[kSecUseAuthenticationContext as String] = authenticationContext
        }
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound {
            throw AnchorKeychainVaultError.keychainItemNotFound
        }
        guard status == errSecSuccess else {
            throw AnchorKeychainVaultError.keychainFailure(status)
        }
        guard let data = item as? Data, data.count == autofillKeyBytes else {
            throw AnchorKeychainVaultError.invalidKeyLength
        }
        return Data(data)
    }

    public static func deleteAutofillIndexKey() throws {
        let status = SecItemDelete(baseKeychainQuery as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw AnchorKeychainVaultError.keychainFailure(status)
        }
    }

    // MARK: - App Group container (atomic, Data Protection)

    public static func writeAutofillIndex(_ blob: Data) throws {
        guard !blob.isEmpty else {
            throw AnchorKeychainVaultError.emptyAutofillIndex
        }
        guard blob.count <= maxAutofillIndexBytes else {
            throw AnchorKeychainVaultError.autofillIndexTooLarge
        }
        let url = try appGroupDirectory().appendingPathComponent(autofillIndexFileName, isDirectory: false)
        try blob.write(to: url, options: [.atomic, .completeFileProtectionUnlessOpen])
        try FileManager.default.setAttributes(
            [.protectionKey: FileProtectionType.completeUnlessOpen],
            ofItemAtPath: url.path
        )
    }

    public static func readAutofillIndex() throws -> Data {
        let url = try appGroupDirectory().appendingPathComponent(autofillIndexFileName, isDirectory: false)
        let attributes = try FileManager.default.attributesOfItem(atPath: url.path)
        if let size = attributes[.size] as? NSNumber, size.uint64Value > UInt64(maxAutofillIndexBytes) {
            throw AnchorKeychainVaultError.autofillIndexTooLarge
        }
        let data = try Data(contentsOf: url)
        guard !data.isEmpty else {
            throw AnchorKeychainVaultError.emptyAutofillIndex
        }
        guard data.count <= maxAutofillIndexBytes else {
            throw AnchorKeychainVaultError.autofillIndexTooLarge
        }
        return data
    }

    public static func writeVaultId(_ vaultId: String) throws {
        let trimmed = vaultId.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            throw AnchorKeychainVaultError.invalidVaultId
        }
        var payload = Data(trimmed.utf8)
        defer { wipe(&payload) }
        guard payload.count <= maxVaultIdBytes else {
            throw AnchorKeychainVaultError.invalidVaultId
        }
        let url = try appGroupDirectory().appendingPathComponent(vaultIdFileName, isDirectory: false)
        try payload.write(to: url, options: [.atomic, .completeFileProtection])
        try FileManager.default.setAttributes(
            [.protectionKey: FileProtectionType.complete],
            ofItemAtPath: url.path
        )
    }

    public static func readVaultId() throws -> String {
        let url = try appGroupDirectory().appendingPathComponent(vaultIdFileName, isDirectory: false)
        var data = try Data(contentsOf: url)
        defer { wipe(&data) }
        guard !data.isEmpty, data.count <= maxVaultIdBytes else {
            throw AnchorKeychainVaultError.invalidVaultId
        }
        guard let raw = String(data: data, encoding: .utf8) else {
            throw AnchorKeychainVaultError.invalidUtf8
        }
        let vaultId = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !vaultId.isEmpty else {
            throw AnchorKeychainVaultError.invalidVaultId
        }
        return vaultId
    }

    // MARK: - Helpers

    private static func appGroupDirectory() throws -> URL {
        guard let container = FileManager.default.containerURL(
            forSecurityApplicationGroupIdentifier: appGroupIdentifier
        ) else {
            throw AnchorKeychainVaultError.missingAppGroupContainer
        }
        return container
    }

    private static func wipe(_ data: inout Data) {
        guard !data.isEmpty else { return }
        data.resetBytes(in: data.startIndex..<data.endIndex)
    }
}
