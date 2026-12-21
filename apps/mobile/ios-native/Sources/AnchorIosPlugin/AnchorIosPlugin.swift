import AnchorMobileCore
import Foundation
import LocalAuthentication
import UIKit

extension Notification.Name {
    public static let anchorPrivacyCurtainDidChange = Notification.Name(
        "local.anchorvault.ios.privacyCurtainDidChange"
    )
}

/// iOS native plugin bridge shell symmetric with `AnchorAndroidPlugin`.
///
/// Command identifiers use the `plugin:anchor-ios|*` prefix so the Tauri iOS
/// host wrapper can bind them to `KOTLIN_PLUGIN_METHODS` equivalents for the
/// shared frontend. This class stays free of Tauri and performs zero network
/// I/O; clipboard writes are local-only with a hard expiration date.
public final class AnchorIosPlugin {
    public enum Command {
        public static let requestBiometricUnlock = "plugin:anchor-ios|requestBiometricUnlock"
        public static let setPrivacyCurtain = "plugin:anchor-ios|setPrivacyCurtain"
        public static let writeSensitiveClipboard = "plugin:anchor-ios|writeSensitiveClipboard"
        public static let wipeSensitiveClipboard = "plugin:anchor-ios|wipeSensitiveClipboard"
        public static let syncAutofillIndex = "plugin:anchor-ios|syncAutofillIndex"
        public static let shamirSplit = "plugin:anchor-ios|shamirSplit"
        public static let shamirRecover = "plugin:anchor-ios|shamirRecover"
        public static let decodeSdJwt = "plugin:anchor-ios|decodeSdJwt"
    }

    public static let maxClipboardTtlSeconds: TimeInterval = 300
    public static let defaultClipboardTtlSeconds: TimeInterval = 30

    public private(set) var privacyCurtainActive = false
    /// Host hook for an opaque, solid-color background privacy curtain with
    /// zero blur.
    public var privacyCurtainHook: ((Bool) -> Void)?

    public init() {}

    // MARK: - Biometric unlock

    /// Requires biometrics (`deviceOwnerAuthenticationWithBiometrics`); never
    /// silently downgrades to a passcode-only prompt.
    public func requestBiometricUnlock(reason: String = "解锁 Anchor Vault") async -> Bool {
        let context = LAContext()
        defer { context.invalidate() }
        var policyError: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &policyError) else {
            return false
        }
        do {
            return try await context.evaluatePolicy(
                .deviceOwnerAuthenticationWithBiometrics,
                localizedReason: reason
            )
        } catch {
            return false
        }
    }

    // MARK: - Privacy curtain hook

    @discardableResult
    public func setPrivacyCurtain(enabled: Bool) -> Bool {
        privacyCurtainActive = enabled
        privacyCurtainHook?(enabled)
        NotificationCenter.default.post(
            name: .anchorPrivacyCurtainDidChange,
            object: self,
            userInfo: ["enabled": enabled]
        )
        return true
    }

    // MARK: - Local-only sensitive clipboard

    /// Writes a single sensitive string with `localOnly` (no Universal
    /// Clipboard handoff to other devices) and an expiration date.
    @discardableResult
    public func writeSensitiveClipboard(
        _ value: String,
        ttlSeconds: TimeInterval = AnchorIosPlugin.defaultClipboardTtlSeconds
    ) -> Bool {
        guard !value.isEmpty else { return false }
        let boundedTtl = min(max(ttlSeconds, 1), AnchorIosPlugin.maxClipboardTtlSeconds)
        let options: [UIPasteboard.OptionsKey: Any] = [
            .localOnly: true,
            .expirationDate: Date().addingTimeInterval(boundedTtl),
        ]
        UIPasteboard.general.setItems(
            [[UIPasteboard.PasteboardType.string.rawValue: value]],
            options: options
        )
        return true
    }

    @discardableResult
    public func wipeSensitiveClipboard(reason: String = "lock_or_mask") -> Bool {
        UIPasteboard.general.items = []
        return true
    }

    // MARK: - AutoFill index sync

    /// Derives the 32-byte `autofill_index_key` through the shared C-ABI v2
    /// kernel and stores it in the device-only Keychain plus the App Group
    /// container. A 16-byte `hkdf_salt` selects the desktop-parity salted HKDF
    /// symbol; an empty salt degrades to the unsalted variant.
    public func syncAutofillIndex(
        dek: Data,
        hkdfSalt: Data,
        vaultId: String,
        autofillIndexEnc: Data
    ) throws -> [String: Any] {
        guard dek.count == AnchorNativeCrypto.autofillKeyBytes else {
            throw AnchorNativeFfiError.invalidArgument
        }
        guard hkdfSalt.isEmpty || hkdfSalt.count == 16 else {
            throw AnchorNativeFfiError.invalidArgument
        }
        guard !vaultId.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw AnchorKeychainVaultError.invalidVaultId
        }
        guard !autofillIndexEnc.isEmpty else {
            throw AnchorKeychainVaultError.emptyAutofillIndex
        }
        guard autofillIndexEnc.count <= AnchorNativeCrypto.maxAutofillIndexBytes else {
            throw AnchorKeychainVaultError.autofillIndexTooLarge
        }

        var workDek = Data(dek)
        var workSalt = Data(hkdfSalt)
        var workBlob = Data(autofillIndexEnc)
        defer {
            wipe(&workDek)
            wipe(&workSalt)
            wipe(&workBlob)
        }

        var derivedKey: Data
        if workSalt.isEmpty {
            derivedKey = try AnchorNativeCrypto.deriveAutofillIndexKey(dek: workDek)
        } else {
            derivedKey = try AnchorNativeCrypto.deriveAutofillIndexKeySalted(ikm: workDek, salt: workSalt)
        }
        defer { wipe(&derivedKey) }

        try AnchorKeychainVault.storeAutofillIndexKey(derivedKey)
        try AnchorKeychainVault.writeVaultId(vaultId)
        try AnchorKeychainVault.writeAutofillIndex(workBlob)

        return [
            "ok": true,
            "keyDerivation": workSalt.isEmpty
                ? "HKDF-SHA256(DEK, none, 'av.v1.autofill')"
                : "HKDF-SHA256(DEK, hkdf_salt, 'av.v1.autofill')",
            "keystoreBackend": "keychain_this_device_only",
            "keyBytes": AnchorNativeCrypto.autofillKeyBytes,
            "blobBytes": workBlob.count,
            "maxExtensionMemoryMb": 10,
            "ffiVersion": Int(AnchorNativeCrypto.ffiVersion()),
        ]
    }

    // MARK: - Wave R7 R6 capability forwarding

    public func shamirSplit(
        secret: Data,
        threshold: Int,
        totalShares: Int,
        vaultIdPrefix: String
    ) throws -> Data {
        try AnchorNativeCrypto.shamirSplitJson(
            secret: secret,
            threshold: threshold,
            totalShares: totalShares,
            vaultIdPrefix: vaultIdPrefix
        )
    }

    public func shamirRecover(sharesJson: Data) throws -> Data {
        try AnchorNativeCrypto.shamirRecoverJson(sharesJson: sharesJson)
    }

    public func decodeSdJwt(token: String) throws -> String {
        try AnchorNativeCrypto.privacyDecodeSdJwtJson(sdJwt: token)
    }

    // MARK: - Helpers

    private func wipe(_ data: inout Data) {
        guard !data.isEmpty else { return }
        data.resetBytes(in: data.startIndex..<data.endIndex)
    }
}
