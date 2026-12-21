import CAnchorMobileFfi
import Foundation

/// Status codes mirrored from `crates/anchor-mobile-ffi/include/anchor_mobile_ffi.h`.
public enum AnchorNativeFfiError: Error, Equatable {
    case invalidArgument
    case sizeLimit
    case authOrDecrypt
    case format
    case internalPanic
    case unknown(Int32)

    public init(status: Int32) {
        if status == AV_FFI_ERR_INVALID_ARGUMENT {
            self = .invalidArgument
        } else if status == AV_FFI_ERR_SIZE_LIMIT {
            self = .sizeLimit
        } else if status == AV_FFI_ERR_AUTH_OR_DECRYPT {
            self = .authOrDecrypt
        } else if status == AV_FFI_ERR_FORMAT {
            self = .format
        } else if status == AV_FFI_ERR_INTERNAL_PANIC {
            self = .internalPanic
        } else {
            self = .unknown(status)
        }
    }
}

/// Swift bridge for the shared C-ABI v2 kernel (9 exported symbols).
///
/// Symbol map (single header `anchor_mobile_ffi.h`):
/// 1. `av_mobile_ffi_version`
/// 2. `av_autofill_derive_index_key`
/// 3. `av_autofill_derive_index_key_salted`
/// 4. `av_autofill_query_domain_json`
/// 5. `av_delta_verify_envelope`
/// 6. `av_shamir_split_json`
/// 7. `av_shamir_recover_json`
/// 8. `av_privacy_decode_sd_jwt_json`
/// 9. `av_mobile_free_buffer`
///
/// Every Rust-owned output buffer is released in `defer` via
/// `av_mobile_free_buffer`, which zeroizes the bytes in place before freeing.
/// Temporary Swift `Data` working copies are wiped with `resetBytes(in:)`.
public enum AnchorNativeCrypto {
    public static let expectedFfiVersion: UInt32 = 2
    public static let autofillKeyBytes = 32
    public static let maxSaltBytes = 128
    public static let maxAutofillIndexBytes = 10 * 1024 * 1024

    // MARK: - 1. Version

    public static func ffiVersion() -> UInt32 {
        av_mobile_ffi_version()
    }

    // MARK: - 2. Unsalted HKDF autofill index key

    public static func deriveAutofillIndexKey(dek: Data) throws -> Data {
        guard dek.count == autofillKeyBytes else {
            throw AnchorNativeFfiError.invalidArgument
        }
        var workDek = Data(dek)
        defer { wipe(&workDek) }
        var outKey = Data(count: autofillKeyBytes)
        defer { wipe(&outKey) }
        let status: Int32 = workDek.withUnsafeBytes { dekRaw -> Int32 in
            outKey.withUnsafeMutableBytes { outRaw -> Int32 in
                av_autofill_derive_index_key(
                    dekRaw.bindMemory(to: UInt8.self).baseAddress,
                    dekRaw.count,
                    outRaw.bindMemory(to: UInt8.self).baseAddress,
                    outRaw.count
                )
            }
        }
        guard status == AV_FFI_OK else { throw AnchorNativeFfiError(status: status) }
        return Data(outKey)
    }

    // MARK: - 3. Salted HKDF autofill index key

    public static func deriveAutofillIndexKeySalted(ikm: Data, salt: Data) throws -> Data {
        guard ikm.count == autofillKeyBytes else {
            throw AnchorNativeFfiError.invalidArgument
        }
        guard salt.count <= maxSaltBytes else {
            throw AnchorNativeFfiError.invalidArgument
        }
        var workIkm = Data(ikm)
        var workSalt = Data(salt)
        defer {
            wipe(&workIkm)
            wipe(&workSalt)
        }
        var outKey = Data(count: autofillKeyBytes)
        defer { wipe(&outKey) }
        let status: Int32 = workIkm.withUnsafeBytes { ikmRaw -> Int32 in
            workSalt.withUnsafeBytes { saltRaw -> Int32 in
                outKey.withUnsafeMutableBytes { outRaw -> Int32 in
                    av_autofill_derive_index_key_salted(
                        ikmRaw.bindMemory(to: UInt8.self).baseAddress,
                        ikmRaw.count,
                        saltRaw.bindMemory(to: UInt8.self).baseAddress,
                        saltRaw.count,
                        outRaw.bindMemory(to: UInt8.self).baseAddress,
                        outRaw.count
                    )
                }
            }
        }
        guard status == AV_FFI_OK else { throw AnchorNativeFfiError(status: status) }
        return Data(outKey)
    }

    // MARK: - 4. Zero-KDF domain query

    public static func queryDomainJson(
        blob: Data,
        vaultId: String,
        key: Data,
        queryDomain: String
    ) throws -> Data {
        guard key.count == autofillKeyBytes else {
            throw AnchorNativeFfiError.invalidArgument
        }
        guard !blob.isEmpty, blob.count <= maxAutofillIndexBytes else {
            throw AnchorNativeFfiError.sizeLimit
        }
        var workKey = Data(key)
        var vaultBytes = Data(vaultId.utf8)
        var domainBytes = Data(queryDomain.utf8)
        defer {
            wipe(&workKey)
            wipe(&vaultBytes)
            wipe(&domainBytes)
        }
        var outPtr: UnsafeMutablePointer<UInt8>?
        var outLen: Int = 0
        let status: Int32 = blob.withUnsafeBytes { blobRaw -> Int32 in
            vaultBytes.withUnsafeBytes { vaultRaw -> Int32 in
                workKey.withUnsafeBytes { keyRaw -> Int32 in
                    domainBytes.withUnsafeBytes { domainRaw -> Int32 in
                        av_autofill_query_domain_json(
                            blobRaw.bindMemory(to: UInt8.self).baseAddress,
                            blobRaw.count,
                            vaultRaw.bindMemory(to: UInt8.self).baseAddress,
                            vaultRaw.count,
                            keyRaw.bindMemory(to: UInt8.self).baseAddress,
                            keyRaw.count,
                            domainRaw.bindMemory(to: UInt8.self).baseAddress,
                            domainRaw.count,
                            &outPtr,
                            &outLen
                        )
                    }
                }
            }
        }
        defer {
            if let ptr = outPtr {
                av_mobile_free_buffer(ptr, outLen)
                outPtr = nil
            }
        }
        guard status == AV_FFI_OK else { throw AnchorNativeFfiError(status: status) }
        guard let ptr = outPtr, outLen > 0 else {
            throw AnchorNativeFfiError.format
        }
        return Data(bytes: ptr, count: outLen)
    }

    // MARK: - 5. Delta envelope verification

    public static func deltaVerifyEnvelope(
        envelope: Data,
        vaultId: String,
        deviceId: String,
        expectedSeq: UInt64,
        pubkeyB64: String
    ) throws {
        var workEnvelope = Data(envelope)
        var workVault = Data(vaultId.utf8)
        var workDevice = Data(deviceId.utf8)
        var workPubkey = Data(pubkeyB64.utf8)
        defer {
            wipe(&workEnvelope)
            wipe(&workVault)
            wipe(&workDevice)
            wipe(&workPubkey)
        }
        let status: Int32 = workEnvelope.withUnsafeBytes { envRaw -> Int32 in
            workVault.withUnsafeBytes { vaultRaw -> Int32 in
                workDevice.withUnsafeBytes { deviceRaw -> Int32 in
                    workPubkey.withUnsafeBytes { pubRaw -> Int32 in
                        av_delta_verify_envelope(
                            envRaw.bindMemory(to: UInt8.self).baseAddress,
                            envRaw.count,
                            vaultRaw.bindMemory(to: UInt8.self).baseAddress,
                            vaultRaw.count,
                            deviceRaw.bindMemory(to: UInt8.self).baseAddress,
                            deviceRaw.count,
                            expectedSeq,
                            pubRaw.bindMemory(to: UInt8.self).baseAddress,
                            pubRaw.count
                        )
                    }
                }
            }
        }
        guard status == AV_FFI_OK else { throw AnchorNativeFfiError(status: status) }
    }

    // MARK: - 6. Shamir split

    public static func shamirSplitJson(
        secret: Data,
        threshold: Int,
        totalShares: Int,
        vaultIdPrefix: String
    ) throws -> Data {
        guard (1...4096).contains(secret.count) else {
            throw AnchorNativeFfiError.invalidArgument
        }
        guard (2...16).contains(threshold), (2...16).contains(totalShares), threshold <= totalShares else {
            throw AnchorNativeFfiError.invalidArgument
        }
        var workSecret = Data(secret)
        var prefixBytes = Data(vaultIdPrefix.utf8)
        defer {
            wipe(&workSecret)
            wipe(&prefixBytes)
        }
        guard (1...64).contains(prefixBytes.count) else {
            throw AnchorNativeFfiError.invalidArgument
        }
        var outPtr: UnsafeMutablePointer<UInt8>?
        var outLen: Int = 0
        let status: Int32 = workSecret.withUnsafeBytes { secretRaw -> Int32 in
            prefixBytes.withUnsafeBytes { prefixRaw -> Int32 in
                av_shamir_split_json(
                    secretRaw.bindMemory(to: UInt8.self).baseAddress,
                    secretRaw.count,
                    UInt8(threshold),
                    UInt8(totalShares),
                    prefixRaw.bindMemory(to: UInt8.self).baseAddress,
                    prefixRaw.count,
                    &outPtr,
                    &outLen
                )
            }
        }
        defer {
            if let ptr = outPtr {
                av_mobile_free_buffer(ptr, outLen)
                outPtr = nil
            }
        }
        guard status == AV_FFI_OK else { throw AnchorNativeFfiError(status: status) }
        guard let ptr = outPtr, outLen > 0 else {
            throw AnchorNativeFfiError.format
        }
        return Data(bytes: ptr, count: outLen)
    }

    // MARK: - 7. Shamir recover

    public static func shamirRecoverJson(sharesJson: Data) throws -> Data {
        guard !sharesJson.isEmpty else {
            throw AnchorNativeFfiError.invalidArgument
        }
        var workJson = Data(sharesJson)
        defer { wipe(&workJson) }
        var outPtr: UnsafeMutablePointer<UInt8>?
        var outLen: Int = 0
        let status: Int32 = workJson.withUnsafeBytes { jsonRaw -> Int32 in
            av_shamir_recover_json(
                jsonRaw.bindMemory(to: UInt8.self).baseAddress,
                jsonRaw.count,
                &outPtr,
                &outLen
            )
        }
        defer {
            if let ptr = outPtr {
                av_mobile_free_buffer(ptr, outLen)
                outPtr = nil
            }
        }
        guard status == AV_FFI_OK else { throw AnchorNativeFfiError(status: status) }
        guard let ptr = outPtr, outLen > 0 else {
            throw AnchorNativeFfiError.format
        }
        return Data(bytes: ptr, count: outLen)
    }

    // MARK: - 8. Read-only SD-JWT decode

    public static func privacyDecodeSdJwtJson(sdJwt: String) throws -> String {
        guard !sdJwt.isEmpty else {
            throw AnchorNativeFfiError.invalidArgument
        }
        var tokenBytes = Data(sdJwt.utf8)
        defer { wipe(&tokenBytes) }
        var outPtr: UnsafeMutablePointer<UInt8>?
        var outLen: Int = 0
        let status: Int32 = tokenBytes.withUnsafeBytes { tokenRaw -> Int32 in
            av_privacy_decode_sd_jwt_json(
                tokenRaw.bindMemory(to: UInt8.self).baseAddress,
                tokenRaw.count,
                &outPtr,
                &outLen
            )
        }
        defer {
            if let ptr = outPtr {
                av_mobile_free_buffer(ptr, outLen)
                outPtr = nil
            }
        }
        guard status == AV_FFI_OK else { throw AnchorNativeFfiError(status: status) }
        guard let ptr = outPtr, outLen > 0 else {
            throw AnchorNativeFfiError.format
        }
        var output = Data(bytes: ptr, count: outLen)
        defer { wipe(&output) }
        guard let decoded = String(data: output, encoding: .utf8) else {
            throw AnchorNativeFfiError.format
        }
        return decoded
    }

    // MARK: - 9. Local buffer hygiene

    private static func wipe(_ data: inout Data) {
        guard !data.isEmpty else { return }
        data.resetBytes(in: data.startIndex..<data.endIndex)
    }
}
