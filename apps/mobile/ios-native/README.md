# Anchor Vault · iOS AutoFill Swift Native Shell (Wave R7-03B)

Swift Package structured native shell for the iOS AutoFill Credential Provider
extension and its host plugin bridge, aligned with
`crates/anchor-mobile-ffi/include/anchor_mobile_ffi.h` (C-ABI v2, 9 exported
symbols, `av_mobile_ffi_version() == 2`) and symmetric with
`apps/mobile/android-native/`.

> **Honest boundary**: Windows hosts have no macOS, Xcode or Swift toolchain.
> Only the C99 header bridge (via NDK r30 `clang -fsyntax-only`) and static /
> XML checks were executed here. **Swift compilation, SwiftPM/Xcode packaging
> and on-device Face ID / Keychain / App Group / AutoFill behavior are
> `UNVERIFIED on Windows host (macOS + Xcode Required)`.**

## Layout

| Path | Purpose |
| :--- | :--- |
| `Package.swift` | Zero-dependency SwiftPM manifest: `CAnchorMobileFfi` system library module, `AnchorMobileCore`, `AnchorIosPlugin`, `AnchorAutoFillExtension`; links `anchor_mobile_ffi` |
| `Sources/CAnchorMobileFfi/module.modulemap` | Exposes `CAnchorMobileFfi` module to Swift |
| `Sources/CAnchorMobileFfi/include/anchor_mobile_ffi_bridge.h` | Single include of `crates/anchor-mobile-ffi/include/anchor_mobile_ffi.h` (no copied declarations) |
| `Sources/AnchorMobileCore/AnchorNativeCrypto.swift` | Swift binding for all 9 C-ABI v2 symbols; every Rust output buffer is released in `defer { av_mobile_free_buffer(ptr, len) }`; temporary `Data` buffers are wiped with `resetBytes(in:)` |
| `Sources/AnchorMobileCore/AnchorKeychainVault.swift` | Device-only Keychain sealing of the 32B `autofill_index_key` (`kSecAttrAccessibleWhenUnlockedThisDeviceOnly`, optional `.biometryCurrentSet`, no iCloud sync) + App Group `autofill_index.enc` (`<= 10 MiB`) and `vault_id.txt` with Data Protection |
| `Sources/AnchorAutoFillExtension/CredentialProviderViewController.swift` | `< 10 MB` `ASCredentialProviderViewController`: masked candidates only, biometric confirmation via `LAContext`, single selected credential returned with `completeRequest(withSelectedCredential:)`, all failures/cancels via `cancelRequest(withError:)` |
| `Sources/AnchorAutoFillExtension/Info.plist` | Declares `com.apple.authentication-services-credential-provider-ui` extension point and Face ID usage description |
| `Sources/AnchorAutoFillExtension/AnchorAutoFillExtension.entitlements` | Minimal App Group `group.local.anchorvault.shared` + `$(AppIdentifierPrefix)local.anchorvault.shared` Keychain access group |
| `Sources/AnchorIosPlugin/AnchorIosPlugin.swift` | Host plugin shell: `requestBiometricUnlock`, `setPrivacyCurtain`, `writeSensitiveClipboard` (`localOnly` + `expirationDate`) / `wipeSensitiveClipboard`, `syncAutofillIndex` (16B `hkdf_salt` prefers salted HKDF), `shamirSplit`, `shamirRecover`, `decodeSdJwt` |

## Security invariants

- **Zero network**: no network client APIs or outbound endpoints exist in any
  Swift source; full-repo `# ALLOW_V4_NET:` stays exactly `11/11`.
- **Zero password-hashing KDF / zero local SQL engine**: the extension never
  derives from the user passphrase and never opens a database; it only unseals
  the 32B `autofill_index_key` and queries `autofill_index.enc`.
- **Device-only secrets**: Keychain items use only
  `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` (optional
  `SecAccessControlCreateWithFlags(..., .biometryCurrentSet, ...)`); no iCloud
  Keychain synchronization attribute is ever set. App Group writes are atomic
  with `.completeFileProtectionUnlessOpen` (`autofill_index.enc`, hard limit
  `<= 10 MiB`) and `.completeFileProtection` (`vault_id.txt`).
- **Buffer zeroization**: every Rust-owned output buffer is zeroized in place
  by `av_mobile_free_buffer` in a `defer`; Swift temporary `Data` buffers are
  wiped with `resetBytes(in:)`. The only remaining copy of a selected
  credential is the immutable `ASPasswordCredential` handed to the system.
- **Masked candidates only**: `prepareCredentialList(for:)` displays only
  title / masked username / domain; the password is read only after the user
  selects an entry and `LAContext.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics)`
  succeeds.

## C-ABI v2 9-symbol Swift mapping (`AnchorNativeCrypto`)

| # | Swift API | C symbol | Buffer handling |
| :--- | :--- | :--- | :--- |
| 1 | `ffiVersion()` | `av_mobile_ffi_version` | returns `2` |
| 2 | `deriveAutofillIndexKey(dek:)` | `av_autofill_derive_index_key` | caller-provided 32B out buffer, wiped in `defer` |
| 3 | `deriveAutofillIndexKeySalted(ikm:salt:)` | `av_autofill_derive_index_key_salted` | empty salt degrades to unsalted; `salt <= 128B` |
| 4 | `queryDomainJson(blob:vaultId:key:queryDomain:)` | `av_autofill_query_domain_json` | Rust JSON buffer freed via `av_mobile_free_buffer` |
| 5 | `deltaVerifyEnvelope(envelope:vaultId:deviceId:expectedSeq:pubkeyB64:)` | `av_delta_verify_envelope` | status mapped to Swift error |
| 6 | `shamirSplitJson(secret:threshold:totalShares:vaultIdPrefix:)` | `av_shamir_split_json` | Rust JSON buffer freed via `av_mobile_free_buffer` |
| 7 | `shamirRecoverJson(sharesJson:)` | `av_shamir_recover_json` | Rust secret buffer freed via `av_mobile_free_buffer`; caller wipes returned `Data` |
| 8 | `privacyDecodeSdJwtJson(sdJwt:)` | `av_privacy_decode_sd_jwt_json` | read-only decode, never checks signatures; Rust buffer freed via `av_mobile_free_buffer` |
| 9 | all output `defer` blocks | `av_mobile_free_buffer` | zeroizes in place before freeing |

## Verification status

- **Verified on this Windows host**:
  - NDK r30 `clang -fsyntax-only -std=c99 -Wall -Wextra -Werror` on
    `Sources/CAnchorMobileFfi/include/anchor_mobile_ffi_bridge.h` (`EXIT=0`;
    resolves the repository-relative single-source header).
  - Read-only script checks: 9/9 symbols referenced by
    `AnchorNativeCrypto.swift`; 4/4 Rust-buffer wrappers paired with
    `av_mobile_free_buffer`; forbidden network/cloud/local-storage calls `0`;
    `Info.plist` and `AnchorAutoFillExtension.entitlements` parse as valid XML.
- **UNVERIFIED on Windows host (macOS + Xcode Required)**:
  - `swift build`, `xcodebuild`, SwiftPM resolution, Xcode extension target
    embedding, linking `libanchor_mobile_ffi.a`, code signing.
  - Face ID / Touch ID prompts, Keychain access groups, App Group container
    Data Protection behavior, AutoFill extension lifecycle and real credential
    fill on iOS devices/simulators.

## Wiring notes (for the macOS/Xcode integration slice)

1. Build the shared kernel for iOS (`crates/anchor-mobile-ffi` → static
   library / XCFramework, e.g. `aarch64-apple-ios` and simulator slices) and
   add it to the extension target's link search paths (`anchor_mobile_ffi`).
2. Add `apps/mobile/ios-native/Sources/AnchorAutoFillExtension` as an App
   Extension target with `Info.plist` and the entitlements file, embedding the
   `AnchorMobileCore` sources/target.
3. Wire `AnchorIosPlugin` into the app's Tauri iOS plugin host and map
   `plugin:anchor-ios|*` commands to the same methods as the Android plugin.
4. Run `xcodebuild` and real-device Face ID / AutoFill verification before
   claiming iOS device PASS.
