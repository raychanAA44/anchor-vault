# Anchor Vault · Android 16 (API 36) Native Shell

Production-structured Kotlin/JNI bridge for the mobile AutoFill flow, aligned with
`apps/mobile/docs/ANDROID16_KOTLIN_BRIDGE_CONTRACT.md` and the C-ABI v2 exports of
`crates/anchor-mobile-ffi` (9 symbols, `av_mobile_ffi_version() == 2`).

## Layout

| Path | Purpose |
| :--- | :--- |
| `AndroidManifest.xml` | Minimal manifest: exactly 5 permissions + `AnchorAutofillService` (`BIND_AUTOFILL_SERVICE`) + `AnchorAutofillUnlockActivity` (`exported="false"`) |
| `res/xml/autofill_service_config.xml` | `android.autofill` metadata target |
| `settings.gradle.kts` / `build.gradle.kts` / `gradle.properties` | Standalone Android Library build (`compileSdk = 36`, `minSdk = 28`, `targetSdk = 36`, `ndkVersion = "30.0.16248370"`, `useLegacyPackaging = false`) |
| `jni/CMakeLists.txt` | CMake JNI build (`-std=c99 -Wall -Wextra -Werror`, `-Wl,-z,max-page-size=16384`, links Rust `libanchor_mobile_ffi.a`) |
| `jni/anchor_mobile_jni.c` | C99 JNI glue for all 8 `AnchorNativeCrypto` native methods; volatile-zeroizes copies and frees Rust buffers via `av_mobile_free_buffer` |
| `src/main/kotlin/.../AnchorNativeCrypto.kt` | `System.loadLibrary("anchor_mobile_ffi")`, `external fun` declarations, `finally { Arrays.fill(..., 0) }` wrappers |
| `src/main/kotlin/.../AnchorStrongBoxKeystore.kt` | AndroidKeyStore AES-256-GCM wrapping of the 32B `autofill_index_key` and `autofill_index.enc` in `noBackupFilesDir`; prefers `setIsStrongBoxBacked(true)`, falls back to TEE on `StrongBoxUnavailableException` and records `strongbox` / `tee_fallback` |
| `src/main/kotlin/.../AnchorAndroidCommandRouter.kt` | Pure `org.json` JSON router for all 11 `plugin:anchor-android\|*` commands behind injectable `AnchorAndroidCommandHost` |
| `src/main/kotlin/.../AnchorAndroidPlugin.kt` | Kotlin bridge methods matching `KOTLIN_PLUGIN_METHODS` + `shamirSplit` / `shamirRecover` / `decodeSdJwt` + `dispatchCommand` / `dispatchCommandAsync` |
| `src/main/kotlin/.../AnchorAutofillUnlockActivity.kt` | `AUTOFILL_UNLOCK` handshake Activity: `FLAG_SECURE` + `BIOMETRIC_STRONG`, single-entry `Dataset` result |
| `src/main/kotlin/.../AnchorAutofillService.kt` | `< 10 MB` zero-Argon2id / zero-SQLite / zero-network `AutofillService` |
| `src/test/kotlin/.../AnchorCommandRouterContractTest.kt` | Pure JVM contract test (11 commands + negative cases), runnable via `main()` |

## JNI method mapping (`Java_local_anchorvault_mobile_AnchorNativeCrypto_*`)

| Kotlin native method | Rust C-ABI symbol |
| :--- | :--- |
| `nativeFfiVersion` | `av_mobile_ffi_version` |
| `nativeDeriveAutofillIndexKey` | `av_autofill_derive_index_key` |
| `nativeDeriveAutofillIndexKeySalted` | `av_autofill_derive_index_key_salted` |
| `nativeQueryDomainJson` | `av_autofill_query_domain_json` |
| `nativeDeltaVerifyEnvelope` | `av_delta_verify_envelope` |
| `nativeShamirSplitJson` | `av_shamir_split_json` |
| `nativeShamirRecoverJson` | `av_shamir_recover_json` |
| `nativePrivacyDecodeSdJwtJson` | `av_privacy_decode_sd_jwt_json` |

The ninth exported symbol, `av_mobile_free_buffer`, is consumed by `anchor_mobile_jni.c`
to zeroize and release every Rust-owned output buffer.

## JSON command router (`AnchorAndroidCommandRouter`)

`AnchorAndroidPlugin.dispatchCommand(command, payloadJson)` /
`dispatchCommandAsync(command, payloadJson, onResult)` route the 11
`plugin:anchor-android|*` commands defined in `KOTLIN_PLUGIN_METHODS`:

`requestBiometricUnlock`, `setFlagSecure`, `writeSensitiveClipboard`,
`wipeSensitiveClipboard`, `syncAutofillIndex`, `updateCountdownNotification`,
`getSystemVpnStatus`, `openQrScanner`, `shamirSplit`, `shamirRecover`, `decodeSdJwt`.

The router imports only `org.json` + `java.*`; unknown commands and invalid
arguments fail closed with `{ "ok": false, "code": "...", "message": "..." }`.
Sensitive buffers (`secret`, `dek`, `salt`, `blob`, `recovered`) are wiped with
`Arrays.fill(..., 0)` in `finally`. Field-level request/response tables live in
`apps/mobile/docs/ANDROID16_KOTLIN_BRIDGE_CONTRACT.md` §5.

## Desktop-parity `hkdf_salt` derivation

`AnchorAndroidPlugin.syncAutofillIndex(dek, hkdfSalt, vaultId, autofillIndexEnc)` accepts
the same 16-byte `hkdf_salt` stored as `salt_hex` in `vault.meta.json` and derives the
32-byte `autofill_index_key` through
`HKDF-SHA256(ikm = DEK, salt = hkdf_salt, info = "av.v1.autofill", len = 32)`
(`av_autofill_derive_index_key_salted`), matching desktop
`VaultMasterKeys::derive_autofill_key(&secrets.hkdf_salt)` byte-for-byte. A null or empty
salt degrades to `av_autofill_derive_index_key` (`salt = none`), which the router selects
when `hkdfSaltB64` is omitted or blank.

## AutofillService data flow

1. `onFillRequest` extracts `ViewNode.webDomain` values and text-field `AutofillId`s
   from the `AssistStructure`.
2. `AnchorStrongBoxKeystore` unseals the 32B `autofill_index_key` and `autofill_index.enc`
   from `context.noBackupFilesDir` (plus the non-secret `vault_id` AAD file).
3. `AnchorNativeCrypto.queryDomainJson` calls `av_autofill_query_domain_json` (zero
   Argon2id, zero network).
4. `key` and `blob` are immediately overwritten with `Arrays.fill(..., 0)` in `finally`.
5. Only masked metadata (`title`, masked username, domain) is placed in read-only
   `RemoteViews` datasets; each dataset uses `Dataset.Builder.setAuthentication(...)`
   with an explicit Intent for `local.anchorvault.mobile.action.AUTOFILL_UNLOCK` carrying
   `ENTITY_ID`, `DOMAIN` and `AUTOFILL_IDS`.
6. `AnchorAutofillUnlockActivity` (registered `exported="false"`) sets `FLAG_SECURE`,
   requires Class 3 `BIOMETRIC_STRONG`, unseals the index only after auth succeeds,
   filters the single matching `entity_id`, and returns one `Dataset` through
   `AutofillManager.EXTRA_AUTHENTICATION_RESULT`. Passwords are never bound into a
   `FillResponse` by the service; any auth failure returns `RESULT_CANCELED` and wipes
   key/blob buffers in `finally`.

## Verification status

- **Verified on this Windows host**: `jni/anchor_mobile_jni.c` compiles with NDK r30
  `aarch64-linux-android35-clang -c -std=c99 -Wall -Wextra -Werror` against
  `crates/anchor-mobile-ffi/include/anchor_mobile_ffi.h` + NDK `jni.h` (EXIT=0, 0 errors,
  0 warnings).
- **Verified on this Windows host**: all six Kotlin main sources compile against
  `platforms/android-36/android.jar` with `K2JVMCompiler` (EXIT=0, 0 errors, 0 warnings).
- **Verified on this Windows host**: `AnchorCommandRouterContractTest` compiles and runs
  on the host JVM against a real `org.json` jar (EXIT=0, 11 commands + negative cases).
- **UNVERIFIED on Windows host**: full Gradle/AGP assembly (Gradle scripts are present
  but no Gradle distribution/network run was performed), CMake linking of the prebuilt
  Rust `libanchor_mobile_ffi.a`, APK packaging/signing, and on-device runtime behavior
  (StrongBox, `BiometricPrompt`, API 36 `ProgressStyle`, CameraX analyzer wiring,
  `AutofillService` system binding). Run instrumentation on an Android 16
  device/emulator before claiming device PASS.
- Camera payloads supplied to `openQrScanner` must come from an in-process CameraX
  `ImageAnalysis` pipeline; do not route through `MediaStore` or gallery capture intents.
