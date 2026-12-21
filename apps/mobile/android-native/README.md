# Anchor Vault · Android 16 (API 36) Native Shell

Production-structured Kotlin/JNI bridge for the mobile AutoFill flow, aligned with
`apps/mobile/docs/ANDROID16_KOTLIN_BRIDGE_CONTRACT.md` and the C-ABI v2 exports of
`crates/anchor-mobile-ffi` (9 symbols, `av_mobile_ffi_version() == 2`).

## Layout

| Path | Purpose |
| :--- | :--- |
| `AndroidManifest.xml` | Minimal manifest: exactly 5 permissions + `AnchorAutofillService` (`BIND_AUTOFILL_SERVICE`) |
| `res/xml/autofill_service_config.xml` | `android.autofill` metadata target |
| `jni/anchor_mobile_jni.c` | C99 JNI glue for all 8 `AnchorNativeCrypto` native methods; volatile-zeroizes copies and frees Rust buffers via `av_mobile_free_buffer` |
| `src/main/kotlin/local/anchorvault/mobile/AnchorNativeCrypto.kt` | `System.loadLibrary("anchor_mobile_ffi")`, `external fun` declarations, `finally { Arrays.fill(..., 0) }` wrappers |
| `src/main/kotlin/local/anchorvault/mobile/AnchorStrongBoxKeystore.kt` | AndroidKeyStore AES-256-GCM wrapping of the 32B `autofill_index_key` and `autofill_index.enc` in `noBackupFilesDir`; prefers `setIsStrongBoxBacked(true)`, falls back to TEE on `StrongBoxUnavailableException` and records `strongbox` / `tee_fallback` |
| `src/main/kotlin/local/anchorvault/mobile/AnchorAndroidPlugin.kt` | Kotlin bridge methods matching `KOTLIN_PLUGIN_METHODS` + `shamirSplit` / `shamirRecover` / `decodeSdJwt` |
| `src/main/kotlin/local/anchorvault/mobile/AnchorAutofillService.kt` | `< 10 MB` zero-Argon2id / zero-SQLite / zero-network `AutofillService` |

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

## Desktop-parity `hkdf_salt` derivation

`AnchorAndroidPlugin.syncAutofillIndex(dek, hkdfSalt, vaultId, autofillIndexEnc)` accepts
the same 16-byte `hkdf_salt` stored as `salt_hex` in `vault.meta.json` and derives the
32-byte `autofill_index_key` through
`HKDF-SHA256(ikm = DEK, salt = hkdf_salt, info = "av.v1.autofill", len = 32)`
(`av_autofill_derive_index_key_salted`), matching desktop
`VaultMasterKeys::derive_autofill_key(&secrets.hkdf_salt)` byte-for-byte. An empty salt
degrades to `av_autofill_derive_index_key` (`salt = none`).

## AutofillService data flow

1. `onFillRequest` extracts `ViewNode.webDomain` values from the `AssistStructure`.
2. `AnchorStrongBoxKeystore` unseals the 32B `autofill_index_key` and `autofill_index.enc`
   from `context.noBackupFilesDir` (plus the non-secret `vault_id` AAD file).
3. `AnchorNativeCrypto.queryDomainJson` calls `av_autofill_query_domain_json` (zero
   Argon2id, zero network).
4. `key` and `blob` are immediately overwritten with `Arrays.fill(..., 0)` in `finally`.
5. Only masked metadata (`title`, masked username, domain) is placed in read-only
   `RemoteViews` datasets; each dataset uses `Dataset.Builder.setAuthentication(...)`
   with `local.anchorvault.mobile.action.AUTOFILL_UNLOCK` so the main vault performs
   `BiometricPrompt` (`BIOMETRIC_STRONG`) and returns the credential. Passwords are never
   bound into a `FillResponse` by this service.

## Verification status

- **Verified on this Windows host**: `jni/anchor_mobile_jni.c` compiles with NDK r30
  `aarch64-linux-android35-clang -c -std=c99 -Wall -Wextra -Werror` against
  `crates/anchor-mobile-ffi/include/anchor_mobile_ffi.h` + NDK `jni.h` (0 errors, 0 warnings).
- **Host-side auxiliary check**: all four Kotlin sources compile against
  `platforms/android-36/android.jar` with Kotlin `K2JVMCompiler` (2.2.10, EXIT=0, 0 warnings).
- **UNVERIFIED on Windows host**: Kotlin Gradle assembly (no Gradle module is created in this
  slice), APK packaging, and on-device runtime behavior (StrongBox, BiometricPrompt, API 36
  `ProgressStyle`, CameraX analyzer wiring). Wire this directory into the Android Gradle
  source sets and run instrumentation on an Android 16 device/emulator before claiming
  device PASS.
- Camera payloads supplied to `openQrScanner` must come from an in-process CameraX
  `ImageAnalysis` pipeline; do not route through `MediaStore` or gallery capture intents.
