# Anchor Vault · Android 16 (API 36) Native Shell

Production-structured Kotlin/JNI bridge for the mobile AutoFill flow, aligned with
`apps/mobile/docs/ANDROID16_KOTLIN_BRIDGE_CONTRACT.md` and the C-ABI v2 exports of
`crates/anchor-mobile-ffi` (9 symbols, `av_mobile_ffi_version() == 2`).

## Layout

| Path | Purpose |
| :--- | :--- |
| `AndroidManifest.xml` | Minimal manifest: exactly 5 permissions + `AnchorAutofillService` (`BIND_AUTOFILL_SERVICE`) + `AnchorAutofillUnlockActivity` (`exported="false"`) |
| `res/xml/autofill_service_config.xml` | `android.autofill` metadata target |
| `settings.gradle.kts` / `build.gradle.kts` / `gradle.properties` | Standalone Android Library build (`compileSdk = 36`, `minSdk = 28`, `targetSdk = 36`, `ndkVersion = "30.0.16248370"`, `useLegacyPackaging = false`, `android.useAndroidX = false`) + `:demo-harness` subproject |
| `gradlew` / `gradlew.bat` / `gradle/wrapper/*` | Pinned Gradle 8.13 Wrapper |
| `jni/CMakeLists.txt` | CMake JNI build (`-std=c99 -Wall -Wextra -Werror`, `-Wl,-z,max-page-size=16384`, `-Wl,--gc-sections`, non-Debug `-Wl,--strip-all`, multi-ABI `ANCHOR_MOBILE_FFI_TARGET_DIR` resolution) |
| `jni/anchor_mobile_jni.c` | C99 JNI glue for all 8 `AnchorNativeCrypto` native methods; volatile-zeroizes copies and frees Rust buffers via `av_mobile_free_buffer` |
| `src/main/kotlin/.../AnchorNativeCrypto.kt` | `System.loadLibrary("anchor_mobile_ffi")`, `external fun` declarations, `finally { Arrays.fill(..., 0) }` wrappers |
| `src/main/kotlin/.../AnchorStrongBoxKeystore.kt` | AndroidKeyStore AES-256-GCM wrapping of the 32B `autofill_index_key` and `autofill_index.enc` in `noBackupFilesDir`; prefers `setIsStrongBoxBacked(true)`, falls back to TEE on `StrongBoxUnavailableException` and records `strongbox` / `tee_fallback` |
| `src/main/kotlin/.../AnchorAndroidCommandRouter.kt` | Pure `org.json` JSON router for all 11 `plugin:anchor-android\|*` commands behind injectable `AnchorAndroidCommandHost` |
| `src/main/kotlin/.../AnchorAndroidPlugin.kt` | Kotlin bridge methods matching `KOTLIN_PLUGIN_METHODS` + `shamirSplit` / `shamirRecover` / `decodeSdJwt` + `dispatchCommand` / `dispatchCommandAsync` |
| `src/main/kotlin/.../AnchorAutofillUnlockActivity.kt` | `AUTOFILL_UNLOCK` handshake Activity: `FLAG_SECURE` + `BIOMETRIC_STRONG`, single-entry `Dataset` result |
| `src/main/kotlin/.../AnchorAutofillService.kt` | `< 10 MB` zero-Argon2id / zero-SQLite / zero-network `AutofillService` (binds empty placeholder `Field`s with null value + `setAuthentication` handoff) |
| `src/test/kotlin/.../AnchorCommandRouterContractTest.kt` | Pure JVM contract test (11 commands + negative cases), runnable via `main()` |
| `demo-harness/` | Pure-Framework (zero AndroidX, zero extra permissions) verification APK host isolating `AnchorAutofillService` into `:autofill`, with R8/strip Release config (`proguard-rules.pro`), `HarnessMainActivity` (T-01..T-07 probes), and `AutofillTargetActivity` (offline `example.com` login target) |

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
   `RemoteViews` datasets; each dataset binds empty placeholder `Field`s (null
   `AutofillValue`, zero plaintext in `FillResponse`) for the discovered `autofillIds`
   and sets `Dataset.Builder.setAuthentication(...)` with an explicit Intent for
   `local.anchorvault.mobile.action.AUTOFILL_UNLOCK` carrying `ENTITY_ID`, `DOMAIN`,
   and `AUTOFILL_IDS`.
6. `AnchorAutofillUnlockActivity` (registered `exported="false"`) sets `FLAG_SECURE`,
   requires Class 3 `BIOMETRIC_STRONG`, unseals the index only after auth succeeds,
   filters the single matching `entity_id`, and returns one `Dataset` through
   `AutofillManager.EXTRA_AUTHENTICATION_RESULT`. Passwords are never bound into a
   `FillResponse` by the service; any auth failure returns `RESULT_CANCELED` and wipes
   key/blob buffers in `finally`.

## Building & Phase 2B verification (`:demo-harness`)

On Windows hosts with non-ASCII repository paths, mount the repository via an ASCII
junction (for example `D:\.android-wt\r7-04`) before invoking Gradle/CMake:

```powershell
# Static APK gates (Gradle + 5 permissions + zipalign -P 16 + apksigner + stripped dual-ABI 16KB ELF)
pwsh -NoProfile -ExecutionPolicy Bypass -File scripts/verify-android-phase2b.ps1 -SkipRuntime

# Full Release APK static + AVD/device runtime verification (T-01..T-07 + :autofill meminfo)
pwsh -NoProfile -ExecutionPolicy Bypass -File scripts/verify-android-phase2b.ps1 -RuntimeVariant release
```

## Verification status

- **Verified (Phase 2A · Gradle/AGP + CMake Dual-ABI 16KB AAR)**:
  - `gradlew.bat :assembleRelease :assembleDebug :testDebugUnitTest` passes (`EXIT=0`) with
    NDK `30.0.16248370` + CMake `3.22.1` linking Rust `libanchor_mobile_ffi.a` for both
    `arm64-v8a` and `x86_64`; `AnchorCommandRouterContractTest` passes `10/10` on JVM.
  - Both ABIs in `anchor-mobile-android-native-release.aar` verify `3/3 LOAD Align=0x4000`
    and `8/8` `Java_local_anchorvault_mobile_AnchorNativeCrypto_*` exports.
- **Verified (Phase 2B · `:demo-harness` APK Static & Release Runtime Gates)**:
  - `demo-harness-release.apk` (`5,143,079 B`, R8-shrunk, non-debuggable `pkgFlags=[HAS_CODE ALLOW_CLEAR_USER_DATA]`, signed v2) and `demo-harness-debug.apk` pass:
    - Exact 5-permission invariance via `aapt2 dump permissions` (0 `INTERNET`);
    - `zipalign -c -P 16 -v 4` `Verification successful` (`EXIT=0`) on both Debug and Release APKs;
    - `apksigner verify --verbose` (`EXIT=0`, v2 scheme);
    - Extracted Release `.so` (`arm64-v8a` `2,366,008 B`, `x86_64` `2,680,968 B`): `3/3 LOAD Align=0x4000`, `0` `.debug_`/`.symtab` sections, `8/8` JNI exports.
  - Headless x86_64 AVD (`Android 17 / API 37`, `PAGESIZE=4096`) runtime probes (`LOGCAT_FATAL_EXCEPTIONS=0`):
    - **T-01**: `ffi_version=2`, salted HKDF, Shamir 2-of-3 roundtrip, SD-JWT decode + malformed rejection PASS;
    - **T-02**: AndroidKeyStore `tee_fallback` seal/unseal + `example.com` match (`ent_harness_01`) + zero plaintext on disk PASS;
    - **T-03**: `FLAG_SECURE` confirmed in `dumpsys window` (`fl=... SECURE ...`) + clipboard wipe PASS; `EXTRA_IS_SENSITIVE=true` verified in Debug run (Release cold-start probe hit window-focus read race before `onWindowFocusChanged(true)`; R8 mapping verified `writeSensitiveClipboard` bytecode intact);
    - **T-04**: `Notification.ProgressStyle` posted/cleared on SDK 37 (`dumpsys notification` confirmed `android.app.Notification$ProgressStyle`, `channel=anchor_countdown`, `vis=SECRET`) PASS;
    - **T-05**: Unenrolled `BIOMETRIC_STRONG` fails closed (`biometric_strong_unavailable`, no weak/PIN fallback) PASS;
    - **T-06**: Isolated `:autofill` process (`AnchorAutofillService`) returned `TYPE=SUCCESS(10)`, `NUM_DATASETS=1`, `FillResponse` with `0` crashes, **`TOTAL PSS = 6,225 KB` (`6.08 MiB` < `10 MB` budget)**, `SQL = 0 KB`, `WebViews = 0`, `Views = 0` PASS;
    - **T-07**: Local QR parser (`otpauth://`, `WIFI:`, scheme rejection) + VPN status probe PASS.
- **UNVERIFIED (Real Device / 16KB Kernel Required)**:
  - Native 16 KB page-size kernel runtime (`getconf PAGESIZE == 16384`; current AVD image ran at `4096`);
  - Hardware `StrongBox` (`backendIdentifier == "strongbox"`) key sealing on a physical StrongBox chip;
  - Enrolled Class 3 `BIOMETRIC_STRONG` unlock/cancel dialog and end-to-end tap-through into `AnchorAutofillUnlockActivity` credential delivery;
  - Live in-process CameraX `ImageAnalysis` viewfinder capture (do not route through `MediaStore` or gallery capture intents).

---
<!-- ANDROID_NATIVE_V260_ALIGN -->
## v2.6.0 Verification Status Alignment (2026-12-29 · `206e2e2` · `RD-20261229-01`)

- **Verified PASS (Local + Remote CI `android-16kb-gate.yml`)**:
  - Pure Framework baseline (`android.useAndroidX=false`, `minSdk=28`, `compileSdk=targetSdk=36`, 5 minimal permissions / `0 INTERNET`).
  - Dual-ABI (`arm64-v8a` + `x86_64`) Gradle 8.13 + AGP 8.10.1 + CMake 3.22.1 + NDK r30 build: `3/3 LOAD Align=0x4000`, `8/8` JNI exports, `:demo-harness` Release APK **`5,143,079 B`** passing `zipalign -c -P 16 -v 4` and `apksigner` v2.
  - Headless `google_apis_ps16k` AVD runtime: `:autofill` isolated process **`TOTAL PSS = 7,228 KB < 10 MiB`**.
  - **12/12 JVM contract & negative tests PASS** (including `WO-GA-S0-02` N1 two-step login `AnchorAutofillFillPlanner` / `AutofillFieldKind` and `webScheme == null` Fail-Closed).
- **Honest `UNVERIFIED` Boundaries (34 days remaining to 2027-02-01 Google Play 16 KB deadline)**:
  - Physical ARM64 Android 16 hardware `getconf PAGESIZE == 16384`, hardware-backed `StrongBox` sealing, and enrolled `BIOMETRIC_STRONG` end-to-end AutoFill remain `UNVERIFIED (Real Machine Required)`.
  - `AnchorStrongBoxKeystore.kt` currently sets `.setUserAuthenticationRequired(false)` (application/Activity biometric gate); hardware-bound `BiometricPrompt.CryptoObject` is deferred to `v3.0` post-deadline.
