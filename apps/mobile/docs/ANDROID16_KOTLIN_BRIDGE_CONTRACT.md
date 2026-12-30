# Anchor Vault Mobile · Android 16 Kotlin 原生桥接契约清单（v4.1 · WO-R7-03A）

> **边界声明（LOCAL / DEVICE ONLY）**：当前 Svelte 5 前端仓与 `src/mobile/native/androidBridge.ts` / `src/mobile/native/mobileR6Bridge.ts` 完整实现业务闭环、DOM 遥测与本地降级仿真；真机 APK 打包时由 Tauri 2.0 Mobile (`src-tauri/gen/android`) 的 Kotlin Plugin (`AnchorAndroidPlugin.kt`) 经 `AnchorAndroidCommandRouter.kt` 承接以下 **11 条** `plugin:anchor-android|*` JSON 命令，实现 100% 零歧义对接。

---

## 一、Kotlin Plugin 命令映射表（与 `KOTLIN_PLUGIN_METHODS` 逐字一致）

| # | 前端方法 (`androidBridge.ts`) | Tauri Mobile 命令标识 | Android 16 原生 API | 关键安全约束 |
|---|---|---|---|---|
| 1 | `requestBiometricUnlock()` | `plugin:anchor-android\|requestBiometricUnlock` | `BiometricPrompt` (`BIOMETRIC_STRONG`) | 仅接受 Class 3 强生物识别；解封 `StrongBox` 包装的会话密钥；失败回退主口令与持久化指数退避。 |
| 2 | `setFlagSecure(enabled)` | `plugin:anchor-android\|setFlagSecure` | `WindowManager.LayoutParams.FLAG_SECURE` | 主线程切换窗口标志；开启后系统截屏、录屏及最近任务缩略图自动黑屏。 |
| 3 | `copySensitiveToClipboard()` / `wipeSensitiveClipboard()` | `plugin:anchor-android\|writeSensitiveClipboard` / `wipeSensitiveClipboard` | `ClipboardManager` + `ClipDescription.EXTRA_IS_SENSITIVE = true` | 写入前二次校验非全防窥态；到期或锁屏调用 `clearPrimaryClip()` 物理清空系统剪贴板。 |
| 4 | `syncAutofillLightweightIndex()` | `plugin:anchor-android\|syncAutofillIndex` | `AutofillService` + `AndroidKeyStore` (`StrongBox`) | **严禁在 `AutofillService` 进程跑 64 MiB Argon2id**；主进程通过带 `hkdf_salt` 的 `HKDF-SHA256(DEK, hkdf_salt, "av.v1.autofill")`（`av_autofill_derive_index_key_salted`，对齐桌面 `VaultMasterKeys::derive_autofill_key(&secrets.hkdf_salt)`）派生独立子密钥封存轻量索引（桌面与 FFI 单一真源域常量），保持扩展峰值内存 `< 10 MB`。 |
| 5 | `updateCountdownNotification()` | `plugin:anchor-android\|updateCountdownNotification` | `Notification.ProgressStyle` (Android 16 API 36) | 剪贴板 30s 租约 / OTP 倒计时接力至通知栏进度条；到期或锁屏立即 `cancel()`。 |
| 6 | `getSystemVpnStatus()` / `openQrScanner()` | `plugin:anchor-android\|getSystemVpnStatus` / `openQrScanner` | `ConnectivityManager` (`TRANSPORT_VPN`) / `CameraX` | 探测全局 VPN 活跃态以触发邮箱代理隔离警示；扫码仅本地解析 `otpauth://` 与 `WIFI:`，绝不落盘相册。 |
| 7 | `shamirSplitMobile()` (`mobileR6Bridge.ts`) | `plugin:anchor-android\|shamirSplit` | `AnchorNativeCrypto.shamirSplitJson` → `av_shamir_split_json` | 解码 `secretB64` 后在 `finally` 中 `Arrays.fill(secret, 0)`；`2 <= threshold <= totalShares <= 16`。 |
| 8 | `shamirRecoverMobile()` (`mobileR6Bridge.ts`) | `plugin:anchor-android\|shamirRecover` | `AnchorNativeCrypto.shamirRecoverJson` → `av_shamir_recover_json` | 封装 `{"shares_b64":[...]}`；复原字节 Base64 编码后立即 `Arrays.fill(recovered, 0)`。 |
| 9 | `decodeSdJwtMobile()` (`mobileR6Bridge.ts`) | `plugin:anchor-android\|decodeSdJwt` | `AnchorNativeCrypto.privacyDecodeSdJwtJson` → `av_privacy_decode_sd_jwt_json` | 只读披露解码，`signature_checked` 恒为 `false`，零签名核验、零外网。 |

> `AnchorAndroidCommandRouter` 同时接受规范全名 `plugin:anchor-android|<cmd>` 与 Tauri 剥前缀后的裸 `<cmd>`；其余一律 Fail-Closed 返回 `unknown_command`。

---

## 二、AndroidManifest 最小权限声明（零冗余权限）

```xml
<uses-permission android:name="android.permission.USE_BIOMETRIC" />
<uses-permission android:name="android.permission.POST_NOTIFICATIONS" />
<uses-permission android:name="android.permission.ACCESS_NETWORK_STATE" />
<uses-permission android:name="android.permission.CAMERA" />
<uses-permission android:name="android.permission.VIBRATE" />
```

- **明确禁止申请**：`INTERNET`、`READ_EXTERNAL_STORAGE`、`ACCESS_FINE_LOCATION`、`READ_SMS`、`QUERY_ALL_PACKAGES`（严守「运行离线 · 业务在线 · 最小权限」原则）。
- `AnchorAutofillUnlockActivity` 以 `android:exported="false"`、`android:excludeFromRecents="true"`、`android:theme="@android:style/Theme.Translucent.NoTitleBar"` 注册，**零新增权限**。

---

## 三、`< 10 MB` AutofillService StrongBox 密钥隔离数据流

1. 主 App 解锁后，在 Rust 核心层使用已解封的 `DEK` 与 `vault.meta.json` 的 16 字节 `hkdf_salt`（`salt_hex` 原始字节）执行 `HKDF-SHA256(DEK, hkdf_salt, info = "av.v1.autofill")` 派生 32 字节 `autofill_index_key`（对应 C-ABI v2 第 9 符号 `av_autofill_derive_index_key_salted(ikm, 32, salt, 16, out, 32)`，与桌面 `VaultMasterKeys::derive_autofill_key(&secrets.hkdf_salt)` 及 `anchor-mobile-ffi` 域常量逐字节一致；`salt_len == 0` 退化为无盐 `av_autofill_derive_index_key`）。
2. 主 App 通过 `syncAutofillIndex(dek, hkdfSalt, vaultId, autofillIndexEnc)` 将脱敏轻量索引交由 Kotlin 插件使用 `AndroidKeyStore`（优先 `setIsStrongBoxBacked(true)`）加密写入应用私有 `no_backup` 目录；路由层 `syncAutofillIndex` 提供 `hkdfSaltB64` 时走带盐派生，缺省/空白时走无盐 `av_autofill_derive_index_key`。
3. 当系统唤起 `AnchorAutofillService.onFillRequest()` 时，扩展进程仅解包轻量索引匹配域名并弹出候选列表（峰值内存 `< 10 MB`），用户点选后再经 `BiometricPrompt` 授权按需向主金库请求单条凭据，彻底消除 OOM 与进程常驻风险。

---

## 四、JNI 落位与 C-ABI v2 9 导出符号对齐

- **原生壳目录**：`apps/mobile/android-native/`
  - C99 JNI 胶水：`apps/mobile/android-native/jni/anchor_mobile_jni.c`（包含 `crates/anchor-mobile-ffi/include/anchor_mobile_ffi.h` 与 NDK `jni.h`，`-std=c99 -Wall -Wextra -Werror` 实编通过）。
  - Kotlin：`apps/mobile/android-native/src/main/kotlin/local/anchorvault/mobile/` 下 `AnchorNativeCrypto.kt`、`AnchorStrongBoxKeystore.kt`、`AnchorAndroidPlugin.kt`、`AnchorAutofillService.kt`、`AnchorAndroidCommandRouter.kt`、`AnchorAutofillUnlockActivity.kt`。
  - 清单与配置：`apps/mobile/android-native/AndroidManifest.xml`、`apps/mobile/android-native/res/xml/autofill_service_config.xml`。
  - Gradle/CMake 装配：`settings.gradle.kts`、`build.gradle.kts`、`gradle.properties`、`jni/CMakeLists.txt`（`compileSdk = 36`、`minSdk = 28`、`targetSdk = 36`、`ndkVersion = "30.0.16248370"`、`-Wl,-z,max-page-size=16384`、`-Wl,-z,common-page-size=16384`、`packaging.jniLibs.useLegacyPackaging = false`）。
  - 共享库加载：`System.loadLibrary("anchor_mobile_ffi")`（CMake 将 `anchor_mobile_jni.c` 与 Rust `libanchor_mobile_ffi.a` 静态库链接为单一 `libanchor_mobile_ffi.so`，3/3 `PT_LOAD` `Align >= 0x4000`）。
- **C-ABI v2 9 符号**：`av_mobile_ffi_version`（返回 `2`）、`av_autofill_query_domain_json`、`av_autofill_derive_index_key`、`av_autofill_derive_index_key_salted`、`av_shamir_split_json`、`av_shamir_recover_json`、`av_privacy_decode_sd_jwt_json`、`av_delta_verify_envelope`、`av_mobile_free_buffer`。
- **JNI 符号映射**：`Java_local_anchorvault_mobile_AnchorNativeCrypto_nativeFfiVersion` / `...nativeDeriveAutofillIndexKey` / `...nativeDeriveAutofillIndexKeySalted` / `...nativeQueryDomainJson` / `...nativeDeltaVerifyEnvelope` / `...nativeShamirSplitJson` / `...nativeShamirRecoverJson` / `...nativePrivacyDecodeSdJwtJson`；所有 Rust 返回缓冲区经 `av_mobile_free_buffer` 原地零化释放，JNI 输入副本经 `volatile` 指针清零后再 `free`。
- **前端桥接加性方法**：`AnchorAndroidPlugin` 在 8 个 `KOTLIN_PLUGIN_METHODS` 之外同步暴露 `shamirSplit`、`shamirRecover`、`decodeSdJwt`，直接转调 `AnchorNativeCrypto`；JSON 路由入口为 `dispatchCommand(command, payloadJson)` / `dispatchCommandAsync(command, payloadJson, onResult)`。
- **带盐互通约束**：`syncAutofillIndex` 生产路径必须使用 16 字节 `hkdf_salt`；`salt_len == 0` 仅用于兼容旧无盐路径，不得用于生产 `autofill_index.enc`。空盐/带盐输出与桌面 `core/crypto.rs::derive_domain_key`、RFC 5869 手算逐字节一致（由 `crates/anchor-mobile-ffi/tests/ffi_v2_interop.rs` 实证）。

---

## 五、11 条 `plugin:anchor-android|*` JSON 请求/响应字段契约（`AnchorAndroidCommandRouter.kt`）

> 统一错误形状：`{ "ok": false, "code": "unknown_command" | "invalid_payload" | "invalid_argument" | "command_failed", "message": "..." }`。非法参数、畸形 JSON、未知命令与原生失败一律 Fail-Closed，错误消息不回显敏感入参。

| # | 命令 | 请求 JSON 字段（逐字段对齐前端 invoke） | 响应 JSON 字段 |
|---|---|---|---|
| 1 | `requestBiometricUnlock` | `{}`（可省略/空串） | `{ ok: boolean, mode: "android_biometric_prompt", reason?: string }`；异步未决时同步入口返回 `{ ok: false, mode: "android_biometric_prompt", reason: "biometric_prompt_pending" }` |
| 2 | `setFlagSecure` | `{ enabled: boolean }` | `{ ok: boolean, enabled: boolean }` |
| 3 | `writeSensitiveClipboard` | `{ text: string, ttlSeconds?: number(1..86400), label?: string }` | `{ ok: true }`（插件强制 `EXTRA_IS_SENSITIVE = true`） |
| 4 | `wipeSensitiveClipboard` | `{ reason?: string }`（缺省 `lock_or_mask`） | `{ ok: true }` |
| 5 | `syncAutofillIndex` | `{ vaultId: string, indexBlobB64: string, dekB64: string(32B base64), hkdfSaltB64?: string(16B base64) }` | `{ ok: boolean, keystoreBackend: "strongbox" \| "tee_fallback" \| "unknown" }` |
| 6 | `updateCountdownNotification` | `{ active: boolean, title?: string, remainingSeconds?: number(0..86400), totalSeconds?: number(0..86400) }` | `{ ok: boolean, active: boolean, remainingSeconds: number }`（非活跃归零并取消通知） |
| 7 | `getSystemVpnStatus` | `{}`（可省略） | `{ active: boolean, transport: "tun_vpn" \| "none", source: "android_connectivity_manager" }` |
| 8 | `openQrScanner` | `{ rawPayload: string(1..8192) }` | `otpauth`：`{ kind: "otpauth", type: "totp" \| "hotp", label, algorithm, digits, secret, issuer?, period? \| counter? }`；`wifi`：`{ kind: "wifi", ssid, security: "WPA" \| "WEP" \| "NOPASS" \| "SAE", hidden, password? }` |
| 9 | `shamirSplit` | `{ secretB64: string, threshold: number, totalShares: number, vaultPrefix?: string }`（`mobileR6Bridge.ts` 发送 `vaultPrefix`；兼容别名 `vaultIdPrefix`，缺省 `"vault"`） | `ShamirSplitResponse`：`{ version, threshold, total_shares, vault_id_prefix, shares: ShamirShareDto[] }`，`ShamirShareDto = { version, threshold, total_shares, share_index, vault_id_prefix, share_b64, paper_card, sha256_hex }` |
| 10 | `shamirRecover` | `{ sharesB64: string[] }`（1..16 条，trim 后非空；封装为 `{"shares_b64":[...]}` 调原生） | `{ secret_b64: string, secret_len: number, share_count: number, threshold: number, total_shares: number }`（`threshold/total_shares` 从纸卡文本或 AVSH `share_b64` 头推导，无法推导时为 `0`） |
| 11 | `decodeSdJwt` | `{ token: string(<=256 KiB UTF-8) }` | `PrivacyDecodeSdJwtResponse` 原样透传：`issuer_header, issuer_payload, disclosures: SdJwtDisclosureDto[] (index, digest_b64u, matched, salt, claim_name?, claim_value), expected_digests[], unmatched_digests[], matched_disclosure_count, unmatched_disclosure_count, all_disclosures_matched, all_digests_matched, key_binding_present, key_binding_header?, key_binding_payload?, sd_alg, signature_checked: false` |

### 前端逐字段对照要点

- `shamirSplitMobile`（`mobileR6Bridge.ts:105-110`）发送 `secretB64 / threshold / totalShares / vaultPrefix`；响应读取 `res.shares`（`ShamirSplitResponse.shares`），路由校验 `shares.length == totalShares` 且每条含非空 `share_b64` / `paper_card`。
- `shamirRecoverMobile`（`mobileR6Bridge.ts:130-132`）发送 `sharesB64`；`MobileR6CapabilitiesSheet.svelte:209` 读取 `res.result.threshold` 与 `res.result.share_count`，`ipcTypes.ts::ShamirRecoverResponse` 还声明 `secret_b64 / total_shares`，故路由在工单三字段之上补全 `threshold / total_shares`（原生 C-ABI 仅返回秘密字节）。
- `decodeSdJwtMobile`（`mobileR6Bridge.ts:331-333`）发送 `token`；响应字段与 `PrivacyDecodeSdJwtResponse` 逐字段一致，`signature_checked` 强制为 `false`（若宿主返回 `true` 则 `command_failed` 拒收）。
- 所有敏感 `ByteArray`（`secret / dek / salt / blob / recovered`）在 `finally` 中 `Arrays.fill(..., 0)`；`secretB64` 非法 Base64、阈值越界、空 `sharesB64`、空 `token` 均返回 `invalid_argument`。

---

## 六、`AUTOFILL_UNLOCK` 鉴权握手契约（`AnchorAutofillUnlockActivity.kt`）

- **Action**：`local.anchorvault.mobile.action.AUTOFILL_UNLOCK`（`AnchorAutofillService.AUTH_HANDOFF_ACTION`）。
- **Intent Extras（全部必填，任一缺失/超限 → `RESULT_CANCELED` + `finish()`）**：
  - `local.anchorvault.mobile.extra.ENTITY_ID`：String，`1..256` 字符，目标单条索引条目的 `entity_id`；
  - `local.anchorvault.mobile.extra.DOMAIN`：String，`1..512` 字符，小写域名（与索引条目的 `domain` 复核一致）；
  - `local.anchorvault.mobile.extra.AUTOFILL_IDS`：`ArrayList<AutofillId>`，`1..32` 项，来自 `AssistStructure` 文本字段。排序约定：username/email 提示字段在前、password 提示字段在后、其余文本字段居中。Activity 映射：`size >= 2` → `[0] = username`、`[1] = password`；`size == 1` → 优先 `password`，否则 `username`。
- **安全约束**：
  1. `onCreate` 第一条语句设置 `WindowManager.LayoutParams.FLAG_SECURE`；
  2. 仅 `BiometricManager.Authenticators.BIOMETRIC_STRONG`（Class 3），`canAuthenticate != BIOMETRIC_SUCCESS` 直接取消；`AuthenticationResult.authenticationType != AUTHENTICATION_RESULT_TYPE_BIOMETRIC` 同样取消；
  3. 鉴权通过后才解封 `autofill_index_key`（32B）与 `autofill_index.enc`，调用 `AnchorNativeCrypto.queryDomainJson(blob, vaultId, key, domain)`；
  4. 精确按 `entity_id` 筛选：零匹配或重复 `entity_id` 一律 Fail-Closed；仅构造**单条** `Dataset`（`Field.Builder().setValue(AutofillValue.forText(...))`）写入 `Intent().putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, dataset)` 并 `RESULT_OK`，绝不批量泄漏同域其他条目；
  5. `finally` 中 `Arrays.fill(key, 0)` / `Arrays.fill(blob, 0)`；鉴权取消/失败/解析异常一律 `RESULT_CANCELED` 并清空状态引用。
- **清单注册**：`android:exported="false"` + `android:excludeFromRecents="true"` + `android:theme="@android:style/Theme.Translucent.NoTitleBar"`，外部应用无法直接唤起。

---

## 七、Gradle/CMake 16 KB 装配与验证口径

- **Gradle Library**：`apps/mobile/android-native/` 为独立 Android Library 工程（`com.android.library 8.10.1` + `org.jetbrains.kotlin.android 2.2.10`，`namespace = "local.anchorvault.mobile"`，`compileSdk = 36`，`minSdk = 28`，`targetSdk = 36`，`ndkVersion = "30.0.16248370"`，Java/Kotlin target 17）。
- **16 KB 页对齐**：`jni/CMakeLists.txt` 对 `anchor_mobile_ffi` 施加 `-std=c99 -Wall -Wextra -Werror` 与 `-Wl,-z,max-page-size=16384 -Wl,-z,common-page-size=16384`；`packaging.jniLibs.useLegacyPackaging = false` 保持 `.so` 在 APK 中未压缩对齐；`-DANDROID_SUPPORT_FLEXIBLE_PAGE_SIZES=ON` 由 Gradle 传入。
- **Rust 静态库接线**：CMake 将 `anchor_mobile_jni.c` 与预编译 `libanchor_mobile_ffi.a`（`crates/anchor-mobile-ffi` 的 `staticlib` 产物）链接为单一 `libanchor_mobile_ffi.so`；可通过 `-DanchorMobileFfiStaticlib=...` / 环境变量 `ANCHOR_MOBILE_FFI_STATICLIB` 或默认 `target/<triple>/release/libanchor_mobile_ffi.a` 自动探测。
- **宿主机已验证（Windows）**：6 个 Kotlin 主源码对 `platforms/android-36/android.jar` 以 `K2JVMCompiler` 编译 0 errors / 0 warnings；`AnchorCommandRouterContractTest` 纯 JVM 实跑覆盖 11 条命令与反例；NDK r30 `aarch64-linux-android35-clang -c -std=c99 -Wall -Wextra -Werror` 复编 `jni/anchor_mobile_jni.c` 通过。
- **后续已销账转绿（2026-12-21 ~ 12-29 · 详见文末 `v4.3.2` 附录）**：双 ABI Gradle/AGP + CMake 16 KB 联编、`:demo-harness` Release APK（`5,143,079 B`、`zipalign -c -P 16`、5 权限）、`google_apis_ps16k` 无头 AVD 运行态（`:autofill TOTAL PSS = 7,228 KB < 10 MiB`）、12 组 JVM 契约/负向矩阵与远端 `android-16kb-gate.yml` CI 已全绿 PASS。
- **仍维持 `UNVERIFIED (Real Machine Required)`**：物理 ARM64 `PAGESIZE=16384` 真机、物理 `StrongBox`（当前 `.setUserAuthenticationRequired(false)` 走应用层门控）、已录入 `BIOMETRIC_STRONG`、`ProgressStyle`、CameraX 与真机 `AutofillService` 系统绑定流量（距 2027-02-01 死线余 34 天）。

---
<!-- ANDROID_CONTRACT_V432_DELTA -->
## 附录 · v2.6.0（M05 v4.3.2）实装校准与安全边界（2026-12-29 · `206e2e2` · `RD-20261229-01`）

1. **N1 两步登录防明文填密与 `webScheme == null` Fail-Closed（`WO-GA-S0-02` 已合流）**：
   - `AnchorAutofillService.kt` 已透传 `AutofillFieldKind`（`EXTRA_AUTOFILL_KINDS`）至 `AnchorAutofillUnlockActivity.kt`；
   - 拆分纯 Kotlin 规划器 `AnchorAutofillFillPlanner`：单栏 `USERNAME` 仅填账号严禁回退密码、`OTHER` 绝不填密；`AnchorAutofillSecurityPolicy.kt` 对全宿主 `webScheme == null` 与明文 `http://` 一律 Fail-Closed 拒填（由 **12 组 JVM 单测** 与远端 `android-16kb-gate.yml` 锁定）。
2. **`androidBridge.ts` 7 处真实 `invoke` 与 Fail-Closed**：
   - 已移除无原生插件时的短路 `{ ok: true }` 假成功，全部 11 条 `KOTLIN_PLUGIN_METHODS` 在原生环境下真实走 `invoke(...)`，插件不可用时严格 Fail-Closed；纯浏览器预览态显式标明 `LOCAL ONLY`。
3. **诚实硬边界**：
   - `AnchorStrongBoxKeystore.kt::generateKey()` 现阶段保持 `.setUserAuthenticationRequired(false)`（生物识别门控位于 Activity / `BiometricPrompt` 应用层），硬件级 `CryptoObject` 绑定排入 2027-02-01 死线后真机回归窗；
   - 物理 ARM64 `PAGESIZE=16384`、物理 `StrongBox` 与 120Hz 真机手势继续诚实维持 `UNVERIFIED`。
