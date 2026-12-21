# Anchor Vault Mobile · Android 16 Kotlin 原生桥接契约清单（v4.0 Final）

> **边界声明（LOCAL / DEVICE ONLY）**：当前 Svelte 5 前端仓与 `src/mobile/native/androidBridge.ts` 完整实现业务闭环、DOM 遥测与本地降级仿真；真机 APK 打包时由 Tauri 2.0 Mobile (`src-tauri/gen/android`) 的 Kotlin Plugin (`AnchorAndroidPlugin.kt`) 承接以下 6 组原生方法，实现 100% 零歧义对接。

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

---

## 二、AndroidManifest 最小权限声明（零冗余权限）

```xml
<uses-permission android:name="android.permission.USE_BIOMETRIC" />
<uses-permission android:name="android.permission.POST_NOTIFICATIONS" />
<uses-permission android:name="android.permission.ACCESS_NETWORK_STATE" />
<uses-permission android:name="android.permission.CAMERA" />
<uses-permission android:name="android.permission.VIBRATE" />
```

- **明确禁止申请**：`READ_EXTERNAL_STORAGE`、`ACCESS_FINE_LOCATION`、`READ_SMS`、`QUERY_ALL_PACKAGES`（严守「运行离线 · 业务在线 · 最小权限」原则）。

---

## 三、`< 10 MB` AutofillService StrongBox 密钥隔离数据流

1. 主 App 解锁后，在 Rust 核心层使用已解封的 `DEK` 与 `vault.meta.json` 的 16 字节 `hkdf_salt`（`salt_hex` 原始字节）执行 `HKDF-SHA256(DEK, hkdf_salt, info = "av.v1.autofill")` 派生 32 字节 `autofill_index_key`（对应 C-ABI v2 第 9 符号 `av_autofill_derive_index_key_salted(ikm, 32, salt, 16, out, 32)`，与桌面 `VaultMasterKeys::derive_autofill_key(&secrets.hkdf_salt)` 及 `anchor-mobile-ffi` 域常量逐字节一致；`salt_len == 0` 退化为无盐 `av_autofill_derive_index_key`）。
2. 主 App 通过 `syncAutofillIndex(dek, hkdfSalt, vaultId, autofillIndexEnc)` 将脱敏轻量索引（仅含 `itemId / domain / displayName / maskedHint`，不含明文口令与 24 词）交由 Kotlin 插件使用 `AndroidKeyStore`（优先 `setIsStrongBoxBacked(true)`）加密写入应用私有 `no_backup` 目录。
3. 当系统唤起 `AnchorAutofillService.onFillRequest()` 时，扩展进程仅解包轻量索引匹配域名并弹出候选列表（峰值内存 `< 10 MB`），用户点选后再经 `BiometricPrompt` 授权按需向主金库请求单条凭据，彻底消除 OOM 与进程常驻风险。

---

## 四、JNI 落位与 C-ABI v2 9 导出符号对齐

- **原生壳目录**：`apps/mobile/android-native/`
  - C99 JNI 胶水：`apps/mobile/android-native/jni/anchor_mobile_jni.c`（包含 `crates/anchor-mobile-ffi/include/anchor_mobile_ffi.h` 与 NDK `jni.h`，`-std=c99 -Wall -Wextra -Werror` 实编通过）。
  - Kotlin：`apps/mobile/android-native/src/main/kotlin/local/anchorvault/mobile/` 下 `AnchorNativeCrypto.kt`、`AnchorStrongBoxKeystore.kt`、`AnchorAndroidPlugin.kt`、`AnchorAutofillService.kt`。
  - 清单与配置：`apps/mobile/android-native/AndroidManifest.xml`、`apps/mobile/android-native/res/xml/autofill_service_config.xml`。
  - 共享库加载：`System.loadLibrary("anchor_mobile_ffi")`（产物 `libanchor_mobile_ffi.so`，3/3 `PT_LOAD` `Align >= 0x4000`）。
- **C-ABI v2 9 符号**：`av_mobile_ffi_version`（返回 `2`）、`av_autofill_query_domain_json`、`av_autofill_derive_index_key`、`av_autofill_derive_index_key_salted`、`av_shamir_split_json`、`av_shamir_recover_json`、`av_privacy_decode_sd_jwt_json`、`av_delta_verify_envelope`、`av_mobile_free_buffer`。
- **JNI 符号映射**：`Java_local_anchorvault_mobile_AnchorNativeCrypto_nativeFfiVersion` / `...nativeDeriveAutofillIndexKey` / `...nativeDeriveAutofillIndexKeySalted` / `...nativeQueryDomainJson` / `...nativeDeltaVerifyEnvelope` / `...nativeShamirSplitJson` / `...nativeShamirRecoverJson` / `...nativePrivacyDecodeSdJwtJson`；所有 Rust 返回缓冲区经 `av_mobile_free_buffer` 原地零化释放，JNI 输入副本经 `volatile` 指针清零后再 `free`。
- **前端桥接加性方法**：`AnchorAndroidPlugin` 在 8 个 `KOTLIN_PLUGIN_METHODS` 之外同步暴露 `shamirSplit`、`shamirRecover`、`decodeSdJwt`，直接转调 `AnchorNativeCrypto`。
- **带盐互通约束**：`syncAutofillIndex` 必须使用 16 字节 `hkdf_salt`；`salt_len == 0` 仅用于兼容旧无盐路径，不得用于生产 `autofill_index.enc`。空盐/带盐输出与桌面 `core/crypto.rs::derive_domain_key`、RFC 5869 手算逐字节一致（由 `crates/anchor-mobile-ffi/tests/ffi_v2_interop.rs` 实证）。
