# Anchor Vault Mobile · Android 16 Kotlin 原生桥接契约清单（v4.0 Final）

> **边界声明（LOCAL / DEVICE ONLY）**：当前 Svelte 5 前端仓与 `src/mobile/native/androidBridge.ts` 完整实现业务闭环、DOM 遥测与本地降级仿真；真机 APK 打包时由 Tauri 2.0 Mobile (`src-tauri/gen/android`) 的 Kotlin Plugin (`AnchorAndroidPlugin.kt`) 承接以下 6 组原生方法，实现 100% 零歧义对接。

---

## 一、Kotlin Plugin 命令映射表（与 `KOTLIN_PLUGIN_METHODS` 逐字一致）

| # | 前端方法 (`androidBridge.ts`) | Tauri Mobile 命令标识 | Android 16 原生 API | 关键安全约束 |
|---|---|---|---|---|
| 1 | `requestBiometricUnlock()` | `plugin:anchor-android\|requestBiometricUnlock` | `BiometricPrompt` (`BIOMETRIC_STRONG`) | 仅接受 Class 3 强生物识别；解封 `StrongBox` 包装的会话密钥；失败回退主口令与持久化指数退避。 |
| 2 | `setFlagSecure(enabled)` | `plugin:anchor-android\|setFlagSecure` | `WindowManager.LayoutParams.FLAG_SECURE` | 主线程切换窗口标志；开启后系统截屏、录屏及最近任务缩略图自动黑屏。 |
| 3 | `copySensitiveToClipboard()` / `wipeSensitiveClipboard()` | `plugin:anchor-android\|writeSensitiveClipboard` / `wipeSensitiveClipboard` | `ClipboardManager` + `ClipDescription.EXTRA_IS_SENSITIVE = true` | 写入前二次校验非全防窥态；到期或锁屏调用 `clearPrimaryClip()` 物理清空系统剪贴板。 |
| 4 | `syncAutofillLightweightIndex()` | `plugin:anchor-android\|syncAutofillIndex` | `AutofillService` + `AndroidKeyStore` (`StrongBox`) | **严禁在 `AutofillService` 进程跑 64 MiB Argon2id**；主进程通过 `HKDF-SHA256(DEK, "av.v1.autofill")` 派生独立子密钥封存轻量索引（桌面与 FFI 单一真源域常量），保持扩展峰值内存 `< 10 MB`。 |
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

1. 主 App 解锁后，在 Rust 核心层使用已解封的 `DEK` 执行 `HKDF-SHA256(DEK, info = "av.v1.autofill")` 派生 32 字节 `autofill_index_key`（与桌面真源及 `anchor-mobile-ffi` 域常量严格一致）。
2. 主 App 通过 `syncAutofillIndex` 将脱敏轻量索引（仅含 `itemId / domain / displayName / maskedHint`，不含明文口令与 24 词）交由 Kotlin 插件使用 `AndroidKeyStore`（优先 `setIsStrongBoxBacked(true)`）加密写入应用私有 `no_backup` 目录。
3. 当系统唤起 `AnchorAutofillService.onFillRequest()` 时，扩展进程仅解包轻量索引匹配域名并弹出候选列表（峰值内存 `< 10 MB`），用户点选后再经 `BiometricPrompt` 授权按需向主金库请求单条凭据，彻底消除 OOM 与进程常驻风险。
