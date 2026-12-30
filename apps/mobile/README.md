# Anchor Vault Mobile（`apps/mobile/`）

Wave R7 起，移动端前端与双端原生桥接壳收编进同一仓库：

- **前端单仓**：`apps/mobile/src/`（Svelte 5 Runes + TypeScript Strict + Vite 6）
- **共享前端内核**：复用桌面仓 `src/lib/`（通过 `@shared` / `@anchor/shared-tokens` / `@anchor/shared-ui` 别名，无平行拷贝）
- **共享原生内核（C-ABI v2）**：`crates/anchor-mobile-ffi`（9 个导出符号，C99 头文件为唯一真源）
- **双端原生壳**：`apps/mobile/android-native/`（Android 16 Kotlin/JNI）与 `apps/mobile/ios-native/`（iOS Swift AutoFill 扩展）

> **诚实边界（2026-12-29 · `v2.6.0` 对齐 `M05 v4.3.2`）**：Android 16 双 ABI Gradle/AGP + CMake 16 KB 联编、`:demo-harness` Release APK（`5,143,079 B`、`zipalign -c -P 16`、5 权限）、`google_apis_ps16k` 无头 AVD（`:autofill TOTAL PSS = 7,228 KB < 10 MiB`）、12 组 JVM 契约/负向单测与远端 `android-16kb-gate.yml` CI **均已验绿 PASS**；**物理 ARM64 16 KB 真机 / 物理 StrongBox / 已录入 `BIOMETRIC_STRONG` 实测（距 2027-02-01 死线余 34 天）以及 iOS Swift 编译 / Xcode / iOS 真机运行仍维持 `UNVERIFIED`**，不得以浏览器预览或模拟器冒充真机 PASS。

---

## 一、目录结构

| 路径 | 职责 |
| :--- | :--- |
| `src/App.svelte` / `src/main.ts` | 移动端入口：3+1 药丸底坞（`此刻 / 卡包 / 收件` + `+` 速录）、冷启 / 锁屏、隐私幕布、L2 磁吸抽屉栈 |
| `src/mobile/now/` | 此刻首页、钱包卡扇、实时事件胶囊 |
| `src/mobile/vault/` | 卡包目录 / 账本 / 关联视图、凭据卡片、恢复工具箱、重绑抽屉 |
| `src/mobile/mail/` | 收件箱与邮件只读阅读抽屉 |
| `src/mobile/overview/` | 资产总览、安全雷达、Wi-Fi 二维码、R6 能力面板 |
| `src/mobile/native/androidBridge.ts` | Android 16 原生桥接契约（`KOTLIN_PLUGIN_METHODS`）、触觉 / 剪贴板租约 / 遥测，非 Tauri 运行时走 `local_preview` |
| `src/mobile/native/mobileR6Bridge.ts` | Wave R7 移动 R6 轻量能力桥接：Passkey 只读、Shamir 纸卡分片 / 复原、Travel Mode、SD-JWT 只读查验 |
| `android-native/` | Android 16（API 36）Kotlin/JNI 原生壳：`jni/anchor_mobile_jni.c`、`AnchorNativeCrypto.kt`、`AnchorStrongBoxKeystore.kt`、`AnchorAndroidPlugin.kt`、`AnchorAutofillService.kt`、`AndroidManifest.xml`、`res/xml/autofill_service_config.xml` |
| `ios-native/` | iOS Swift AutoFill 原生壳：`Package.swift`、`CAnchorMobileFfi` 模块、`AnchorMobileCore`、`AnchorAutoFillExtension`、`AnchorIosPlugin`（详见 `ios-native/README.md`） |
| `docs/ANDROID16_KOTLIN_BRIDGE_CONTRACT.md` | Android 16 Kotlin 桥接契约清单（Wave R7-02A 落位，配套 `android-native/`） |

### 前端约束（保持不变）

- **3+1 药丸底坞**：左侧 3 个主核页签（`此刻 / 卡包 / 收件`）+ 右侧独立 `+` 速录按钮（扇形 4 项快捷直达）。
- **单源别名**（`apps/mobile/vite.config.ts`）：`@shared` → `../../src/lib`、`@mobile` → `src/mobile`、`@anchor/shared-tokens`、`@anchor/shared-ui`。
- **零本地明文存储 / 零直连外网**：`apps/mobile/src/**` 中 `localStorage` / `sessionStorage` / `fetch` / `XMLHttpRequest` / `WebSocket` 均为 `0` 命中；预览态仅做本地降级仿真并写 `data-*` 遥测，不模拟高敏密码学成功。
- **根脚本承载移动端命令**（`apps/mobile/` 不再单独持有 `package.json`）。

---

## 二、命令（在仓库根目录执行）

| 命令 | 说明 |
| :--- | :--- |
| `pnpm run mobile:dev` | `vite --config apps/mobile/vite.config.ts`（端口 `4175`，`strictPort`） |
| `pnpm run mobile:build` | `vite build --config apps/mobile/vite.config.ts`（输出 `apps/mobile/dist/`） |
| `pnpm run mobile:check` | `svelte-check --tsconfig ./apps/mobile/tsconfig.json` |
| `pnpm run ux:check:mobile` | `node apps/mobile/scripts/verify-mobile-ux.mjs`（64 档静态红线 + 三巨石体量帽：`MobileOverlays < 8 KB`、`MobileRegisterSheet < 14 KB`、`AccountDetailSheet < 18 KB`） |
| `pwsh -File scripts/verify-android-16kb.ps1` | Android 16KB 门禁：交叉编译 `anchor-mobile-ffi` 并用 `llvm-readelf -l` 断言 3/3 `PT_LOAD` `Align >= 0x4000`；`llvm-nm -D` 核对 9/9 导出符号（需 NDK r30） |
| `clang -fsyntax-only -std=c99 -Wall -Wextra -Werror apps/mobile/ios-native/Sources/CAnchorMobileFfi/include/anchor_mobile_ffi_bridge.h` | iOS 桥接头 C99 语法校验（Windows 宿主用 NDK r30 `clang` 实跑 `EXIT=0`；Swift 编译仍需 macOS + Xcode） |

---

## 三、共享原生内核 `crates/anchor-mobile-ffi`（C-ABI v2 · 9 符号）

- 头文件唯一真源：`crates/anchor-mobile-ffi/include/anchor_mobile_ffi.h`（Android JNI 与 iOS Swift 均直接引用，不复制声明）。
- `av_mobile_ffi_version() == 2`，v1 的 4 个符号签名与语义 100% 向后兼容。
- 零 Tauri、零 SQLCipher/本地 SQL 引擎、零口令 KDF（Argon2id）、零网络库依赖。
- 9 个导出符号：
  1. `av_mobile_ffi_version`
  2. `av_autofill_derive_index_key`
  3. `av_autofill_derive_index_key_salted`（对齐桌面 `hkdf_salt` 的 HKDF-SHA256，`info = "av.v1.autofill"`）
  4. `av_autofill_query_domain_json`（零 Argon2id 解密 `autofill_index.enc` + 域名标签边界匹配）
  5. `av_delta_verify_envelope`
  6. `av_shamir_split_json`
  7. `av_shamir_recover_json`
  8. `av_privacy_decode_sd_jwt_json`（只读披露解码，不验签）
  9. `av_mobile_free_buffer`（释放前原地零化；所有 Rust 输出缓冲区必须配对调用）
- 全仓 `# ALLOW_V4_NET:` 精确守恒 **`11/11`**，移动端目录零新增出网点。

---

## 四、Android 原生壳（`apps/mobile/android-native/`）

- **落位**：Android 16（API 36）Kotlin + C99 JNI 胶水；`System.loadLibrary("anchor_mobile_ffi")`。
- **密钥与索引隔离**：`AndroidKeyStore` AES-256-GCM 封存 32B `autofill_index_key` 与 `autofill_index.enc`（`<= 10 MiB`）到 `noBackupFilesDir`；优先 `setIsStrongBoxBacked(true)`，`StrongBoxUnavailableException` 时降级 TEE 并记录后端标识。
- **AutoFill 服务**：`< 10 MB` 预算、零 Argon2id / 零 SQLite / 零网络，仅构建只读鉴权数据集，不直接写入口令。
- **最小权限**：`AndroidManifest.xml` 仅 5 项（`USE_BIOMETRIC`、`POST_NOTIFICATIONS`、`ACCESS_NETWORK_STATE`、`CAMERA`、`VIBRATE`）。
- **已在本机验证**：`jni/anchor_mobile_jni.c` 用 NDK r30 `clang -c -std=c99 -Wall -Wextra -Werror` 编译通过；4 个 Kotlin 源经 `android-36/android.jar` + Kotlin 2.2.10 编译器类型检查通过（详见 `android-native/README.md`）。
- **未验证**：Gradle 模块装配、APK 打包与 Android 16 真机/模拟器行为（StrongBox、`BiometricPrompt`、API 36 `ProgressStyle`、CameraX 接线）— `UNVERIFIED on Windows host`。

---

## 五、iOS 原生壳（`apps/mobile/ios-native/`）

- **落位**：SwiftPM 描述的 Swift AutoFill 扩展壳（`ASCredentialProviderViewController`）+ 宿主插件壳（`AnchorIosPlugin`）+ 共享内核桥接（`AnchorMobileCore`）。
- **Keychain / App Group**：仅 `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`（零 iCloud Keychain 同步），可选 `.biometryCurrentSet`；App Group `group.local.anchorvault.shared` 原子读写 `autofill_index.enc`（硬限 `<= 10 MiB`）与 `vault_id.txt`（Data Protection `.completeFileProtectionUnlessOpen` / `.completeFileProtection`）。
- **AutoFill 扩展**：`< 10 MB` 预算、零网络 / 零 Argon2id / 零 SQLite3；仅展示脱敏候选，点选并 `LAContext` 生物识别通过后才返回单条凭据并清空缓冲；取消 / 失败统一 `cancelRequest(withError:)`。
- **已在本机验证**：NDK r30 `clang -fsyntax-only -std=c99 -Wall -Wextra -Werror` 校验头文件桥接；静态脚本核对 9/9 符号绑定 + `av_mobile_free_buffer` 配对 + 禁用 API 零命中；`Info.plist` / entitlements XML 解析通过（详见 `ios-native/README.md`）。
- **未验证**：**Swift 编译、SwiftPM / Xcode 装配、Face ID、Keychain、App Group 与 AutoFill 真机行为 — `UNVERIFIED on Windows host (macOS + Xcode Required)`**。

---

## 六、诚实边界清单

| 项 | 状态 |
| :--- | :--- |
| `apps/mobile/src` 浏览器预览（`vite`） | LOCAL PREVIEW（不冒充原生 PASS） |
| Android JNI C99 编译 / Kotlin 宿主机类型检查 | 已在 Windows 宿主实跑通过（见 `android-native/README.md`） |
| Android Gradle/CMake 双 ABI 16KB + `:demo-harness` Release APK (`5.14 MB`) + `ps16k` AVD (`7,228 KB`) + 12 组 JVM + 远端 CI | **PASS**（详见 `android-native/README.md`） |
| Android 16 物理 ARM64 真机 (`PAGESIZE=16384`) / 物理 StrongBox / 120Hz 手势 | **UNVERIFIED (Real Machine Required · 2027-02-01 死线前销账)** |
| iOS 桥接头 C99 语法 / 静态红线 / XML 校验 | 已在 Windows 宿主实跑通过 |
| iOS Swift 编译 / Xcode 打包 / 真机 Face ID / AutoFill | UNVERIFIED on Windows host (macOS + Xcode Required) |
| 全仓 `# ALLOW_V4_NET:` | 11/11（移动端 0 新增） |
| 桌面端 `pnpm run check` / `pnpm run build` / `cargo test --workspace` | 另行由桌面切片在干净宿主机验证 |
