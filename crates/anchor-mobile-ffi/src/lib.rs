//! Anchor Vault Wave R3-4 · 移动端共享纯 Rust 加密内核与稳定 C-ABI 接缝。
//!
//! 架构红线：
//! * **零 Tauri、零 SQLCipher/rusqlite、零 Argon2id、零网络库依赖**；
//! * 作为 `autofill_index.enc` 二进制编解码与域名安全边界匹配的**唯一真源（SSOT）**，
//!   桌面 `src-tauri` 直接依赖本 crate 并透传导出，杜绝双份平行解析器；
//! * 提供纯 Rust `.avdelta` 验签/解密校验器与 `panic::catch_unwind` + `zeroize` 加固的 C-ABI 符号，
//!   供 Android 16 JNI / iOS Swift Credential Provider 直接消费。

pub mod autofill;
pub mod delta_verify;
pub mod ffi;
pub mod hkdf_derive;
pub mod sd_jwt;
pub mod shamir;

use thiserror::Error;

/// `anchor-mobile-ffi` 独立错误枚举（不依赖桌面 `IpcError`）。
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum MobileFfiError {
    #[error("参数非法: {0}")]
    InvalidArgument(String),
    #[error("体积超出安全上限: {0}")]
    SizeLimitExceeded(String),
    #[error("验签或解密失败: {0}")]
    AuthOrDecryptFailed(String),
    #[error("格式或编码非法: {0}")]
    FormatError(String),
}
