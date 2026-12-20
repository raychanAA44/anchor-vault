//! Android 16KB 内存页对齐链接参数（Google Play 2027-02-01 硬门禁）。
//!
//! 仅在 Android 目标上注入 `-Wl,-z,max-page-size=16384`，保证 `libanchor_mobile_ffi.so`
//! 的每个 `PT_LOAD` 段按 16KB 对齐；宿主机 Windows/Linux 构建不附加额外链接参数。

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("android") {
        println!("cargo:rustc-link-arg=-Wl,-z,max-page-size=16384");
    }
}
