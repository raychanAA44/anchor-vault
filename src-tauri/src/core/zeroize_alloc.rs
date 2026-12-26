//! 全局释放清零分配器（WO-GA-S0-04 / G-08 防锁屏主进程堆明文残留）。
//!
//! 包装 `std::alloc::System`：在每次 `dealloc` 与 `realloc` 释放旧堆块前，强制以
//! `ptr::write_bytes(..., 0, size)` + `compiler_fence(Ordering::SeqCst)` 覆写归零，
//! 消除 Tauri IPC / `serde_json` / `rusqlite` / `wry` UTF-16 等临时缓冲在 `HeapFree`
//! 后的残留明文。零外部依赖、零锁竞争。

use std::alloc::{GlobalAlloc, Layout, System};
use std::ptr;
use std::sync::atomic::{compiler_fence, Ordering};

pub struct ZeroizingAllocator;

#[inline]
unsafe fn wipe_region(ptr: *mut u8, size: usize) {
    if !ptr.is_null() && size > 0 {
        // SAFETY: 调用方保证 `ptr` 在 `size` 字节范围内可写且尚未交还系统分配器。
        unsafe {
            ptr::write_bytes(ptr, 0, size);
        }
        compiler_fence(Ordering::SeqCst);
    }
}

// SAFETY: 完全委托 `std::alloc::System`，仅在归还底层堆块前对有效区间执行确定性清零。
unsafe impl GlobalAlloc for ZeroizingAllocator {
    #[inline]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { System.alloc(layout) }
    }

    #[inline]
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        unsafe { System.alloc_zeroed(layout) }
    }

    #[inline]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe {
            wipe_region(ptr, layout.size());
            System.dealloc(ptr, layout);
        }
    }

    #[inline]
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if new_size == 0 {
            unsafe {
                wipe_region(ptr, layout.size());
                System.dealloc(ptr, layout);
            }
            return ptr::null_mut();
        }
        let Ok(new_layout) = Layout::from_size_align(new_size, layout.align()) else {
            return ptr::null_mut();
        };
        let new_ptr = unsafe { System.alloc(new_layout) };
        if new_ptr.is_null() {
            return ptr::null_mut();
        }
        let copy_len = layout.size().min(new_size);
        if copy_len > 0 {
            unsafe {
                ptr::copy_nonoverlapping(ptr, new_ptr, copy_len);
            }
        }
        unsafe {
            wipe_region(ptr, layout.size());
            System.dealloc(ptr, layout);
        }
        new_ptr
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wipe_region_clears_utf8_and_utf16_secret_bytes() {
        let mut buf = b"AvGa250!CanaryPass#9_AVCANARYTOTP7742".to_vec();
        unsafe {
            wipe_region(buf.as_mut_ptr(), buf.len());
        }
        assert!(buf.iter().all(|&b| b == 0), "wipe_region must zero every byte");
    }

    #[test]
    fn zeroizing_allocator_alloc_realloc_dealloc_roundtrip() {
        let alloc = ZeroizingAllocator;
        let layout = Layout::from_size_align(64, 8).expect("valid layout");
        unsafe {
            let p = alloc.alloc(layout);
            assert!(!p.is_null());
            let secret = b"AvGa250!CanaryPass#9";
            ptr::copy_nonoverlapping(secret.as_ptr(), p, secret.len());

            let p2 = alloc.realloc(p, layout, 128);
            assert!(!p2.is_null());
            let slice = std::slice::from_raw_parts(p2, secret.len());
            assert_eq!(slice, secret);

            let layout2 = Layout::from_size_align(128, 8).expect("valid layout2");
            alloc.dealloc(p2, layout2);
        }
    }
}
