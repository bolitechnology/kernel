// SPDX-License-Identifier: MIT OR Apache-2.0
//! The smallest guard, for the launcher tests: `about` names it, `echo` returns its input, anything else is an
//! error text. It shows the whole interface (runtime/wit/guard.wit) and carries no rules of any product.

#![cfg_attr(target_arch = "wasm32", no_std)]
extern crate alloc;

use alloc::string::{String, ToString};

pub fn run(kind: &str, input: &str) -> String {
    match kind {
        "about" => "{\"version\":\"example-guard/0.1.0\",\"kinds\":[\"about\",\"echo\"]}".to_string(),
        "echo" => input.to_string(),
        _ => "{\"error\":\"unknown_kind\"}".to_string(),
    }
}

#[cfg(target_arch = "wasm32")]
mod component {
    use alloc::string::String;
    wit_bindgen::generate!({ world: "guard", path: "../wit" });
    struct Guard;
    impl Guest for Guard {
        fn run(kind: String, input: String) -> String {
            super::run(&kind, &input)
        }
    }
    export!(Guard);

    #[panic_handler]
    fn panic(_: &core::panic::PanicInfo) -> ! {
        core::arch::wasm32::unreachable()
    }

    // A bump allocator: an instance lives for one call and is then dropped, so nothing is ever freed.
    struct Bump;
    static mut NEXT: usize = 0;
    unsafe impl core::alloc::GlobalAlloc for Bump {
        unsafe fn alloc(&self, layout: core::alloc::Layout) -> *mut u8 {
            const PAGE: usize = 65536;
            if NEXT == 0 {
                NEXT = core::arch::wasm32::memory_size(0) * PAGE;
            }
            let start = (NEXT + layout.align() - 1) & !(layout.align() - 1);
            let end = match start.checked_add(layout.size()) {
                Some(e) => e,
                None => return core::ptr::null_mut(),
            };
            let have = core::arch::wasm32::memory_size(0) * PAGE;
            if end > have {
                let pages = (end - have + PAGE - 1) / PAGE;
                if core::arch::wasm32::memory_grow(0, pages) == usize::MAX {
                    return core::ptr::null_mut();
                }
            }
            NEXT = end;
            start as *mut u8
        }
        unsafe fn dealloc(&self, _: *mut u8, _: core::alloc::Layout) {}
    }
    #[global_allocator]
    static ALLOC: Bump = Bump;
}
