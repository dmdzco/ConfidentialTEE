//! Memory for the C boundary that ends exactly at a page nobody may touch. A single byte read or
//! written past the end of a buffer stops the process at once, where the heap would hide it.

use std::ffi::c_void;
use std::fs::File;
use std::os::fd::AsRawFd;
use std::ptr;
use std::sync::atomic::AtomicU64;

extern "C" {
    fn mmap(
        at: *mut c_void,
        len: usize,
        prot: i32,
        flags: i32,
        fd: i32,
        offset: i64,
    ) -> *mut c_void;
    fn mprotect(at: *mut c_void, len: usize, prot: i32) -> i32;
    fn munmap(at: *mut c_void, len: usize) -> i32;
}

const READ_WRITE: i32 = 3;
const NO_ACCESS: i32 = 0;
const SHARED: i32 = 1;
const PRIVATE_ANONYMOUS: i32 = if cfg!(target_os = "linux") {
    0x22
} else {
    0x1002
};
/// At least the page size of every system this runs on.
const GUARD: usize = 64 * 1024;
const CANARY: u8 = 0xc7;
const CANARIES: usize = 64;

/// Numbers that live in `file`. The system keeps what is stored in them however the process ends, and
/// storing one takes no system call. The mapping stays until then, so it is for a few small files.
pub fn numbers_in(file: &File, count: usize) -> &'static [AtomicU64] {
    let len = count * size_of::<AtomicU64>();
    file.set_len(len as u64).expect("room for the numbers");
    // SAFETY: A new shared mapping of a file that has `len` bytes. It is never unmapped, starts at a
    // page, and any bytes are a valid number.
    unsafe {
        let base = mmap(
            ptr::null_mut(),
            len,
            READ_WRITE,
            SHARED,
            file.as_raw_fd(),
            0,
        );
        assert!(base as isize != -1, "mmap");
        std::slice::from_raw_parts(base.cast::<AtomicU64>(), count)
    }
}

/// One readable and writable area with a guard page behind it.
pub struct Guarded {
    base: *mut u8,
    len: usize,
}

impl Guarded {
    pub fn new(least: usize) -> Self {
        let len = (least + CANARIES).next_multiple_of(GUARD);
        // SAFETY: A new private mapping, of which the last `GUARD` bytes lose all access.
        let base = unsafe {
            let base = mmap(
                ptr::null_mut(),
                len + GUARD,
                READ_WRITE,
                PRIVATE_ANONYMOUS,
                -1,
                0,
            );
            assert!(base as isize != -1, "mmap");
            assert_eq!(mprotect(base.byte_add(len), GUARD, NO_ACCESS), 0);
            base.cast::<u8>()
        };
        Self { base, len }
    }

    /// The last `len` bytes before the guard page, with a pattern in front of them.
    pub fn tail(&mut self, len: usize) -> *mut u8 {
        assert!(len + CANARIES <= self.len);
        // SAFETY: Both ranges are inside the mapping.
        unsafe {
            let at = self.base.add(self.len - len);
            ptr::write_bytes(at.sub(CANARIES), CANARY, CANARIES);
            at
        }
    }

    /// Whether the pattern in front of the last `len` bytes is still there.
    pub fn intact(&self, len: usize) -> bool {
        // SAFETY: The range is inside the mapping, and nothing else refers to it.
        let front = unsafe {
            let at = self.base.add(self.len - len - CANARIES);
            std::slice::from_raw_parts(at, CANARIES)
        };
        front.iter().all(|b| *b == CANARY)
    }
}

impl Drop for Guarded {
    fn drop(&mut self) {
        // SAFETY: The whole mapping, which ends with its owner.
        unsafe { munmap(self.base.cast(), self.len + GUARD) };
    }
}
