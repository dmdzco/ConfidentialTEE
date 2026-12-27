//! Counts what each thread allocates, so the runner can prove that a case gives everything back and
//! that a small input never makes a parser ask for a lot of memory.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

struct Counting;

thread_local! {
    static LIVE: Cell<isize> = const { Cell::new(0) };
    static PEAK: Cell<isize> = const { Cell::new(0) };
}

fn count(change: isize) {
    let live = LIVE.get().wrapping_add(change);
    LIVE.set(live);
    PEAK.set(PEAK.get().max(live));
}

// SAFETY: Every call is passed on unchanged. Counting uses two plain cells, which need neither
// memory nor a destructor.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        count(layout.size() as isize);
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        count(-(layout.size() as isize));
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        count(layout.size() as isize);
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        // Both blocks may exist while the bytes are copied.
        count(size as isize);
        count(-(layout.size() as isize));
        unsafe { System.realloc(ptr, layout, size) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// Bytes this thread allocated and has not freed. Negative if it freed what others allocated.
pub fn live() -> isize {
    LIVE.get()
}

/// Runs `f`; also returns the bytes still held after it, and the most it held at any time.
pub fn measure<T>(f: impl FnOnce() -> T) -> (T, isize, usize) {
    let before = LIVE.get();
    PEAK.set(before);
    let out = f();
    let peak = PEAK.get().wrapping_sub(before);
    (out, LIVE.get().wrapping_sub(before), peak.max(0) as usize)
}
