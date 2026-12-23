// SPDX-License-Identifier: LGPL-3.0-only

//! Standalone host counter linked only by `qualify alloc`.
#![forbid(unsafe_op_in_unsafe_fn)]
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

struct Requests;
#[global_allocator]
static GLOBAL: Requests = Requests;
static CALLS: AtomicUsize = AtomicUsize::new(0);
static BYTES: AtomicUsize = AtomicUsize::new(0);
static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

fn record(p: *mut u8, bytes: usize, old: usize) -> *mut u8 {
    CALLS.fetch_add(1, Relaxed);
    BYTES.fetch_add(bytes, Relaxed);
    if !p.is_null() {
        // A successful realloc replaces one live layout. A failed one
        // leaves its old layout in place. Ignore internal allocator copies.
        let delta = bytes.wrapping_sub(old);
        let live = LIVE.fetch_add(delta, Relaxed).wrapping_add(delta);
        PEAK.fetch_max(live, Relaxed);
    }
    p
}

pub fn snapshot() -> (usize, usize) {
    (CALLS.load(Relaxed), BYTES.load(Relaxed))
}

pub fn live() -> usize {
    LIVE.load(Relaxed)
}

/// One measurement at a time, including allocations by reference workers.
pub fn start_peak() -> usize {
    let live = live();
    PEAK.store(live, Relaxed);
    live
}

pub fn peak_since(start: usize) -> usize {
    PEAK.load(Relaxed) - start
}

// SAFETY: every call forwards the original pointer, sizes and alignment
// unchanged to System, and returns its result without dereferencing it.
// The atomic counters cannot allocate, unwind or re-enter the allocator.
unsafe impl GlobalAlloc for Requests {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        record(unsafe { System.alloc(layout) }, layout.size(), 0)
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        record(unsafe { System.alloc_zeroed(layout) }, layout.size(), 0)
    }

    unsafe fn dealloc(&self, p: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size(), Relaxed);
        unsafe { System.dealloc(p, layout) }
    }

    unsafe fn realloc(&self, p: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        record(
            unsafe { System.realloc(p, layout, size) },
            size,
            layout.size(),
        )
    }
}
