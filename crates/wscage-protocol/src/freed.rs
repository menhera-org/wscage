//! Test support: an allocator that notices secrets in heap blocks that are being freed. It cannot
//! see stack memory.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicPtr, AtomicUsize, Ordering::SeqCst};

const PIECE: usize = 12;
static WATCHED: [AtomicPtr<[u8; PIECE]>; 128] =
    [const { AtomicPtr::new(std::ptr::null_mut()) }; 128];
static COUNT: AtomicUsize = AtomicUsize::new(0);
/// One more than the index of the last piece that was found.
static FOUND: AtomicUsize = AtomicUsize::new(0);

struct Checker;

#[global_allocator]
static CHECKER: Checker = Checker;

// SAFETY: passes every request on to the system allocator. The default `realloc` allocates, copies
// and frees through this type, so that a growing buffer is checked as well.
unsafe impl GlobalAlloc for Checker {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        // SAFETY: the caller's contract is the same.
        unsafe { System.alloc_zeroed(l) }
    }

    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        let n = COUNT.load(SeqCst);
        if n > 0 && l.size() >= PIECE {
            // SAFETY: the block is still allocated, and `alloc` initialized all of it.
            let block = unsafe { std::slice::from_raw_parts(p, l.size()) };
            for (i, w) in WATCHED[..n].iter().enumerate() {
                // SAFETY: null, or a leaked array that never changes.
                if let Some(w) = unsafe { w.load(SeqCst).as_ref() }
                    && block.windows(PIECE).any(|b| b[0] == w[0] && b == w)
                {
                    FOUND.store(i + 1, SeqCst);
                }
            }
        }
        // SAFETY: the caller's contract is the same.
        unsafe { System.dealloc(p, l) }
    }
}

/// Reports every freed block that contains a piece of `secret` from now on. Returns the number of
/// its first piece.
pub fn watch(secret: &[u8]) -> usize {
    let pieces = secret.as_chunks::<PIECE>().0;
    let first = COUNT.load(SeqCst);
    for p in pieces {
        assert!(p.iter().any(|b| *b != p[0]), "too regular to recognize");
        let i = COUNT.load(SeqCst);
        WATCHED[i].store(Box::into_raw(Box::new(*p)), SeqCst);
        COUNT.store(i + 1, SeqCst);
    }
    first
}

/// The number of a piece that was freed without wiping since the last call.
pub fn found() -> Option<usize> {
    FOUND.swap(0, SeqCst).checked_sub(1)
}

/// Ends all watching, because it slows down every other test.
pub fn stop() {
    COUNT.store(0, SeqCst);
}
