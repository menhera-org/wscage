//! The one owner type for fixed-size key material. Buffers of variable size use
//! [`zeroize::Zeroizing`] with enough capacity from the start, because growing leaves a copy.

use zeroize::{Zeroize as _, ZeroizeOnDrop};

// DECISION(2026-12-29): secrets of fixed size live on the heap. Why: a move then copies a pointer,
//   and the only copy of the bytes is wiped on drop. Rejected: `Zeroizing<[u8; N]>` (each move,
//   for example into a spawned task, can leave an unwiped copy behind).
/// `N` secret bytes. Wiped before their memory is freed, and never shown by `Debug`.
pub struct Secret<const N: usize>(Box<[u8; N]>);

impl<const N: usize> Secret<N> {
    /// All zeros, to be filled in place.
    pub fn zero() -> Self {
        Secret(Box::new([0; N]))
    }

    /// Fresh bytes from the operating system's CSPRNG.
    ///
    /// # Panics
    /// If the operating system has no randomness to give.
    pub fn random() -> Self {
        let mut s = Self::zero();
        getrandom::fill(&mut s[..]).expect("operating system CSPRNG failed");
        s
    }

    /// `None` if `b` does not have exactly `N` bytes. The caller still owns and wipes `b`.
    pub fn copy_of(b: &[u8]) -> Option<Self> {
        let mut s = Self::zero();
        (b.len() == N).then(|| {
            s.copy_from_slice(b);
            s
        })
    }
}

impl<const N: usize> std::ops::Deref for Secret<N> {
    type Target = [u8; N];
    fn deref(&self) -> &[u8; N] {
        &self.0
    }
}

impl<const N: usize> std::ops::DerefMut for Secret<N> {
    fn deref_mut(&mut self) -> &mut [u8; N] {
        &mut self.0
    }
}

impl<const N: usize> std::fmt::Debug for Secret<N> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Secret<{N}>")
    }
}

impl<const N: usize> Drop for Secret<N> {
    fn drop(&mut self) {
        self.0.as_mut_slice().zeroize();
    }
}

impl<const N: usize> ZeroizeOnDrop for Secret<N> {}
