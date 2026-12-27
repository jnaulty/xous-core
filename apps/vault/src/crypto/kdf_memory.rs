// Working memory for Argon2.
//
// On Precursor this cannot come from the heap:
//
// - A process may grow its heap to 512 KiB by default, less than one unlock needs, and a failed heap
//   allocation aborts the whole app.
// - Heap (and ordinary mapped) pages are only reserved when requested and get real RAM on first touch. If RAM
//   has run out by then, the kernel panics.
// - The allocator never returns heap to the system, so the first unlock would take the buffer away from every
//   other process until reboot.
//
// `MemoryFlags::DEV` without a physical address makes the kernel claim real,
// contiguous, zeroed pages at once, or return `OutOfMemory` having taken none.
// The pages are wiped and handed back when the buffer is dropped.

use argon2::Block;
use zeroize::Zeroize;

use crate::crypto::error::{CryptoError, Result};

/// RAM that must still be free, on Xous, once the buffer is in place, so that
/// other processes can keep running while the key is derived.
#[cfg(target_os = "xous")]
const HEADROOM_BYTES: usize = 256 * 1024;

/// Largest buffer worth asking for: all of Precursor's RAM.
#[cfg(target_os = "xous")]
const MAX_BYTES: usize = 16 * 1024 * 1024;

pub struct KdfMemory {
    #[cfg(target_os = "xous")]
    range: xous::MemoryRange,
    #[cfg(not(target_os = "xous"))]
    blocks: Vec<Block>,
}

impl KdfMemory {
    /// `block_count` zeroed 1 KiB blocks, or `CryptoError::OutOfMemory`.
    #[cfg(target_os = "xous")]
    pub fn new(block_count: usize) -> Result<Self> {
        const PAGE: usize = 4096;
        let len = block_count
            .checked_mul(core::mem::size_of::<Block>())
            .filter(|len| *len > 0 && *len <= MAX_BYTES)
            .ok_or(CryptoError::OutOfMemory)?
            .next_multiple_of(PAGE);
        let whole = xous::map_memory(
            None,
            None,
            len + HEADROOM_BYTES,
            xous::MemoryFlags::R | xous::MemoryFlags::W | xous::MemoryFlags::DEV,
        )
        .map_err(|_| CryptoError::OutOfMemory)?;
        let base = whole.as_ptr() as usize;
        // The headroom only had to exist: give it back.
        // Safety: both ranges are page-aligned, non-empty parts of `whole`.
        let (range, headroom) = unsafe {
            (
                xous::MemoryRange::new(base, len).map_err(|_| CryptoError::OutOfMemory)?,
                xous::MemoryRange::new(base + len, HEADROOM_BYTES).map_err(|_| CryptoError::OutOfMemory)?,
            )
        };
        xous::unmap_memory(headroom).ok();
        Ok(KdfMemory { range })
    }

    #[cfg(not(target_os = "xous"))]
    pub fn new(block_count: usize) -> Result<Self> {
        let mut blocks = Vec::new();
        blocks.try_reserve_exact(block_count).map_err(|_| CryptoError::OutOfMemory)?;
        blocks.resize(block_count, Block::default());
        Ok(KdfMemory { blocks })
    }

    fn blocks_mut(&mut self) -> &mut [Block] {
        #[cfg(target_os = "xous")]
        {
            // Safety: the range is mapped, writable, page-aligned (Block needs
            // 64), owned by `self` alone, and was zeroed by the kernel; every
            // bit pattern is a valid Block (an array of u64).
            unsafe {
                core::slice::from_raw_parts_mut(
                    self.range.as_mut_ptr() as *mut Block,
                    self.range.len() / core::mem::size_of::<Block>(),
                )
            }
        }
        #[cfg(not(target_os = "xous"))]
        {
            &mut self.blocks
        }
    }
}

impl AsMut<[Block]> for KdfMemory {
    fn as_mut(&mut self) -> &mut [Block] { self.blocks_mut() }
}

impl Drop for KdfMemory {
    fn drop(&mut self) {
        for block in self.blocks_mut() {
            let words: &mut [u64] = block.as_mut();
            words.zeroize();
        }
        #[cfg(target_os = "xous")]
        xous::unmap_memory(self.range).ok();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn impossible_size_is_an_error_not_an_abort() {
        assert!(matches!(KdfMemory::new(usize::MAX / 2048), Err(CryptoError::OutOfMemory)));
    }
}
