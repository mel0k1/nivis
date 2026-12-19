//! Checked access to physical memory through the higher-half direct map.
//!
//! The boot protocol maps every physical page at `phys + hhdm`. Handing
//! raw addresses around would scatter that offset and its risks over the
//! kernel, so the frame keeps the single `unsafe` here and checks the
//! boundary conditions for every caller: overflow, alignment.

use super::addr::{phys_to_virt, PhysAddr};
use super::{FrameError, FrameResult};

/// Borrows physical memory as a shared slice of `T`.
///
/// # Safety contract
///
/// The caller guarantees the bytes at `addr` hold valid `T` values and
/// stay mapped and unmodified by anything else for `'a`. Boot-time
/// structures the kernel exclusively owns (allocator bitmaps, page
/// tables) satisfy this; memory the firmware still touches does not.
pub fn phys_slice<'a, T>(addr: PhysAddr, count: usize, hhdm_offset: u64) -> FrameResult<&'a [T]>
where
    T: Sized,
{
    let count = checked_len::<T>(addr, count)?;
    let virt = phys_to_virt(addr, hhdm_offset);
    Ok(unsafe { core::slice::from_raw_parts(virt.as_u64() as *const T, count) })
}

/// Borrows physical memory as an exclusive slice of `T`.
///
/// Same contract as [`phys_slice`], plus: the caller must not hold any
/// other borrow of the same bytes for `'a`. Zero-length borrows return
/// an empty slice without touching the address.
pub fn phys_slice_mut<'a, T>(
    addr: PhysAddr,
    count: usize,
    hhdm_offset: u64,
) -> FrameResult<&'a mut [T]>
where
    T: Sized,
{
    let count = checked_len::<T>(addr, count)?;
    let virt = phys_to_virt(addr, hhdm_offset);
    Ok(unsafe { core::slice::from_raw_parts_mut(virt.as_u64() as *mut T, count) })
}

/// Boundary checks shared by both slice flavours: element count back to
/// the caller, `InvalidArgument` on misalignment or overflow.
fn checked_len<T>(addr: PhysAddr, count: usize) -> FrameResult<usize> {
    let size = core::mem::size_of::<T>();
    if size == 0 {
        return Err(FrameError::InvalidArgument);
    }
    let byte_len = count.checked_mul(size).ok_or(FrameError::InvalidArgument)?;
    if byte_len > 0 && !addr.is_aligned_to(size as u64) {
        return Err(FrameError::InvalidArgument);
    }
    addr.as_u64()
        .checked_add(byte_len as u64)
        .ok_or(FrameError::InvalidArgument)?;
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_length_borrows_are_empty() {
        // No dereference happens, so this is safe on the host too.
        let slice = phys_slice_mut::<u64>(PhysAddr::new(0x2000), 0, 0xffff_8000_0000_0000);
        assert!(slice.unwrap().is_empty());
    }

    #[test]
    fn misaligned_addrs_are_rejected() {
        // u64 needs 8-byte alignment; 0x2001 is not even.
        assert_eq!(
            phys_slice::<u64>(PhysAddr::new(0x2001), 4, 0).unwrap_err(),
            FrameError::InvalidArgument
        );
    }

    #[test]
    fn overflowing_ranges_are_rejected() {
        // 16 bytes from the last usable address overflow the space.
        assert_eq!(
            phys_slice::<u64>(PhysAddr::new(u64::MAX - 4), 4, 0).unwrap_err(),
            FrameError::InvalidArgument
        );
        // Multiplication overflow: usize::MAX u64s cannot be sized.
        assert_eq!(
            phys_slice::<u64>(PhysAddr::new(0x2000), usize::MAX, 0).unwrap_err(),
            FrameError::InvalidArgument
        );
    }
}
