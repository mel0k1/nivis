use super::addr::{phys_to_virt, PhysAddr, VirtAddr};
use super::{FrameError, FrameResult};

pub fn phys_slice<'a, T>(addr: PhysAddr, count: usize, hhdm_offset: u64) -> FrameResult<&'a [T]>
where
    T: Sized,
{
    let count = checked_len::<T>(addr.as_u64(), count)?;
    let virt = phys_to_virt(addr, hhdm_offset);
    Ok(unsafe { core::slice::from_raw_parts(virt.as_u64() as *const T, count) })
}

pub fn phys_slice_mut<'a, T>(
    addr: PhysAddr,
    count: usize,
    hhdm_offset: u64,
) -> FrameResult<&'a mut [T]>
where
    T: Sized,
{
    let count = checked_len::<T>(addr.as_u64(), count)?;
    let virt = phys_to_virt(addr, hhdm_offset);
    Ok(unsafe { core::slice::from_raw_parts_mut(virt.as_u64() as *mut T, count) })
}

pub fn virt_slice_mut<'a, T>(addr: VirtAddr, count: usize) -> FrameResult<&'a mut [T]>
where
    T: Sized,
{
    let count = checked_len::<T>(addr.as_u64(), count)?;
    Ok(unsafe { core::slice::from_raw_parts_mut(addr.as_u64() as *mut T, count) })
}

fn checked_len<T>(addr: u64, count: usize) -> FrameResult<usize> {
    let size = core::mem::size_of::<T>();
    if size == 0 {
        return Err(FrameError::InvalidArgument);
    }
    let byte_len = count.checked_mul(size).ok_or(FrameError::InvalidArgument)?;
    if byte_len > 0 && !addr.is_multiple_of(core::mem::align_of::<T>() as u64) {
        return Err(FrameError::InvalidArgument);
    }
    addr.checked_add(byte_len as u64)
        .ok_or(FrameError::InvalidArgument)?;
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_length_borrows_are_empty() {
        let slice = phys_slice_mut::<u64>(PhysAddr::new(0x2000), 0, 0xffff_8000_0000_0000);
        assert!(slice.unwrap().is_empty());
        let virtual_slice = virt_slice_mut::<u64>(VirtAddr::new(0xffff_8000_0000_2000), 0);
        assert!(virtual_slice.unwrap().is_empty());
    }

    #[test]
    fn misaligned_addrs_are_rejected() {
        assert_eq!(
            phys_slice::<u64>(PhysAddr::new(0x2001), 4, 0).unwrap_err(),
            FrameError::InvalidArgument
        );
        assert_eq!(
            virt_slice_mut::<u64>(VirtAddr::new(0x2001), 4).unwrap_err(),
            FrameError::InvalidArgument
        );
    }

    #[test]
    fn overflowing_ranges_are_rejected() {
        assert_eq!(
            phys_slice::<u64>(PhysAddr::new(u64::MAX - 4), 4, 0).unwrap_err(),
            FrameError::InvalidArgument
        );
        assert_eq!(
            phys_slice::<u64>(PhysAddr::new(0x2000), usize::MAX, 0).unwrap_err(),
            FrameError::InvalidArgument
        );
        assert_eq!(
            virt_slice_mut::<u64>(VirtAddr::new(u64::MAX - 4), 4).unwrap_err(),
            FrameError::InvalidArgument
        );
    }

    #[test]
    fn alignment_follows_align_of_not_size_of() {
        #[repr(align(8))]
        #[allow(dead_code)]
        struct Padded([u8; 12]);
        assert_eq!(core::mem::size_of::<Padded>(), 16);
        assert!(matches!(
            virt_slice_mut::<Padded>(VirtAddr::new(0x2004), 1),
            Err(FrameError::InvalidArgument)
        ));
        assert!(virt_slice_mut::<Padded>(VirtAddr::new(0x2000), 1).is_ok());
    }
}
