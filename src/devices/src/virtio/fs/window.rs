use std::io;

use super::fs_utils::einval;

/// The offset of a mapping in the DAX window, if it is inside the window and made of
/// whole pages.
pub(super) fn range(offset: u64, len: u64, window: u64, page: u64) -> io::Result<u64> {
    let end = offset.checked_add(len).ok_or_else(einval)?;
    if len == 0 || end > window || offset % page != 0 || len % page != 0 {
        return Err(einval());
    }
    Ok(offset)
}

pub(super) fn page_size() -> u64 {
    // Safe because this only reads a constant of the system.
    unsafe { libc::sysconf(libc::_SC_PAGESIZE) as u64 }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_whole_pages_inside_the_window() {
        const P: u64 = 0x4000;
        const W: u64 = 1 << 29;
        for (offset, len) in [(0, P), (0, W), (W - P, P), (2 * P, 4 * P)] {
            assert_eq!(range(offset, len, W, P).unwrap(), offset);
        }
        for (offset, len) in [
            (0, 0),
            (W, P),
            (W - P, 2 * P),
            (0, W + P),
            (1, P),
            (0, P - 1),
            // The end of a mapping is a number, too.
            (u64::MAX - P + 1, 2 * P),
            (P, u64::MAX - P + 1),
            (u64::MAX, u64::MAX),
        ] {
            assert!(range(offset, len, W, P).is_err(), "{offset:x} {len:x}");
        }
    }
}
