//! Where things are on the host.

/// For `Told::names()`: all that are known.
#[cfg(target_os = "macos")]
pub(super) const ANY_AGE: std::time::Duration = std::time::Duration::from_secs(u32::MAX as u64);

/// Whether `path` is `folder` or in it. Both without `.`, `..`, links and a slash at the
/// end, as the system gives them.
pub(super) fn is_below(path: &[u8], folder: &[u8]) -> bool {
    let rest = path.strip_prefix(folder);
    !folder.is_empty() && (folder == b"/" || rest.is_some_and(|r| r.is_empty() || r[0] == b'/'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn below_is_by_whole_names() {
        for path in [&b"/a/b"[..], b"/a/b/c", b"/a/b/c/d", b"/a/b/ (deleted)"] {
            assert!(is_below(path, b"/a/b"), "{path:?}");
        }
        for path in [&b"/a"[..], b"/a/bc", b"/a/c", b"/", b"", b"/x/a/b"] {
            assert!(!is_below(path, b"/a/b"), "{path:?}");
        }
        assert!(is_below(b"/x", b"/") && is_below(b"/", b"/"));
        assert!(!is_below(b"/x", b""));
    }
}
