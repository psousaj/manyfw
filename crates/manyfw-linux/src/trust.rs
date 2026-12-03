//! Whether root may run an executable: owned by root, not replaceable by
//! other users, and not on a filesystem a user process serves.

use std::path::Path;

/// Why root must not run `executable`, if an unprivileged user could replace
/// it: the file and every directory from its parent up to `boundary` must be
/// owned by `trusted_uid` and not writable by group or others.
pub fn executable_trust_violation(
    executable: &std::path::Path,
    boundary: &std::path::Path,
    trusted_uid: u32,
) -> Option<String> {
    use std::os::unix::fs::MetadataExt;
    let inspect = |path: &std::path::Path, directory: bool| -> Option<String> {
        let metadata = match std::fs::metadata(path) {
            Ok(metadata) => metadata,
            Err(error) => return Some(format!("cannot inspect {}: {error}", path.display())),
        };
        if directory != metadata.is_dir() || (!directory && !metadata.is_file()) {
            return Some(format!("{} has an unexpected file type", path.display()));
        }
        if metadata.uid() != trusted_uid {
            return Some(format!(
                "{} is owned by uid {}, not root",
                path.display(),
                metadata.uid()
            ));
        }
        if metadata.mode() & 0o022 != 0 {
            return Some(format!(
                "{} is writable by its group or by other users",
                path.display()
            ));
        }
        None
    };
    if let Some(violation) = inspect(executable, false) {
        return Some(violation);
    }
    if let Some(violation) = user_filesystem_violation(executable) {
        return Some(violation);
    }
    let mut reached_boundary = false;
    for directory in executable.ancestors().skip(1) {
        if let Some(violation) = inspect(directory, true) {
            return Some(violation);
        }
        if directory == boundary {
            reached_boundary = true;
            break;
        }
    }
    (!reached_boundary).then(|| format!("{} is not an absolute path", executable.display()))
}

/// `FUSE_SUPER_MAGIC`: a filesystem served by a user-space process, which
/// decides the ownership and mode it reports for every path.
const FUSE_SUPER_MAGIC: i64 = 0x6573_5546;

/// True for filesystem types whose reported ownership cannot be trusted.
fn is_user_served_filesystem(filesystem_type: i64) -> bool {
    filesystem_type == FUSE_SUPER_MAGIC
}

/// Why the ownership reported for `path` proves nothing, if it lives on a
/// filesystem a user-space process serves, or its filesystem cannot be read.
fn user_filesystem_violation(path: &Path) -> Option<String> {
    use std::os::unix::ffi::OsStrExt;
    let Ok(name) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
        return Some(format!("{} is not a usable path", path.display()));
    };
    let mut status = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: `name` is a valid NUL-terminated path and `status` points to
    // writable storage of the right size; it is read only after success.
    if unsafe { libc::statfs(name.as_ptr(), status.as_mut_ptr()) } != 0 {
        return Some(format!("cannot read the filesystem of {}", path.display()));
    }
    // SAFETY: statfs returned 0, so it initialized `status`.
    let filesystem_type = unsafe { status.assume_init() }.f_type;
    #[allow(clippy::unnecessary_cast)]
    let filesystem_type = filesystem_type as i64;
    is_user_served_filesystem(filesystem_type).then(|| {
        format!(
            "{} is on a FUSE filesystem, whose reported ownership a user process controls",
            path.display()
        )
    })
}

#[cfg(test)]
mod tests;
