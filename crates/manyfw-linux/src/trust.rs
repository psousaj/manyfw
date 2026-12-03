//! Which executables root may run: ManyFW itself and the helper programs it
//! starts (`nft`, `ip`, the `iptables*-save` readers, service managers).

use std::path::{Path, PathBuf};
use std::process::Command;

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

/// Finds `program` the way a shell would, through the directories of
/// `search_path`, and returns its canonical path.
///
/// With `trusted_uid` (root's own lookups) the first match must also pass
/// [`executable_trust_violation`] up to `/`, both where it was found and
/// where it resolves to: a helper found first in a
/// directory another user can write to is refused, never skipped, because
/// that is the program a shell would have run. Relative directories in the
/// search path are refused for the same reason. Without `trusted_uid` any
/// executable match is returned.
pub fn resolve_program(
    program: &str,
    search_path: &str,
    trusted_uid: Option<u32>,
) -> Result<PathBuf, String> {
    use std::os::unix::fs::PermissionsExt;
    for directory in search_path.split(':') {
        let directory = Path::new(directory);
        if !directory.is_absolute() {
            if trusted_uid.is_some() {
                return Err(format!(
                    "PATH holds the relative or empty entry {:?}; root must use an absolute PATH to find {program}",
                    directory.display()
                ));
            }
            continue;
        }
        let candidate = directory.join(program);
        let Ok(metadata) = std::fs::metadata(&candidate) else {
            continue;
        };
        if !metadata.is_file() || metadata.permissions().mode() & 0o111 == 0 {
            continue;
        }
        let resolved = std::fs::canonicalize(&candidate)
            .map_err(|error| format!("cannot resolve {}: {error}", candidate.display()))?;
        if let Some(uid) = trusted_uid {
            // Both the place it was found and the file it resolves to: a
            // symlink in a writable directory could otherwise name any
            // root-owned program as the helper.
            let violation = executable_trust_violation(&candidate, Path::new("/"), uid)
                .or_else(|| executable_trust_violation(&resolved, Path::new("/"), uid));
            if let Some(violation) = violation {
                return Err(format!(
                    "refusing to run {program} as root from a location other users could replace: {violation}"
                ));
            }
        }
        return Ok(resolved);
    }
    Err(format!("{program} was not found in PATH"))
}

/// A [`Command`] for a helper program. As root the program is resolved
/// through `PATH` and must be root-owned and not replaceable by other users;
/// otherwise the name is left to the usual lookup.
pub fn trusted_command(program: &str) -> Result<Command, String> {
    // SAFETY: geteuid reads the calling process' effective UID.
    if unsafe { libc::geteuid() } != 0 {
        return Ok(Command::new(program));
    }
    let search_path = std::env::var("PATH")
        .unwrap_or_else(|_| "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".into());
    resolve_program(program, &search_path, Some(0)).map(Command::new)
}

#[cfg(test)]
mod tests;
