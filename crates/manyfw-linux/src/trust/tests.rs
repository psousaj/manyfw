use super::*;
use std::os::unix::fs::PermissionsExt;

fn fixture(name: &str) -> PathBuf {
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system clock after epoch")
        .as_nanos();
    let root = std::env::temp_dir().join(format!(
        "manyfw-helper-trust-{name}-{}-{nonce}",
        std::process::id()
    ));
    for directory in ["first", "second", "real"] {
        std::fs::create_dir_all(root.join(directory)).unwrap();
        std::fs::set_permissions(root.join(directory), std::fs::Permissions::from_mode(0o755))
            .unwrap();
    }
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o755)).unwrap();
    root
}

fn install(path: &Path, mode: u32) {
    std::fs::write(path, b"#!/bin/sh\n").unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

fn own_uid() -> u32 {
    // SAFETY: geteuid reads the test process's effective UID.
    unsafe { libc::geteuid() }
}

/// The trust check walks to `/`, which the test user does not own, so the
/// trusted lookups here can only be exercised through their refusals; the
/// positive ownership cases are covered by `executable_trust_violation`.
#[test]
fn untrusted_lookup_returns_the_first_executable_match_canonicalized() {
    let root = fixture("plain");
    install(&root.join("first/not-executable"), 0o644);
    install(&root.join("second/not-executable"), 0o755);
    install(&root.join("real/helper"), 0o755);
    std::os::unix::fs::symlink(root.join("real/helper"), root.join("second/helper")).unwrap();
    let search = format!(
        "relative:{}:{}",
        root.join("first").display(),
        root.join("second").display()
    );
    // Non-executable files and relative entries are skipped.
    assert_eq!(
        resolve_program("not-executable", &search, None).unwrap(),
        std::fs::canonicalize(root.join("second/not-executable")).unwrap()
    );
    // A symlink resolves to the file it names.
    assert_eq!(
        resolve_program("helper", &search, None).unwrap(),
        std::fs::canonicalize(root.join("real/helper")).unwrap()
    );
    assert!(
        resolve_program("missing", &search, None)
            .unwrap_err()
            .contains("was not found in PATH")
    );
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn trusted_lookup_refuses_the_first_match_when_another_user_could_replace_it() {
    let root = fixture("trusted");
    install(&root.join("first/helper"), 0o755);
    install(&root.join("second/helper"), 0o755);
    // The first directory is writable by others: a shell would run its
    // helper, so the lookup refuses it and does not fall through to the
    // sound copy in the second directory.
    std::fs::set_permissions(root.join("first"), std::fs::Permissions::from_mode(0o777)).unwrap();
    let search = format!(
        "{}:{}",
        root.join("first").display(),
        root.join("second").display()
    );
    let refusal = resolve_program("helper", &search, Some(own_uid())).unwrap_err();
    assert!(
        refusal.contains("refusing to run helper as root"),
        "{refusal}"
    );
    assert!(refusal.contains("writable by its group"), "{refusal}");
    // A file owned by someone else is refused too.
    let refusal = resolve_program(
        "helper",
        &root.join("second").display().to_string(),
        Some(own_uid().wrapping_add(1)),
    )
    .unwrap_err();
    assert!(refusal.contains("is owned by uid"), "{refusal}");
    // A symlink found in a writable directory is refused even though the
    // file it names sits in a sound one.
    std::fs::remove_file(root.join("first/helper")).unwrap();
    std::os::unix::fs::symlink(root.join("second/helper"), root.join("first/helper")).unwrap();
    let refusal = resolve_program("helper", &search, Some(own_uid())).unwrap_err();
    assert!(refusal.contains("first"), "{refusal}");
    assert!(refusal.contains("writable by its group"), "{refusal}");
    // Root never searches a relative or empty PATH entry.
    for search in [
        format!(":{}", root.join("second").display()),
        "bin".to_owned(),
    ] {
        let refusal = resolve_program("helper", &search, Some(own_uid())).unwrap_err();
        assert!(refusal.contains("relative or empty entry"), "{refusal}");
    }
    std::fs::set_permissions(root.join("first"), std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn unprivileged_process_leaves_the_lookup_to_the_system() {
    if own_uid() == 0 {
        return;
    }
    let command = trusted_command("definitely-not-installed-helper").unwrap();
    assert_eq!(command.get_program(), "definitely-not-installed-helper");
}

#[test]
fn only_user_served_filesystems_are_distrusted() {
    assert!(is_user_served_filesystem(0x6573_5546), "FUSE");
    for kernel_filesystem in [0xEF53_i64, 0x5846_5342, 0x9123_683E, 0x0102_1994] {
        // ext4, xfs, btrfs, tmpfs
        assert!(!is_user_served_filesystem(kernel_filesystem));
    }
    // A real file on the test machine's own filesystem is not flagged, and
    // an unreadable path is (fail closed).
    let root = fixture("filesystem");
    install(&root.join("real/helper"), 0o755);
    assert_eq!(user_filesystem_violation(&root.join("real/helper")), None);
    assert!(
        user_filesystem_violation(&root.join("real/missing"))
            .is_some_and(|violation| violation.contains("cannot read the filesystem"))
    );
    std::fs::remove_dir_all(root).unwrap();
}
