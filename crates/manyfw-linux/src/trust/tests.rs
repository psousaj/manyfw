use super::*;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

fn fixture(name: &str) -> PathBuf {
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system clock after epoch")
        .as_nanos();
    let root = std::env::temp_dir().join(format!(
        "manyfw-helper-trust-{name}-{}-{nonce}",
        std::process::id()
    ));
    for directory in ["real"] {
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
