//! Shared helpers for unit tests in this crate.

use std::path::PathBuf;

/// Compares `actual` with `tests/golden/<kind>/<name>.json`.
///
/// Set `UPDATE_GOLDENS=1` to rewrite the golden files instead of comparing.
/// Review the resulting diff before committing: updating only records the
/// current output, it does not prove that output is correct.
pub(crate) fn assert_golden(kind: &str, name: &str, actual: &str) {
    let path = golden_path(kind, name);
    if std::env::var_os("UPDATE_GOLDENS").is_some() {
        std::fs::write(&path, actual)
            .unwrap_or_else(|error| panic!("write golden {}: {error}", path.display()));
        eprintln!("updated golden {}", path.display());
        return;
    }
    let expected = std::fs::read_to_string(&path).unwrap_or_else(|error| {
        panic!(
            "read golden {}: {error}; create it with UPDATE_GOLDENS=1 and review the diff",
            path.display()
        )
    });
    assert_eq!(
        actual, expected,
        "{kind} golden changed: {name}; if intended, rerun with UPDATE_GOLDENS=1 and review the diff"
    );
}

fn golden_path(kind: &str, name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden")
        .join(kind)
        .join(format!("{name}.json"))
}
