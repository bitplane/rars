//! What the writers wrote last time, in `tests/fixtures/golden`.
//!
//! A golden file shows that a writer's output changed, not that it is right.
//! Archives carry a producer record naming the library version, so a version
//! bump changes them; the release hook regenerates every golden file then.

use std::path::Path;

/// The command that regenerates the golden files of test module `module`.
pub fn regenerate(module: &str) -> String {
    format!("RARS_BLESS_GOLDEN=1 cargo test -p rars --test integration {module}::")
}

/// The bytes on record as `name`, or `None` after recording `produced` there
/// because `RARS_BLESS_GOLDEN` is set.
pub fn recorded(name: &str, module: &str, produced: &[u8]) -> Option<Vec<u8>> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/golden");
    let path = dir.join(name);
    if std::env::var_os("RARS_BLESS_GOLDEN").is_some() {
        std::fs::create_dir_all(&dir).expect("create golden fixture directory");
        std::fs::write(&path, produced).expect("write golden fixture");
        return None;
    }
    Some(std::fs::read(&path).unwrap_or_else(|error| {
        panic!(
            "missing golden fixture {}: {error}\nregenerate with {}",
            path.display(),
            regenerate(module)
        )
    }))
}

/// Compares `produced`, one line per case, with the golden file `name`.
#[cfg(feature = "encryption")]
pub fn assert_lines(name: &str, module: &str, produced: &str) {
    let Some(expected) = recorded(name, module, produced.as_bytes()) else {
        return;
    };
    let expected = String::from_utf8(expected).expect("a golden file of lines is text");
    for (expected, produced) in expected.lines().zip(produced.lines()) {
        assert_eq!(
            produced,
            expected,
            "if this change is intentional, regenerate with {}",
            regenerate(module)
        );
    }
    assert_eq!(expected.lines().count(), produced.lines().count());
}
