use std::io::ErrorKind;
use std::process::{Command, Stdio};

/// A command for the installed `unrar`, or for `rar`, the same decoder with a
/// licence. `None` where neither is installed, so the caller skips its check;
/// `RARS_REQUIRE_EXTERNAL_DECODERS` makes that a failure instead.
pub fn command() -> Option<Command> {
    for tool in ["unrar", "rar"] {
        let started = Command::new(tool)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        match started {
            Ok(_) => return Some(Command::new(tool)),
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => panic!("failed to run {tool}: {error}"),
        }
    }
    assert!(
        std::env::var_os("RARS_REQUIRE_EXTERNAL_DECODERS").is_none(),
        "RARS_REQUIRE_EXTERNAL_DECODERS is set, but unrar is not installed"
    );
    eprintln!("unrar is not installed; skipped its check");
    None
}
