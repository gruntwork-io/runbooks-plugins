//! Each new executable a test times is started once before, untimed, so no
//! test times its first start. That start has `FAKE_TOOL_WARM_UP` set, which
//! ends a fake tool at its first command, and its input closed, which ends a
//! plugin binary.

use std::error::Error;
use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};

#[cfg(not(windows))]
const FIRST_COMMAND: &str = "[ -z \"$FAKE_TOOL_WARM_UP\" ] || exit 0\n";

#[cfg(windows)]
const FIRST_COMMAND: &str = "if defined FAKE_TOOL_WARM_UP exit /b 0\r\n";

/// Writes `script` to `program` with [`FIRST_COMMAND`] after its first
/// line, the `#!` line or `@echo off`, and starts it once.
pub(crate) fn fake_tool(program: &Path, script: &str) -> Result<(), Box<dyn Error>> {
    let (first, rest) = script
        .split_once('\n')
        .ok_or("a script starts with its #! line or @echo off")?;
    fs::write(program, format!("{first}\n{FIRST_COMMAND}{rest}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(program, fs::Permissions::from_mode(0o755))?;
    }
    start(program)
}

/// Starts `program` once and waits for it to end.
pub(crate) fn start(program: &Path) -> Result<(), Box<dyn Error>> {
    let status = Command::new(program)
        .env("FAKE_TOOL_WARM_UP", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    if !status.success() {
        return Err(format!("{} warmed up with {status}", program.display()).into());
    }
    Ok(())
}
