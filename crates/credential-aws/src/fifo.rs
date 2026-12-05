//! FIFOs for tests. Opening one to read waits for a writer.

use std::fs::OpenOptions;
use std::future::Future;
use std::io;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

/// Makes a FIFO at `path`.
pub(crate) fn make(path: &Path) -> io::Result<()> {
    let made = Command::new("mkfifo").arg(path).status()?;
    if made.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "mkfifo {}: {made}",
            path.display()
        )))
    }
}

/// `read`'s answer, or `None` when it is still waiting after `within`. Then
/// this opens `fifo` to write, so a read waiting in its open ends.
pub(crate) async fn answer<T>(
    fifo: &Path,
    within: Duration,
    read: impl Future<Output = T>,
) -> io::Result<Option<T>> {
    match tokio::time::timeout(within, read).await {
        Ok(answer) => Ok(Some(answer)),
        Err(_waiting) => {
            drop(OpenOptions::new().write(true).open(fifo)?);
            Ok(None)
        }
    }
}
