//! Ending a child process and every process it started. Killing `az` alone
//! leaves what it started running.
//!
//! On Unix the child leads a process group of its own, and `/bin/kill`
//! signals the group. On Windows `taskkill /T /F` ends the child and its
//! descendants. Both run by absolute path: `PATH` comes from the app.
//!
//! The group gets `SIGKILL` once, on macOS until no process of it lives or
//! the limit is reached. The child is reaped only after the last signal:
//! until then its pid, which is the group's id, cannot be given to another
//! process. After the reap the group is only asked, with signal 0, whether a
//! process of it is left.

use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use runbooks_plugin_transport::ANSWER_BEFORE_LIMIT;
use tokio::process::{Child, Command};

/// How long [`ProcessTree::stop`] gives a process group between `SIGTERM`
/// and `SIGKILL`: as long as the Runbooks app gives a script.
pub const STOP_GRACE: Duration = Duration::from_secs(5);

/// The longest a killed tree is waited for. The wait blocks the thread, and
/// a process stuck in the system may never end.
///
/// A call that ran out of time is answered only after this wait, once for
/// each `az` it still ran, one after another. Two full waits use up
/// [`ANSWER_BEFORE_LIMIT`], so an answer behind two or more can miss the
/// app's limit.
pub const GONE_WAIT: Duration = Duration::from_millis(500);

const _: () = assert!(GONE_WAIT.as_millis() < ANSWER_BEFORE_LIMIT.as_millis());

/// The longest a `kill` or `taskkill` run is waited for. One in the wait for
/// a killed tree gets what is left of that wait instead.
const KILLER_WAIT: Duration = Duration::from_secs(3);

/// How often a killed tree, or a `kill` or `taskkill` run, is checked for
/// its end.
const POLL: Duration = Duration::from_millis(5);

const KILL: &str = "/bin/kill";

/// How a [`ProcessTree`] is ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Killer {
    /// Signal the child's process group with `/bin/kill`, on Unix.
    ProcessGroup,
    /// End the child and its descendants with this `taskkill.exe`, on
    /// Windows.
    Taskkill(PathBuf),
    /// End the child alone: Windows without `SystemRoot`, where there is no
    /// `taskkill.exe` to trust.
    ChildOnly,
}

#[derive(Clone, Copy)]
enum Signal {
    Term,
    Kill,
    /// Signal 0, which no process receives: `kill` succeeds when there is
    /// one that it could signal.
    Probe,
}

/// A child process and every process it starts, ended together when the
/// tree is stopped or dropped, as far as its [`Killer`] reaches.
///
/// A tree that is dropped is killed at once, with no grace. A cancelled
/// call is dropped, and the app cancels a sign-in by closing the plugin's
/// input, after which the plugin exits: a `SIGKILL` left for later would
/// never be sent.
///
/// A stop or a drop returns once the killed tree is gone, or its limit is
/// reached. Without a process group only the child is waited for. On
/// Windows that is `cmd.exe`: after `taskkill`, the Python it ran may end a
/// moment later.
#[derive(Debug)]
pub struct ProcessTree {
    child: Child,
    killer: Killer,
    gone_wait: Duration,
}

impl ProcessTree {
    /// Spawns `command`, leading a process group of its own when `killer`
    /// signals groups. Once killed, the tree is waited for up to
    /// `gone_wait`.
    ///
    /// # Errors
    ///
    /// Spawning's.
    pub fn spawn(command: &mut Command, killer: Killer, gone_wait: Duration) -> io::Result<Self> {
        #[cfg(unix)]
        if killer == Killer::ProcessGroup {
            command.process_group(0);
        }
        let child = command.spawn()?;
        Ok(Self {
            child,
            killer,
            gone_wait,
        })
    }

    /// The child, for its pipes and its exit. Wait for it only once its
    /// output has closed: a process it started may still hold that output,
    /// and once the child is reaped its group is no longer signalled.
    pub const fn child(&mut self) -> &mut Child {
        &mut self.child
    }

    /// Drops the tree. A process group first gets `SIGTERM`, and `grace` to
    /// end; a console program on Windows has no `SIGTERM`.
    pub async fn stop(self, grace: Duration) {
        if self.killer == Killer::ProcessGroup
            && let Some(pid) = self.child.id()
        {
            signal_group(pid, Signal::Term);
            // The child is not reaped while it may end: its pid keeps the
            // group's id from being reused before `SIGKILL`.
            tokio::time::sleep(grace).await;
        }
    }

    /// Kills the tree and waits for it.
    fn kill(&mut self, pid: u32) {
        match &self.killer {
            Killer::ProcessGroup => signal_group(pid, Signal::Kill),
            Killer::Taskkill(program) => {
                // The exit status is dropped: `taskkill` fails for a
                // process that has already ended.
                if let Err(failed) = run_killer(program, &taskkill_args(pid), KILLER_WAIT) {
                    crate::log(format_args!("ending what az started: taskkill {failed}"));
                }
            }
            Killer::ChildOnly => {}
        }
        // The child itself, when its tree could not be ended.
        if let Err(error) = self.child.start_kill() {
            crate::log(format_args!("killing az: {}", error.kind()));
        }
        self.wait_until_gone(pid);
    }

    /// Waits for the tree to be gone, up to `gone_wait`.
    fn wait_until_gone(&mut self, pid: u32) {
        let deadline = Instant::now() + self.gone_wait;
        // On Linux a fork fails while the group is being signalled, and `kill`
        // succeeds until the child is reaped.
        let killed = !cfg!(target_os = "macos") || self.kill_until_none_is_left(pid, deadline);
        if killed
            && answered_by(deadline, |_left| self.reaped())
            && answered_by(deadline, |left| !self.group_lives(pid, Signal::Probe, left))
        {
            return;
        }
        crate::log(format_args!(
            "az, or what it started, did not end within {:?} of being killed",
            self.gone_wait
        ));
    }

    /// Kills the group again until no process of it lives or `deadline` has
    /// passed, and returns whether none does. On macOS `SIGKILL` misses a
    /// process that is forked while the group is being signalled.
    fn kill_until_none_is_left(&self, pid: u32, deadline: Instant) -> bool {
        answered_by(deadline, |left| !self.group_lives(pid, Signal::Kill, left))
    }

    /// Reaps the child if it has ended. One that cannot be waited for counts
    /// as reaped.
    fn reaped(&mut self) -> bool {
        match self.child.try_wait() {
            Ok(status) => status.is_some(),
            Err(error) => {
                crate::log(format_args!("reaping az: {}", error.kind()));
                true
            }
        }
    }

    /// Signals the group, and returns whether a process of it is left. Any
    /// exit status but success means none: on macOS `kill` is not permitted
    /// to signal a group whose processes have all ended. On Linux an ended
    /// process counts until it is reaped.
    fn group_lives(&self, pid: u32, signal: Signal, wait: Duration) -> bool {
        if self.killer != Killer::ProcessGroup {
            return false;
        }
        match run_killer(Path::new(KILL), &kill_args(pid, signal), wait) {
            Ok(status) => status.success(),
            // The limit ended `kill`, not the group.
            Err(KillerFailed::TimedOut(_)) => true,
            Err(failed @ (KillerFailed::Start(_) | KillerFailed::Wait(_))) => {
                crate::log(format_args!("waiting for what az started: kill {failed}"));
                false
            }
        }
    }
}

impl Drop for ProcessTree {
    fn drop(&mut self) {
        if let Some(pid) = self.child.id() {
            self.kill(pid);
        }
    }
}

/// Repeats `question`, [`POLL`] apart, until its answer is yes or `deadline`
/// has passed, and returns whether it was yes. It is given the time left.
fn answered_by(deadline: Instant, mut question: impl FnMut(Duration) -> bool) -> bool {
    while let Some(left) = deadline.checked_duration_since(Instant::now()) {
        if question(left) {
            return true;
        }
        thread::sleep(POLL);
    }
    false
}

/// Signals process group `pid`. The exit status of `kill` is dropped: it
/// fails for a group that has already ended, which is how a stop usually
/// ends.
fn signal_group(pid: u32, signal: Signal) {
    if let Err(failed) = run_killer(Path::new(KILL), &kill_args(pid, signal), KILLER_WAIT) {
        crate::log(format_args!("ending what az started: kill {failed}"));
    }
}

/// `kill`'s arguments to signal process group `pid`.
fn kill_args(pid: u32, signal: Signal) -> [String; 3] {
    let name = match signal {
        Signal::Term => "-TERM",
        Signal::Kill => "-KILL",
        Signal::Probe => "-0",
    };
    [name.to_owned(), "--".to_owned(), format!("-{pid}")]
}

/// `taskkill`'s arguments to end process `pid` and its descendants.
fn taskkill_args(pid: u32) -> [String; 4] {
    [
        "/T".to_owned(),
        "/F".to_owned(),
        "/PID".to_owned(),
        pid.to_string(),
    ]
}

/// Why `kill` or `taskkill` did not run to its end. It names no value.
#[derive(Debug, PartialEq, Eq)]
enum KillerFailed {
    Start(io::ErrorKind),
    Wait(io::ErrorKind),
    TimedOut(Duration),
}

impl fmt::Display for KillerFailed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Start(kind) => write!(f, "could not start: {kind}"),
            Self::Wait(kind) => write!(f, "could not be waited for: {kind}"),
            Self::TimedOut(wait) => write!(f, "did not finish within {wait:?}"),
        }
    }
}

/// Runs `program` and waits for it, up to `wait`. Its output is dropped.
fn run_killer(program: &Path, args: &[String], wait: Duration) -> Result<ExitStatus, KillerFailed> {
    let mut killer = std::process::Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|error| KillerFailed::Start(error.kind()))?;
    let deadline = Instant::now() + wait;
    while deadline.checked_duration_since(Instant::now()).is_some() {
        match killer.try_wait() {
            Ok(Some(status)) => return Ok(status),
            Ok(None) => thread::sleep(POLL),
            Err(error) => return Err(KillerFailed::Wait(error.kind())),
        }
    }
    // Left unreaped if it does not end at once: the system is stuck.
    match killer.kill().and_then(|()| killer.try_wait()) {
        Ok(_) | Err(_) => Err(KillerFailed::TimedOut(wait)),
    }
}

#[cfg(test)]
mod tests {
    use std::io;
    #[cfg(unix)]
    use std::process::ExitStatus;
    use std::time::{Duration, Instant};

    use super::{
        KILLER_WAIT, KillerFailed, Signal, answered_by, kill_args, run_killer, taskkill_args,
    };
    #[cfg(unix)]
    use super::{Killer, ProcessTree};

    #[test]
    fn kill_signals_the_group_and_taskkill_ends_the_tree() {
        assert_eq!(kill_args(4242, Signal::Term), ["-TERM", "--", "-4242"]);
        assert_eq!(kill_args(4242, Signal::Kill), ["-KILL", "--", "-4242"]);
        assert_eq!(taskkill_args(4242), ["/T", "/F", "/PID", "4242"]);
    }

    #[test]
    fn a_killer_that_cannot_start_says_why_without_its_path() -> Result<(), String> {
        let temp = tempfile::tempdir().map_err(|error| error.to_string())?;
        let missing = temp.path().join("SECRET-NOT-THERE").join("kill");
        let failed = run_killer(&missing, &[], KILLER_WAIT)
            .err()
            .ok_or("a killer that is not there ran")?;
        assert_eq!(failed, KillerFailed::Start(io::ErrorKind::NotFound));
        let shown = failed.to_string();
        assert_eq!(shown, "could not start: entity not found");
        assert!(!shown.contains("SECRET"), "{shown}");
        Ok(())
    }

    #[test]
    fn a_killer_failure_names_no_value() {
        assert_eq!(
            KillerFailed::Wait(io::ErrorKind::Interrupted).to_string(),
            "could not be waited for: operation interrupted"
        );
        assert_eq!(
            KillerFailed::TimedOut(Duration::from_secs(3)).to_string(),
            "did not finish within 3s"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_killer_that_runs_is_waited_for() {
        let program = std::path::Path::new(super::KILL);
        let this_process = std::process::id().to_string();
        assert_eq!(
            run_killer(program, &["-0".to_owned(), this_process], KILLER_WAIT),
            Ok(ExitStatus::default())
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_killer_that_hangs_is_given_up_on_after_its_wait() {
        let wait = Duration::from_millis(50);
        let started = Instant::now();
        let failed = run_killer(std::path::Path::new("/bin/sleep"), &["30".to_owned()], wait);
        assert_eq!(failed, Err(KillerFailed::TimedOut(wait)));
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "{:?}",
            started.elapsed()
        );
    }

    #[test]
    fn a_question_is_repeated_until_it_is_answered_yes_or_its_time_is_up() {
        let soon = Duration::from_secs(10);

        let limit = Duration::from_millis(100);
        let mut left_before = Duration::MAX;
        let started = Instant::now();
        assert!(!answered_by(started + limit, |left| {
            assert!(left < left_before, "{left:?} left after {left_before:?}");
            left_before = left;
            false
        }));
        let never = started.elapsed();
        assert!(limit <= never && never < soon, "{never:?}");

        let mut asked = 0;
        let started = Instant::now();
        assert!(answered_by(started + soon * 6, |_left| {
            asked += 1;
            asked == 3
        }));
        assert_eq!(asked, 3);
        assert!(started.elapsed() < soon, "{:?}", started.elapsed());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_killed_group_is_waited_for_only_until_it_is_gone() -> io::Result<()> {
        let mut command = tokio::process::Command::new("/bin/sleep");
        command.arg("30");
        let limit = Duration::from_secs(5);
        let mut tree = ProcessTree::spawn(&mut command, Killer::ProcessGroup, limit)?;
        let pid = tree.child().id().ok_or(io::ErrorKind::NotFound)?;
        assert!(
            tree.group_lives(pid, Signal::Probe, Duration::ZERO),
            "a probe that ran out of time found no group"
        );

        let started = Instant::now();
        drop(tree);
        let waited = started.elapsed();
        assert!(waited < limit, "{waited:?}");
        Ok(())
    }
}
