//! An `az` call that is cancelled or stopped ends `az` and every process it
//! started, on every OS CI runs.

#[path = "common/hanging_az.rs"]
mod hanging_az;
#[path = "common/warm_up.rs"]
mod warm_up;

use std::error::Error;
use std::process::Stdio;
use std::time::{Duration, Instant};

use runbooks_credential_azure::az::{Az, AzCli, AzDir, Interactive};
use runbooks_credential_azure::host::Host;
use runbooks_credential_azure::id_token::IdTokens;
use runbooks_credential_azure::process_tree::{Killer, ProcessTree};
use tokio::process::Command;
use tokio::sync::oneshot;

use hanging_az::HangingAz;

type TestResult = Result<(), Box<dyn Error>>;

/// How `main` ends `az` and what it started, on this OS.
fn killer() -> Killer {
    Host::new(std::env::vars_os(), cfg!(windows)).tree_killer()
}

/// Starts a login with `hanging` in place of `az`, and drops it, as a
/// cancelled call's future is, once the script has started its child.
async fn cancel_login(hanging: &HangingAz) -> TestResult {
    let config = tempfile::tempdir()?;
    let az = AzCli::new(
        Some(hanging.program()),
        hanging.env(),
        killer(),
        IdTokens::new(None, None),
        None,
    );
    let dir = AzDir {
        config: config.path().to_owned(),
        extensions: None,
    };
    let (sender, _receiver) = oneshot::channel();
    let pids = tokio::select! {
        ended = az.login(&dir, Interactive::Browser, None, sender) => {
            return Err(format!("the login ended on its own: {ended:?}").into());
        }
        pids = hanging.started() => pids?,
    };
    assert_gone(&pids).await
}

/// Nothing is left of the tree `pids` were in, once it has been stopped or
/// dropped. On Windows a process that `az` started may end a moment later.
async fn assert_gone(pids: &[u32]) -> TestResult {
    #[cfg(unix)]
    {
        let left = hanging_az::running(pids)?;
        assert!(left.is_empty(), "{left:?} of {pids:?} outlived their tree");
    }
    if cfg!(not(unix)) {
        let running = HangingAz::still_running(pids).await;
        assert!(
            running.is_empty(),
            "{running:?} of {pids:?} outlived their tree by {:?}",
            hanging_az::GONE
        );
    }
    Ok(())
}

/// A command that ends by itself within minutes, and reads `block` bytes at
/// a time. On macOS a long read of `/dev/urandom` holds off a kill until it
/// is done.
#[cfg(unix)]
fn slow_to_kill(block: u32) -> String {
    format!("dd if=/dev/urandom of=/dev/null bs={block} count=2000 2> /dev/null")
}

#[cfg(unix)]
const LONG_READ: u32 = 32 << 20;

#[tokio::test]
async fn a_cancelled_az_call_ends_az_and_what_it_started() -> TestResult {
    cancel_login(&HangingAz::new()?).await
}

/// What `az` started still holds its output, as descriptor 3, so the call
/// waits for it. Every read on the machine takes turns: four short ones
/// outlast a kill, and each still ends within the call's own limit while
/// other tests read.
#[cfg(unix)]
#[tokio::test]
async fn a_cancelled_az_call_ends_what_az_started_after_az_has_exited() -> TestResult {
    let slow = slow_to_kill(LONG_READ / 8);
    cancel_login(&HangingAz::with_script(&format!(
        "#!/bin/sh\n\
echo $$ > \"$FAKE_AZ_RESPONSES/az.pid\"\n\
for _ in 1 2 3 4; do\n\
  {slow} 3>&1 &\n\
  children=\"$children $!\"\n\
done\n\
echo \"$children\" > \"$FAKE_AZ_RESPONSES/child.pid\"\n",
    ))?)
    .await
}

/// Longer than a tree takes to be killed and gone, also with `taskkill`.
const LONG_WAIT: Duration = Duration::from_secs(5);

/// Awaits `ending`, which stops or drops a tree after `grace`, and asserts
/// that the tree was gone before [`LONG_WAIT`] was up.
async fn ends_in_time<T>(grace: Duration, ending: impl Future<Output = T>) -> T {
    let started = Instant::now();
    let ended = ending.await;
    let took = started.elapsed();
    assert!(took < grace + LONG_WAIT, "took {took:?}");
    ended
}

/// Starts `hanging` as a tree, and returns it once the script has started
/// its child, with every pid it recorded and, last, its own.
async fn start(
    hanging: &HangingAz,
    gone_wait: Duration,
) -> Result<(ProcessTree, Vec<u32>), Box<dyn Error>> {
    let mut command = Command::new(hanging.program());
    command
        .env_clear()
        .envs(hanging.env())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut tree = ProcessTree::spawn(&mut command, killer(), gone_wait)?;
    let mut pids = hanging.started().await?;
    pids.push(tree.child().id().ok_or("the script has already exited")?);
    Ok((tree, pids))
}

#[tokio::test]
async fn stopping_a_tree_ends_az_and_what_it_started_and_reaps_az() -> TestResult {
    let hanging = HangingAz::new()?;
    let (tree, pids) = start(&hanging, LONG_WAIT).await?;
    let grace = Duration::from_millis(100);
    ends_in_time(grace, tree.stop(grace)).await;
    assert!(
        pids.last().is_some_and(|az| !hanging_az::alive(*az)),
        "az was not reaped"
    );
    assert_gone(&pids).await
}

/// `az` that handles `SIGTERM` and keeps waiting, and a child that ignores
/// it.
#[cfg(unix)]
#[tokio::test]
async fn stopping_a_tree_sends_sigterm_then_sigkill_after_the_grace() -> TestResult {
    let slow = slow_to_kill(LONG_READ);
    let hanging = HangingAz::with_script(&format!(
        "#!/bin/sh\n\
trap 'echo > \"$FAKE_AZ_RESPONSES/term\"' TERM\n\
(trap '' TERM; exec {slow}) &\n\
echo $! > \"$FAKE_AZ_RESPONSES/child.pid\"\n\
wait\n\
wait\n",
    ))?;
    let (tree, pids) = start(&hanging, LONG_WAIT).await?;
    let grace = Duration::from_millis(500);
    ends_in_time(grace, tree.stop(grace)).await;
    assert_gone(&pids).await?;
    assert!(
        hanging.program().with_file_name("term").exists(),
        "az was not sent SIGTERM first"
    );
    Ok(())
}

/// `az` that ends on `SIGTERM`, and a child that ignores it.
#[cfg(unix)]
fn child_ignores_sigterm() -> Result<HangingAz, Box<dyn Error>> {
    let slow = slow_to_kill(LONG_READ);
    HangingAz::with_script(&format!(
        "#!/bin/sh\n\
(trap '' TERM; exec {slow}) &\n\
echo $! > \"$FAKE_AZ_RESPONSES/child.pid\"\n\
wait\n",
    ))
}

#[cfg(unix)]
#[tokio::test]
async fn stopping_a_tree_kills_what_ignores_sigterm_after_az_has_ended() -> TestResult {
    let hanging = child_ignores_sigterm()?;
    let (tree, pids) = start(&hanging, LONG_WAIT).await?;
    let grace = Duration::from_millis(500);
    ends_in_time(grace, tree.stop(grace)).await;
    assert_gone(&pids).await
}

/// `az` that waits for one child, the one it records, while other processes
/// each start the next and exit. A process that a kill misses starts more,
/// and the last one ends by itself within a minute.
#[cfg(unix)]
const FORKING_AZ: &str = "#!/bin/sh\n\
hop() {\n\
  [ \"$1\" -gt 0 ] || exec sleep 30\n\
  hop $(($1 - 1)) &\n\
}\n\
for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16; do hop 3000; done\n\
sleep 30 &\n\
echo $! > \"$FAKE_AZ_RESPONSES/child.pid\"\n\
wait\n";

/// Not every kill comes while a child is being started, so there are several.
#[cfg(unix)]
#[tokio::test]
async fn dropping_a_tree_ends_what_az_starts_while_it_is_killed() -> TestResult {
    for _ in 0..5 {
        let hanging = HangingAz::with_script(FORKING_AZ)?;
        let (tree, pids) = start(&hanging, LONG_WAIT).await?;
        ends_in_time(Duration::ZERO, async { drop(tree) }).await;
        assert_gone(&pids).await?;
    }
    Ok(())
}

/// On Linux an ended process counts for `kill` until it is reaped, so the
/// one this test adds to the group is reaped only after the drop.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn dropping_a_tree_waits_for_what_is_left_of_it_up_to_the_limit() -> TestResult {
    let limit = Duration::from_millis(500);
    let hanging = HangingAz::new()?;
    let (mut tree, _pids) = start(&hanging, limit).await?;
    let az = tree.child().id().ok_or("az has already exited")?;
    let mut left = Command::new("/bin/sleep")
        .arg("30")
        .process_group(i32::try_from(az)?)
        .kill_on_drop(true)
        .spawn()?;

    let started = Instant::now();
    drop(tree);
    let waited = started.elapsed();
    assert!(limit <= waited, "waited {waited:?} of {limit:?}");
    assert!(waited < Duration::from_secs(10), "waited {waited:?}");
    let ended = tokio::time::timeout(LONG_WAIT, left.wait())
        .await
        .map_err(|_elapsed| "what was left of the tree was not killed")??;
    assert_eq!(ended.code(), None, "not ended by a signal: {ended}");
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn dropping_a_tree_in_the_grace_of_its_stop_kills_what_is_left() -> TestResult {
    let hanging = child_ignores_sigterm()?;
    let (tree, pids) = start(&hanging, LONG_WAIT).await?;
    let grace = Duration::from_millis(100);
    ends_in_time(grace, async {
        tokio::select! {
            () = tree.stop(Duration::from_secs(60)) => Err("the stop gave no grace"),
            () = tokio::time::sleep(grace) => Ok(()),
        }
    })
    .await?;
    assert_gone(&pids).await
}
