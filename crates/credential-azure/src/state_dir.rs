//! The block's state directory: one `az` config directory per sign-in, each
//! readable by its owner only.
//!
//! `az` writes its tokens there, so a block's sign-in never changes the
//! person's own `~/.azure`, and two blocks never share one.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use runbooks_plugin_protocol::credential::ErrorKind;
use runbooks_plugin_transport::{OwnerOnly, PathKind, PluginError, shown_path};

/// Every sign-in directory's name starts with this, so `signOut` can find
/// them all, including any an earlier process left behind.
const PREFIX: &str = "az-";

/// More leftover directories than this is a state directory in a bad way.
const MAX_ATTEMPTS: u32 = 10_000;

/// The file that lists an `az` login's accounts. A config directory
/// without it is not signed in.
const PROFILE: &str = "azureProfile.json";

/// The files of an `az` login. The rest of a config directory (logs,
/// command index, extensions) is not the login.
const LOGIN_FILES: [&str; 8] = [
    PROFILE,
    "msal_token_cache.json",
    "msal_token_cache.bin",
    "msal_http_cache.bin",
    "service_principal_entries.json",
    "service_principal_entries.bin",
    "clouds.config",
    "config",
];

/// A service principal's certificate, in its sign-in directory.
const CERTIFICATE: &str = "client-certificate.pem";

/// A PEM certificate and key larger than this is not one.
const MAX_CERTIFICATE_BYTES: u64 = 1024 * 1024;

/// A login file larger than this is not one `az` wrote.
const MAX_LOGIN_FILE_BYTES: u64 = 64 * 1024 * 1024;

/// The block's state directory, which holds its sign-in directories.
#[derive(Clone, Debug)]
pub(crate) struct StateDir {
    path: PathBuf,
    owner_only: OwnerOnly,
    /// The number the next sign-in directory tries first, shared by all
    /// clones. It only goes up, so none of them uses a name twice.
    next: Arc<AtomicU64>,
}

impl StateDir {
    /// The state directory at `path`, whose sign-in directories are kept to
    /// their owner by `owner_only`.
    #[must_use]
    pub(crate) fn new(path: PathBuf, owner_only: OwnerOnly) -> Self {
        Self {
            path,
            owner_only,
            next: Arc::new(AtomicU64::new(1)),
        }
    }

    /// Where the state directory is.
    #[must_use]
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// A new, empty sign-in directory.
    ///
    /// # Errors
    ///
    /// `internal` when it cannot be created, or the state directory already
    /// holds too many sign-in directories.
    pub(crate) async fn create(&self) -> Result<PathBuf, PluginError> {
        let state = self.clone();
        blocking(move || create_private_dir(&state)).await
    }

    /// A new sign-in directory holding a copy of the login in `from`, or
    /// `None` if `from` holds no login.
    ///
    /// # Errors
    ///
    /// `internal` when the sign-in directory cannot be created or the login
    /// cannot be copied.
    pub(crate) async fn copy_login(&self, from: &Path) -> Result<Option<PathBuf>, PluginError> {
        let (state, from) = (self.clone(), from.to_owned());
        blocking(move || {
            if !from.join(PROFILE).is_file() {
                return Ok(None);
            }
            let dir = create_private_dir(&state)?;
            match copy_files(&from, &dir) {
                Ok(()) => Ok(Some(dir)),
                Err(error) => {
                    // The copy failed: what is in `dir` is not a login.
                    let _partial = fs::remove_dir_all(&dir);
                    Err(PluginError::new(
                        ErrorKind::Internal,
                        format!(
                            "copying the Azure CLI login in {}: {error}",
                            shown_path(&from)
                        ),
                    ))
                }
            }
        })
        .await
    }

    /// Copies a service principal's PEM certificate into its sign-in
    /// directory `dir`, readable by its owner only, and returns the copy.
    /// `az` reads it again whenever it needs a token, so the block keeps its
    /// own copy for as long as the sign-in lasts.
    ///
    /// # Errors
    ///
    /// `invalidParams` when the file cannot be read or is not a PEM file's
    /// size.
    pub(crate) async fn copy_certificate(
        &self,
        from: &Path,
        dir: &Path,
    ) -> Result<PathBuf, PluginError> {
        let (from, target) = (from.to_owned(), dir.join(CERTIFICATE));
        blocking(move || {
            open_file(&from)
                .and_then(|source| copy_private(source, &target, MAX_CERTIFICATE_BYTES))
                .map(|()| target)
                .map_err(|error| {
                    PluginError::new(
                        ErrorKind::InvalidParams,
                        format!(
                            "The certificate could not be copied ({error}). Give the path of a PEM file you can read."
                        ),
                    )
                })
        })
        .await
    }

    /// Deletes one sign-in directory. A directory already gone is not an error.
    ///
    /// # Errors
    ///
    /// `internal` when the directory cannot be deleted.
    pub(crate) async fn remove(&self, dir: &Path) -> Result<(), PluginError> {
        let dir = dir.to_owned();
        blocking(move || remove_dir(&dir)).await
    }

    /// Whether `dir` is one of this state directory's sign-in directories,
    /// with a login in it.
    ///
    /// # Errors
    ///
    /// `internal` when the check cannot run.
    pub(crate) async fn holds_login(&self, dir: &Path) -> Result<bool, PluginError> {
        let held = dir.parent() == Some(self.path.as_path())
            && dir
                .file_name()
                .is_some_and(|name| name.to_string_lossy().starts_with(PREFIX));
        let profile = dir.join(PROFILE);
        blocking(move || Ok(held && profile.is_file())).await
    }

    /// Deletes every sign-in directory in the state directory that can be
    /// deleted.
    ///
    /// # Errors
    ///
    /// `internal`, for the first failure, when the state directory cannot be
    /// read or a sign-in directory cannot be deleted.
    pub(crate) async fn remove_all(&self) -> Result<(), PluginError> {
        let state = self.path.clone();
        blocking(move || remove_sign_in_dirs(&state)).await
    }
}

fn remove_sign_in_dirs(state: &Path) -> Result<(), PluginError> {
    let entries = match fs::read_dir(state) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(state_error(state, &error)),
    };
    let mut removed = Ok(());
    for entry in entries {
        let result = match entry {
            Ok(entry) if entry.file_name().to_string_lossy().starts_with(PREFIX) => {
                remove_dir(&entry.path())
            }
            Ok(_other) => Ok(()),
            Err(error) => Err(state_error(state, &error)),
        };
        removed = removed.and(result);
    }
    removed
}

async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, PluginError> + Send + 'static,
) -> Result<T, PluginError> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|_panicked| {
            PluginError::new(ErrorKind::Internal, "a state directory operation failed")
        })?
}

fn state_error(path: &Path, error: &io::Error) -> PluginError {
    PluginError::new(
        ErrorKind::Internal,
        format!("the state directory {}: {error}", shown_path(path)),
    )
}

fn remove_dir(dir: &Path) -> Result<(), PluginError> {
    match fs::remove_dir_all(dir) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(state_error(dir, &error)),
    }
}

/// A builder for directories only their owner can use: mode 0700 on Unix.
fn private_dir_builder() -> fs::DirBuilder {
    #[cfg(unix)]
    {
        let mut builder = fs::DirBuilder::new();
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder
    }
    #[cfg(not(unix))]
    {
        fs::DirBuilder::new()
    }
}

/// The first `az-<n>`, from `next` on, not already there, left to its owner.
fn create_private_dir(state_dir: &StateDir) -> Result<PathBuf, PluginError> {
    let state = state_dir.path();
    let builder = private_dir_builder();
    for _ in 0..MAX_ATTEMPTS {
        let n = state_dir.next.fetch_add(1, Ordering::Relaxed);
        let dir = state.join(format!("{PREFIX}{n}"));
        match builder.create(&dir) {
            Ok(()) => return restrict_or_remove(&dir, &state_dir.owner_only).map(|()| dir),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(state_error(state, &error)),
        }
    }
    Err(PluginError::new(
        ErrorKind::Internal,
        format!(
            "the state directory {} already holds {MAX_ATTEMPTS} sign-in directories: sign out to clear them",
            shown_path(state)
        ),
    ))
}

/// Leaves the new, empty `dir` to its owner, or removes it.
fn restrict_or_remove(dir: &Path, owner_only: &OwnerOnly) -> Result<(), PluginError> {
    let problem = match owner_only.restrict(dir, PathKind::Folder) {
        Err(error) => format!("could not be kept to its owner: {error}"),
        // A file made before the restriction may belong to someone else.
        Ok(()) => match fs::read_dir(dir).map(|mut entries| entries.next().is_none()) {
            Ok(true) => return Ok(()),
            Ok(false) => "was not empty once kept to its owner".to_owned(),
            Err(error) => format!("could not be read: {error}"),
        },
    };
    let message = format!("the sign-in directory {} {problem}", shown_path(dir));
    let message = match fs::remove_dir_all(dir) {
        Ok(()) => message,
        Err(removal) => format!("{message}; removing it failed too: {removal}"),
    };
    Err(PluginError::new(ErrorKind::Internal, message))
}

fn copy_files(from: &Path, to: &Path) -> io::Result<()> {
    for name in LOGIN_FILES {
        let source = match open_file(&from.join(name)) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(io::Error::other(format!("{name}: {error}"))),
        };
        copy_private(source, &to.join(name), MAX_LOGIN_FILE_BYTES)
            .map_err(|error| io::Error::other(format!("{name}: {error}")))?;
    }
    Ok(())
}

/// `path`, opened to read if it is a regular file.
fn open_file(path: &Path) -> io::Result<File> {
    if !fs::metadata(path)?.is_file() {
        return Err(io::Error::other(format!("it {}", crate::NOT_A_FILE)));
    }
    File::open(path)
}

/// Copies `source` to a new file at `target` that only its owner can read
/// (0600 on Unix), refusing more than `max` bytes.
fn copy_private(source: File, target: &Path, max: u64) -> io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(target)?;
    let copied = io::copy(&mut source.take(max + 1), &mut file)?;
    if copied > max {
        return Err(io::Error::other(format!("it is larger than {max} bytes")));
    }
    file.flush()
}

#[cfg(test)]
mod tests {
    use std::error::Error;
    use std::fs;

    use runbooks_plugin_protocol::credential::ErrorKind;
    use runbooks_plugin_transport::OwnerOnly;

    use super::{PROFILE, StateDir};

    type TestResult = Result<(), Box<dyn Error>>;

    /// The real way on each platform.
    fn owner_only() -> OwnerOnly {
        if cfg!(windows) {
            OwnerOnly::icacls(std::env::var_os("SystemRoot").as_deref())
        } else {
            OwnerOnly::Mode
        }
    }

    #[tokio::test]
    async fn copies_only_the_login_files_and_leaves_the_source_alone() -> TestResult {
        let (home, state) = (tempfile::tempdir()?, tempfile::tempdir()?);
        fs::write(home.path().join("azureProfile.json"), "{}")?;
        fs::write(home.path().join("msal_token_cache.json"), "tokens")?;
        fs::write(home.path().join("commands.log"), "log")?;
        let state = StateDir::new(state.path().to_owned(), owner_only());

        let dir = state
            .copy_login(home.path())
            .await?
            .ok_or("no login copied")?;
        assert!(dir.starts_with(state.path()));
        assert_eq!(
            fs::read_to_string(dir.join("msal_token_cache.json"))?,
            "tokens"
        );
        assert!(!dir.join("commands.log").exists());
        assert!(home.path().join("msal_token_cache.json").exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&dir)?.permissions().mode() & 0o777, 0o700);
            let file = fs::metadata(dir.join("msal_token_cache.json"))?;
            assert_eq!(file.permissions().mode() & 0o777, 0o600);
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_directory_without_a_profile_holds_no_login() -> TestResult {
        let (home, state) = (tempfile::tempdir()?, tempfile::tempdir()?);
        let state = StateDir::new(state.path().to_owned(), owner_only());
        assert_eq!(state.copy_login(home.path()).await?, None);
        assert_eq!(fs::read_dir(state.path())?.count(), 0);
        Ok(())
    }

    #[tokio::test]
    async fn a_certificate_is_copied_into_the_sign_in_for_its_owner_only() -> TestResult {
        let (source, state) = (tempfile::tempdir()?, tempfile::tempdir()?);
        let pem = source.path().join("sp.pem");
        fs::write(&pem, "-----BEGIN PRIVATE KEY-----")?;
        let state = StateDir::new(state.path().to_owned(), owner_only());
        let dir = state.create().await?;

        let copy = state.copy_certificate(&pem, &dir).await?;
        assert!(copy.starts_with(&dir));
        assert_eq!(fs::read_to_string(&copy)?, "-----BEGIN PRIVATE KEY-----");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&copy)?.permissions().mode() & 0o777, 0o600);
        }
        let missing = state
            .copy_certificate(&source.path().join("gone.pem"), &dir)
            .await
            .err()
            .ok_or("a missing certificate was copied")?;
        assert_eq!(missing.kind(), ErrorKind::InvalidParams);
        assert!(!missing.message().contains("gone.pem"), "{missing}");
        Ok(())
    }

    /// A certificate may be 1 MiB, copied whole; one byte more is refused.
    #[tokio::test]
    async fn a_certificate_may_be_as_large_as_1_mib() -> TestResult {
        let (source, state) = (tempfile::tempdir()?, tempfile::tempdir()?);
        let pem = source.path().join("sp.pem");
        let file = fs::File::create(&pem)?;
        file.set_len(1024 * 1024)?;
        let state = StateDir::new(state.path().to_owned(), owner_only());
        let dir = state.create().await?;
        let copy = state.copy_certificate(&pem, &dir).await?;
        assert_eq!(fs::metadata(&copy)?.len(), 1024 * 1024);

        fs::remove_file(&copy)?;
        file.set_len(1024 * 1024 + 1)?;
        let refused = state
            .copy_certificate(&pem, &dir)
            .await
            .err()
            .ok_or("a certificate over 1 MiB was copied")?;
        assert!(
            refused.message().contains("larger than 1048576 bytes"),
            "{refused}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn each_sign_in_gets_its_own_directory_and_remove_all_clears_them() -> TestResult {
        let temp = tempfile::tempdir()?;
        fs::write(temp.path().join("engine-file"), "kept")?;
        let state = StateDir::new(temp.path().to_owned(), owner_only());
        let (first, second) = (state.create().await?, state.create().await?);
        assert_ne!(first, second);

        state.remove_all().await?;
        state.remove_all().await?;
        assert!(!first.exists() && !second.exists());
        assert!(temp.path().join("engine-file").exists());
        Ok(())
    }

    #[tokio::test]
    async fn only_its_own_sign_in_directory_with_a_login_is_held() -> TestResult {
        let (temp, outside) = (tempfile::tempdir()?, tempfile::tempdir()?);
        let state = StateDir::new(temp.path().to_owned(), owner_only());
        let (own, empty) = (state.create().await?, state.create().await?);
        let elsewhere = outside.path().join(own.file_name().ok_or("no name")?);
        let engine = temp.path().join("engine-dir");
        for dir in [&own, &elsewhere, &engine] {
            fs::create_dir_all(dir)?;
            fs::write(dir.join(PROFILE), "{}")?;
        }
        let mut held = Vec::new();
        for dir in [&own, &empty, &elsewhere, &engine] {
            held.push(state.holds_login(dir).await?);
        }
        assert_eq!(held, [true, false, false, false]);
        Ok(())
    }

    /// `az`'s login files may each be 64 MiB; a larger one fails the copy,
    /// which leaves nothing behind.
    #[tokio::test]
    async fn a_login_file_may_be_as_large_as_64_mib() -> TestResult {
        let (home, state) = (tempfile::tempdir()?, tempfile::tempdir()?);
        fs::write(home.path().join("azureProfile.json"), "{}")?;
        let cache = fs::File::create(home.path().join("msal_token_cache.bin"))?;
        cache.set_len(64 * 1024 * 1024)?;
        let state = StateDir::new(state.path().to_owned(), owner_only());
        let dir = state
            .copy_login(home.path())
            .await?
            .ok_or("no login copied")?;
        assert_eq!(
            fs::metadata(dir.join("msal_token_cache.bin"))?.len(),
            64 * 1024 * 1024
        );
        state.remove(&dir).await?;

        cache.set_len(64 * 1024 * 1024 + 1)?;
        let error = state
            .copy_login(home.path())
            .await
            .err()
            .ok_or("a login file over 64 MiB was copied")?;
        let message = error.message();
        assert!(
            message.contains("msal_token_cache.bin")
                && message.contains("larger than 67108864 bytes"),
            "{message}"
        );
        assert_eq!(fs::read_dir(state.path())?.count(), 0);
        Ok(())
    }

    /// A FIFO, whose open would wait for a writer, is refused as a login
    /// file or a certificate.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_fifo_is_neither_a_login_file_nor_a_certificate_and_a_link_to_a_file_is() -> TestResult
    {
        let (home, state) = (tempfile::tempdir()?, tempfile::tempdir()?);
        fs::write(home.path().join("azureProfile.json"), "{}")?;
        let fifo = home.path().join("msal_token_cache.json");
        crate::fifo::make(&fifo)?;
        let state = StateDir::new(state.path().to_owned(), owner_only());
        let within = std::time::Duration::from_secs(5);

        let copied = crate::fifo::answer(&fifo, within, state.copy_login(home.path())).await?;
        assert!(
            matches!(&copied, Some(Err(e)) if e.message().contains("msal_token_cache.json: it is a directory, FIFO")),
            "{copied:?}"
        );
        let dir = state.create().await?;
        let certificate = state.copy_certificate(&fifo, &dir);
        let copied = crate::fifo::answer(&fifo, within, certificate).await?;
        assert!(
            matches!(&copied, Some(Err(e)) if e.kind() == ErrorKind::InvalidParams && e.message().contains("FIFO")),
            "{copied:?}"
        );

        fs::remove_file(&fifo)?;
        let file = home.path().join("dotfiles-cache");
        fs::write(&file, "tokens")?;
        std::os::unix::fs::symlink(&file, &fifo)?;
        let login = state.copy_login(home.path()).await?.ok_or("no login")?;
        assert_eq!(
            fs::read_to_string(login.join("msal_token_cache.json"))?,
            "tokens"
        );
        let certificate = state.copy_certificate(&fifo, &dir).await?;
        assert_eq!(fs::read_to_string(certificate)?, "tokens");
        Ok(())
    }

    /// A login file that is there but can't be opened fails the copy; only
    /// a missing one is skipped.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_login_file_that_cannot_be_opened_fails_the_copy() -> TestResult {
        let (temp, state) = (tempfile::tempdir()?, tempfile::tempdir()?);
        let home = temp.path().join("\u{1b}[2J");
        fs::create_dir_all(&home)?;
        fs::write(home.join("azureProfile.json"), "{}")?;
        let looped = home.join("msal_token_cache.json");
        std::os::unix::fs::symlink(&looped, &looped)?;
        let state = StateDir::new(state.path().to_owned(), owner_only());
        let error = state
            .copy_login(&home)
            .await
            .err()
            .ok_or("a login with an unreadable file was copied")?;
        let message = error.message();
        assert!(
            message.starts_with("copying the Azure CLI login in") && message.contains("\\u{1b}[2J"),
            "{message}"
        );
        assert_eq!(fs::read_dir(state.path())?.count(), 0);
        Ok(())
    }

    #[tokio::test]
    async fn remove_deletes_one_sign_in_directory_and_a_missing_one_is_no_error() -> TestResult {
        let temp = tempfile::tempdir()?;
        let state = StateDir::new(temp.path().to_owned(), owner_only());
        let (first, second) = (state.create().await?, state.create().await?);
        state.remove(&first).await?;
        assert!(!first.exists() && second.exists());
        state.remove(&first).await?;

        let gone = StateDir::new(temp.path().join("not-there"), owner_only());
        gone.remove_all().await?;
        Ok(())
    }

    /// A failure other than the directory being gone is an error: here, a
    /// state directory or a sign-in directory that is a file.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_state_or_sign_in_directory_that_is_a_file_is_an_error() -> TestResult {
        let temp = tempfile::tempdir()?;
        let file = temp.path().join("az-1");
        fs::write(&file, "not a directory")?;
        let state = StateDir::new(temp.path().to_owned(), owner_only());
        assert!(state.remove(&file).await.is_err());
        assert!(state.remove_all().await.is_err());
        assert!(
            StateDir::new(file, owner_only())
                .remove_all()
                .await
                .is_err()
        );
        Ok(())
    }

    /// A sign-in directory that can't be created for a reason other than
    /// one already being there is an error at once.
    #[tokio::test]
    async fn a_state_directory_that_is_not_there_is_an_error_at_once() -> TestResult {
        let temp = tempfile::tempdir()?;
        let state = StateDir::new(temp.path().join("not-there"), owner_only());
        let error = state.create().await.err().ok_or("created")?;
        assert!(
            error.message().starts_with("the state directory")
                && !error.message().contains("already holds"),
            "{}",
            error.message()
        );
        Ok(())
    }

    /// On Windows each sign-in directory is left to its owner, and one that
    /// can't be, or that someone put a file in first, is removed, its path
    /// shown escaped. Scripts
    /// stand in for `whoami.exe` and `icacls.exe`; icacls records each
    /// call's arguments, puts a file in its target once `icacls.exe.plant`
    /// exists, and fails once `icacls.exe.fail` exists. Each is started once
    /// first with `FAKE_TOOL_WARM_UP` set, which ends it at its first line,
    /// so the test doesn't time its first start.
    #[cfg(unix)]
    #[tokio::test]
    async fn each_sign_in_directory_is_left_to_its_owner_or_removed() -> TestResult {
        use std::os::unix::fs::PermissionsExt;
        use std::process::{Command, Stdio};

        let root = tempfile::tempdir()?;
        let system32 = root.path().join("System32");
        fs::create_dir_all(&system32)?;
        for (name, body) in [
            ("whoami.exe", "echo 'host\\user S-1-5-21-1-2-3-1001'"),
            (
                "icacls.exe",
                r#"printf '%s\n' "$*" >> "$0.args"; [ ! -e "$0.plant" ] || : > "$1/msal_token_cache.json"; [ ! -e "$0.fail" ]"#,
            ),
        ] {
            let path = system32.join(name);
            fs::write(
                &path,
                format!("#!/bin/sh\n[ -z \"$FAKE_TOOL_WARM_UP\" ] || exit 0\n{body}\n"),
            )?;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755))?;
            let warm_up = Command::new(&path)
                .env("FAKE_TOOL_WARM_UP", "1")
                .stdin(Stdio::null())
                .status()?;
            assert!(warm_up.success(), "{warm_up}");
        }
        let temp = tempfile::tempdir()?;
        let state_path = temp.path().join("\u{1b}[2J");
        fs::create_dir_all(&state_path)?;
        let state = StateDir::new(
            state_path.clone(),
            OwnerOnly::icacls(Some(root.path().as_os_str())),
        );

        let dir = state.create().await?;
        assert_eq!(
            fs::read_to_string(system32.join("icacls.exe.args"))?,
            format!(
                "{} /inheritance:r /grant:r *S-1-5-21-1-2-3-1001:(OI)(CI)F\n",
                dir.display()
            )
        );

        fs::write(system32.join("icacls.exe.plant"), "")?;
        let error = state
            .create()
            .await
            .err()
            .ok_or("created with a file in it")?;
        assert_eq!(error.kind(), ErrorKind::Internal);
        assert!(error.message().contains("\\u{1b}[2J"), "{error}");
        assert!(!state_path.join("az-2").exists());
        fs::remove_file(system32.join("icacls.exe.plant"))?;

        fs::write(system32.join("icacls.exe.fail"), "")?;
        let error = state.create().await.err().ok_or("created")?;
        assert_eq!(error.kind(), ErrorKind::Internal);
        assert!(error.message().contains("az-3"), "{error}");
        assert!(error.message().contains("\\u{1b}[2J"), "{error}");
        assert!(!state_path.join("az-3").exists());
        Ok(())
    }
}
