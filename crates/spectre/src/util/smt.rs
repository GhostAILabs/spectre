//! External [`Z3`] / [`Cvc5`] solver backends and their pinned-release auto-installer
//! (download, SHA-256 verification, cross-process install lock, local cache).
//!
//! Re-exported as `spectre::smt::backend::{Z3, Cvc5}`.

use std::env;
use std::ffi::OsStr;
use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use crate::core::smt::backend::{SmtBackend, solve_via_incremental_smtlib_command};
use crate::core::smt::{SmtConfig, SmtProof, SmtReport};

/// Pinned official `Z3Prover/z3` release version downloaded by
/// [`Z3::ensure_installed`].
const PINNED_Z3_VERSION: &str = "4.13.4";

/// Pinned official `cvc5/cvc5` release version downloaded by
/// [`Cvc5::ensure_installed`].
const PINNED_CVC5_VERSION: &str = "1.5.0";

/// Counter for unique temporary staging directories during downloads.
static TEMP_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Per-solver in-process mutexes preventing concurrent threads from racing on
/// downloading or installing into the shared cache directory.
static Z3_INSTALL_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
static CVC5_INSTALL_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

/// Age after which a leftover install lockfile is treated as stale and reclaimed.
const INSTALL_LOCK_STALE_SECS: u64 = 120;

/// Maximum time to wait for a peer process holding the install lockfile.
const INSTALL_LOCK_TIMEOUT_SECS: u64 = 180;

/// Why [`Z3::ensure_installed`] or [`Cvc5::ensure_installed`] could not provide a runnable solver.
///
/// Each variant carries the human-readable message shown by [`Display`](std::fmt::Display).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SmtBackendError {
    /// The `SPECTRE_Z3_BIN` / `SPECTRE_CVC5_BIN` override names a binary that does not run.
    InvalidOverride(String),
    /// No pinned release asset exists for the host OS and architecture.
    UnsupportedPlatform(String),
    /// The downloaded archive's SHA-256 digest differs from the pinned digest.
    ChecksumMismatch(String),
    /// Locating the cache, downloading, extracting, or installing the solver failed.
    Install(String),
}

impl std::fmt::Display for SmtBackendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (Self::InvalidOverride(msg)
        | Self::UnsupportedPlatform(msg)
        | Self::ChecksumMismatch(msg)
        | Self::Install(msg)) = self;
        f.write_str(msg)
    }
}

impl std::error::Error for SmtBackendError {}

/// External Z3 solver backend (`z3 -in -smt2`).
///
/// Runs the fast pure-Rust Stage 1 (boundary refutation) and Stage 2
/// (interval refinement) passes first, then discharges any remaining
/// relational or non-linear obligations via a Z3 subprocess under
/// [`SmtConfig::timeout_ms`].
///
/// [`Z3::default`] checks `SPECTRE_Z3_BIN`, `z3` on `PATH`, and Spectre's
/// local cache ([`Z3::cached_binary_path`]) without spawning a subprocess or
/// performing any network requests. Call [`Z3::ensure_installed`] to automatically download,
/// SHA-256-verify, and cache the pinned official Z3 binary when `z3` is not
/// yet installed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Z3 {
    bin: String,
}

impl Default for Z3 {
    fn default() -> Self {
        Self {
            bin: resolve_default_binary("SPECTRE_Z3_BIN", "z3", Self::cached_binary_path()),
        }
    }
}

impl Z3 {
    /// Create a [`Z3`] backend targeting a custom `z3` executable path.
    #[must_use]
    pub fn with_binary(bin: impl Into<String>) -> Self {
        Self { bin: bin.into() }
    }

    /// Return the configured `z3` executable name or path.
    #[must_use]
    pub fn binary(&self) -> &str {
        &self.bin
    }

    /// Return the platform-appropriate cache path for Spectre's pinned Z3
    /// binary, or `None` if no user cache/home directory environment variable
    /// is set.
    ///
    /// - Unix: `$XDG_CACHE_HOME/spectre/bin/z3-4.13.4/z3` (falling back to
    ///   `$HOME/.cache/spectre/bin/z3-4.13.4/z3`)
    /// - Windows: `%LOCALAPPDATA%\spectre\bin\z3-4.13.4\z3.exe` (falling back
    ///   to `%USERPROFILE%\AppData\Local\spectre\bin\z3-4.13.4\z3.exe`)
    #[must_use]
    pub fn cached_binary_path() -> Option<PathBuf> {
        cached_solver_path("z3", PINNED_Z3_VERSION)
    }

    /// Resolve a runnable `z3` binary, downloading and caching the pinned
    /// official `Z3Prover/z3` release if necessary.
    ///
    /// Resolution order:
    /// 1. `SPECTRE_Z3_BIN` environment variable (fails immediately if set to a
    ///    non-runnable path).
    /// 2. `z3` already available on `PATH` (zero network).
    /// 3. Already-cached binary at [`Z3::cached_binary_path`] (zero network).
    /// 4. Download the pinned official GitHub release archive for the host
    ///    `(OS, ARCH)`, verify its exact SHA-256 digest in pure Rust, extract
    ///    the `z3` executable, and atomically install it into the cache path.
    ///
    /// # Errors
    ///
    /// Returns an [`SmtBackendError`] if `SPECTRE_Z3_BIN` is invalid, the host
    /// platform has no pinned asset, the download or archive extraction fails,
    /// or the SHA-256 checksum does not match.
    pub fn ensure_installed() -> Result<Self, SmtBackendError> {
        let bin = ensure_solver_installed(
            "Z3",
            "z3",
            "SPECTRE_Z3_BIN",
            Self::cached_binary_path(),
            &Z3_INSTALL_LOCK,
            pinned_z3_asset_for_host,
        )?;
        Ok(Self::with_binary(bin))
    }
}

impl SmtBackend for Z3 {
    fn name(&self) -> &'static str {
        "z3"
    }

    fn solve(&self, verifier: &SmtProof, config: &SmtConfig) -> SmtReport {
        solve_via_incremental_smtlib_command(
            self.name(),
            &self.bin,
            &["-in", "-smt2"],
            verifier,
            config,
        )
    }
}

/// External cvc5 solver backend (`cvc5 --lang smt2 --produce-models`).
///
/// Runs the fast pure-Rust Stage 1 (boundary refutation) and Stage 2
/// (interval refinement) passes first, then discharges any remaining
/// relational or non-linear obligations via a cvc5 subprocess under
/// [`SmtConfig::timeout_ms`].
///
/// [`Cvc5::default`] checks `SPECTRE_CVC5_BIN`, `cvc5` on `PATH`, and Spectre's
/// local cache ([`Cvc5::cached_binary_path`]) without spawning a subprocess or
/// performing any network requests. Call [`Cvc5::ensure_installed`] to automatically download,
/// SHA-256-verify, and cache the pinned official cvc5 binary when `cvc5` is not
/// yet installed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cvc5 {
    bin: String,
}

impl Default for Cvc5 {
    fn default() -> Self {
        Self {
            bin: resolve_default_binary("SPECTRE_CVC5_BIN", "cvc5", Self::cached_binary_path()),
        }
    }
}

impl Cvc5 {
    /// Create a [`Cvc5`] backend targeting a custom `cvc5` executable path.
    #[must_use]
    pub fn with_binary(bin: impl Into<String>) -> Self {
        Self { bin: bin.into() }
    }

    /// Return the configured `cvc5` executable name or path.
    #[must_use]
    pub fn binary(&self) -> &str {
        &self.bin
    }

    /// Return the platform-appropriate cache path for Spectre's pinned cvc5
    /// binary, or `None` if no user cache/home directory environment variable
    /// is set.
    ///
    /// - Unix: `$XDG_CACHE_HOME/spectre/bin/cvc5-1.5.0/cvc5` (falling back to
    ///   `$HOME/.cache/spectre/bin/cvc5-1.5.0/cvc5`)
    /// - Windows: `%LOCALAPPDATA%\spectre\bin\cvc5-1.5.0\cvc5.exe` (falling back
    ///   to `%USERPROFILE%\AppData\Local\spectre\bin\cvc5-1.5.0\cvc5.exe`)
    #[must_use]
    pub fn cached_binary_path() -> Option<PathBuf> {
        cached_solver_path("cvc5", PINNED_CVC5_VERSION)
    }

    /// Resolve a runnable `cvc5` binary, downloading and caching the pinned
    /// official `cvc5/cvc5` release if necessary.
    ///
    /// Resolution order:
    /// 1. `SPECTRE_CVC5_BIN` environment variable (fails immediately if set to a
    ///    non-runnable path).
    /// 2. `cvc5` already available on `PATH` (zero network).
    /// 3. Already-cached binary at [`Cvc5::cached_binary_path`] (zero network).
    /// 4. Download the pinned official GitHub release archive for the host
    ///    `(OS, ARCH)`, verify its exact SHA-256 digest in pure Rust, extract
    ///    the `cvc5` executable, and atomically install it into the cache path.
    ///
    /// # Errors
    ///
    /// Returns an [`SmtBackendError`] if `SPECTRE_CVC5_BIN` is invalid, the host
    /// platform has no pinned asset, the download or archive extraction fails,
    /// or the SHA-256 checksum does not match.
    pub fn ensure_installed() -> Result<Self, SmtBackendError> {
        let bin = ensure_solver_installed(
            "cvc5",
            "cvc5",
            "SPECTRE_CVC5_BIN",
            Self::cached_binary_path(),
            &CVC5_INSTALL_LOCK,
            pinned_cvc5_asset_for_host,
        )?;
        Ok(Self::with_binary(bin))
    }
}

impl SmtBackend for Cvc5 {
    fn name(&self) -> &'static str {
        "cvc5"
    }

    fn solve(&self, verifier: &SmtProof, config: &SmtConfig) -> SmtReport {
        solve_via_incremental_smtlib_command(
            self.name(),
            &self.bin,
            &["--lang", "smt2", "--produce-models", "--incremental"],
            verifier,
            config,
        )
    }
}

// ============================================================================
// Solver Auto-Install & Cache Helpers (Z3 & cvc5)
// ============================================================================

#[derive(Clone, Copy, Debug)]
struct ReleaseAsset {
    url: &'static str,
    sha256: &'static str,
    inner_bin: &'static str,
}

fn cached_solver_path(solver_id: &str, version: &str) -> Option<PathBuf> {
    let base = cache_base_dir()?;
    let bin_name = solver_bin_filename(solver_id);
    Some(
        base.join("spectre")
            .join("bin")
            .join(format!("{solver_id}-{version}"))
            .join(bin_name),
    )
}

fn solver_bin_filename(solver_id: &str) -> String {
    if cfg!(windows) {
        format!("{solver_id}.exe")
    } else {
        solver_id.to_string()
    }
}

fn resolve_default_binary(env_var: &str, default_bin: &str, cached: Option<PathBuf>) -> String {
    if let Some(env_bin) = env_var_non_empty(env_var) {
        return env_bin;
    }
    let on_path = env::var_os("PATH")
        .is_some_and(|path| path_contains_binary(&path, &solver_bin_filename(default_bin)));
    if on_path {
        return default_bin.to_string();
    }
    if let Some(cached) = cached {
        if cached.is_file() {
            return cached.to_string_lossy().into_owned();
        }
    }
    default_bin.to_string()
}

/// Pure filesystem `PATH` lookup: `Default::default()` must never spawn a subprocess.
fn path_contains_binary(path_var: &OsStr, bin_name: &str) -> bool {
    env::split_paths(path_var).any(|dir| is_executable_file(&dir.join(bin_name)))
}

/// A non-executable regular file must not shadow a working cached solver.
fn is_executable_file(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(path).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
    }
    #[cfg(not(unix))]
    path.is_file()
}

fn ensure_solver_installed(
    label: &str,
    solver_id: &str,
    env_var: &str,
    cached_path: Option<PathBuf>,
    install_lock: &'static OnceLock<Mutex<()>>,
    select_asset: fn() -> Result<ReleaseAsset, String>,
) -> Result<String, SmtBackendError> {
    use SmtBackendError::{ChecksumMismatch, Install, InvalidOverride, UnsupportedPlatform};
    if let Some(env_bin) = env_var_non_empty(env_var) {
        if is_binary_runnable(OsStr::new(&env_bin)) {
            return Ok(env_bin);
        }
        return Err(InvalidOverride(format!(
            "{env_var} is set to '{env_bin}', but `{env_bin} --version` failed to run"
        )));
    }

    if is_binary_runnable(OsStr::new(solver_id)) {
        return Ok(solver_id.to_string());
    }

    let cached_path = cached_path.ok_or_else(|| {
        Install(format!(
            "unable to determine cache directory (set XDG_CACHE_HOME/HOME or LOCALAPPDATA, or install {solver_id} on PATH)"
        ))
    })?;

    if cached_path.is_file() && is_binary_runnable(cached_path.as_os_str()) {
        return Ok(cached_path.to_string_lossy().into_owned());
    }

    let asset = select_asset().map_err(UnsupportedPlatform)?;
    let cache_dir = cached_path
        .parent()
        .ok_or_else(|| Install(format!("invalid cached {label} binary path")))?;

    let _in_proc_guard = install_lock
        .get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|e| e.into_inner());

    fs::create_dir_all(cache_dir).map_err(|e| {
        Install(format!(
            "failed to create {label} cache directory '{}': {e}",
            cache_dir.display()
        ))
    })?;

    let _file_lock = FileLockGuard::acquire(cache_dir, solver_id, label).map_err(Install)?;

    // Re-check after acquiring both in-process and cross-process locks in case a
    // concurrent thread or process completed the installation while we waited.
    if cached_path.is_file() && is_binary_runnable(cached_path.as_os_str()) {
        return Ok(cached_path.to_string_lossy().into_owned());
    }

    let temp_dir = TempDirGuard::new_in(cache_dir, solver_id).map_err(Install)?;
    let zip_path = temp_dir.path().join(format!("{solver_id}.zip"));

    download_file(label, asset.url, &zip_path).map_err(Install)?;

    let actual_sha256 = sha256_file(&zip_path).map_err(Install)?;
    if actual_sha256 != asset.sha256 {
        return Err(ChecksumMismatch(format!(
            "SHA-256 mismatch for {}: expected {}, got {}",
            asset.url, asset.sha256, actual_sha256
        )));
    }

    let extract_dir = temp_dir.path().join("extract");
    fs::create_dir_all(&extract_dir)
        .map_err(|e| Install(format!("failed to create extract directory: {e}")))?;

    let bin_name = solver_bin_filename(solver_id);
    let staged_bin = extract_archive_binary(
        label,
        &zip_path,
        &extract_dir,
        asset.inner_bin,
        &bin_name,
        cache_dir,
    )
    .map_err(Install)?;
    ensure_regular_non_symlink(&staged_bin, label).map_err(Install)?;
    set_executable_permissions(&staged_bin).map_err(Install)?;

    if let Err(rename_err) = fs::rename(&staged_bin, &cached_path) {
        if !(cached_path.is_file() && is_binary_runnable(cached_path.as_os_str())) {
            return Err(Install(format!(
                "failed to move extracted {label} binary into '{}': {rename_err}",
                cached_path.display()
            )));
        }
    }

    if !is_binary_runnable(cached_path.as_os_str()) {
        return Err(Install(format!(
            "downloaded {label} binary at '{}' failed `--version` smoke check",
            cached_path.display()
        )));
    }

    Ok(cached_path.to_string_lossy().into_owned())
}

fn pinned_z3_asset_for_host() -> Result<ReleaseAsset, String> {
    match (env::consts::OS, env::consts::ARCH) {
        ("linux", "x86_64") => Ok(ReleaseAsset {
            url: "https://github.com/Z3Prover/z3/releases/download/z3-4.13.4/z3-4.13.4-x64-glibc-2.35.zip",
            sha256: "93f91f9c6f4a00a041c19fc7a74adc1f441c8244ce70d486e19abcd89c6a014b",
            inner_bin: "z3-4.13.4-x64-glibc-2.35/bin/z3",
        }),
        ("linux", "aarch64") => Ok(ReleaseAsset {
            url: "https://github.com/Z3Prover/z3/releases/download/z3-4.13.4/z3-4.13.4-arm64-glibc-2.34.zip",
            sha256: "37533e7a06f82ac28d9dfe9c10dc143013afbca2515dc236cce35b952808b2b9",
            inner_bin: "z3-4.13.4-arm64-glibc-2.34/bin/z3",
        }),
        ("macos", "aarch64") => Ok(ReleaseAsset {
            url: "https://github.com/Z3Prover/z3/releases/download/z3-4.13.4/z3-4.13.4-arm64-osx-13.7.1.zip",
            sha256: "e23d03005558c1b5d3c1b8bd503e65b84edfe3f1ae4298bd8c4710b5b0a645eb",
            inner_bin: "z3-4.13.4-arm64-osx-13.7.1/bin/z3",
        }),
        ("macos", "x86_64") => Ok(ReleaseAsset {
            url: "https://github.com/Z3Prover/z3/releases/download/z3-4.13.4/z3-4.13.4-x64-osx-13.7.1.zip",
            sha256: "7598c2be3129429e83fb5082b92ae973f41a6a289873b4ea33180d9072067e80",
            inner_bin: "z3-4.13.4-x64-osx-13.7.1/bin/z3",
        }),
        ("windows", "x86_64") => Ok(ReleaseAsset {
            url: "https://github.com/Z3Prover/z3/releases/download/z3-4.13.4/z3-4.13.4-x64-win.zip",
            sha256: "0a36dd5654fe423d23a727c4570c9db9a315926a4301189b868b6eb9bfd5979d",
            inner_bin: "z3-4.13.4-x64-win/bin/z3.exe",
        }),
        ("windows", "aarch64") => Ok(ReleaseAsset {
            url: "https://github.com/Z3Prover/z3/releases/download/z3-4.13.4/z3-4.13.4-arm64-win.zip",
            sha256: "814a5d226d308cea85e335b50621316ad18bafe330449d3d73dac403e7de591d",
            inner_bin: "z3-4.13.4-arm64-win/bin/z3.exe",
        }),
        (os, arch) => Err(format!(
            "no pinned Z3 {PINNED_Z3_VERSION} release asset for {os}/{arch}; install z3 manually or set SPECTRE_Z3_BIN"
        )),
    }
}

fn pinned_cvc5_asset_for_host() -> Result<ReleaseAsset, String> {
    match (env::consts::OS, env::consts::ARCH) {
        ("linux", "x86_64") => Ok(ReleaseAsset {
            url: "https://github.com/cvc5/cvc5/releases/download/cvc5-1.5.0/cvc5-Linux-x86_64-static.zip",
            sha256: "1627d6a1debbb64d1f7ae3659233d8e14e1ac53db22c1f4e5663da8972ddd6a6",
            inner_bin: "cvc5-Linux-x86_64-static/bin/cvc5",
        }),
        ("linux", "aarch64") => Ok(ReleaseAsset {
            url: "https://github.com/cvc5/cvc5/releases/download/cvc5-1.5.0/cvc5-Linux-arm64-static.zip",
            sha256: "c45433d352b5ca1af8ccbccd222cc2e2fa4e7b0d83a7a86372e02e2d49883f7e",
            inner_bin: "cvc5-Linux-arm64-static/bin/cvc5",
        }),
        ("macos", "aarch64") => Ok(ReleaseAsset {
            url: "https://github.com/cvc5/cvc5/releases/download/cvc5-1.5.0/cvc5-macOS-arm64-static.zip",
            sha256: "6958a0816f2dffda05ba1fa576e4614fceeaf58651132c5e5100860f304694de",
            inner_bin: "cvc5-macOS-arm64-static/bin/cvc5",
        }),
        ("macos", "x86_64") => Ok(ReleaseAsset {
            url: "https://github.com/cvc5/cvc5/releases/download/cvc5-1.5.0/cvc5-macOS-x86_64-static.zip",
            sha256: "5eafe31654d60024bc8c125241a21ed815acffcf996cbadb894530773e9637c1",
            inner_bin: "cvc5-macOS-x86_64-static/bin/cvc5",
        }),
        ("windows", "x86_64") => Ok(ReleaseAsset {
            url: "https://github.com/cvc5/cvc5/releases/download/cvc5-1.5.0/cvc5-Win64-x86_64-static.zip",
            sha256: "0a7a62acbe96f09834ff1b537594a7d459ad96db0cd722eaf85456515ad80043",
            inner_bin: "cvc5-Win64-x86_64-static/bin/cvc5.exe",
        }),
        ("windows", "aarch64") => Ok(ReleaseAsset {
            url: "https://github.com/cvc5/cvc5/releases/download/cvc5-1.5.0/cvc5-Win64-arm64-static.zip",
            sha256: "ecb6ba6cb7b7081ed19029793eb8f08e7d74874f2fbfe51ce06fa224c2551cab",
            inner_bin: "cvc5-Win64-arm64-static/bin/cvc5.exe",
        }),
        (os, arch) => Err(format!(
            "no pinned cvc5 {PINNED_CVC5_VERSION} release asset for {os}/{arch}; install cvc5 manually or set SPECTRE_CVC5_BIN"
        )),
    }
}

fn env_var_non_empty(key: &str) -> Option<String> {
    env::var(key).ok().filter(|v| !v.is_empty())
}

fn cache_base_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        if let Some(dir) = env_var_non_empty("LOCALAPPDATA") {
            return Some(PathBuf::from(dir));
        }
        env_var_non_empty("USERPROFILE")
            .map(|home| PathBuf::from(home).join("AppData").join("Local"))
    }
    #[cfg(not(windows))]
    {
        if let Some(dir) = env_var_non_empty("XDG_CACHE_HOME") {
            return Some(PathBuf::from(dir));
        }
        env_var_non_empty("HOME").map(|home| PathBuf::from(home).join(".cache"))
    }
}

fn is_binary_runnable(bin: &OsStr) -> bool {
    Command::new(bin)
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

struct FileLockGuard {
    path: PathBuf,
    /// Unique owner token written into the lockfile; [`Drop`] unlinks only if it still matches.
    token: String,
}

impl FileLockGuard {
    fn acquire(cache_dir: &Path, solver_id: &str, label: &str) -> Result<Self, String> {
        let lock_path = cache_dir.join(format!(".{solver_id}.install.lock"));
        let deadline = Instant::now() + Duration::from_secs(INSTALL_LOCK_TIMEOUT_SECS);
        let mut backoff_ms = 50u64;

        loop {
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&lock_path)
            {
                Ok(mut file) => {
                    let nonce = SystemTime::now()
                        .duration_since(SystemTime::UNIX_EPOCH)
                        .map_or(0, |d| d.as_nanos());
                    let seq = TEMP_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
                    let token = format!("pid={} nonce={nonce}-{seq}\n", std::process::id());
                    let guard = Self {
                        path: lock_path,
                        token,
                    };
                    file.write_all(guard.token.as_bytes()).map_err(|e| {
                        // `Drop` only unlinks a lockfile holding the full token.
                        let _ = fs::remove_file(&guard.path);
                        format!(
                            "failed to write {label} install lock at '{}': {e}",
                            guard.path.display()
                        )
                    })?;
                    return Ok(guard);
                }
                Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                    if is_lockfile_stale(&lock_path) {
                        let _ = fs::remove_file(&lock_path);
                        continue;
                    }
                    if Instant::now() >= deadline {
                        return Err(format!(
                            "timed out waiting for {label} install lock at '{}'",
                            lock_path.display()
                        ));
                    }
                    thread::sleep(Duration::from_millis(backoff_ms));
                    backoff_ms = (backoff_ms * 2).min(250);
                }
                Err(e) => {
                    return Err(format!(
                        "failed to create {label} install lock at '{}': {e}",
                        lock_path.display()
                    ));
                }
            }
        }
    }
}

impl Drop for FileLockGuard {
    fn drop(&mut self) {
        // A peer may have reclaimed our lock as stale; never unlink a lock we no longer own.
        if fs::read_to_string(&self.path).is_ok_and(|owner| owner == self.token) {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn is_lockfile_stale(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    let Ok(modified) = meta.modified() else {
        return false;
    };
    SystemTime::now()
        .duration_since(modified)
        .map(|age| age >= Duration::from_secs(INSTALL_LOCK_STALE_SECS))
        .unwrap_or(false)
}

fn ensure_regular_non_symlink(path: &Path, label: &str) -> Result<(), String> {
    let meta = fs::symlink_metadata(path).map_err(|e| {
        format!(
            "failed to inspect extracted {label} binary '{}': {e}",
            path.display()
        )
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!(
            "refusing to install symlinked or non-regular {label} binary '{}'",
            path.display()
        ));
    }
    Ok(())
}

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new_in(parent: &Path, prefix: &str) -> Result<Self, String> {
        let pid = std::process::id();
        for _ in 0..64 {
            let seq = TEMP_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = parent.join(format!(".tmp-{prefix}-{pid}-{seq}"));
            match fs::create_dir(&path) {
                Ok(()) => return Ok(Self { path }),
                Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
                Err(e) => {
                    return Err(format!(
                        "failed to create temp directory '{}': {e}",
                        path.display()
                    ));
                }
            }
        }
        Err(format!(
            "failed to allocate unique temp directory in '{}'",
            parent.display()
        ))
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[cfg(not(windows))]
fn download_file(label: &str, url: &str, dest: &Path) -> Result<(), String> {
    let output = Command::new("curl")
        .args([
            "-fsSL",
            "--retry",
            "2",
            "--connect-timeout",
            "15",
            "--max-time",
            "300",
            "-o",
        ])
        .arg(dest)
        .arg(url)
        .output()
        .map_err(|e| format!("failed to run `curl` to download {label} from {url}: {e}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "failed to download {label} from {url} (status {}): {}",
            output.status,
            stderr.trim()
        ));
    }
    Ok(())
}

#[cfg(windows)]
fn download_file(label: &str, url: &str, dest: &Path) -> Result<(), String> {
    const SCRIPT: &str = "$ProgressPreference = 'SilentlyContinue'; Invoke-WebRequest -UseBasicParsing -TimeoutSec 300 -Uri $env:SPECTRE_DL_URL -OutFile $env:SPECTRE_DL_DEST";
    let output = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", SCRIPT])
        .env("SPECTRE_DL_URL", url)
        .env("SPECTRE_DL_DEST", dest)
        .output()
        .map_err(|e| format!("failed to run PowerShell to download {label} from {url}: {e}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "failed to download {label} from {url} (status {}): {}",
            output.status,
            stderr.trim()
        ));
    }
    Ok(())
}

#[cfg(not(windows))]
fn extract_archive_binary(
    label: &str,
    zip_path: &Path,
    extract_dir: &Path,
    inner_bin: &str,
    bin_name: &str,
    _cache_dir: &Path,
) -> Result<PathBuf, String> {
    let unzip_attempt = Command::new("unzip")
        .args(["-o", "-j"])
        .arg(zip_path)
        .arg(inner_bin)
        .arg("-d")
        .arg(extract_dir)
        .output();

    if let Ok(out) = unzip_attempt {
        if out.status.success() {
            let bin = extract_dir.join(bin_name);
            if bin.is_file() {
                return Ok(bin);
            }
        }
    }

    let tar_out = Command::new("tar")
        .arg("-xf")
        .arg(zip_path)
        .arg("-C")
        .arg(extract_dir)
        .arg(inner_bin)
        .output()
        .map_err(|e| format!("failed to extract {label} archive with `unzip` or `tar`: {e}"))?;

    if !tar_out.status.success() {
        let stderr = String::from_utf8_lossy(&tar_out.stderr);
        return Err(format!(
            "failed to extract '{inner_bin}' from {label} archive (status {}): {}",
            tar_out.status,
            stderr.trim()
        ));
    }

    let extracted = extract_dir.join(inner_bin);
    if !extracted.is_file() {
        return Err(format!(
            "extracted {label} archive did not contain expected binary '{inner_bin}'"
        ));
    }
    Ok(extracted)
}

#[cfg(windows)]
fn extract_archive_binary(
    label: &str,
    zip_path: &Path,
    extract_dir: &Path,
    inner_bin: &str,
    bin_name: &str,
    cache_dir: &Path,
) -> Result<PathBuf, String> {
    let bin_dir_prefix = inner_bin.rsplit_once('/').map(|(dir, _)| dir);

    // Prefer Windows' built-in `tar` (bsdtar), which extracts ZIP archives
    // reliably and much faster than Windows PowerShell's `Expand-Archive`.
    let mut tar_cmd = Command::new("tar");
    tar_cmd.arg("-xf").arg(zip_path).arg("-C").arg(extract_dir);
    if let Some(prefix) = bin_dir_prefix {
        tar_cmd.arg(prefix);
    }
    let tar_ok = tar_cmd
        .output()
        .map(|out| out.status.success())
        .unwrap_or(false);

    let expected_path = inner_bin
        .split('/')
        .fold(extract_dir.to_path_buf(), |acc, seg| acc.join(seg));

    if !tar_ok || !expected_path.is_file() {
        const SCRIPT: &str = "Add-Type -AssemblyName System.IO.Compression.FileSystem; [System.IO.Compression.ZipFile]::ExtractToDirectory($env:SPECTRE_ZIP_PATH, $env:SPECTRE_EXTRACT_DIR)";
        let output = Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", SCRIPT])
            .env("SPECTRE_ZIP_PATH", zip_path)
            .env("SPECTRE_EXTRACT_DIR", extract_dir)
            .output()
            .map_err(|e| {
                format!("failed to run PowerShell ZipFile extraction on {label} archive: {e}")
            })?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(format!(
                "failed to extract {label} archive (status {}): {}",
                output.status,
                stderr.trim()
            ));
        }
    }

    let extracted = if expected_path.is_file() {
        expected_path
    } else if let Some(found) = find_file_named(extract_dir, bin_name) {
        found
    } else {
        return Err(format!(
            "extracted {label} archive did not contain expected binary '{inner_bin}'"
        ));
    };

    ensure_regular_non_symlink(&extracted, label)?;

    // Copy bundled MSVC runtime DLLs atomically alongside the executable if
    // present so it runs on clean Windows hosts without a separately installed
    // VC++ redistributable.
    if let Some(bin_dir) = extracted.parent() {
        if let Ok(entries) = fs::read_dir(bin_dir) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                let lower = name.to_string_lossy().to_ascii_lowercase();
                if lower.ends_with(".dll")
                    && (lower.starts_with("msvcp140")
                        || lower.starts_with("vcruntime140")
                        || lower == "vcomp140.dll")
                {
                    let src = entry.path();
                    let Ok(meta) = fs::symlink_metadata(&src) else {
                        continue;
                    };
                    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                        continue;
                    }
                    let dest = cache_dir.join(&name);
                    if !dest.exists() {
                        let seq = TEMP_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
                        let tmp_dest = cache_dir.join(format!(
                            ".{}.tmp-{}-{seq}",
                            name.to_string_lossy(),
                            std::process::id()
                        ));
                        if fs::copy(&src, &tmp_dest).is_ok() {
                            if fs::rename(&tmp_dest, &dest).is_err() {
                                let _ = fs::remove_file(&tmp_dest);
                            }
                        } else {
                            let _ = fs::remove_file(&tmp_dest);
                        }
                    }
                }
            }
        }
    }

    Ok(extracted)
}

#[cfg(windows)]
fn find_file_named(dir: &Path, target_lower: &str) -> Option<PathBuf> {
    let entries = fs::read_dir(dir).ok()?;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            if let Some(found) = find_file_named(&path, target_lower) {
                return Some(found);
            }
        } else if path
            .file_name()
            .and_then(|n| n.to_str())
            .map(|n| n.eq_ignore_ascii_case(target_lower))
            .unwrap_or(false)
        {
            return Some(path);
        }
    }
    None
}

#[cfg(unix)]
fn set_executable_permissions(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o755))
        .map_err(|e| format!("failed to chmod 0755 '{}': {e}", path.display()))
}

#[cfg(not(unix))]
fn set_executable_permissions(_path: &Path) -> Result<(), String> {
    Ok(())
}

// ============================================================================
// Pure-Rust FIPS 180-4 SHA-256 (zero dependencies, `#![forbid(unsafe_code)]`)
// ============================================================================

const SHA256_K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Sha256 {
    const fn new() -> Self {
        Self {
            state: [
                0x6a09_e667,
                0xbb67_ae85,
                0x3c6e_f372,
                0xa54f_f53a,
                0x510e_527f,
                0x9b05_688c,
                0x1f83_d9ab,
                0x5be0_cd19,
            ],
            buf: [0; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for (slot, chunk) in w[..16].iter_mut().zip(block.chunks_exact(4)) {
            *slot = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
        for (&k, &wi) in SHA256_K.iter().zip(w.iter()) {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(k)
                .wrapping_add(wi);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);

        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                Self::compress(&mut self.state, &self.buf);
                self.buf_len = 0;
            }
        }

        while data.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[..64]);
            Self::compress(&mut self.state, &block);
            data = &data[64..];
        }

        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    fn finalize(mut self) -> [u8; 32] {
        let total_bits = self.total_len.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;

        if self.buf_len > 56 {
            self.buf[self.buf_len..64].fill(0);
            Self::compress(&mut self.state, &self.buf);
            self.buf_len = 0;
        }
        self.buf[self.buf_len..56].fill(0);
        self.buf[56..64].copy_from_slice(&total_bits.to_be_bytes());
        Self::compress(&mut self.state, &self.buf);

        let mut out = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

#[cfg(test)]
fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    bytes_to_hex(&hasher.finalize())
}

fn sha256_file(path: &Path) -> Result<String, String> {
    let mut file = File::open(path).map_err(|e| {
        format!(
            "failed to open '{}' for SHA-256 verification: {e}",
            path.display()
        )
    })?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf).map_err(|e| {
            format!(
                "failed to read '{}' for SHA-256 verification: {e}",
                path.display()
            )
        })?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(bytes_to_hex(&hasher.finalize()))
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    let mut hex = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_nist_test_vectors() {
        // FIPS 180-4 empty message
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        // FIPS 180-4 "abc"
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        // FIPS 180-4 56-byte message (exercises two-block padding boundary)
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        // Streaming update across arbitrary chunk boundaries
        let mut h = Sha256::new();
        let chunk = [b'a'; 1_000];
        for _ in 0..1_000 {
            h.update(&chunk);
        }
        assert_eq!(
            bytes_to_hex(&h.finalize()),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
    }

    #[test]
    fn cached_binary_path_contains_pinned_version() {
        if let Some(path) = Z3::cached_binary_path() {
            let rendered = path.to_string_lossy();
            assert!(
                rendered.contains(&format!("z3-{PINNED_Z3_VERSION}")),
                "expected cached path to contain pinned Z3 version, got: {rendered}"
            );
        }
        if let Some(path) = Cvc5::cached_binary_path() {
            let rendered = path.to_string_lossy();
            assert!(
                rendered.contains(&format!("cvc5-{PINNED_CVC5_VERSION}")),
                "expected cached path to contain pinned cvc5 version, got: {rendered}"
            );
        }
    }

    #[test]
    fn temp_dir_and_file_lock_guards_clean_up() {
        let base = env::temp_dir();
        let temp_dir = TempDirGuard::new_in(&base, "spectre-lock-test").expect("temp dir created");
        let dir_path = temp_dir.path().to_path_buf();
        assert!(dir_path.is_dir());

        let lock = FileLockGuard::acquire(&dir_path, "z3", "Z3").expect("lock acquired");
        assert!(lock.path.is_file());
        let lock_path = lock.path.clone();
        drop(lock);
        assert!(!lock_path.exists());

        // A lock reclaimed by a peer (different owner token) must survive our drop.
        let lock = FileLockGuard::acquire(&dir_path, "z3", "Z3").expect("lock acquired");
        fs::write(&lock_path, "pid=0 nonce=peer\n").expect("peer reclaims lock");
        drop(lock);
        assert!(lock_path.exists(), "drop must not unlink a peer's lock");
        fs::remove_file(&lock_path).expect("remove peer lock");

        // `Default::default()` resolves `PATH` binaries by filesystem lookup, not by spawning.
        assert!(!path_contains_binary(dir_path.as_os_str(), "bin"));

        let regular = dir_path.join("bin");
        fs::write(&regular, b"ok").expect("write regular file");
        assert!(ensure_regular_non_symlink(&regular, "Z3").is_ok());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // A non-executable file on `PATH` must not shadow the cached solver.
            assert!(!path_contains_binary(dir_path.as_os_str(), "bin"));
            fs::set_permissions(&regular, fs::Permissions::from_mode(0o755)).expect("chmod +x");
        }
        assert!(path_contains_binary(dir_path.as_os_str(), "bin"));

        drop(temp_dir);
        assert!(!dir_path.exists());
    }

    #[test]
    fn ensure_solver_installed_reports_typed_errors() {
        static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
        let install = |cached: Option<PathBuf>| {
            ensure_solver_installed(
                "Nope",
                "spectre-no-such-solver",
                "SPECTRE_NO_SUCH_SOLVER_BIN",
                cached,
                &LOCK,
                || Err("no pinned asset".to_string()),
            )
        };
        let err = install(Some(env::temp_dir().join("spectre-no-such-dir/solver"))).unwrap_err();
        assert_eq!(
            err,
            SmtBackendError::UnsupportedPlatform("no pinned asset".to_string())
        );
        assert_eq!(err.to_string(), "no pinned asset");
        let source: &dyn std::error::Error = &err;
        assert!(source.source().is_none());
        assert!(matches!(install(None), Err(SmtBackendError::Install(_))));
    }

    #[test]
    fn ensure_installed_resolves_runnable_z3() {
        let default = Z3::default();
        let runnable = is_binary_runnable(OsStr::new(default.binary()));
        let required = env::var("SPECTRE_REQUIRE_Z3").as_deref() == Ok("1");
        if !runnable && !required {
            eprintln!(
                "skipping ensure_installed_resolves_runnable_z3: `z3` not found and SPECTRE_REQUIRE_Z3!=1"
            );
            return;
        }
        let z3 = Z3::ensure_installed().expect("Z3::ensure_installed() should succeed");
        assert!(
            is_binary_runnable(OsStr::new(z3.binary())),
            "resolved Z3 binary '{}' must be runnable",
            z3.binary()
        );
    }

    #[test]
    fn ensure_installed_resolves_runnable_cvc5() {
        let default = Cvc5::default();
        let runnable = is_binary_runnable(OsStr::new(default.binary()));
        let required = env::var("SPECTRE_REQUIRE_CVC5").as_deref() == Ok("1");
        if !runnable && !required {
            eprintln!(
                "skipping ensure_installed_resolves_runnable_cvc5: `cvc5` not found and SPECTRE_REQUIRE_CVC5!=1"
            );
            return;
        }
        let cvc5 = Cvc5::ensure_installed().expect("Cvc5::ensure_installed() should succeed");
        assert!(
            is_binary_runnable(OsStr::new(cvc5.binary())),
            "resolved cvc5 binary '{}' must be runnable",
            cvc5.binary()
        );
    }
}
