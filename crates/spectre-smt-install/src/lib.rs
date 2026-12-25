//! Pinned-release installer for the external Z3 / cvc5 solvers used by
//! `spectre::smt::backend::{Z3, Cvc5}` (download, SHA-256 verification,
//! cross-process install lock, local cache).
//!
//! Kept outside `spectre-fsm` so the core library ships no `curl`, archive, or
//! lockfile code. Pass the backend's cache path and wrap the returned binary:
//!
//! ```no_run
//! use spectre::smt::backend::Z3;
//!
//! let z3 = spectre_smt_install::ensure_z3(Z3::cached_binary_path()).map(Z3::with_binary)?;
//! # Ok::<(), spectre_smt_install::InstallError>(())
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::env;
use std::ffi::OsStr;
use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Read, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock, mpsc};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

/// Pinned official `Z3Prover/z3` release version installed by [`ensure_z3`].
pub const Z3_VERSION: &str = "4.13.4";

/// Pinned official `cvc5/cvc5` release version installed by [`ensure_cvc5`].
pub const CVC5_VERSION: &str = "1.5.0";

/// Counter for unique temporary staging directories during downloads.
static TEMP_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Per-solver in-process mutexes preventing concurrent threads from racing on
/// downloading or installing into the shared cache directory.
static Z3_INSTALL_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
static CVC5_INSTALL_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

/// Age after which a leftover install lockfile is treated as stale and reclaimed.
const INSTALL_LOCK_STALE_SECS: u64 = 120;

/// How often a live install refreshes its lockfile mtime so peers never see it as stale.
const INSTALL_LOCK_HEARTBEAT: Duration = Duration::from_secs(15);

/// Maximum time to wait for a peer process holding the install lockfile.
const INSTALL_LOCK_TIMEOUT_SECS: u64 = 180;

/// Why [`ensure_z3`] or [`ensure_cvc5`] could not provide a runnable solver.
#[non_exhaustive]
#[derive(Debug)]
pub enum InstallError {
    /// The `SPECTRE_Z3_BIN` / `SPECTRE_CVC5_BIN` override names a binary that does not run.
    InvalidOverride {
        /// Name of the override environment variable.
        env_var: String,
        /// The non-runnable binary it names.
        binary: String,
    },
    /// No pinned release asset exists for the host OS and architecture.
    UnsupportedPlatform {
        /// Solver without a pinned asset (`"z3"` or `"cvc5"`).
        solver: String,
        /// Host operating system ([`std::env::consts::OS`]).
        os: &'static str,
        /// Host architecture ([`std::env::consts::ARCH`]).
        arch: &'static str,
    },
    /// The downloaded archive's SHA-256 digest differs from the pinned digest.
    ChecksumMismatch {
        /// Release asset URL that was downloaded.
        url: String,
        /// Pinned SHA-256 digest (lowercase hex).
        expected: String,
        /// Digest of the downloaded bytes (lowercase hex).
        actual: String,
    },
    /// A filesystem operation on the solver cache failed.
    Io {
        /// Path the operation targeted.
        path: PathBuf,
        /// Underlying I/O error (also returned by [`std::error::Error::source`]).
        source: io::Error,
    },
    /// Locating the cache, downloading, extracting, or smoke-testing the solver failed.
    Install {
        /// Human-readable failure description.
        message: String,
    },
}

impl std::fmt::Display for InstallError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidOverride { env_var, binary } => write!(
                f,
                "{env_var} is set to '{binary}', but `{binary} --version` failed to run"
            ),
            Self::UnsupportedPlatform { solver, os, arch } => write!(
                f,
                "no pinned {solver} release asset for {os}/{arch}; install {solver} manually or set its SPECTRE_*_BIN override"
            ),
            Self::ChecksumMismatch {
                url,
                expected,
                actual,
            } => write!(
                f,
                "SHA-256 mismatch for {url}: expected {expected}, got {actual}"
            ),
            Self::Io { path, source } => {
                write!(
                    f,
                    "solver cache I/O failed at '{}': {source}",
                    path.display()
                )
            }
            Self::Install { message } => f.write_str(message),
        }
    }
}

impl std::error::Error for InstallError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct ReleaseAsset {
    url: &'static str,
    sha256: &'static str,
    inner_bin: &'static str,
}

/// Resolve a runnable `z3` binary, downloading the pinned official release if necessary.
///
/// Resolution order:
/// 1. `SPECTRE_Z3_BIN` (fails immediately if set to a non-runnable path).
/// 2. `z3` already on `PATH` (zero network).
/// 3. An already-installed binary at `cached_path` (zero network).
/// 4. Download the pinned GitHub release archive for the host `(OS, ARCH)`, verify
///    its SHA-256 digest in pure Rust, and atomically install it at `cached_path`.
///
/// Pass `Z3::cached_binary_path()` so `Z3::default()` finds the installed binary.
///
/// # Errors
///
/// Returns an [`InstallError`] if `SPECTRE_Z3_BIN` is invalid, the host platform has
/// no pinned asset, the download or extraction fails, or the checksum does not match.
pub fn ensure_z3(cached_path: Option<PathBuf>) -> Result<String, InstallError> {
    ensure_solver_installed(
        "Z3",
        "z3",
        "SPECTRE_Z3_BIN",
        cached_path,
        &Z3_INSTALL_LOCK,
        pinned_z3_asset_for_host,
    )
}

/// Resolve a runnable `cvc5` binary, downloading the pinned official release if necessary.
///
/// Same resolution order and errors as [`ensure_z3`], using `SPECTRE_CVC5_BIN`,
/// `cvc5` on `PATH`, and `Cvc5::cached_binary_path()`.
///
/// # Errors
///
/// Returns an [`InstallError`] under the same conditions as [`ensure_z3`].
pub fn ensure_cvc5(cached_path: Option<PathBuf>) -> Result<String, InstallError> {
    ensure_solver_installed(
        "cvc5",
        "cvc5",
        "SPECTRE_CVC5_BIN",
        cached_path,
        &CVC5_INSTALL_LOCK,
        pinned_cvc5_asset_for_host,
    )
}

fn env_var_non_empty(key: &str) -> Option<String> {
    env::var(key).ok().filter(|v| !v.is_empty())
}

fn solver_bin_filename(solver_id: &str) -> String {
    if cfg!(windows) {
        format!("{solver_id}.exe")
    } else {
        solver_id.to_string()
    }
}

fn ensure_solver_installed(
    label: &str,
    solver_id: &str,
    env_var: &str,
    cached_path: Option<PathBuf>,
    install_lock: &'static OnceLock<Mutex<()>>,
    select_asset: fn() -> Option<ReleaseAsset>,
) -> Result<String, InstallError> {
    let install = |message| InstallError::Install { message };
    let io_at = |path: &Path| {
        let path = path.to_path_buf();
        move |source| InstallError::Io { path, source }
    };
    if let Some(env_bin) = env_var_non_empty(env_var) {
        if is_binary_runnable(OsStr::new(&env_bin)) {
            return Ok(env_bin);
        }
        return Err(InstallError::InvalidOverride {
            env_var: env_var.to_string(),
            binary: env_bin,
        });
    }

    if is_binary_runnable(OsStr::new(solver_id)) {
        return Ok(solver_id.to_string());
    }

    let cached_path = cached_path.ok_or_else(|| {
        install(format!(
            "unable to determine cache directory (set XDG_CACHE_HOME/HOME or LOCALAPPDATA, or install {solver_id} on PATH)"
        ))
    })?;
    let cached_bin = normalize_cache_path(&cached_path, label)?;
    let cached_path = PathBuf::from(&cached_bin);

    if cached_path.is_file() && is_binary_runnable(cached_path.as_os_str()) {
        return Ok(cached_bin);
    }

    let asset = select_asset().ok_or_else(|| InstallError::UnsupportedPlatform {
        solver: solver_id.to_string(),
        os: env::consts::OS,
        arch: env::consts::ARCH,
    })?;
    let cache_dir = cached_path
        .parent()
        .ok_or_else(|| install(format!("invalid cached {label} binary path")))?;

    let _in_proc_guard = install_lock
        .get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|e| e.into_inner());

    fs::create_dir_all(cache_dir).map_err(io_at(cache_dir))?;

    let _file_lock = FileLockGuard::acquire(cache_dir, solver_id, label).map_err(install)?;

    // Re-check after acquiring both in-process and cross-process locks in case a
    // concurrent thread or process completed the installation while we waited.
    if cached_path.is_file() && is_binary_runnable(cached_path.as_os_str()) {
        return Ok(cached_bin);
    }

    let temp_dir = TempDirGuard::new_in(cache_dir, solver_id).map_err(install)?;
    let zip_path = temp_dir.path().join(format!("{solver_id}.zip"));

    download_file(label, asset.url, &zip_path).map_err(install)?;

    let actual_sha256 = sha256_file(&zip_path).map_err(install)?;
    if actual_sha256 != asset.sha256 {
        return Err(InstallError::ChecksumMismatch {
            url: asset.url.to_string(),
            expected: asset.sha256.to_string(),
            actual: actual_sha256,
        });
    }

    let extract_dir = temp_dir.path().join("extract");
    fs::create_dir_all(&extract_dir).map_err(io_at(&extract_dir))?;

    let bin_name = solver_bin_filename(solver_id);
    let staged_bin = extract_archive_binary(
        label,
        &zip_path,
        &extract_dir,
        asset.inner_bin,
        &bin_name,
        cache_dir,
    )
    .map_err(install)?;
    ensure_regular_non_symlink(&staged_bin, label).map_err(install)?;
    set_executable_permissions(&staged_bin).map_err(install)?;

    if let Err(rename_err) = fs::rename(&staged_bin, &cached_path) {
        if !(cached_path.is_file() && is_binary_runnable(cached_path.as_os_str())) {
            return Err(io_at(&cached_path)(rename_err));
        }
    }

    if !is_binary_runnable(cached_path.as_os_str()) {
        return Err(install(format!(
            "downloaded {label} binary at '{}' failed `--version` smoke check",
            cached_path.display()
        )));
    }

    Ok(cached_bin)
}

/// Make the cache path absolute and require UTF-8, returning it as the `String` callers launch.
///
/// `Command::new` looks a bare relative filename up on `PATH` instead of running the cached
/// file, and a lossy conversion of a non-UTF-8 path would name a file that does not exist.
fn normalize_cache_path(path: &Path, label: &str) -> Result<String, InstallError> {
    let absolute = std::path::absolute(path).map_err(|source| InstallError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    absolute
        .to_str()
        .map(str::to_owned)
        .ok_or_else(|| InstallError::Install {
            message: format!(
                "cached {label} binary path '{}' is not valid UTF-8",
                absolute.display()
            ),
        })
}

fn pinned_z3_asset_for_host() -> Option<ReleaseAsset> {
    match (env::consts::OS, env::consts::ARCH) {
        ("linux", "x86_64") => Some(ReleaseAsset {
            url: "https://github.com/Z3Prover/z3/releases/download/z3-4.13.4/z3-4.13.4-x64-glibc-2.35.zip",
            sha256: "93f91f9c6f4a00a041c19fc7a74adc1f441c8244ce70d486e19abcd89c6a014b",
            inner_bin: "z3-4.13.4-x64-glibc-2.35/bin/z3",
        }),
        ("linux", "aarch64") => Some(ReleaseAsset {
            url: "https://github.com/Z3Prover/z3/releases/download/z3-4.13.4/z3-4.13.4-arm64-glibc-2.34.zip",
            sha256: "37533e7a06f82ac28d9dfe9c10dc143013afbca2515dc236cce35b952808b2b9",
            inner_bin: "z3-4.13.4-arm64-glibc-2.34/bin/z3",
        }),
        ("macos", "aarch64") => Some(ReleaseAsset {
            url: "https://github.com/Z3Prover/z3/releases/download/z3-4.13.4/z3-4.13.4-arm64-osx-13.7.1.zip",
            sha256: "e23d03005558c1b5d3c1b8bd503e65b84edfe3f1ae4298bd8c4710b5b0a645eb",
            inner_bin: "z3-4.13.4-arm64-osx-13.7.1/bin/z3",
        }),
        ("macos", "x86_64") => Some(ReleaseAsset {
            url: "https://github.com/Z3Prover/z3/releases/download/z3-4.13.4/z3-4.13.4-x64-osx-13.7.1.zip",
            sha256: "7598c2be3129429e83fb5082b92ae973f41a6a289873b4ea33180d9072067e80",
            inner_bin: "z3-4.13.4-x64-osx-13.7.1/bin/z3",
        }),
        ("windows", "x86_64") => Some(ReleaseAsset {
            url: "https://github.com/Z3Prover/z3/releases/download/z3-4.13.4/z3-4.13.4-x64-win.zip",
            sha256: "0a36dd5654fe423d23a727c4570c9db9a315926a4301189b868b6eb9bfd5979d",
            inner_bin: "z3-4.13.4-x64-win/bin/z3.exe",
        }),
        ("windows", "aarch64") => Some(ReleaseAsset {
            url: "https://github.com/Z3Prover/z3/releases/download/z3-4.13.4/z3-4.13.4-arm64-win.zip",
            sha256: "814a5d226d308cea85e335b50621316ad18bafe330449d3d73dac403e7de591d",
            inner_bin: "z3-4.13.4-arm64-win/bin/z3.exe",
        }),
        _ => None,
    }
}

fn pinned_cvc5_asset_for_host() -> Option<ReleaseAsset> {
    match (env::consts::OS, env::consts::ARCH) {
        ("linux", "x86_64") => Some(ReleaseAsset {
            url: "https://github.com/cvc5/cvc5/releases/download/cvc5-1.5.0/cvc5-Linux-x86_64-static.zip",
            sha256: "1627d6a1debbb64d1f7ae3659233d8e14e1ac53db22c1f4e5663da8972ddd6a6",
            inner_bin: "cvc5-Linux-x86_64-static/bin/cvc5",
        }),
        ("linux", "aarch64") => Some(ReleaseAsset {
            url: "https://github.com/cvc5/cvc5/releases/download/cvc5-1.5.0/cvc5-Linux-arm64-static.zip",
            sha256: "c45433d352b5ca1af8ccbccd222cc2e2fa4e7b0d83a7a86372e02e2d49883f7e",
            inner_bin: "cvc5-Linux-arm64-static/bin/cvc5",
        }),
        ("macos", "aarch64") => Some(ReleaseAsset {
            url: "https://github.com/cvc5/cvc5/releases/download/cvc5-1.5.0/cvc5-macOS-arm64-static.zip",
            sha256: "6958a0816f2dffda05ba1fa576e4614fceeaf58651132c5e5100860f304694de",
            inner_bin: "cvc5-macOS-arm64-static/bin/cvc5",
        }),
        ("macos", "x86_64") => Some(ReleaseAsset {
            url: "https://github.com/cvc5/cvc5/releases/download/cvc5-1.5.0/cvc5-macOS-x86_64-static.zip",
            sha256: "5eafe31654d60024bc8c125241a21ed815acffcf996cbadb894530773e9637c1",
            inner_bin: "cvc5-macOS-x86_64-static/bin/cvc5",
        }),
        ("windows", "x86_64") => Some(ReleaseAsset {
            url: "https://github.com/cvc5/cvc5/releases/download/cvc5-1.5.0/cvc5-Win64-x86_64-static.zip",
            sha256: "0a7a62acbe96f09834ff1b537594a7d459ad96db0cd722eaf85456515ad80043",
            inner_bin: "cvc5-Win64-x86_64-static/bin/cvc5.exe",
        }),
        ("windows", "aarch64") => Some(ReleaseAsset {
            url: "https://github.com/cvc5/cvc5/releases/download/cvc5-1.5.0/cvc5-Win64-arm64-static.zip",
            sha256: "ecb6ba6cb7b7081ed19029793eb8f08e7d74874f2fbfe51ce06fa224c2551cab",
            inner_bin: "cvc5-Win64-arm64-static/bin/cvc5.exe",
        }),
        _ => None,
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
    /// Refreshes the lockfile mtime while the install runs; dropping the sender stops it.
    heartbeat: Option<(mpsc::Sender<()>, thread::JoinHandle<()>)>,
}

impl FileLockGuard {
    fn acquire(cache_dir: &Path, solver_id: &str, label: &str) -> Result<Self, String> {
        Self::acquire_with_heartbeat(cache_dir, solver_id, label, INSTALL_LOCK_HEARTBEAT)
    }

    fn acquire_with_heartbeat(
        cache_dir: &Path,
        solver_id: &str,
        label: &str,
        heartbeat: Duration,
    ) -> Result<Self, String> {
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
                    let mut guard = Self {
                        path: lock_path,
                        token,
                        heartbeat: None,
                    };
                    file.write_all(guard.token.as_bytes()).map_err(|e| {
                        // `Drop` only unlinks a lockfile holding the full token.
                        let _ = fs::remove_file(&guard.path);
                        format!(
                            "failed to write {label} install lock at '{}': {e}",
                            guard.path.display()
                        )
                    })?;
                    guard.heartbeat = Some(spawn_lock_heartbeat(
                        guard.path.clone(),
                        guard.token.clone(),
                        heartbeat,
                    ));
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
        if let Some((stop, thread)) = self.heartbeat.take() {
            drop(stop);
            let _ = thread.join();
        }
        // A peer may have reclaimed our lock as stale; never unlink a lock we no longer own.
        if fs::read_to_string(&self.path).is_ok_and(|owner| owner == self.token) {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// Keep a held lockfile fresh: an install (300s download cap) can outlive the stale threshold.
fn spawn_lock_heartbeat(
    path: PathBuf,
    token: String,
    interval: Duration,
) -> (mpsc::Sender<()>, thread::JoinHandle<()>) {
    let (stop_tx, stop_rx) = mpsc::channel::<()>();
    let thread = thread::spawn(move || {
        while stop_rx.recv_timeout(interval) == Err(mpsc::RecvTimeoutError::Timeout) {
            // Stop once the lock is no longer ours; never refresh a peer's lock.
            let owned = fs::read_to_string(&path).is_ok_and(|owner| owner == token);
            let refreshed = owned
                && OpenOptions::new()
                    .write(true)
                    .open(&path)
                    .and_then(|file| file.set_modified(SystemTime::now()))
                    .is_ok();
            if !refreshed {
                break;
            }
        }
    });
    (stop_tx, thread)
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

fn download_file(label: &str, url: &str, dest: &Path) -> Result<(), String> {
    // `curl.exe` ships with Windows 10 1803+, so one bounded (`--max-time`) path covers every OS.
    let output = Command::new(if cfg!(windows) { "curl.exe" } else { "curl" })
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
    fn pinned_assets_match_exported_versions() {
        if let Some(asset) = pinned_z3_asset_for_host() {
            assert!(
                asset.url.contains(&format!("/z3-{Z3_VERSION}/")),
                "{}",
                asset.url
            );
        }
        if let Some(asset) = pinned_cvc5_asset_for_host() {
            assert!(
                asset.url.contains(&format!("/cvc5-{CVC5_VERSION}/")),
                "{}",
                asset.url
            );
        }
    }

    #[test]
    fn held_install_lock_is_refreshed_and_never_goes_stale() {
        let temp_dir = TempDirGuard::new_in(&env::temp_dir(), "spectre-heartbeat-test")
            .expect("temp dir created");
        let lock = FileLockGuard::acquire_with_heartbeat(
            temp_dir.path(),
            "z3",
            "Z3",
            Duration::from_millis(20),
        )
        .expect("lock acquired");
        // Backdate the lock past the stale threshold, as if the install had run for an hour.
        let hour_ago = SystemTime::now() - Duration::from_secs(3600);
        OpenOptions::new()
            .write(true)
            .open(&lock.path)
            .and_then(|file| file.set_modified(hour_ago))
            .expect("backdate lock");
        let deadline = Instant::now() + Duration::from_secs(10);
        while is_lockfile_stale(&lock.path) && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        assert!(
            !is_lockfile_stale(&lock.path),
            "a live owner must keep its lock fresh"
        );
        let lock_path = lock.path.clone();
        drop(lock);
        assert!(!lock_path.exists());
    }

    #[test]
    fn cache_path_is_made_absolute_and_must_be_utf8() {
        // A bare filename would be resolved through `PATH` by `Command::new`.
        let normalized = normalize_cache_path(Path::new("z3"), "Z3").expect("normalized");
        assert_eq!(
            PathBuf::from(&normalized),
            env::current_dir().expect("cwd").join("z3")
        );
        assert!(Path::new(&normalized).is_absolute());

        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
            let bad = env::temp_dir().join(OsStr::from_bytes(b"spectre-\xff-cache/solver"));
            let err = ensure_solver_installed(
                "Test",
                "spectre-no-such-solver",
                "SPECTRE_TEST_UNSET_SOLVER_BIN",
                Some(bad),
                &LOCK,
                || None,
            )
            .expect_err("non-UTF-8 cache path is rejected");
            assert!(
                matches!(&err, InstallError::Install { message } if message.contains("not valid UTF-8")),
                "got: {err:?}"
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

        let regular = dir_path.join("bin");
        fs::write(&regular, b"ok").expect("write regular file");
        assert!(ensure_regular_non_symlink(&regular, "Z3").is_ok());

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
                || None,
            )
        };
        let err = install(Some(env::temp_dir().join("spectre-no-such-dir/solver"))).unwrap_err();
        assert!(
            matches!(&err, InstallError::UnsupportedPlatform { solver, os, .. }
                if solver == "spectre-no-such-solver" && *os == env::consts::OS),
            "{err:?}"
        );
        assert!(
            err.to_string()
                .starts_with("no pinned spectre-no-such-solver release asset")
        );
        assert!(std::error::Error::source(&err).is_none());
        assert!(matches!(install(None), Err(InstallError::Install { .. })));

        // I/O failures keep the path and expose the `io::Error` through `source()`.
        let file = env::temp_dir().join(format!("spectre-not-a-dir-{}", std::process::id()));
        fs::write(&file, b"x").expect("write blocker file");
        let err = ensure_solver_installed(
            "Nope",
            "spectre-no-such-solver",
            "SPECTRE_NO_SUCH_SOLVER_BIN",
            Some(file.join("sub/solver")),
            &LOCK,
            // Cache-dir creation fails before the asset is read, so a dummy keeps this
            // case host-independent (no pinned asset required).
            || {
                Some(ReleaseAsset {
                    url: "",
                    sha256: "",
                    inner_bin: "",
                })
            },
        )
        .unwrap_err();
        fs::remove_file(&file).expect("remove blocker file");
        assert!(
            matches!(&err, InstallError::Io { path, .. } if *path == file.join("sub")),
            "{err:?}"
        );
        assert!(std::error::Error::source(&err).is_some());
    }

    #[test]
    fn ensure_resolves_solvers_already_on_path_without_a_cache() {
        type Ensure = fn(Option<PathBuf>) -> Result<String, InstallError>;
        let solvers: [(&str, &str, Ensure); 2] = [
            ("z3", "SPECTRE_Z3_BIN", ensure_z3),
            ("cvc5", "SPECTRE_CVC5_BIN", ensure_cvc5),
        ];
        for (solver, env_var, ensure) in solvers {
            if env_var_non_empty(env_var).is_some() || !is_binary_runnable(OsStr::new(solver)) {
                eprintln!("skipping {solver}: not on PATH (or {env_var} is set)");
                continue;
            }
            assert_eq!(ensure(None).expect("PATH solver resolves"), solver);
        }
    }
}
