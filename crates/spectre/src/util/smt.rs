//! External [`Z3`] / [`Cvc5`] solver backends (pure solver invocation).
//!
//! The pinned-release auto-installer (`ensure_installed`) lives in `smt_install`
//! behind the `smt-install` feature.
//!
//! Re-exported as `spectre::smt::backend::{Z3, Cvc5}`.

use std::env;
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};

use crate::core::smt::backend::{SmtBackend, solve_via_incremental_smtlib_command};
use crate::core::smt::{SmtConfig, SmtProof, SmtReport};

#[cfg(feature = "smt-install")]
use super::smt_install as install;
#[cfg(feature = "smt-install")]
pub use super::smt_install::SmtBackendError;

/// Pinned official `Z3Prover/z3` release version cached by Spectre.
pub(super) const PINNED_Z3_VERSION: &str = "4.13.4";

/// Pinned official `cvc5/cvc5` release version cached by Spectre.
pub(super) const PINNED_CVC5_VERSION: &str = "1.5.0";

/// External Z3 solver backend (`z3 -in -smt2`).
///
/// Runs the fast pure-Rust Stage 1 (boundary refutation) and Stage 2
/// (interval refinement) passes first, then discharges any remaining
/// relational or non-linear obligations via a Z3 subprocess under
/// [`SmtConfig::timeout_ms`].
///
/// [`Z3::default`] checks `SPECTRE_Z3_BIN`, `z3` on `PATH`, and Spectre's
/// local cache ([`Z3::cached_binary_path`]) without spawning a subprocess or
/// performing any network requests. With the `smt-install` feature, call `Z3::ensure_installed` to automatically download,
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
    #[cfg(feature = "smt-install")]
    pub fn ensure_installed() -> Result<Self, SmtBackendError> {
        let bin = install::ensure_solver_installed(
            "Z3",
            "z3",
            "SPECTRE_Z3_BIN",
            Self::cached_binary_path(),
            &install::Z3_INSTALL_LOCK,
            install::pinned_z3_asset_for_host,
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
/// performing any network requests. With the `smt-install` feature, call `Cvc5::ensure_installed` to automatically download,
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
    #[cfg(feature = "smt-install")]
    pub fn ensure_installed() -> Result<Self, SmtBackendError> {
        let bin = install::ensure_solver_installed(
            "cvc5",
            "cvc5",
            "SPECTRE_CVC5_BIN",
            Self::cached_binary_path(),
            &install::CVC5_INSTALL_LOCK,
            install::pinned_cvc5_asset_for_host,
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

pub(super) fn solver_bin_filename(solver_id: &str) -> String {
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
pub(super) fn path_contains_binary(path_var: &OsStr, bin_name: &str) -> bool {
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

pub(super) fn env_var_non_empty(key: &str) -> Option<String> {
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
