//! Cross-language worker RPC (`spectre-worker/v1`) over NDJSON stdio.
//!
//! > **Experimental:** The `interop` feature (`spectre-worker/v1`, [`Worker`],
//! > [`Remote`], and the TypeScript/Python `serve` helpers) is **experimental
//! > and outside Spectre's public API stability promise**. Wire formats, types,
//! > and error semantics may change without notice between releases.
//!
//! [`Worker`] spawns an out-of-process worker speaking the 4-op `spectre-worker/v1`
//! protocol (`hello`, `init`, `step`, `crash`) and exposes named machines as
//! [`Remote`] values implementing [`Machine`].
//!
//! [`Remote`] is strictly for **offline verification** ([`crate::verify::Proof`] /
//! [`crate::System`]) — **do not use [`Remote`] in a production [`crate::Actor`]**
//! because [`Machine::transition`] is infallible and [`Remote::transition`]
//! panics on worker, transport, timeout, protocol, decode, or non-determinism
//! errors.
//!
//! States, events, and effects cross the wire as canonical JSON; numbers must be
//! finite and Rust integers sent as events must lie within JSON safe-integer
//! bounds (`±(2^53 - 1)`). [`RemoteState`] equality and hashing compare only the
//! worker's canonical raw JSON bytes so unmodeled worker fields are preserved.

use std::collections::HashMap;
use std::ffi::OsStr;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::marker::PhantomData;
use std::ops::Deref;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use serde::de::DeserializeOwned;
use serde::ser::{
    self, SerializeMap, SerializeSeq, SerializeStruct, SerializeStructVariant, SerializeTuple,
    SerializeTupleStruct, SerializeTupleVariant,
};
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;

use crate::{HasPhase, Machine};

const PROTOCOL_VERSION: u32 = 1;
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;
const MAX_STDERR_BYTES: usize = 8 * 1024;
const GRACEFUL_SHUTDOWN: Duration = Duration::from_secs(2);
const MAX_SAFE_JSON_INT: i64 = (1_i64 << 53) - 1;
const STEP_RECHECK_INTERVAL: u64 = 16;
const MAX_ERROR_SNIPPET_BYTES: usize = 200;

/// Error returned by [`Worker`] and [`Remote`] operations.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RemoteError {
    /// Failed to spawn the worker process.
    Spawn {
        /// Underlying spawn failure description.
        message: String,
    },
    /// The worker returned a protocol/runtime error, timed out, exited
    /// unexpectedly, or the handle is unbound.
    Worker {
        /// Operation name (`"hello"`, `"init"`, `"step"`, `"crash"`).
        op: &'static str,
        /// Error detail.
        message: String,
        /// Captured tail of the worker's `stderr`, if any.
        stderr: String,
    },
    /// Failed to encode a Rust event or decode a worker state/effect.
    Decode {
        /// What failed (`"event"`, `"view"`, `"effects"`).
        target: &'static str,
        /// Serialization or deserialization error message.
        message: String,
        /// Raw JSON payload that failed to decode, if available.
        payload: String,
    },
    /// Requested machine name was not advertised by the worker in `hello`.
    UnknownMachine {
        /// Requested machine name.
        machine: String,
        /// Machine names advertised by the worker.
        available: Vec<String>,
    },
}

impl fmt::Display for RemoteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Spawn { message } => write!(f, "failed to spawn worker: {message}"),
            Self::Worker {
                op,
                message,
                stderr,
            } => {
                write!(f, "worker `{op}` failed: {message}")?;
                if !stderr.is_empty() {
                    write!(f, "\nworker stderr:\n{stderr}")?;
                }
                Ok(())
            }
            Self::Decode {
                target,
                message,
                payload,
            } => {
                write!(f, "failed to decode remote {target}: {message}")?;
                if !payload.is_empty() {
                    write!(f, " (payload: {payload})")?;
                }
                Ok(())
            }
            Self::UnknownMachine { machine, available } => write!(
                f,
                "unknown remote machine `{machine}` (available: {})",
                available.join(", ")
            ),
        }
    }
}

impl std::error::Error for RemoteError {}

/// Remote machine state pairing a typed Rust view `V` with the worker's
/// canonical raw JSON state.
///
/// `PartialEq`, `Eq`, and `Hash` compare only [`Self::raw_json`], preserving
/// unmodeled worker fields verbatim across transitions.
#[derive(Clone, Debug)]
pub struct RemoteState<V> {
    raw: Arc<str>,
    phase: Arc<str>,
    terminal: bool,
    view: V,
}

impl<V> RemoteState<V> {
    /// Returns the worker's canonical JSON representation of this state.
    pub fn raw_json(&self) -> &str {
        &self.raw
    }
}

impl<V> Deref for RemoteState<V> {
    type Target = V;
    fn deref(&self) -> &V {
        &self.view
    }
}

impl<V> PartialEq for RemoteState<V> {
    fn eq(&self, other: &Self) -> bool {
        self.raw == other.raw
    }
}

impl<V> Eq for RemoteState<V> {}

impl<V> Hash for RemoteState<V> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.raw.hash(state);
    }
}

impl<V> HasPhase for RemoteState<V> {
    type Phase = Arc<str>;
    fn phase(&self) -> Arc<str> {
        Arc::clone(&self.phase)
    }
    fn is_terminal(&self) -> bool {
        self.terminal
    }
}

struct Transport {
    write_tx: Option<mpsc::SyncSender<String>>,
    write_ack_rx: mpsc::Receiver<Result<(), String>>,
    rx: mpsc::Receiver<Result<Option<String>, String>>,
    child: Child,
    poisoned: Option<String>,
}

impl Transport {
    fn poison(&mut self, reason: String) -> String {
        if self.poisoned.is_none() {
            self.poisoned = Some(reason.clone());
            let _ = self.write_tx.take();
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
        reason
    }
}

impl Drop for Transport {
    fn drop(&mut self) {
        let _ = self.write_tx.take();
        if self.poisoned.is_none() {
            let deadline = Instant::now() + GRACEFUL_SHUTDOWN;
            while matches!(self.child.try_wait(), Ok(None)) && Instant::now() < deadline {
                thread::sleep(Duration::from_millis(10));
            }
            if matches!(self.child.try_wait(), Ok(Some(_))) {
                return;
            }
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct WorkerInner {
    transport: Mutex<Transport>,
    stderr: Arc<Mutex<Vec<u8>>>,
    timeout: Mutex<Duration>,
    machines: Vec<String>,
}

impl WorkerInner {
    fn stderr_snapshot(&self) -> String {
        self.stderr
            .lock()
            .map(|b| String::from_utf8_lossy(&b).trim().to_owned())
            .unwrap_or_default()
    }

    fn worker_err(&self, op: &'static str, message: String) -> RemoteError {
        RemoteError::Worker {
            op,
            message,
            stderr: self.stderr_snapshot(),
        }
    }

    fn check_poisoned(&self, op: &'static str) -> Result<(), RemoteError> {
        let guard = self.transport.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(reason) = &guard.poisoned {
            return Err(self.worker_err(op, format!("worker transport poisoned: {reason}")));
        }
        Ok(())
    }

    fn poison_and_err(&self, op: &'static str, message: String) -> RemoteError {
        let mut guard = self.transport.lock().unwrap_or_else(|e| e.into_inner());
        let msg = guard.poison(message);
        self.worker_err(op, msg)
    }

    fn call<T: DeserializeOwned>(
        &self,
        op: &'static str,
        req_json: &str,
    ) -> Result<T, RemoteError> {
        let timeout = self.timeout.lock().map(|d| *d).unwrap_or(DEFAULT_TIMEOUT);
        let mut guard = self.transport.lock().unwrap_or_else(|e| e.into_inner());

        if let Some(reason) = &guard.poisoned {
            return Err(self.worker_err(op, format!("worker transport poisoned: {reason}")));
        }

        match guard.rx.try_recv() {
            Err(mpsc::TryRecvError::Empty) => {}
            Ok(Ok(Some(_))) => {
                let msg = guard.poison("worker emitted unsolicited stdout frame".into());
                return Err(self.worker_err(op, msg));
            }
            Ok(Ok(None)) | Err(mpsc::TryRecvError::Disconnected) => {
                let msg = guard.poison("worker closed stdout unexpectedly (EOF)".into());
                return Err(self.worker_err(op, msg));
            }
            Ok(Err(err)) => {
                let msg = guard.poison(err);
                return Err(self.worker_err(op, msg));
            }
        }

        let Some(deadline) = Instant::now().checked_add(timeout) else {
            return Err(self.worker_err(op, "timeout deadline is not representable".into()));
        };

        let send_ok = guard
            .write_tx
            .as_ref()
            .is_some_and(|tx| tx.send(req_json.to_owned()).is_ok());
        if !send_ok {
            let msg = guard.poison("worker stdin writer closed unexpectedly".into());
            return Err(self.worker_err(op, msg));
        }

        let write_wait = deadline.saturating_duration_since(Instant::now());
        match guard.write_ack_rx.recv_timeout(write_wait) {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                let msg = guard.poison(format!("failed to write request to worker stdin: {e}"));
                return Err(self.worker_err(op, msg));
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                let msg = guard.poison("worker stdin writer disconnected".into());
                return Err(self.worker_err(op, msg));
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                let msg = guard.poison(format!(
                    "worker RPC timed out writing request after {}ms",
                    timeout.as_millis()
                ));
                return Err(self.worker_err(op, msg));
            }
        }

        let read_wait = deadline.saturating_duration_since(Instant::now());
        let line = match guard.rx.recv_timeout(read_wait) {
            Ok(Ok(Some(line))) => line,
            Ok(Ok(None)) | Err(mpsc::RecvTimeoutError::Disconnected) => {
                let msg = guard.poison("worker closed stdout unexpectedly (EOF)".into());
                return Err(self.worker_err(op, msg));
            }
            Ok(Err(err)) => {
                let msg = guard.poison(err);
                return Err(self.worker_err(op, msg));
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                let msg = guard.poison(format!(
                    "worker RPC timed out after {}ms",
                    timeout.as_millis()
                ));
                return Err(self.worker_err(op, msg));
            }
        };

        let env: RawEnvelope = match serde_json::from_str(&line) {
            Ok(env) => env,
            Err(e) => {
                let msg = guard.poison(format!("malformed worker JSON envelope: {e}"));
                return Err(self.worker_err(op, msg));
            }
        };
        if !env.ok {
            let msg = env
                .error
                .unwrap_or_else(|| "worker returned ok:false without error message".into());
            return Err(self.worker_err(op, msg));
        }
        let Some(raw) = env.result else {
            let msg = guard.poison("worker response had ok:true without `result` field".into());
            return Err(self.worker_err(op, msg));
        };
        serde_json::from_str::<T>(raw.get()).map_err(|e| {
            let msg = guard.poison(format!("invalid `{op}` result schema: {e}"));
            self.worker_err(op, msg)
        })
    }
}

fn de_some_raw<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Box<RawValue>>, D::Error> {
    Box::<RawValue>::deserialize(d).map(Some)
}

#[derive(Deserialize)]
struct RawEnvelope {
    ok: bool,
    #[serde(default, deserialize_with = "de_some_raw")]
    result: Option<Box<RawValue>>,
    #[serde(default)]
    error: Option<String>,
}

#[derive(Deserialize)]
struct WireHello {
    v: u32,
    machines: Vec<String>,
}

#[derive(Deserialize)]
struct WireState {
    state: Box<RawValue>,
    phase: String,
    terminal: bool,
}

#[derive(Deserialize)]
struct WireStep {
    state: Box<RawValue>,
    phase: String,
    terminal: bool,
    effects: Box<RawValue>,
}

#[derive(Clone, PartialEq, Eq)]
struct CachedWireState {
    raw: Arc<str>,
    phase: Arc<str>,
    terminal: bool,
}

impl CachedWireState {
    fn from_wire(state: &RawValue, phase: String, terminal: bool) -> Self {
        Self {
            raw: Arc::from(state.get()),
            phase: Arc::from(phase),
            terminal,
        }
    }

    fn decode<V: DeserializeOwned>(&self) -> Result<RemoteState<V>, RemoteError> {
        let view = serde_json::from_str::<V>(&self.raw).map_err(|e| RemoteError::Decode {
            target: "view",
            message: e.to_string(),
            payload: self.raw.to_string(),
        })?;
        Ok(RemoteState {
            raw: Arc::clone(&self.raw),
            phase: Arc::clone(&self.phase),
            terminal: self.terminal,
            view,
        })
    }
}

fn read_bounded_line<R: BufRead>(reader: &mut R, limit: usize) -> Result<Option<String>, String> {
    let mut buf = Vec::new();
    loop {
        let chunk = match reader.fill_buf() {
            Ok([]) => {
                return (!buf.is_empty())
                    .then(|| String::from_utf8(buf))
                    .transpose()
                    .map_err(|e| format!("invalid UTF-8: {e}"));
            }
            Ok(c) => c,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("stdout read error: {e}")),
        };
        let (take, done) = match chunk.iter().position(|&b| b == b'\n') {
            Some(pos) => (pos, true),
            None => (chunk.len(), false),
        };
        if buf.len() + take > limit {
            return Err(format!("worker response exceeded {limit}-byte frame limit"));
        }
        buf.extend_from_slice(&chunk[..take]);
        reader.consume(if done { take + 1 } else { take });
        if done {
            break;
        }
    }
    if buf.last() == Some(&b'\r') {
        buf.pop();
    }
    String::from_utf8(buf)
        .map(Some)
        .map_err(|e| format!("worker response was not valid UTF-8: {e}"))
}

fn default_timeout() -> Duration {
    std::env::var("SPECTRE_WORKER_TIMEOUT_MS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .map(Duration::from_millis)
        .unwrap_or(DEFAULT_TIMEOUT)
}

#[derive(Debug)]
struct EventNumError(String);

impl fmt::Display for EventNumError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for EventNumError {}

impl ser::Error for EventNumError {
    fn custom<T: fmt::Display>(msg: T) -> Self {
        Self(msg.to_string())
    }
}

struct StrictEventValidator;

impl StrictEventValidator {
    fn check_f64(v: f64) -> Result<(), EventNumError> {
        if !v.is_finite() {
            return Err(EventNumError(format!(
                "non-finite float ({v}) is not valid JSON"
            )));
        }
        if v.fract() == 0.0 && v.abs() > MAX_SAFE_JSON_INT as f64 {
            return Err(EventNumError(format!(
                "integral float {v} exceeds JSON safe-integer bounds (±{MAX_SAFE_JSON_INT})"
            )));
        }
        if v == 0.0 && v.is_sign_negative() {
            return Err(EventNumError(
                "cannot serialize -0.0; normalize to 0.0".into(),
            ));
        }
        Ok(())
    }

    fn check_int(v: i128) -> Result<(), EventNumError> {
        let bound = i128::from(MAX_SAFE_JSON_INT);
        if !(-bound..=bound).contains(&v) {
            return Err(EventNumError(format!(
                "integer {v} exceeds JSON safe-integer bounds (±{MAX_SAFE_JSON_INT})"
            )));
        }
        Ok(())
    }
}

impl ser::Serializer for StrictEventValidator {
    type Ok = ();
    type Error = EventNumError;
    type SerializeSeq = Self;
    type SerializeTuple = Self;
    type SerializeTupleStruct = Self;
    type SerializeTupleVariant = Self;
    type SerializeMap = Self;
    type SerializeStruct = Self;
    type SerializeStructVariant = Self;

    fn serialize_bool(self, _: bool) -> Result<(), Self::Error> {
        Ok(())
    }
    fn serialize_i8(self, _: i8) -> Result<(), Self::Error> {
        Ok(())
    }
    fn serialize_i16(self, _: i16) -> Result<(), Self::Error> {
        Ok(())
    }
    fn serialize_i32(self, _: i32) -> Result<(), Self::Error> {
        Ok(())
    }
    fn serialize_i64(self, v: i64) -> Result<(), Self::Error> {
        Self::check_int(i128::from(v))
    }
    fn serialize_i128(self, v: i128) -> Result<(), Self::Error> {
        Self::check_int(v)
    }
    fn serialize_u8(self, _: u8) -> Result<(), Self::Error> {
        Ok(())
    }
    fn serialize_u16(self, _: u16) -> Result<(), Self::Error> {
        Ok(())
    }
    fn serialize_u32(self, _: u32) -> Result<(), Self::Error> {
        Ok(())
    }
    fn serialize_u64(self, v: u64) -> Result<(), Self::Error> {
        Self::check_int(i128::from(v))
    }
    fn serialize_u128(self, v: u128) -> Result<(), Self::Error> {
        if v > MAX_SAFE_JSON_INT as u128 {
            return Err(EventNumError(format!(
                "integer {v} exceeds JSON safe-integer bounds (±{MAX_SAFE_JSON_INT})"
            )));
        }
        Ok(())
    }
    fn serialize_f32(self, v: f32) -> Result<(), Self::Error> {
        Self::check_f64(f64::from(v))
    }
    fn serialize_f64(self, v: f64) -> Result<(), Self::Error> {
        Self::check_f64(v)
    }
    fn serialize_char(self, _: char) -> Result<(), Self::Error> {
        Ok(())
    }
    fn serialize_str(self, _: &str) -> Result<(), Self::Error> {
        Ok(())
    }
    fn serialize_bytes(self, _: &[u8]) -> Result<(), Self::Error> {
        Ok(())
    }
    fn serialize_none(self) -> Result<(), Self::Error> {
        Ok(())
    }
    fn serialize_some<T: ?Sized + Serialize>(self, v: &T) -> Result<(), Self::Error> {
        v.serialize(self)
    }
    fn serialize_unit(self) -> Result<(), Self::Error> {
        Ok(())
    }
    fn serialize_unit_struct(self, _: &'static str) -> Result<(), Self::Error> {
        Ok(())
    }
    fn serialize_unit_variant(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
    ) -> Result<(), Self::Error> {
        Ok(())
    }
    fn serialize_newtype_struct<T: ?Sized + Serialize>(
        self,
        name: &'static str,
        v: &T,
    ) -> Result<(), Self::Error> {
        if name == "$serde_json::private::RawValue" {
            return Err(EventNumError(
                "serde_json::RawValue is not supported in remote events".into(),
            ));
        }
        v.serialize(self)
    }
    fn serialize_newtype_variant<T: ?Sized + Serialize>(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        v: &T,
    ) -> Result<(), Self::Error> {
        v.serialize(self)
    }
    fn serialize_seq(self, _: Option<usize>) -> Result<Self, Self::Error> {
        Ok(self)
    }
    fn serialize_tuple(self, _: usize) -> Result<Self, Self::Error> {
        Ok(self)
    }
    fn serialize_tuple_struct(self, _: &'static str, _: usize) -> Result<Self, Self::Error> {
        Ok(self)
    }
    fn serialize_tuple_variant(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        _: usize,
    ) -> Result<Self, Self::Error> {
        Ok(self)
    }
    fn serialize_map(self, _: Option<usize>) -> Result<Self, Self::Error> {
        Ok(self)
    }
    fn serialize_struct(self, name: &'static str, _: usize) -> Result<Self, Self::Error> {
        if name == "$serde_json::private::RawValue" {
            return Err(EventNumError(
                "serde_json::RawValue is not supported in remote events".into(),
            ));
        }
        Ok(self)
    }
    fn serialize_struct_variant(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        _: usize,
    ) -> Result<Self, Self::Error> {
        Ok(self)
    }
}

impl SerializeSeq for StrictEventValidator {
    type Ok = ();
    type Error = EventNumError;
    fn serialize_element<T: ?Sized + Serialize>(&mut self, v: &T) -> Result<(), Self::Error> {
        v.serialize(Self)
    }
    fn end(self) -> Result<(), Self::Error> {
        Ok(())
    }
}
impl SerializeTuple for StrictEventValidator {
    type Ok = ();
    type Error = EventNumError;
    fn serialize_element<T: ?Sized + Serialize>(&mut self, v: &T) -> Result<(), Self::Error> {
        v.serialize(Self)
    }
    fn end(self) -> Result<(), Self::Error> {
        Ok(())
    }
}
impl SerializeTupleStruct for StrictEventValidator {
    type Ok = ();
    type Error = EventNumError;
    fn serialize_field<T: ?Sized + Serialize>(&mut self, v: &T) -> Result<(), Self::Error> {
        v.serialize(Self)
    }
    fn end(self) -> Result<(), Self::Error> {
        Ok(())
    }
}
impl SerializeTupleVariant for StrictEventValidator {
    type Ok = ();
    type Error = EventNumError;
    fn serialize_field<T: ?Sized + Serialize>(&mut self, v: &T) -> Result<(), Self::Error> {
        v.serialize(Self)
    }
    fn end(self) -> Result<(), Self::Error> {
        Ok(())
    }
}
impl SerializeMap for StrictEventValidator {
    type Ok = ();
    type Error = EventNumError;
    fn serialize_key<T: ?Sized + Serialize>(&mut self, k: &T) -> Result<(), Self::Error> {
        k.serialize(Self)
    }
    fn serialize_value<T: ?Sized + Serialize>(&mut self, v: &T) -> Result<(), Self::Error> {
        v.serialize(Self)
    }
    fn end(self) -> Result<(), Self::Error> {
        Ok(())
    }
}
impl SerializeStruct for StrictEventValidator {
    type Ok = ();
    type Error = EventNumError;
    fn serialize_field<T: ?Sized + Serialize>(
        &mut self,
        _: &'static str,
        v: &T,
    ) -> Result<(), Self::Error> {
        v.serialize(Self)
    }
    fn end(self) -> Result<(), Self::Error> {
        Ok(())
    }
}
impl SerializeStructVariant for StrictEventValidator {
    type Ok = ();
    type Error = EventNumError;
    fn serialize_field<T: ?Sized + Serialize>(
        &mut self,
        _: &'static str,
        v: &T,
    ) -> Result<(), Self::Error> {
        v.serialize(Self)
    }
    fn end(self) -> Result<(), Self::Error> {
        Ok(())
    }
}

fn serialize_event<Ev: Serialize>(event: &Ev) -> Result<String, RemoteError> {
    event
        .serialize(StrictEventValidator)
        .map_err(|e| RemoteError::Decode {
            target: "event",
            message: e.0,
            payload: String::new(),
        })?;
    let json = serde_json::to_string(event).map_err(|e| RemoteError::Decode {
        target: "event",
        message: e.to_string(),
        payload: String::new(),
    })?;
    if json.bytes().any(|b| b == b'\n' || b == b'\r') {
        return Err(RemoteError::Decode {
            target: "event",
            message: "serialized event contains unescaped line breaks".into(),
            payload: String::new(),
        });
    }
    Ok(json)
}

/// Handle to a running out-of-process `spectre-worker/v1` child process.
///
/// Dropping the last `Worker` (and all [`Remote`] handles cloned from it)
/// closes `stdin`, waits briefly for graceful exit, and kills the child if
/// still running.
#[derive(Clone)]
pub struct Worker {
    inner: Arc<WorkerInner>,
}

impl fmt::Debug for Worker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Worker")
            .field("machines", &self.inner.machines)
            .finish()
    }
}

impl Worker {
    /// Spawns a worker process from `program` and `args` and completes `hello`.
    pub fn spawn<S, I, A>(program: S, args: I) -> Result<Self, RemoteError>
    where
        S: AsRef<OsStr>,
        I: IntoIterator<Item = A>,
        A: AsRef<OsStr>,
    {
        let mut cmd = Command::new(program);
        cmd.args(args);
        Self::spawn_command(&mut cmd)
    }

    /// Spawns a pre-configured [`Command`] with piped stdio and completes `hello`.
    pub fn spawn_command(cmd: &mut Command) -> Result<Self, RemoteError> {
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn().map_err(|e| RemoteError::Spawn {
            message: e.to_string(),
        })?;
        let mut stdin = child.stdin.take().ok_or_else(|| RemoteError::Spawn {
            message: "failed to capture worker stdin".into(),
        })?;
        let stdout = child.stdout.take().ok_or_else(|| RemoteError::Spawn {
            message: "failed to capture worker stdout".into(),
        })?;
        let mut stderr = child.stderr.take().ok_or_else(|| RemoteError::Spawn {
            message: "failed to capture worker stderr".into(),
        })?;

        let (write_tx, write_rx) = mpsc::sync_channel::<String>(1);
        let (write_ack_tx, write_ack_rx) = mpsc::sync_channel::<Result<(), String>>(1);
        thread::spawn(move || {
            while let Ok(line) = write_rx.recv() {
                let res = stdin
                    .write_all(line.as_bytes())
                    .and_then(|()| stdin.write_all(b"\n"))
                    .and_then(|()| stdin.flush())
                    .map_err(|e| e.to_string());
                let failed = res.is_err();
                if write_ack_tx.send(res).is_err() || failed {
                    break;
                }
            }
        });

        let stderr_buf = Arc::new(Mutex::new(Vec::<u8>::new()));
        let stderr_dst = Arc::clone(&stderr_buf);
        thread::spawn(move || {
            let mut tmp = [0u8; 4096];
            loop {
                match stderr.read(&mut tmp) {
                    Ok(0) => break,
                    Ok(n) => {
                        if let Ok(mut b) = stderr_dst.lock() {
                            b.extend_from_slice(&tmp[..n]);
                            if b.len() > MAX_STDERR_BYTES {
                                let excess = b.len() - MAX_STDERR_BYTES;
                                b.drain(..excess);
                            }
                        }
                    }
                    Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
        });

        let (tx, rx) = mpsc::sync_channel(1);
        thread::spawn(move || {
            let mut reader = BufReader::new(stdout);
            loop {
                let item = read_bounded_line(&mut reader, MAX_FRAME_BYTES);
                let stop = matches!(item, Ok(None) | Err(_));
                if tx.send(item).is_err() || stop {
                    break;
                }
            }
        });

        let mut inner = WorkerInner {
            transport: Mutex::new(Transport {
                write_tx: Some(write_tx),
                write_ack_rx,
                rx,
                child,
                poisoned: None,
            }),
            stderr: stderr_buf,
            timeout: Mutex::new(default_timeout()),
            machines: Vec::new(),
        };

        let req = format!(r#"{{"op":"hello","v":{PROTOCOL_VERSION}}}"#);
        let hello: WireHello = inner.call("hello", &req)?;
        if hello.v != PROTOCOL_VERSION {
            return Err(inner.worker_err(
                "hello",
                format!(
                    "unsupported protocol version {} (expected {PROTOCOL_VERSION})",
                    hello.v
                ),
            ));
        }
        inner.machines = hello.machines;
        Ok(Self {
            inner: Arc::new(inner),
        })
    }

    /// Sets the per-RPC timeout for subsequent calls on this worker.
    ///
    /// Defaults to 30 seconds, or `SPECTRE_WORKER_TIMEOUT_MS` if set.
    pub fn with_timeout(self, timeout: Duration) -> Self {
        if let Ok(mut guard) = self.inner.timeout.lock() {
            *guard = timeout;
        }
        self
    }

    /// Returns the machine names advertised by the worker during `hello`.
    pub fn machines(&self) -> &[String] {
        &self.inner.machines
    }

    /// Binds a typed [`Remote`] handle to one of the worker's advertised machines.
    pub fn machine<V, Ev, Fx>(&self, name: &str) -> Result<Remote<V, Ev, Fx>, RemoteError> {
        if !self.inner.machines.iter().any(|m| m == name) {
            return Err(RemoteError::UnknownMachine {
                machine: name.to_owned(),
                available: self.inner.machines.clone(),
            });
        }
        let machine_json = serde_json::to_string(name).map_err(|e| RemoteError::Decode {
            target: "machine",
            message: e.to_string(),
            payload: String::new(),
        })?;
        Ok(Remote {
            inner: Some(Arc::new(RemoteInner {
                worker: Arc::clone(&self.inner),
                machine: name.to_owned(),
                machine_json,
                step_cache: Mutex::new(HashMap::new()),
                step_cache_hits: AtomicU64::new(0),
                crash_cache: Mutex::new(HashMap::new()),
            })),
            _marker: PhantomData,
        })
    }
}

type StepCacheKey = (Arc<str>, String);
type StepCacheVal = Option<(CachedWireState, Arc<str>)>;
type StepResult<V, Fx> = Result<Option<(RemoteState<V>, Vec<Fx>)>, RemoteError>;
type RemoteMarker<V, Ev, Fx> = PhantomData<fn() -> (V, Ev, Fx)>;

struct RemoteInner {
    worker: Arc<WorkerInner>,
    machine: String,
    machine_json: String,
    step_cache: Mutex<HashMap<StepCacheKey, StepCacheVal>>,
    step_cache_hits: AtomicU64,
    crash_cache: Mutex<HashMap<Arc<str>, CachedWireState>>,
}

/// A remote state machine backed by a [`Worker`] process.
///
/// `Remote` serves as both the [`Machine`] type and its own [`Machine::Ctx`],
/// plugging directly into `#[derive(Machine)]` systems and `Proof::new`.
/// `Default::default()` produces an unbound handle that fails closed.
///
/// # Verification Only — Do Not Use in Production `Actor`s
///
/// `Remote` is intended **strictly for offline verification** (`Proof` /
/// `System`). **Do not run `Remote` inside a production [`crate::Actor`]**:
/// [`Machine::transition`] is infallible, so [`Remote::transition`] panics on
/// worker, transport, timeout, protocol, decode, or non-determinism errors.
///
/// # Experimental
///
/// Part of the experimental `interop` feature, which is outside Spectre's
/// public API stability promise.
pub struct Remote<V, Ev, Fx> {
    inner: Option<Arc<RemoteInner>>,
    _marker: RemoteMarker<V, Ev, Fx>,
}

impl<V, Ev, Fx> Clone for Remote<V, Ev, Fx> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            _marker: PhantomData,
        }
    }
}

impl<V, Ev, Fx> Default for Remote<V, Ev, Fx> {
    fn default() -> Self {
        Self {
            inner: None,
            _marker: PhantomData,
        }
    }
}

impl<V, Ev, Fx> fmt::Debug for Remote<V, Ev, Fx> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Remote")
            .field("machine", &self.inner.as_ref().map(|i| i.machine.as_str()))
            .finish()
    }
}

impl<V, Ev, Fx> Remote<V, Ev, Fx> {
    fn require_bound(&self, op: &'static str) -> Result<&RemoteInner, RemoteError> {
        self.inner.as_deref().ok_or_else(|| RemoteError::Worker {
            op,
            message: "remote handle is unbound (construct via Worker::machine)".into(),
            stderr: String::new(),
        })
    }

    /// Queries the worker for this machine's initial state and decodes `V`.
    pub fn init(&self) -> Result<RemoteState<V>, RemoteError>
    where
        V: DeserializeOwned,
    {
        let inner = self.require_bound("init")?;
        let m = &inner.machine_json;
        let wire: WireState = inner
            .worker
            .call("init", &format!(r#"{{"op":"init","machine":{m}}}"#))?;
        CachedWireState::from_wire(&wire.state, wire.phase, wire.terminal).decode()
    }

    fn call_step_wire(
        inner: &RemoteInner,
        key: &StepCacheKey,
    ) -> Result<StepCacheVal, RemoteError> {
        let m = &inner.machine_json;
        let req = format!(
            r#"{{"op":"step","machine":{m},"state":{},"event":{}}}"#,
            key.0, key.1
        );
        let wire: Option<WireStep> = inner.worker.call("step", &req)?;
        Ok(wire.map(|w| {
            (
                CachedWireState::from_wire(&w.state, w.phase, w.terminal),
                Arc::<str>::from(w.effects.get()),
            )
        }))
    }

    /// Steps the remote machine with `event`, memoizing by `(raw_json, event)`.
    ///
    /// Deterministically re-queries the worker on the 1st cache hit and every
    /// 16th cache hit thereafter to detect non-deterministic worker transitions;
    /// any mismatch poisons the worker transport and returns an error.
    pub fn try_step(&self, state: &RemoteState<V>, event: &Ev) -> StepResult<V, Fx>
    where
        V: DeserializeOwned,
        Ev: Serialize,
        Fx: DeserializeOwned,
    {
        let inner = self.require_bound("step")?;
        let key = (Arc::clone(&state.raw), serialize_event(event)?);
        let cached_hit = inner
            .step_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&key)
            .cloned();
        if let Some(hit) = cached_hit {
            inner.worker.check_poisoned("step")?;
            let hit_index = inner.step_cache_hits.fetch_add(1, Ordering::Relaxed);
            if hit_index % STEP_RECHECK_INTERVAL == 0 {
                let fresh = match Self::call_step_wire(inner, &key) {
                    Ok(fresh) => fresh,
                    Err(err) => {
                        let msg = format!(
                            "non-deterministic worker transition detected for machine `{}` on cache re-check: cached {} but re-check failed: {err}",
                            inner.machine,
                            describe_step_val(&hit),
                        );
                        return Err(inner.worker.poison_and_err("step", msg));
                    }
                };
                if fresh != hit {
                    let msg = format!(
                        "non-deterministic worker transition detected for machine `{}` on cache re-check: cached {} != fresh {}",
                        inner.machine,
                        describe_step_val(&hit),
                        describe_step_val(&fresh),
                    );
                    return Err(inner.worker.poison_and_err("step", msg));
                }
            }
            return decode_step_hit(hit);
        }
        let cached = Self::call_step_wire(inner, &key)?;
        let decoded = decode_step_hit(cached.clone())?;
        inner
            .step_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(key, cached);
        Ok(decoded)
    }

    /// Applies the worker's `onCrash` handler (or identity) to `state`, memoized.
    pub fn try_crash(&self, state: &RemoteState<V>) -> Result<RemoteState<V>, RemoteError>
    where
        V: DeserializeOwned,
    {
        let inner = self.require_bound("crash")?;
        if let Some(hit) = inner
            .crash_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&state.raw)
            .cloned()
        {
            inner.worker.check_poisoned("crash")?;
            return hit.decode();
        }
        let m = &inner.machine_json;
        let req = format!(r#"{{"op":"crash","machine":{m},"state":{}}}"#, state.raw);
        let wire: WireState = inner.worker.call("crash", &req)?;
        let cached = CachedWireState::from_wire(&wire.state, wire.phase, wire.terminal);
        let decoded = cached.decode()?;
        inner
            .crash_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(Arc::clone(&state.raw), cached);
        Ok(decoded)
    }

    /// Applies the worker's `onCrash` handler, panicking on error. Intended for
    /// `SystemContext::with_on_crash` during verification.
    pub fn crash(&self, state: &RemoteState<V>) -> RemoteState<V>
    where
        V: DeserializeOwned,
    {
        self.try_crash(state)
            .unwrap_or_else(|err| panic!("spectre::interop remote crash failed: {err}"))
    }
}

fn truncate_for_error(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn describe_step_val(val: &StepCacheVal) -> String {
    match val {
        None => "rejected (null)".to_owned(),
        Some((s, fx)) => format!(
            "accepted(state={}, phase={:?}, terminal={}, effects={})",
            truncate_for_error(&s.raw, MAX_ERROR_SNIPPET_BYTES),
            s.phase,
            s.terminal,
            truncate_for_error(fx, MAX_ERROR_SNIPPET_BYTES),
        ),
    }
}

fn decode_step_hit<V: DeserializeOwned, Fx: DeserializeOwned>(
    hit: StepCacheVal,
) -> StepResult<V, Fx> {
    match hit {
        None => Ok(None),
        Some((wire_state, effects_raw)) => {
            let next_state = wire_state.decode()?;
            let effects =
                serde_json::from_str::<Vec<Fx>>(&effects_raw).map_err(|e| RemoteError::Decode {
                    target: "effects",
                    message: e.to_string(),
                    payload: effects_raw.to_string(),
                })?;
            Ok(Some((next_state, effects)))
        }
    }
}

impl<V, Ev, Fx> Machine for Remote<V, Ev, Fx>
where
    V: DeserializeOwned + Clone,
    Ev: Serialize + Clone,
    Fx: DeserializeOwned + Clone,
{
    type State = RemoteState<V>;
    type Event = Ev;
    type Effect = Fx;
    type Ctx = Self;

    fn transition(
        state: &Self::State,
        event: &Self::Event,
        ctx: &Self::Ctx,
    ) -> Option<(Self::State, Vec<Self::Effect>)> {
        ctx.try_step(state, event).unwrap_or_else(|err| {
            panic!(
                "spectre::interop::Remote::transition failed (Remote is for offline verification only and panics on worker/transport errors — do not use in a production Actor): {err}"
            )
        })
    }
}
