//! Output redaction for `shk env run`.
//!
//! The child's stdout / stderr are piped through `shk`, and every value that
//! was encrypted in the dotenv file is replaced with `[REDACTED:<KEY>]` before
//! the bytes are forwarded. The values only live in memory for the run (in
//! zeroizing buffers); nothing derived from them is written anywhere.
//!
//! This is defence in depth against accidental leaks (debug logs, stack
//! traces, config dumps). A command that transforms a value (`base64`) or
//! writes it somewhere other than stdout / stderr is not covered.

use shk_core::policy::RedactOutput;
use std::ffi::OsString;
use std::io::{self, IsTerminal, Read, Write};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

/// Values shorter than this are not redacted: replacing `true` or `3000`
/// everywhere would garble ordinary output.
pub(crate) const MIN_REDACT_LEN: usize = 8;

/// Environment variables that AI coding agents set for the commands they run.
/// Any of them (non-empty and not `0`) makes `auto` redact terminal output
/// too, since an agent may run commands through a pseudo-terminal.
pub(crate) const AGENT_ENV_VARS: &[&str] = &[
    "CLAUDECODE",
    "CURSOR_AGENT",
    "GEMINI_CLI",
    "CODEX_SANDBOX",
    "CODEX_SANDBOX_NETWORK_DISABLED",
];

const READ_CHUNK: usize = 8192;

/// How long `shk` keeps forwarding after the command ended, when `shk` was
/// sent `SIGINT` / `SIGTERM` while it ran, before `shk` ends too. A process
/// the command started in the background may hold the pipes open for good.
#[cfg(unix)]
const SIGNAL_DRAIN: Duration = Duration::from_secs(1);

/// How long after the command exited `shk` says why it has not returned:
/// something the command started still holds its output open.
const HELD_NOTICE_AFTER: Duration = Duration::from_secs(5);

/// How long a forwarder must wait for input, after that, before `shk` takes
/// its pipe to be held open by another process.
const HELD_POLL: Duration = Duration::from_millis(250);

struct Pattern {
    value: Zeroizing<Vec<u8>>,
    marker: Vec<u8>,
}

/// The values one run redacts.
pub(crate) struct RedactionSet {
    patterns: Vec<Pattern>,
    first_bytes: [bool; 256],
    max_len: usize,
    skipped_short: usize,
}

/// More bytes are needed to tell whether a value occurs at a position.
struct Undecided;

impl RedactionSet {
    /// Builds the set from `(KEY, value)` pairs, in load order. Values shorter
    /// than [`MIN_REDACT_LEN`] bytes are counted and skipped; a value shared by
    /// several keys is redacted with the first key's name.
    pub(crate) fn new<I>(entries: I) -> Self
    where
        I: IntoIterator<Item = (String, Zeroizing<String>)>,
    {
        let mut patterns: Vec<Pattern> = Vec::new();
        let mut first_bytes = [false; 256];
        let mut max_len = 0;
        let mut skipped_short = 0;
        for (key, value) in entries {
            let bytes = value.as_bytes();
            if bytes.len() < MIN_REDACT_LEN {
                skipped_short += 1;
                continue;
            }
            if patterns.iter().any(|p| p.value.as_slice() == bytes) {
                continue;
            }
            first_bytes[usize::from(bytes[0])] = true;
            max_len = max_len.max(bytes.len());
            patterns.push(Pattern {
                value: Zeroizing::new(bytes.to_vec()),
                marker: format!("[REDACTED:{key}]").into_bytes(),
            });
        }
        Self {
            patterns,
            first_bytes,
            max_len,
            skipped_short,
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.patterns.is_empty()
    }

    pub(crate) fn skipped_short(&self) -> usize {
        self.skipped_short
    }

    /// The longest value that occurs at `buf[at..]` and ends after `beyond`.
    /// Undecided while such a value could still be completed by bytes that
    /// have not arrived (never at end of stream).
    fn longest_at(
        &self,
        buf: &[u8],
        at: usize,
        beyond: usize,
        eof: bool,
    ) -> Result<Option<usize>, Undecided> {
        if !self.first_bytes[usize::from(buf[at])] {
            return Ok(None);
        }
        let rest = &buf[at..];
        let mut best: Option<usize> = None;
        for (index, pattern) in self.patterns.iter().enumerate() {
            let value = pattern.value.as_slice();
            if at + value.len() <= beyond {
                continue;
            }
            if rest.len() >= value.len() {
                if rest.starts_with(value)
                    && best.is_none_or(|b| self.patterns[b].value.len() < value.len())
                {
                    best = Some(index);
                }
            } else if !eof && value.starts_with(rest) {
                return Err(Undecided);
            }
        }
        Ok(best)
    }
}

/// Replaces values in a byte stream that arrives in arbitrary chunks.
///
/// Every byte that belongs to an occurrence of a value is withheld, including
/// occurrences that overlap: each run of such bytes becomes the markers of the
/// values found in it (`xxxx1234` and `1234yyyy` in `xxxx1234yyyy` give
/// `[REDACTED:A][REDACTED:B]`). Only a tail that could still become a value is
/// held back between chunks; every other byte is forwarded at once, so
/// line-less and progress output does not stall.
pub(crate) struct StreamRedactor<'a> {
    set: &'a RedactionSet,
    pending: Zeroizing<Vec<u8>>,
    /// End (in `pending`) of the run of redacted bytes being read, if any.
    run_end: usize,
    /// Values whose marker the current run has already written.
    run_patterns: Vec<usize>,
    /// Markers written so far.
    replaced: u64,
}

impl<'a> StreamRedactor<'a> {
    pub(crate) fn new(set: &'a RedactionSet) -> Self {
        // Reserved up front so the buffer holding raw output never reallocates
        // (a reallocation would leave an unzeroized copy behind): it holds at
        // most one chunk plus a tail shorter than the longest value.
        let pending = Zeroizing::new(Vec::with_capacity(READ_CHUNK + set.max_len));
        Self {
            set,
            pending,
            run_end: 0,
            run_patterns: Vec::new(),
            replaced: 0,
        }
    }

    /// Appends the forwardable part of `chunk` (and of earlier held bytes) to
    /// `out`.
    pub(crate) fn feed(&mut self, chunk: &[u8], out: &mut Vec<u8>) {
        for part in chunk.chunks(READ_CHUNK) {
            self.pending.extend_from_slice(part);
            self.process(false, out);
        }
    }

    /// How many `[REDACTED:<KEY>]` markers have been written.
    pub(crate) fn replaced(&self) -> u64 {
        self.replaced
    }

    /// Flushes held bytes at end of stream.
    pub(crate) fn finish(&mut self, out: &mut Vec<u8>) {
        self.process(true, out);
    }

    fn process(&mut self, eof: bool, out: &mut Vec<u8>) {
        let buf = self.pending.as_slice();
        let mut index = 0;
        // Start of the literal bytes not yet written to `out`.
        let mut literal = 0;
        while index < buf.len() {
            let in_run = index < self.run_end;
            let beyond = if in_run { self.run_end } else { index };
            match self.set.longest_at(buf, index, beyond, eof) {
                Err(Undecided) => break,
                Ok(Some(pattern)) => {
                    if !in_run {
                        out.extend_from_slice(&buf[literal..index]);
                        self.run_patterns.clear();
                    }
                    if !self.run_patterns.contains(&pattern) {
                        self.run_patterns.push(pattern);
                        self.replaced += 1;
                        out.extend_from_slice(&self.set.patterns[pattern].marker);
                    }
                    self.run_end = index + self.set.patterns[pattern].value.len();
                    index += 1;
                    literal = index.max(self.run_end);
                }
                Ok(None) => {
                    index += 1;
                    if in_run {
                        literal = index.max(self.run_end);
                    }
                }
            }
        }
        if index >= self.run_end {
            out.extend_from_slice(&buf[literal.min(index)..index]);
        }
        self.pending.drain(..index);
        self.run_end = self.run_end.saturating_sub(index);
    }
}

/// `--redact` / `--no-redact` win over `[env].redact_output`, which is only
/// read (and so only has to be valid) when neither is given.
pub(crate) fn effective_setting<E>(
    redact: bool,
    no_redact: bool,
    config: impl FnOnce() -> Result<RedactOutput, E>,
) -> Result<RedactOutput, E> {
    if redact {
        Ok(RedactOutput::Always)
    } else if no_redact {
        Ok(RedactOutput::Never)
    } else {
        config()
    }
}

/// Prints a line of `shk`'s own on stderr. A stderr that cannot be written
/// (its reader is gone) must not end the run, as `eprintln!` would.
pub(crate) fn notice(message: std::fmt::Arguments<'_>) {
    let _ = writeln!(io::stderr(), "shk env run: {message}");
}

/// Which of the child's streams go through the redactor.
#[derive(Debug, Clone, Copy, Default, Eq, PartialEq)]
pub(crate) struct StreamPlan {
    pub stdout: bool,
    pub stderr: bool,
    /// stdout and stderr lead to the same place (`2>&1`, one terminal): the
    /// child gets one pipe for both so their order is kept.
    pub merged: bool,
}

impl StreamPlan {
    pub(crate) fn any(self) -> bool {
        self.stdout || self.stderr
    }
}

/// Facts about this process that decide the plan.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct OutputContext {
    pub stdout_is_terminal: bool,
    pub stderr_is_terminal: bool,
    pub agent_detected: bool,
    pub same_target: bool,
}

impl OutputContext {
    pub(crate) fn detect() -> Self {
        Self {
            stdout_is_terminal: io::stdout().is_terminal(),
            stderr_is_terminal: io::stderr().is_terminal(),
            agent_detected: agent_detected(|name| std::env::var_os(name)),
            same_target: stdout_and_stderr_share_target(),
        }
    }
}

pub(crate) fn plan_streams(setting: RedactOutput, context: OutputContext) -> StreamPlan {
    let (stdout, stderr) = match setting {
        RedactOutput::Always => (true, true),
        RedactOutput::Never => (false, false),
        RedactOutput::Auto => (
            context.agent_detected || !context.stdout_is_terminal,
            context.agent_detected || !context.stderr_is_terminal,
        ),
    };
    StreamPlan {
        stdout,
        stderr,
        merged: stdout && stderr && context.same_target,
    }
}

pub(crate) fn agent_detected(lookup: impl Fn(&str) -> Option<OsString>) -> bool {
    AGENT_ENV_VARS
        .iter()
        .any(|name| lookup(name).is_some_and(|value| !value.is_empty() && value != "0"))
}

#[cfg(unix)]
fn stdout_and_stderr_share_target() -> bool {
    use std::os::fd::AsFd;
    same_file(io::stdout().as_fd(), io::stderr().as_fd())
}

/// True when two descriptors refer to the same file, pipe or terminal.
#[cfg(unix)]
fn same_file(a: std::os::fd::BorrowedFd<'_>, b: std::os::fd::BorrowedFd<'_>) -> bool {
    use std::os::unix::fs::MetadataExt;

    fn identity(fd: std::os::fd::BorrowedFd<'_>) -> Option<(u64, u64)> {
        let metadata = std::fs::File::from(fd.try_clone_to_owned().ok()?)
            .metadata()
            .ok()?;
        Some((metadata.dev(), metadata.ino()))
    }
    matches!((identity(a), identity(b)), (Some(a), Some(b)) if a == b)
}

#[cfg(not(unix))]
fn stdout_and_stderr_share_target() -> bool {
    false
}

/// Copies `reader` to `writer`, redacting values, until end of input. Stops
/// early when the writer fails (a closed downstream pipe): dropping `reader`
/// then closes the read end, so the writing process sees `EPIPE` / `SIGPIPE`
/// on its next write, as it would writing to the closed pipe directly.
fn pump(
    mut reader: impl Read,
    mut writer: Box<dyn Write + Send>,
    set: &RedactionSet,
    progress: &PumpProgress,
) {
    let mut redactor = StreamRedactor::new(set);
    let mut buf = Zeroizing::new(vec![0u8; READ_CHUNK]);
    let mut out = Vec::with_capacity(READ_CHUNK + set.max_len);
    loop {
        let n = match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        };
        progress.reads.fetch_add(1, Ordering::Relaxed);
        out.clear();
        redactor.feed(&buf[..n], &mut out);
        progress
            .replaced
            .store(redactor.replaced(), Ordering::Relaxed);
        if out.is_empty() {
            continue;
        }
        progress.writing.store(true, Ordering::Relaxed);
        let written = writer.write_all(&out).and_then(|()| writer.flush());
        progress.writing.store(false, Ordering::Relaxed);
        if written.is_err() {
            return;
        }
    }
    out.clear();
    redactor.finish(&mut out);
    progress
        .replaced
        .store(redactor.replaced(), Ordering::Relaxed);
    progress.writing.store(true, Ordering::Relaxed);
    let _ = writer.write_all(&out).and_then(|()| writer.flush());
}

/// What a [`pump`] is doing, for telling a pipe that another process holds
/// open (the pump waits for input) from a slow reader of `shk`'s own output
/// (the pump waits in a write).
#[derive(Default)]
struct PumpProgress {
    /// Reads that returned data.
    reads: AtomicU64,
    writing: AtomicBool,
    /// Markers written in place of values.
    replaced: AtomicU64,
}

impl PumpProgress {
    /// The number of reads so far, unless the pump is writing.
    fn reads_while_idle(&self) -> Option<u64> {
        let reads = self.reads.load(Ordering::Relaxed);
        (!self.writing.load(Ordering::Relaxed)).then_some(reads)
    }
}

/// How a redacted run ended.
pub(crate) struct RedactedExit {
    pub status: ExitStatus,
    /// How many times a value was replaced with its marker.
    pub replaced: u64,
    /// Signals `shk` received, and outlived, while the command ran.
    #[cfg(unix)]
    received: Vec<libc::c_int>,
}

impl RedactedExit {
    /// The signal `shk` should end with: one it outlived (to let the command
    /// finish and its last output be redacted) and that then ended the
    /// command. Ending the same way lets a calling shell see the interrupt
    /// (and stop a loop), as it would without redaction.
    #[cfg(unix)]
    pub(crate) fn signal_to_reraise(&self) -> Option<libc::c_int> {
        signal_to_reraise(&self.status, &self.received)
    }
}

#[cfg(unix)]
fn signal_to_reraise(status: &ExitStatus, received: &[libc::c_int]) -> Option<libc::c_int> {
    use std::os::unix::process::ExitStatusExt;
    status
        .signal()
        .filter(|signal| matches!(*signal, libc::SIGINT | libc::SIGTERM))
        .filter(|signal| received.contains(signal))
}

/// Ends this process with `signal`. Returns only if the signal does not end
/// the process (it is blocked).
#[cfg(unix)]
pub(crate) fn reraise(signal: libc::c_int) {
    // SAFETY: resetting a disposition to the default and raising a signal
    // have no memory-safety requirements.
    unsafe {
        libc::signal(signal, libc::SIG_DFL);
        libc::raise(signal);
    }
}

/// Runs `cmd` with the streams in `plan` piped through the redactor and
/// written to `stdout` / `stderr`. Streams outside the plan stay inherited.
///
/// Returns once the command has exited and every redacted pipe has reached
/// end of input, as a reader at the end of a shell pipeline does: a
/// background process that the command started and that still holds the
/// pipe keeps `shk` forwarding (and redacting) its output. Returning earlier
/// would close the pipe under that process, which then fails or dies on its
/// next write. `shk` says so on stderr once, [`HELD_NOTICE_AFTER`] the exit.
/// When `shk` received `SIGINT` / `SIGTERM` while the command ran, it waits
/// for the pipes at most [`SIGNAL_DRAIN`], so `shk` ends when asked to.
pub(crate) fn run_redacted(
    cmd: Command,
    set: Arc<RedactionSet>,
    plan: StreamPlan,
    stdout: Box<dyn Write + Send>,
    stderr: Box<dyn Write + Send>,
) -> io::Result<RedactedExit> {
    run_redacted_with(cmd, set, plan, stdout, stderr, HELD_NOTICE_AFTER, || {
        notice(format_args!(
            "the command has exited, but a process it started still holds its output open; \
             forwarding until that process closes it or exits (redirect its output to return at once)"
        ));
    })
}

/// [`run_redacted`], with the delay before `notify_held` is called passed in.
fn run_redacted_with(
    mut cmd: Command,
    set: Arc<RedactionSet>,
    plan: StreamPlan,
    stdout: Box<dyn Write + Send>,
    stderr: Box<dyn Write + Send>,
    held_notice_after: Duration,
    notify_held: impl FnOnce(),
) -> io::Result<RedactedExit> {
    let mut merged_reader = None;
    if plan.merged {
        let (reader, writer) = io::pipe()?;
        cmd.stdout(writer.try_clone()?);
        cmd.stderr(writer);
        merged_reader = Some(reader);
    } else {
        if plan.stdout {
            cmd.stdout(Stdio::piped());
        }
        if plan.stderr {
            cmd.stderr(Stdio::piped());
        }
    }
    // Installed before the command starts, so no SIGINT / SIGTERM ends `shk`
    // while the command runs; one that arrives before the command has a PID
    // is forwarded once it has one.
    #[cfg(unix)]
    let mut signals = signals::Guard::install();
    let mut child = cmd.spawn()?;
    // `cmd` still holds this process's copy of the merged pipe's write end;
    // the reader only sees end of input once it is closed.
    drop(cmd);
    #[cfg(unix)]
    signals.set_child(child.id());

    let mut streams: Vec<(Box<dyn Read + Send>, Box<dyn Write + Send>)> = Vec::new();
    if let Some(reader) = merged_reader {
        streams.push((Box::new(reader), stdout));
    } else {
        if let Some(reader) = child.stdout.take() {
            streams.push((Box::new(reader), stdout));
        }
        if let Some(reader) = child.stderr.take() {
            streams.push((Box::new(reader), stderr));
        }
    }
    // Each pump reports when it is done; one that panics drops its sender
    // instead, so waiting on the channel never outlasts the pumps.
    let (done_sender, done) = std::sync::mpsc::channel::<()>();
    let pumps: Vec<_> = streams
        .into_iter()
        .map(|(reader, writer)| {
            let set = Arc::clone(&set);
            let done_sender = done_sender.clone();
            let progress = Arc::new(PumpProgress::default());
            let handle = {
                let progress = Arc::clone(&progress);
                std::thread::spawn(move || {
                    pump(reader, writer, &set, &progress);
                    let _ = done_sender.send(());
                })
            };
            (handle, progress)
        })
        .collect();
    drop(done_sender);
    let mut running = pumps.len();
    // Waits for the pumps, for `limit` at most; true when all have ended.
    let mut pumps_end = |limit: Option<Duration>| {
        let deadline = limit.map(|limit| Instant::now() + limit);
        while running > 0 {
            let ended = match deadline {
                Some(deadline) => done
                    .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                    .map_err(|error| error == std::sync::mpsc::RecvTimeoutError::Timeout),
                None => done.recv().map_err(|_| false),
            };
            match ended {
                Ok(()) => running -= 1,
                // Timed out.
                Err(true) => return false,
                // Every sender is gone: the pumps left have panicked.
                Err(false) => running = 0,
            }
        }
        true
    };
    // The reads of each pump that has not ended and is not writing.
    let idle_reads = || -> Vec<Option<u64>> {
        pumps
            .iter()
            .map(|(handle, progress)| {
                (!handle.is_finished())
                    .then(|| progress.reads_while_idle())
                    .flatten()
            })
            .collect()
    };

    // Wait without reaping, then stop forwarding signals before the PID is
    // released (and could be reused). From here on SIGINT / SIGTERM end
    // `shk` as usual, so waiting for a pipe that a background process holds
    // can always be interrupted.
    #[cfg(unix)]
    let received = {
        signals::wait_for_exit(child.id());
        signals.finish()
    };
    let status = child.wait()?;
    // `shk` outlived a signal that asked it to stop, and the command has
    // now ended, of that signal or after handling it.
    #[cfg(unix)]
    let asked_to_stop = !received.is_empty();
    #[cfg(not(unix))]
    let asked_to_stop = false;
    if asked_to_stop {
        // A pump still running after this is left behind: `shk` is about to
        // end.
        #[cfg(unix)]
        pumps_end(Some(SIGNAL_DRAIN));
    } else {
        // Say so once a pump has waited for input for a whole `HELD_POLL`
        // after the notice delay: another process holds its pipe open. A
        // pump that waits in a write has a slow reader instead.
        if !pumps_end(Some(held_notice_after)) {
            loop {
                let before = idle_reads();
                if pumps_end(Some(HELD_POLL)) {
                    break;
                }
                let waits_for_input = before
                    .iter()
                    .zip(idle_reads())
                    .any(|(before, after)| before.is_some() && *before == after);
                if waits_for_input {
                    notify_held();
                    break;
                }
            }
        }
        pumps_end(None);
    }
    let replaced = pumps
        .iter()
        .map(|(_, progress)| progress.replaced.load(Ordering::Relaxed))
        .sum();
    Ok(RedactedExit {
        status,
        replaced,
        #[cfg(unix)]
        received,
    })
}

/// While the command runs, `shk` does not die from `SIGINT` or `SIGTERM`: it
/// lets the command decide when to stop, so the command's last output is
/// still redacted.
///
/// - `SIGTERM` is forwarded to the command.
/// - `SIGINT` sent by a process (`kill`) is forwarded. One the terminal sent
///   (Ctrl-C) is forwarded unless the command is in the terminal's
///   foreground process group: there the terminal delivered it to the command
///   as well, and a second copy would read as a second Ctrl-C ("press again
///   to force quit").
/// - A signal sent to the whole process group or control group with `kill`
///   cannot be told from one sent to `shk` alone, so the command gets it
///   twice: its own copy and the forwarded one. Dropping the forwarded copy
///   would leave a command that was not signalled running.
/// - A disposition of `SIG_IGN` inherited from the parent is kept.
#[cfg(unix)]
mod signals {
    use std::io;
    use std::sync::atomic::{AtomicI32, AtomicU32, Ordering};
    use std::sync::{Mutex, MutexGuard, PoisonError};

    static CHILD_PID: AtomicI32 = AtomicI32::new(0);
    /// A signal that arrived before the command had a PID.
    static PENDING_SIGNAL: AtomicI32 = AtomicI32::new(0);
    /// The controlling terminal (`/dev/tty`), or -1.
    static TTY_FD: AtomicI32 = AtomicI32::new(-1);
    /// Signals received since `install`, as `1 << signal` bits.
    static RECEIVED: AtomicU32 = AtomicU32::new(0);
    /// Handlers running right now, so `finish` can wait for them.
    static IN_FLIGHT: AtomicU32 = AtomicU32::new(0);
    /// Held by the one `Guard` whose handlers are installed: the handlers
    /// and the state above are process-wide.
    static INSTALLED: Mutex<()> = Mutex::new(());

    /// `si_code` of a signal sent with `kill`. Where the system does not
    /// report it (macOS does not: observed on macOS 27 / arm64, where a `kill
    /// -INT` sent to `shk` alone was not forwarded), every `SIGINT` is handled as one from the terminal:
    /// a Ctrl-C then still reaches the command once, and a `SIGINT` sent to
    /// `shk` alone is not forwarded while the command is in the terminal's
    /// foreground. `SIGTERM` is forwarded everywhere.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    const SI_USER: libc::c_int = libc::SI_USER;
    #[cfg(any(target_vendor = "apple", target_os = "freebsd"))]
    const SI_USER: libc::c_int = 0x10001;

    fn deliver(signal: libc::c_int) {
        let pid = CHILD_PID.load(Ordering::SeqCst);
        if pid > 0 {
            // SAFETY: `kill` is async-signal-safe.
            unsafe {
                libc::kill(pid, signal);
            }
        } else {
            PENDING_SIGNAL.store(signal, Ordering::SeqCst);
            // `set_child` may have stored the PID and taken the pending
            // signal in between; whichever side swaps it out sends it.
            let pid = CHILD_PID.load(Ordering::SeqCst);
            if pid > 0 {
                let pending = PENDING_SIGNAL.swap(0, Ordering::SeqCst);
                if pending != 0 {
                    // SAFETY: `kill` is async-signal-safe.
                    unsafe {
                        libc::kill(pid, pending);
                    }
                }
            }
        }
    }

    /// True when a Ctrl-C on the controlling terminal reaches process `pid`
    /// directly: its process group is the terminal's foreground group. A
    /// command that moved to a group or session of its own is not reached.
    fn terminal_interrupts(pid: libc::pid_t) -> bool {
        let tty = TTY_FD.load(Ordering::SeqCst);
        if tty < 0 {
            return false;
        }
        // SAFETY: both calls only read kernel state for a descriptor and a
        // PID; a failure gives -1, which is not treated as a match.
        let (foreground, group) = unsafe { (libc::tcgetpgrp(tty), libc::getpgid(pid)) };
        foreground > 0 && foreground == group
    }

    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_vendor = "apple",
        target_os = "freebsd"
    ))]
    fn sent_by_process(info: *const libc::siginfo_t) -> bool {
        // SAFETY: the kernel passes a valid `siginfo_t` to an `SA_SIGINFO`
        // handler; null is checked anyway.
        !info.is_null() && unsafe { (*info).si_code } == SI_USER
    }

    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_vendor = "apple",
        target_os = "freebsd"
    )))]
    fn sent_by_process(_info: *const libc::siginfo_t) -> bool {
        false
    }

    /// Runs `body` as a handler: counted in `IN_FLIGHT`, with the interrupted
    /// thread's `errno` restored afterwards.
    fn handler(signal: libc::c_int, body: impl FnOnce()) {
        IN_FLIGHT.fetch_add(1, Ordering::SeqCst);
        let errno = errno_location().map(|location| {
            // SAFETY: the location is this thread's `errno`.
            (location, unsafe { *location })
        });
        if let Ok(bit) = u32::try_from(signal) {
            RECEIVED.fetch_or(1u32.checked_shl(bit).unwrap_or(0), Ordering::SeqCst);
        }
        body();
        if let Some((location, value)) = errno {
            // SAFETY: as above, on the same thread.
            unsafe {
                *location = value;
            }
        }
        IN_FLIGHT.fetch_sub(1, Ordering::SeqCst);
    }

    extern "C" fn on_interrupt(
        signal: libc::c_int,
        info: *mut libc::siginfo_t,
        _context: *mut libc::c_void,
    ) {
        handler(signal, || {
            // A Ctrl-C that the terminal also delivered to the command is not
            // forwarded: a second copy would read as a second Ctrl-C. Before
            // the command exists, nothing has reached it.
            let pid = CHILD_PID.load(Ordering::SeqCst);
            if pid == 0 || sent_by_process(info) || !terminal_interrupts(pid) {
                deliver(signal);
            }
        });
    }

    extern "C" fn on_terminate(
        signal: libc::c_int,
        _info: *mut libc::siginfo_t,
        _context: *mut libc::c_void,
    ) {
        handler(signal, || deliver(signal));
    }

    #[cfg(target_os = "linux")]
    fn errno_location() -> Option<*mut libc::c_int> {
        // SAFETY: returns this thread's `errno`; async-signal-safe.
        Some(unsafe { libc::__errno_location() })
    }

    #[cfg(target_os = "android")]
    fn errno_location() -> Option<*mut libc::c_int> {
        // SAFETY: returns this thread's `errno`; async-signal-safe.
        Some(unsafe { libc::__errno() })
    }

    #[cfg(any(target_vendor = "apple", target_os = "freebsd"))]
    fn errno_location() -> Option<*mut libc::c_int> {
        // SAFETY: returns this thread's `errno`; async-signal-safe.
        Some(unsafe { libc::__error() })
    }

    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_vendor = "apple",
        target_os = "freebsd"
    )))]
    fn errno_location() -> Option<*mut libc::c_int> {
        None
    }

    type Handler = extern "C" fn(libc::c_int, *mut libc::siginfo_t, *mut libc::c_void);

    pub(super) struct Guard {
        previous: Vec<(libc::c_int, libc::sigaction)>,
        tty: libc::c_int,
        child: i32,
        /// `Some` until `finish`; a second run in this process waits for it.
        installed: Option<MutexGuard<'static, ()>>,
    }

    impl Guard {
        pub(super) fn install() -> Self {
            let installed = INSTALLED.lock().unwrap_or_else(PoisonError::into_inner);
            // SAFETY: a valid C string; `O_CLOEXEC` keeps the descriptor out
            // of the command. -1 when there is no controlling terminal.
            let tty = unsafe {
                libc::open(
                    c"/dev/tty".as_ptr(),
                    libc::O_RDONLY | libc::O_NOCTTY | libc::O_CLOEXEC,
                )
            };
            TTY_FD.store(tty, Ordering::SeqCst);
            PENDING_SIGNAL.store(0, Ordering::SeqCst);
            RECEIVED.store(0, Ordering::SeqCst);
            let mut previous = Vec::new();
            let handlers: [(libc::c_int, Handler); 2] =
                [(libc::SIGINT, on_interrupt), (libc::SIGTERM, on_terminate)];
            for (signal, handler) in handlers {
                // SAFETY: a zeroed `sigaction` is a valid starting value; the
                // handlers only call async-signal-safe functions. A handler
                // (not `SIG_IGN`) is reset to the default in an exec'd child.
                unsafe {
                    let mut old: libc::sigaction = std::mem::zeroed();
                    if libc::sigaction(signal, std::ptr::null(), &mut old) != 0
                        || old.sa_sigaction == libc::SIG_IGN
                    {
                        continue;
                    }
                    let mut action: libc::sigaction = std::mem::zeroed();
                    action.sa_sigaction = handler as libc::sighandler_t;
                    action.sa_flags = libc::SA_SIGINFO | libc::SA_RESTART;
                    libc::sigemptyset(&mut action.sa_mask);
                    if libc::sigaction(signal, &action, std::ptr::null_mut()) == 0 {
                        previous.push((signal, old));
                    }
                }
            }
            Self {
                previous,
                tty,
                child: 0,
                installed: Some(installed),
            }
        }

        /// Starts forwarding to the command, including a signal that arrived
        /// before it existed.
        pub(super) fn set_child(&mut self, pid: u32) {
            self.child = i32::try_from(pid).unwrap_or(0);
            CHILD_PID.store(self.child, Ordering::SeqCst);
            let pending = PENDING_SIGNAL.swap(0, Ordering::SeqCst);
            if pending != 0 && self.child > 0 {
                // SAFETY: plain `kill` on the command's PID, not yet reaped.
                unsafe {
                    libc::kill(self.child, pending);
                }
            }
        }

        /// Stops forwarding, restores the previous handlers, and waits for a
        /// handler still running on another thread, so nothing is sent to
        /// the command's PID after this returns. Returns the signals that
        /// were received (and handled) since `install`.
        pub(super) fn finish(&mut self) -> Vec<libc::c_int> {
            let Some(installed) = self.installed.take() else {
                return Vec::new();
            };
            let _ = CHILD_PID.compare_exchange(self.child, 0, Ordering::SeqCst, Ordering::SeqCst);
            for (signal, old) in &self.previous {
                // SAFETY: restores the disposition saved by `install`.
                unsafe {
                    libc::sigaction(*signal, old, std::ptr::null_mut());
                }
            }
            while IN_FLIGHT.load(Ordering::SeqCst) != 0 {
                std::thread::yield_now();
            }
            if self.tty >= 0 {
                let _ = TTY_FD.compare_exchange(self.tty, -1, Ordering::SeqCst, Ordering::SeqCst);
                // SAFETY: closes the descriptor `install` opened.
                unsafe {
                    libc::close(self.tty);
                }
            }
            let received = RECEIVED.swap(0, Ordering::SeqCst);
            drop(installed);
            self.previous
                .iter()
                .map(|(signal, _)| *signal)
                .filter(|signal| {
                    u32::try_from(*signal)
                        .ok()
                        .and_then(|bit| 1u32.checked_shl(bit))
                        .is_some_and(|mask| received & mask != 0)
                })
                .collect()
        }
    }

    impl Drop for Guard {
        fn drop(&mut self) {
            self.finish();
        }
    }

    /// Blocks until process `pid` has exited, leaving it unreaped (so its PID
    /// cannot be reused yet). Some systems (macOS) also report a stopped
    /// process here; that is waited out.
    pub(super) fn wait_for_exit(pid: u32) {
        loop {
            // SAFETY: a zeroed `siginfo_t` is a valid out-parameter;
            // `WNOWAIT` leaves the process for `Child::wait` to reap.
            let (result, code) = unsafe {
                let mut info: libc::siginfo_t = std::mem::zeroed();
                let result = libc::waitid(
                    libc::P_PID,
                    libc::id_t::from(pid),
                    &mut info,
                    libc::WEXITED | libc::WNOWAIT,
                );
                (result, info.si_code)
            };
            if result == 0 {
                if matches!(code, libc::CLD_EXITED | libc::CLD_KILLED | libc::CLD_DUMPED) {
                    return;
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            } else if io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::sync::Mutex;

    fn set(entries: &[(&str, &str)]) -> RedactionSet {
        RedactionSet::new(
            entries
                .iter()
                .map(|(k, v)| ((*k).to_string(), Zeroizing::new((*v).to_string()))),
        )
    }

    fn redact_chunks(set: &RedactionSet, chunks: &[&[u8]]) -> Vec<u8> {
        let mut redactor = StreamRedactor::new(set);
        let mut out = Vec::new();
        for chunk in chunks {
            redactor.feed(chunk, &mut out);
        }
        redactor.finish(&mut out);
        out
    }

    fn redact_str(set: &RedactionSet, input: &str) -> String {
        String::from_utf8(redact_chunks(set, &[input.as_bytes()])).unwrap()
    }

    #[test]
    fn replaces_values_with_key_marker() {
        let set = set(&[("DEMO_VALUE", "demo-value-0123456789")]);
        assert_eq!(
            redact_str(&set, "v=demo-value-0123456789 end\n"),
            "v=[REDACTED:DEMO_VALUE] end\n"
        );
        assert_eq!(
            redact_str(&set, "demo-value-0123456789demo-value-0123456789"),
            "[REDACTED:DEMO_VALUE][REDACTED:DEMO_VALUE]"
        );
        assert_eq!(redact_str(&set, "nothing to hide"), "nothing to hide");
    }

    #[test]
    fn value_split_across_chunks_is_redacted() {
        let set = set(&[("DEMO", "abcdefghij")]);
        for split in 1..10 {
            let input = b"x=abcdefghij;";
            let (a, b) = input.split_at(2 + split);
            let out = redact_chunks(&set, &[a, b]);
            assert_eq!(out, b"x=[REDACTED:DEMO];", "split at {split}");
        }
        let out = redact_chunks(&set, &[b"ab", b"cd", b"efg", b"hij"]);
        assert_eq!(out, b"[REDACTED:DEMO]");
    }

    #[test]
    fn only_a_possible_prefix_is_held_back() {
        let set = set(&[("DEMO", "abcdefghij")]);
        let mut redactor = StreamRedactor::new(&set);
        let mut out = Vec::new();
        redactor.feed(b"progress 50%\r", &mut out);
        assert_eq!(out, b"progress 50%\r");
        out.clear();
        redactor.feed(b"line ab", &mut out);
        assert_eq!(out, b"line ");
        out.clear();
        redactor.feed(b"X", &mut out);
        assert_eq!(out, b"abX");
        out.clear();
        redactor.feed(b"abcde", &mut out);
        assert!(out.is_empty());
        redactor.finish(&mut out);
        assert_eq!(out, b"abcde");
    }

    #[test]
    fn longest_value_and_overlapping_values() {
        let set = set(&[("SHORT", "abcdefgh"), ("LONG", "abcdefghijkl")]);
        assert_eq!(redact_str(&set, "abcdefghijkl"), "[REDACTED:LONG]");
        assert_eq!(redact_str(&set, "abcdefghijXX"), "[REDACTED:SHORT]ijXX");
        // The longer value is still found when it arrives across chunks.
        let out = redact_chunks(&set, &[b"abcdefgh", b"ijkl"]);
        assert_eq!(out, b"[REDACTED:LONG]");
        // Overlapping occurrences are both withheld, with both markers.
        let set = super::tests::set(&[("A", "xxxx1234"), ("B", "1234yyyy")]);
        assert_eq!(
            redact_str(&set, "<xxxx1234yyyy>"),
            "<[REDACTED:A][REDACTED:B]>"
        );
        let out = redact_chunks(&set, &[b"<xxxx12", b"34yy", b"yy>"]);
        assert_eq!(out, b"<[REDACTED:A][REDACTED:B]>");
        // A value that overlaps itself gives one marker per run.
        let set = super::tests::set(&[("REPEAT", "abababab")]);
        assert_eq!(
            redact_str(&set, "-ababababababab-abababab"),
            "-[REDACTED:REPEAT]-[REDACTED:REPEAT]"
        );
    }

    #[test]
    fn multi_line_and_non_utf8_values() {
        let multi_line = "first-line-of-value\nsecond-line-of-value";
        let set = set(&[("MULTI", multi_line)]);
        let input = format!("loaded:\n{multi_line}\ndone\n");
        assert_eq!(
            redact_str(&set, &input),
            "loaded:\n[REDACTED:MULTI]\ndone\n"
        );
        let set = super::tests::set(&[("BIN", "demo-value-xyz")]);
        let out = redact_chunks(&set, &[b"\xff\xfe demo-value-xyz \x00"]);
        assert_eq!(out, b"\xff\xfe [REDACTED:BIN] \x00");
    }

    #[test]
    fn short_and_duplicate_values() {
        let set = set(&[
            ("PORT", "3000"),
            ("FLAG", "true"),
            ("EMPTY", ""),
            ("FIRST", "shared-demo-value"),
            ("SECOND", "shared-demo-value"),
        ]);
        assert_eq!(set.skipped_short(), 3);
        assert!(!set.is_empty());
        assert_eq!(
            redact_str(&set, "3000 true shared-demo-value"),
            "3000 true [REDACTED:FIRST]"
        );
        assert!(super::tests::set(&[("PORT", "3000")]).is_empty());
    }

    #[test]
    fn large_input_in_one_chunk() {
        let set = set(&[("DEMO", "abcdefghij")]);
        let mut input = vec![b'.'; READ_CHUNK * 3];
        input.extend_from_slice(b"abcdefghij");
        input.extend(std::iter::repeat_n(b'.', READ_CHUNK));
        let out = redact_chunks(&set, &[&input]);
        let mut expected = vec![b'.'; READ_CHUNK * 3];
        expected.extend_from_slice(b"[REDACTED:DEMO]");
        expected.extend(std::iter::repeat_n(b'.', READ_CHUNK));
        assert_eq!(out, expected);
    }

    /// The same rule as `StreamRedactor`, over the whole input at once: each
    /// run of bytes covered by occurrences becomes the markers of the values
    /// that extend it, in order.
    fn reference_redact(set: &RedactionSet, input: &[u8]) -> Vec<u8> {
        let longest_at = |at: usize, beyond: usize| {
            set.patterns
                .iter()
                .filter(|p| input[at..].starts_with(&p.value) && at + p.value.len() > beyond)
                .max_by_key(|p| p.value.len())
        };
        let mut out = Vec::new();
        let mut index = 0;
        while index < input.len() {
            let Some(first) = longest_at(index, index) else {
                out.push(input[index]);
                index += 1;
                continue;
            };
            let mut end = index + first.value.len();
            let mut markers = vec![&first.marker];
            let mut inner = index + 1;
            while inner < end {
                if let Some(next) = longest_at(inner, end) {
                    end = inner + next.value.len();
                    if !markers.contains(&&next.marker) {
                        markers.push(&next.marker);
                    }
                }
                inner += 1;
            }
            markers
                .into_iter()
                .for_each(|marker| out.extend_from_slice(marker));
            index = end;
        }
        out
    }

    /// The input without any byte that an occurrence of a value covers.
    fn uncovered_bytes(set: &RedactionSet, input: &[u8]) -> Vec<u8> {
        let mut covered = vec![false; input.len()];
        for start in 0..input.len() {
            for pattern in &set.patterns {
                if input[start..].starts_with(&pattern.value) {
                    covered[start..start + pattern.value.len()].fill(true);
                }
            }
        }
        input
            .iter()
            .zip(covered)
            .filter(|(_, covered)| !covered)
            .map(|(byte, _)| *byte)
            .collect()
    }

    fn without_markers(set: &RedactionSet, output: &[u8]) -> Vec<u8> {
        let mut text = output.to_vec();
        for pattern in &set.patterns {
            while let Some(at) = text
                .windows(pattern.marker.len())
                .position(|window| window == pattern.marker.as_slice())
            {
                text.drain(at..at + pattern.marker.len());
            }
        }
        text
    }

    #[test]
    fn matches_reference_for_random_values_and_chunk_splits() {
        // xorshift: deterministic, no extra dependency.
        let mut seed: u64 = 0x1234_5678;
        let mut random = move |bound: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            usize::try_from(seed % bound).unwrap()
        };
        for case in 0..20_000 {
            // A two-letter alphabet makes overlaps and near misses common.
            let entries = (0..1 + random(4))
                .map(|index| {
                    let value: String = (0..MIN_REDACT_LEN + random(6))
                        .map(|_| if random(2) == 0 { 'a' } else { 'b' })
                        .collect();
                    (format!("K{index}"), Zeroizing::new(value))
                })
                .collect::<Vec<_>>();
            let set = RedactionSet::new(entries);
            let input: Vec<u8> = (0..random(60)).map(|_| b"abc"[random(3)]).collect();
            let mut chunks = Vec::new();
            let mut start = 0;
            while start < input.len() {
                let end = (start + 1 + random(10)).min(input.len());
                chunks.push(&input[start..end]);
                start = end;
            }
            let output = redact_chunks(&set, &chunks);
            let context = format!(
                "case {case}: input {:?}, chunks {chunks:?}",
                String::from_utf8_lossy(&input)
            );
            assert_eq!(output, reference_redact(&set, &input), "{context}");
            // No byte of any occurrence of a value is left in the output.
            assert_eq!(
                without_markers(&set, &output),
                uncovered_bytes(&set, &input),
                "{context}"
            );
        }
    }

    #[test]
    fn flags_override_config() {
        let config = |setting| move || Ok::<_, String>(setting);
        assert_eq!(
            effective_setting(true, false, config(RedactOutput::Never)),
            Ok(RedactOutput::Always)
        );
        assert_eq!(
            effective_setting(false, true, config(RedactOutput::Always)),
            Ok(RedactOutput::Never)
        );
        assert_eq!(
            effective_setting(false, false, config(RedactOutput::Always)),
            Ok(RedactOutput::Always)
        );
        // An invalid configured value only matters when it is used.
        let invalid = || Err::<RedactOutput, _>("invalid");
        assert_eq!(
            effective_setting(true, false, invalid),
            Ok(RedactOutput::Always)
        );
        assert_eq!(effective_setting(false, false, invalid), Err("invalid"));
    }

    #[test]
    fn auto_plan_follows_terminals_and_agents() {
        let tty = OutputContext {
            stdout_is_terminal: true,
            stderr_is_terminal: true,
            agent_detected: false,
            same_target: true,
        };
        assert!(!plan_streams(RedactOutput::Auto, tty).any());
        let piped_stdout = OutputContext {
            stdout_is_terminal: false,
            same_target: false,
            ..tty
        };
        assert_eq!(
            plan_streams(RedactOutput::Auto, piped_stdout),
            StreamPlan {
                stdout: true,
                stderr: false,
                merged: false
            }
        );
        let agent_on_pty = OutputContext {
            agent_detected: true,
            ..tty
        };
        assert_eq!(
            plan_streams(RedactOutput::Auto, agent_on_pty),
            StreamPlan {
                stdout: true,
                stderr: true,
                merged: true
            }
        );
        assert_eq!(
            plan_streams(RedactOutput::Always, tty),
            StreamPlan {
                stdout: true,
                stderr: true,
                merged: true
            }
        );
        assert!(!plan_streams(RedactOutput::Never, piped_stdout).any());
    }

    #[test]
    fn agent_detection_reads_known_variables() {
        assert!(agent_detected(
            |name| (name == "CLAUDECODE").then(|| "1".into())
        ));
        assert!(!agent_detected(
            |name| (name == "CLAUDECODE").then(|| "0".into())
        ));
        assert!(!agent_detected(
            |name| (name == "CLAUDECODE").then(|| "".into())
        ));
        assert!(!agent_detected(
            |name| (name == "HOME").then(|| "/root".into())
        ));
    }

    #[cfg(unix)]
    #[derive(Clone, Default)]
    struct SharedBuf(Arc<Mutex<Vec<u8>>>);

    #[cfg(unix)]
    impl Write for SharedBuf {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[cfg(unix)]
    impl SharedBuf {
        fn text(&self) -> String {
            String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
        }
    }

    #[cfg(unix)]
    const DEMO: &str = "demo-value-abcdef-42";

    #[cfg(unix)]
    fn sh(script: &str) -> Command {
        let mut cmd = Command::new("sh");
        cmd.args(["-c", script]).env("DEMO_VALUE", DEMO);
        cmd
    }

    #[cfg(unix)]
    fn run_sh(script: &str, plan: StreamPlan) -> (ExitStatus, String, String) {
        let set = Arc::new(set(&[("DEMO_VALUE", DEMO)]));
        let out = SharedBuf::default();
        let err = SharedBuf::default();
        let exit = run_redacted(
            sh(script),
            set,
            plan,
            Box::new(out.clone()),
            Box::new(err.clone()),
        )
        .unwrap();
        (exit.status, out.text(), err.text())
    }

    #[cfg(unix)]
    const BOTH: StreamPlan = StreamPlan {
        stdout: true,
        stderr: true,
        merged: false,
    };

    #[cfg(unix)]
    #[test]
    fn child_output_is_redacted_per_stream() {
        let (status, out, err) = run_sh(
            "echo \"out $DEMO_VALUE\"; echo \"err $DEMO_VALUE\" >&2",
            BOTH,
        );
        assert!(status.success());
        assert_eq!(out, "out [REDACTED:DEMO_VALUE]\n");
        assert_eq!(err, "err [REDACTED:DEMO_VALUE]\n");
    }

    #[cfg(unix)]
    #[test]
    fn replacements_are_counted_across_streams() {
        let count = |script: &str| {
            run_redacted(
                sh(script),
                Arc::new(set(&[("DEMO_VALUE", DEMO)])),
                BOTH,
                Box::new(io::sink()),
                Box::new(io::sink()),
            )
            .unwrap()
            .replaced
        };
        assert_eq!(
            count("echo \"$DEMO_VALUE $DEMO_VALUE\"; echo \"$DEMO_VALUE\" >&2"),
            3
        );
        assert_eq!(count("echo nothing to hide"), 0);
    }

    #[cfg(unix)]
    #[test]
    fn value_written_in_two_parts_is_redacted() {
        let (_, out, _) = run_sh(
            "printf 'x=demo-value'; sleep 0.2; printf -- '-abcdef-42\\n'",
            BOTH,
        );
        assert_eq!(out, "x=[REDACTED:DEMO_VALUE]\n");
    }

    #[cfg(unix)]
    #[test]
    fn merged_streams_keep_order() {
        let plan = StreamPlan {
            stdout: true,
            stderr: true,
            merged: true,
        };
        let (_, out, err) = run_sh(
            "echo 1; echo 2 >&2; echo \"3 $DEMO_VALUE\"; echo 4 >&2",
            plan,
        );
        assert_eq!(out, "1\n2\n3 [REDACTED:DEMO_VALUE]\n4\n");
        assert_eq!(err, "");
    }

    #[cfg(unix)]
    #[test]
    fn exit_code_is_kept() {
        let (status, out, _) = run_sh("echo \"$DEMO_VALUE\"; exit 7", BOTH);
        assert_eq!(status.code(), Some(7));
        assert_eq!(out, "[REDACTED:DEMO_VALUE]\n");
    }

    #[cfg(unix)]
    #[test]
    fn background_output_after_exit_is_forwarded_redacted() {
        // The background process outlives the command and writes after the
        // command has exited; like a pipeline's reader, `shk` forwards it
        // until the pipe closes, instead of breaking the writer's pipe.
        let started = Instant::now();
        let (status, out, _) = run_sh(
            "(sleep 0.5; echo \"late $DEMO_VALUE\") & echo started",
            BOTH,
        );
        assert!(status.success());
        assert_eq!(out, "started\nlate [REDACTED:DEMO_VALUE]\n");
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    #[cfg(unix)]
    #[test]
    fn held_output_is_announced_once_and_still_forwarded() {
        let run = |script: &str| {
            let out = SharedBuf::default();
            let mut notices = 0;
            run_redacted_with(
                sh(script),
                Arc::new(set(&[("DEMO_VALUE", DEMO)])),
                BOTH,
                Box::new(out.clone()),
                Box::new(io::sink()),
                Duration::from_millis(100),
                || notices += 1,
            )
            .unwrap();
            (notices, out.text())
        };
        assert_eq!(
            run("(sleep 1.5; echo \"late $DEMO_VALUE\") & echo started"),
            (1, "started\nlate [REDACTED:DEMO_VALUE]\n".to_string())
        );
        // Nothing holds the output: no notice.
        assert_eq!(run("echo done"), (0, "done\n".to_string()));
    }

    #[cfg(unix)]
    #[test]
    fn slow_reader_of_the_output_is_not_announced_as_held() {
        struct Slow(SharedBuf);
        impl Write for Slow {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                std::thread::sleep(Duration::from_millis(800));
                self.0.write(buf)
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let out = SharedBuf::default();
        let mut notices = 0;
        run_redacted_with(
            sh("echo \"$DEMO_VALUE\""),
            Arc::new(set(&[("DEMO_VALUE", DEMO)])),
            BOTH,
            Box::new(Slow(out.clone())),
            Box::new(io::sink()),
            Duration::from_millis(100),
            || notices += 1,
        )
        .unwrap();
        assert_eq!((notices, out.text()), (0, "[REDACTED:DEMO_VALUE]\n".into()));
    }

    #[cfg(unix)]
    #[test]
    fn closed_downstream_stops_the_child_writes() {
        struct Closed;
        impl Write for Closed {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(io::ErrorKind::BrokenPipe.into())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let started = Instant::now();
        let exit = run_redacted(
            sh("yes \"$DEMO_VALUE\""),
            Arc::new(set(&[("DEMO_VALUE", DEMO)])),
            StreamPlan {
                stdout: true,
                stderr: false,
                merged: false,
            },
            Box::new(Closed),
            Box::new(io::sink()),
        )
        .unwrap();
        assert!(!exit.status.success());
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    #[cfg(unix)]
    #[test]
    fn same_file_compares_open_files() {
        use std::os::fd::AsFd;
        let (_reader, writer) = io::pipe().unwrap();
        let clone = writer.try_clone().unwrap();
        let (_other_reader, other) = io::pipe().unwrap();
        assert!(same_file(writer.as_fd(), clone.as_fd()));
        assert!(!same_file(writer.as_fd(), other.as_fd()));
    }

    #[cfg(unix)]
    #[test]
    fn only_outlived_interrupt_and_terminate_are_reraised() {
        use std::os::unix::process::ExitStatusExt;
        // Raw wait statuses: a signal number alone, or an exit code << 8.
        let int = ExitStatus::from_raw(libc::SIGINT);
        let term = ExitStatus::from_raw(libc::SIGTERM);
        let both = [libc::SIGINT, libc::SIGTERM];
        assert_eq!(signal_to_reraise(&int, &both), Some(libc::SIGINT));
        assert_eq!(signal_to_reraise(&term, &both), Some(libc::SIGTERM));
        // The command died of a signal that `shk` never received.
        assert_eq!(signal_to_reraise(&term, &[libc::SIGINT]), None);
        assert_eq!(signal_to_reraise(&int, &[]), None);
        assert_eq!(
            signal_to_reraise(&ExitStatus::from_raw(libc::SIGPIPE), &both),
            None
        );
        assert_eq!(
            signal_to_reraise(&ExitStatus::from_raw(3 << 8), &both),
            None
        );
    }

    /// Runs inside a separate test process started by `helper_case`, so the
    /// signal it receives cannot disturb other tests.
    #[cfg(unix)]
    #[test]
    #[ignore = "helper for the signal tests; does nothing unless they start it"]
    fn signal_helper() {
        let (Some(out_path), Some(script)) = (
            std::env::var_os("SHK_SIGNAL_TEST_OUT"),
            std::env::var("SHK_SIGNAL_TEST_SCRIPT").ok(),
        ) else {
            return;
        };
        let started = Instant::now();
        let out = SharedBuf::default();
        let exit = run_redacted(
            sh(&script),
            Arc::new(set(&[("DEMO_VALUE", DEMO)])),
            BOTH,
            Box::new(out.clone()),
            Box::new(io::sink()),
        )
        .unwrap();
        std::fs::write(
            out_path,
            format!(
                "{:?} {:?} {:?} {}{}",
                exit.status.code(),
                exit.received,
                exit.signal_to_reraise(),
                out.text(),
                if started.elapsed() < Duration::from_secs(10) {
                    ""
                } else {
                    "(slow)"
                }
            ),
        )
        .unwrap();
    }

    /// Traps both signals and waits to be signalled.
    #[cfg(unix)]
    const TRAPPING: &str = "trap 'echo \"INT $DEMO_VALUE\"; exit 3' INT; \
                            trap 'echo \"TERM $DEMO_VALUE\"; exit 4' TERM; \
                            touch \"$READY\"; sleep 10 >/dev/null 2>&1 & wait";
    /// Handles the signal and exits while a background process holds the pipe.
    #[cfg(unix)]
    const TRAPPING_WITH_ORPHAN: &str = "trap 'echo \"TERM $DEMO_VALUE\"; exit 4' TERM; \
                                        sleep 30 & touch \"$READY\"; wait";
    /// Dies of the signal while a background process holds the pipe.
    #[cfg(unix)]
    const ORPHANING: &str = "sleep 30 & echo \"up $DEMO_VALUE\"; touch \"$READY\"; sleep 30";

    /// Starts a test process (standing in for `shk`) that runs `script`
    /// redacted, calls `interrupt` with its PID once the script has touched
    /// `$READY`, and returns what that process recorded.
    #[cfg(unix)]
    fn helper_case(
        script: &str,
        configure: impl FnOnce(&mut Command),
        interrupt: impl FnOnce(libc::pid_t),
    ) -> String {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out");
        let ready = dir.path().join("ready");
        let mut helper = Command::new(std::env::current_exe().unwrap());
        helper
            .args([
                "env_redact::tests::signal_helper",
                "--exact",
                "--ignored",
                "--test-threads=1",
            ])
            .env("SHK_SIGNAL_TEST_OUT", &out)
            .env("SHK_SIGNAL_TEST_SCRIPT", script)
            .env("READY", &ready)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        configure(&mut helper);
        let mut helper = helper.spawn().unwrap();
        let pid = libc::pid_t::try_from(helper.id()).unwrap();
        let deadline = Instant::now() + Duration::from_secs(30);
        while !ready.exists() {
            assert!(Instant::now() < deadline, "helper did not start");
            std::thread::sleep(Duration::from_millis(20));
        }
        std::thread::sleep(Duration::from_millis(100));
        interrupt(pid);
        let status = helper.wait().unwrap();
        // SAFETY: plain `kill` on the helper's process group, ending any
        // background process the command left behind.
        unsafe {
            libc::kill(-pid, libc::SIGKILL);
        }
        assert!(status.success(), "helper: {status:?}");
        std::fs::read_to_string(out).unwrap()
    }

    /// Sends `signal` to the process standing in for `shk` alone.
    #[cfg(unix)]
    fn signal_case(signal: libc::c_int, script: &str) -> String {
        use std::os::unix::process::CommandExt;
        helper_case(
            script,
            // Outside any terminal's foreground group, even under
            // `cargo test` in a terminal.
            |helper| {
                helper.process_group(0);
            },
            // SAFETY: plain `kill` on the helper's PID, not yet reaped.
            |pid| unsafe {
                libc::kill(pid, signal);
            },
        )
    }

    #[cfg(unix)]
    #[test]
    fn sigterm_is_forwarded_to_the_command() {
        assert_eq!(
            signal_case(libc::SIGTERM, TRAPPING),
            format!(
                "Some(4) [{}] None TERM [REDACTED:DEMO_VALUE]\n",
                libc::SIGTERM
            )
        );
    }

    #[cfg(unix)]
    #[test]
    fn sigint_sent_by_a_process_is_forwarded() {
        assert_eq!(
            signal_case(libc::SIGINT, TRAPPING),
            format!(
                "Some(3) [{}] None INT [REDACTED:DEMO_VALUE]\n",
                libc::SIGINT
            )
        );
    }

    #[cfg(unix)]
    #[test]
    fn forwarded_signal_does_not_wait_for_a_background_process() {
        assert_eq!(
            signal_case(libc::SIGTERM, ORPHANING),
            format!(
                "None [{0}] Some({0}) up [REDACTED:DEMO_VALUE]\n",
                libc::SIGTERM
            )
        );
    }

    #[cfg(unix)]
    #[test]
    fn handled_signal_does_not_wait_for_a_background_process() {
        assert_eq!(
            signal_case(libc::SIGTERM, TRAPPING_WITH_ORPHAN),
            format!(
                "Some(4) [{}] None TERM [REDACTED:DEMO_VALUE]\n",
                libc::SIGTERM
            )
        );
    }

    /// Presses Ctrl-C on a terminal whose foreground job is the process
    /// standing in for `shk`, and returns what that process recorded: the
    /// command prints how many `SIGINT`s it counted. `launcher` is put in
    /// front of the shell that counts.
    #[cfg(target_os = "linux")]
    fn terminal_interrupt_case(launcher: &str) -> String {
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        use std::os::unix::process::CommandExt;

        let (mut master, mut slave) = (-1, -1);
        // SAFETY: valid out-pointers; null name, termios and window size
        // are allowed.
        let opened = unsafe {
            libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
            )
        };
        assert_eq!(opened, 0, "openpty");
        // SAFETY: both descriptors were just opened and are owned here.
        let (master, slave) =
            unsafe { (OwnedFd::from_raw_fd(master), OwnedFd::from_raw_fd(slave)) };
        // Counts the interrupts it gets for a second and a half.
        let script = format!(
            "exec {launcher} sh -c 'n=0; trap \"n=\\$((n+1))\" INT; touch \"$READY\"; i=0; \
             while [ $i -lt 15 ]; do sleep 0.1; i=$((i+1)); done; echo \"interrupts=$n\"'"
        );
        helper_case(
            &script,
            move |helper| {
                helper.stdin(slave);
                // SAFETY: `setsid` and `ioctl` are async-signal-safe. The
                // helper becomes the leader of a new session with the
                // terminal (its stdin) as controlling terminal, so it is the
                // terminal's foreground process group.
                unsafe {
                    helper.pre_exec(|| {
                        if libc::setsid() < 0 || libc::ioctl(0, libc::TIOCSCTTY, 0) < 0 {
                            return Err(io::Error::last_os_error());
                        }
                        Ok(())
                    });
                }
            },
            |_| {
                // SAFETY: writes one byte from a valid buffer; the terminal
                // turns Ctrl-C into `SIGINT` for its foreground group.
                let written = unsafe { libc::write(master.as_raw_fd(), [3u8].as_ptr().cast(), 1) };
                assert_eq!(written, 1, "write Ctrl-C");
            },
        )
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn terminal_interrupt_reaches_the_command_once() {
        // In the foreground group the terminal signals the command itself.
        assert_eq!(
            terminal_interrupt_case(""),
            format!("Some(0) [{}] None interrupts=1\n", libc::SIGINT)
        );
        // A command in a session of its own only gets the forwarded copy.
        assert_eq!(
            terminal_interrupt_case("setsid"),
            format!("Some(0) [{}] None interrupts=1\n", libc::SIGINT)
        );
    }
}
