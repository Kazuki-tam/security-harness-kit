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

/// After the command exits, a pipe that stays open with nothing to read for
/// this long (a background process inherited it) is no longer waited for.
const DRAIN_IDLE_TIMEOUT: Duration = Duration::from_secs(1);
const READ_CHUNK: usize = 8192;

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
}

/// Replaces values in a byte stream that arrives in arbitrary chunks.
///
/// Matching is exact and leftmost-longest. Only a tail that could still grow
/// into a value is held back between chunks; every other byte is forwarded at
/// once, so line-less and progress output does not stall.
pub(crate) struct StreamRedactor<'a> {
    set: &'a RedactionSet,
    pending: Zeroizing<Vec<u8>>,
}

impl<'a> StreamRedactor<'a> {
    pub(crate) fn new(set: &'a RedactionSet) -> Self {
        // Reserved up front so the buffer holding raw output never reallocates
        // (a reallocation would leave an unzeroized copy behind).
        let pending = Zeroizing::new(Vec::with_capacity(READ_CHUNK + set.max_len));
        Self { set, pending }
    }

    /// Appends the forwardable part of `chunk` (and of earlier held bytes) to
    /// `out`.
    pub(crate) fn feed(&mut self, chunk: &[u8], out: &mut Vec<u8>) {
        for part in chunk.chunks(READ_CHUNK) {
            self.pending.extend_from_slice(part);
            self.process(false, out);
        }
    }

    /// Flushes held bytes at end of stream.
    pub(crate) fn finish(&mut self, out: &mut Vec<u8>) {
        self.process(true, out);
    }

    fn process(&mut self, eof: bool, out: &mut Vec<u8>) {
        let buf = self.pending.as_slice();
        let mut index = 0;
        let mut emitted = 0;
        while index < buf.len() {
            if !self.set.first_bytes[usize::from(buf[index])] {
                index += 1;
                continue;
            }
            let rest = &buf[index..];
            let mut best: Option<&Pattern> = None;
            let mut may_grow = false;
            for pattern in &self.set.patterns {
                let value = pattern.value.as_slice();
                if rest.len() >= value.len() {
                    if rest.starts_with(value) && best.is_none_or(|b| b.value.len() < value.len()) {
                        best = Some(pattern);
                    }
                } else if !eof && value.starts_with(rest) {
                    may_grow = true;
                }
            }
            if may_grow {
                // A value (or a longer one than `best`) may complete with the
                // next chunk: hold everything from here.
                break;
            }
            match best {
                Some(pattern) => {
                    out.extend_from_slice(&buf[emitted..index]);
                    out.extend_from_slice(&pattern.marker);
                    index += pattern.value.len();
                    emitted = index;
                }
                None => index += 1,
            }
        }
        out.extend_from_slice(&buf[emitted..index]);
        self.pending.drain(..index);
    }
}

/// `--redact` / `--no-redact` win over `[env].redact_output`.
pub(crate) fn effective_setting(
    redact: bool,
    no_redact: bool,
    config: RedactOutput,
) -> RedactOutput {
    if redact {
        RedactOutput::Always
    } else if no_redact {
        RedactOutput::Never
    } else {
        config
    }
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
    use std::os::fd::{AsFd, BorrowedFd};
    use std::os::unix::fs::MetadataExt;

    fn identity(fd: BorrowedFd<'_>) -> Option<(u64, u64)> {
        let file = std::fs::File::from(fd.try_clone_to_owned().ok()?);
        let metadata = file.metadata().ok()?;
        Some((metadata.dev(), metadata.ino()))
    }
    match (
        identity(io::stdout().as_fd()),
        identity(io::stderr().as_fd()),
    ) {
        (Some(out), Some(err)) => out == err,
        _ => false,
    }
}

#[cfg(not(unix))]
fn stdout_and_stderr_share_target() -> bool {
    false
}

/// What a pump thread is doing; read by the main thread to decide how long
/// to wait for a pipe after the command has exited.
#[derive(Default)]
struct PumpState {
    /// Blocked in `read` (as opposed to redacting or writing).
    reading: AtomicBool,
    /// Milliseconds since the run started at which the current read began.
    read_started_ms: AtomicU64,
}

struct Pump {
    state: Arc<PumpState>,
    handle: std::thread::JoinHandle<()>,
}

fn elapsed_ms(start: Instant) -> u64 {
    u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// Copies `reader` to `writer`, redacting values. Stops at end of input or
/// when the writer fails (a closed downstream pipe): dropping `reader` then
/// closes the child's end, which sees `EPIPE` / `SIGPIPE` on its next write.
fn pump(
    mut reader: impl Read,
    mut writer: Box<dyn Write + Send>,
    set: &RedactionSet,
    state: &PumpState,
    start: Instant,
) {
    let mut redactor = StreamRedactor::new(set);
    let mut buf = Zeroizing::new(vec![0u8; READ_CHUNK]);
    let mut out = Vec::with_capacity(READ_CHUNK + set.max_len);
    loop {
        state
            .read_started_ms
            .store(elapsed_ms(start), Ordering::SeqCst);
        state.reading.store(true, Ordering::SeqCst);
        let read = reader.read(&mut buf);
        state.reading.store(false, Ordering::SeqCst);
        let n = match read {
            Ok(0) => break,
            Ok(n) => n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        };
        out.clear();
        redactor.feed(&buf[..n], &mut out);
        if !out.is_empty()
            && writer
                .write_all(&out)
                .and_then(|()| writer.flush())
                .is_err()
        {
            return;
        }
    }
    out.clear();
    redactor.finish(&mut out);
    let _ = writer.write_all(&out).and_then(|()| writer.flush());
}

/// Runs `cmd` with the streams in `plan` piped through the redactor and
/// written to `stdout` / `stderr`. Streams outside the plan stay inherited.
pub(crate) fn run_redacted(
    mut cmd: Command,
    set: Arc<RedactionSet>,
    plan: StreamPlan,
    stdout: Box<dyn Write + Send>,
    stderr: Box<dyn Write + Send>,
) -> io::Result<ExitStatus> {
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
    let mut child = cmd.spawn()?;
    // `cmd` still holds this process's copy of the merged pipe's write end;
    // the reader only sees end of input once it is closed.
    drop(cmd);
    #[cfg(unix)]
    let signals = signals::Guard::install(child.id());

    let start = Instant::now();
    let mut pumps = Vec::new();
    let mut spawn_pump = |reader: Box<dyn Read + Send>, writer: Box<dyn Write + Send>| {
        let state = Arc::new(PumpState::default());
        let thread_state = Arc::clone(&state);
        let thread_set = Arc::clone(&set);
        let handle = std::thread::spawn(move || {
            pump(reader, writer, &thread_set, &thread_state, start);
        });
        pumps.push(Pump { state, handle });
    };
    if let Some(reader) = merged_reader {
        spawn_pump(Box::new(reader), stdout);
    } else {
        if let Some(reader) = child.stdout.take() {
            spawn_pump(Box::new(reader), stdout);
        }
        if let Some(reader) = child.stderr.take() {
            spawn_pump(Box::new(reader), stderr);
        }
    }

    let status = child.wait();
    wait_for_pumps(&pumps, start);
    #[cfg(unix)]
    drop(signals);
    for pump in pumps {
        // A pump still blocked on a pipe held open by a background process is
        // left behind; it ends with this process.
        if pump.handle.is_finished() {
            let _ = pump.handle.join();
        }
    }
    status
}

/// Waits until every pump has finished, or every unfinished one has been
/// blocked on an empty pipe for [`DRAIN_IDLE_TIMEOUT`]. A pump that is writing
/// (a slow reader downstream, such as a pager) is always waited for.
fn wait_for_pumps(pumps: &[Pump], start: Instant) {
    let idle_ms = u64::try_from(DRAIN_IDLE_TIMEOUT.as_millis()).unwrap_or(u64::MAX);
    loop {
        let now = elapsed_ms(start);
        let settled = pumps.iter().all(|pump| {
            pump.handle.is_finished()
                || (pump.state.reading.load(Ordering::SeqCst)
                    && now.saturating_sub(pump.state.read_started_ms.load(Ordering::SeqCst))
                        >= idle_ms)
        });
        if settled {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// While the command runs, `shk` does not die from `SIGINT` or `SIGTERM`: it
/// lets the command decide when to stop, so the command's last output is
/// still redacted.
///
/// - `SIGTERM` is forwarded to the command.
/// - `SIGINT` is forwarded unless `shk` is in the terminal's foreground
///   process group: then it came from Ctrl-C, which the terminal delivers to
///   the command as well, and a second copy would read as a second Ctrl-C
///   ("press again to force quit"). A `SIGINT` sent to `shk` alone (an agent
///   stopping the command it started) is forwarded.
#[cfg(unix)]
mod signals {
    use std::sync::atomic::{AtomicI32, Ordering};

    static CHILD_PID: AtomicI32 = AtomicI32::new(0);

    fn forward_to_child(signal: libc::c_int) {
        let pid = CHILD_PID.load(Ordering::SeqCst);
        if pid > 0 {
            // SAFETY: `kill` is async-signal-safe.
            unsafe {
                libc::kill(pid, signal);
            }
        }
    }

    /// True when a terminal on stdin / stdout / stderr has `shk`'s process
    /// group in the foreground.
    fn in_terminal_foreground() -> bool {
        // SAFETY: `getpgrp` and `tcgetpgrp` are async-signal-safe; an fd that
        // is not a terminal makes `tcgetpgrp` return -1.
        unsafe {
            let group = libc::getpgrp();
            (0..3).any(|fd| libc::tcgetpgrp(fd) == group)
        }
    }

    extern "C" fn on_interrupt(signal: libc::c_int) {
        if !in_terminal_foreground() {
            forward_to_child(signal);
        }
    }

    extern "C" fn on_terminate(signal: libc::c_int) {
        forward_to_child(signal);
    }

    pub(super) struct Guard {
        previous: Vec<(libc::c_int, libc::sigaction)>,
    }

    impl Guard {
        pub(super) fn install(child_pid: u32) -> Self {
            CHILD_PID.store(i32::try_from(child_pid).unwrap_or(0), Ordering::SeqCst);
            let mut previous = Vec::new();
            for (signal, handler) in [
                (libc::SIGINT, on_interrupt as extern "C" fn(libc::c_int)),
                (libc::SIGTERM, on_terminate as extern "C" fn(libc::c_int)),
            ] {
                // SAFETY: a zeroed `sigaction` is a valid starting value; the
                // handlers only call async-signal-safe functions. A handler
                // (not `SIG_IGN`) is reset to the default in an exec'd child.
                unsafe {
                    let mut action: libc::sigaction = std::mem::zeroed();
                    action.sa_sigaction = handler as libc::sighandler_t;
                    action.sa_flags = libc::SA_RESTART;
                    libc::sigemptyset(&mut action.sa_mask);
                    let mut old: libc::sigaction = std::mem::zeroed();
                    if libc::sigaction(signal, &action, &mut old) == 0 {
                        previous.push((signal, old));
                    }
                }
            }
            Self { previous }
        }
    }

    impl Drop for Guard {
        fn drop(&mut self) {
            for (signal, old) in &self.previous {
                // SAFETY: restores the disposition saved by `install`.
                unsafe {
                    libc::sigaction(*signal, old, std::ptr::null_mut());
                }
            }
            CHILD_PID.store(0, Ordering::SeqCst);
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
    fn leftmost_longest_and_overlapping_values() {
        let set = set(&[("SHORT", "abcdefgh"), ("LONG", "abcdefghijkl")]);
        assert_eq!(redact_str(&set, "abcdefghijkl"), "[REDACTED:LONG]");
        assert_eq!(redact_str(&set, "abcdefghijXX"), "[REDACTED:SHORT]ijXX");
        // The longer value is still found when it arrives across chunks.
        let out = redact_chunks(&set, &[b"abcdefgh", b"ijkl"]);
        assert_eq!(out, b"[REDACTED:LONG]");
        // Leftmost wins over an overlapping later match.
        let set = super::tests::set(&[("A", "xxxx1234"), ("B", "1234yyyy")]);
        assert_eq!(redact_str(&set, "xxxx1234yyyy"), "[REDACTED:A]yyyy");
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

    #[test]
    fn flags_override_config() {
        assert_eq!(
            effective_setting(true, false, RedactOutput::Never),
            RedactOutput::Always
        );
        assert_eq!(
            effective_setting(false, true, RedactOutput::Always),
            RedactOutput::Never
        );
        assert_eq!(
            effective_setting(false, false, RedactOutput::Always),
            RedactOutput::Always
        );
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
        let status = run_redacted(
            sh(script),
            set,
            plan,
            Box::new(out.clone()),
            Box::new(err.clone()),
        )
        .unwrap();
        (status, out.text(), err.text())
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
    fn background_process_holding_the_pipe_does_not_hang() {
        let started = Instant::now();
        let (status, out, _) = run_sh("echo \"$DEMO_VALUE\"; (sleep 30 &)", BOTH);
        assert!(status.success());
        assert_eq!(out, "[REDACTED:DEMO_VALUE]\n");
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "{:?}",
            started.elapsed()
        );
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
        let status = run_redacted(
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
        assert!(!status.success());
        assert!(started.elapsed() < Duration::from_secs(10));
    }
}

#[cfg(test)]
mod review_fuzz {
    use super::*;
    fn reference(set: &RedactionSet, input: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut i = 0;
        while i < input.len() {
            let best = set.patterns.iter().filter(|p| input[i..].starts_with(&p.value)).max_by_key(|p| p.value.len());
            match best {
                Some(p) => { out.extend_from_slice(&p.marker); i += p.value.len(); }
                None => { out.push(input[i]); i += 1; }
            }
        }
        out
    }
    #[test]
    fn fuzz_matcher() {
        let mut seed: u64 = 0x1234_5678;
        let mut rnd = move |n: u64| { seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17; seed % n };
        for iter in 0..30000 {
            let np = 1 + rnd(4) as usize;
            let mut entries = Vec::new();
            for k in 0..np {
                let len = 8 + rnd(6) as usize;
                let v: String = (0..len).map(|_| (b'a' + rnd(2) as u8) as char).collect();
                entries.push((format!("K{k}"), Zeroizing::new(v)));
            }
            let set = RedactionSet::new(entries);
            let len = rnd(60) as usize;
            let input: Vec<u8> = (0..len).map(|_| b'a' + rnd(3) as u8).collect();
            let mut chunks = Vec::new();
            let mut i = 0;
            while i < input.len() { let n = 1 + rnd(10) as usize; let e = (i + n).min(input.len()); chunks.push(&input[i..e]); i = e; }
            let mut r = StreamRedactor::new(&set);
            let mut out = Vec::new();
            for c in &chunks { r.feed(c, &mut out); }
            r.finish(&mut out);
            let want = reference(&set, &input);
            assert_eq!(String::from_utf8_lossy(&out), String::from_utf8_lossy(&want), "iter {iter} input {:?} chunks {:?}", String::from_utf8_lossy(&input), chunks.iter().map(|c| String::from_utf8_lossy(c).to_string()).collect::<Vec<_>>());
        }
    }
}
