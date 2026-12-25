//! Shell commands that write protected configuration.
//!
//! [`command_write_in_payload`] runs the action guard's command parser under
//! the protected-config profile; the parser unwraps shells, wrappers and
//! substitutions and calls [`command_write`] for each simple command it finds.

use super::super::{
    ActionGuardConfig, ActionGuardProfile, CommandCandidate, brace_expansions,
    candidate_command_strings, command_basename, decode_ansi_c_quotes, detect_payload_commands,
    glob_matches_any, is_patch_tool_payload, join_line_continuations, normalize_shell, shell_words,
    shell_words_unquoted, strip_redirection_operator,
};
use super::{
    CATEGORY, PROTECTED_FILE_SUFFIXES, ProtectedConfigWrite, contains_protected_config,
    is_protected_config_ancestor, is_protected_config_path, reaches_protected_config,
};
use serde_json::Value;
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::path::{MAIN_SEPARATOR, Path, PathBuf};

/// Words in a command that may lead to protected configuration: the names
/// of the protected files and of the directories that hold them, the
/// commands that remove, move, copy or extract over a directory, and the
/// characters of globs and brace lists. A command without any of them is
/// not read again by the protected-config pass, so the pass costs little
/// for most commands. They are looked for after the shell's own reading:
/// line continuations joined, ANSI-C quoting decoded, and quotes and
/// backslashes taken out (`sh''k.toml`, `$'\x73hk.toml'`). A path spelt so
/// that none of them appears (built from parts at run time, or reached
/// through a symlink of another name made earlier) is beyond what a hook
/// can see.
const COMMAND_MARKERS: &[&str] = &[
    "shk",
    "settings",
    "hooks",
    "config",
    "plugins",
    "skills",
    ".claude",
    ".cursor",
    ".codex",
    ".github",
    ".copilot",
    ".agents",
    ".gemini",
    ".grok",
    "opencode",
    ".windsurf",
    ".codeium",
    "rm",
    "mv",
    "cp",
    "ln",
    "unlink",
    "install",
    "shred",
    "trash",
    "rsync",
    "ditto",
    "del",
    "rd",
    "move",
    "copy",
    "ren",
    "erase",
    "item",
    "tar",
    "zip",
    "7z",
    "*",
    "?",
    "[",
    "{",
];

/// A shell command in the payload that changes protected configuration.
/// A call of the patch tool holds a patch, not commands: the patch check
/// reads it.
pub(super) fn command_write_in_payload(
    v: &Value,
    bases: &[PathBuf],
) -> Option<ProtectedConfigWrite> {
    if is_patch_tool_payload(v) {
        return None;
    }
    let candidates: Vec<CommandCandidate> = candidate_command_strings(v)
        .into_iter()
        .filter(|candidate| mentions_protected_config(&candidate.text))
        .collect();
    if candidates.is_empty() {
        return None;
    }
    let names_protected_path = candidates
        .iter()
        .any(|candidate| names_protected_path(&candidate.text));
    let context = CommandContext::new(bases, &candidates);
    // With more directory changes than are followed, a relative path may
    // lead somewhere shk did not look.
    if context.directories_cut && names_protected_path {
        return Some(ProtectedConfigWrite::new(UNREAD_COMMAND));
    }
    context.enter(|| {
        let mut candidates = candidates;
        // A protected path a loop hands to its body under a variable is read
        // by putting the path where the variable stands and reading the
        // command again.
        for pass in 0..=LOOP_PASS_LIMIT {
            // A rewritten text names a protected path where the loop
            // variable stood.
            let names_protected_path = names_protected_path || pass > 0;
            if let Some(write) = command_write_in_candidates(&candidates, names_protected_path) {
                return Some(write);
            }
            let (pending, unreadable) = LOOP_STATE.with(|state| {
                let mut state = state.borrow_mut();
                let pending = std::mem::take(&mut state.pending);
                state
                    .expanded
                    .extend(pending.iter().map(|(name, _)| name.clone()));
                (pending, state.unreadable)
            });
            if unreadable {
                return Some(ProtectedConfigWrite::new(UNREAD_LOOP));
            }
            if pending.is_empty() {
                return None;
            }
            match loop_body_candidates(&candidates, &pending) {
                Some(rewritten) if rewritten.is_empty() => return None,
                Some(rewritten) => candidates = rewritten,
                None => return Some(ProtectedConfigWrite::new(UNREAD_LOOP)),
            }
        }
        Some(ProtectedConfigWrite::new(UNREAD_LOOP))
    })
}

const UNREAD_COMMAND: &str = "a command that shk could not fully analyse";
const UNREAD_LOOP: &str = "a loop over protected configuration that shk could not fully analyse";

/// One reading of `candidates` under the protected-config profile.
fn command_write_in_candidates(
    candidates: &[CommandCandidate],
    names_protected_path: bool,
) -> Option<ProtectedConfigWrite> {
    let matched = detect_payload_commands(
        candidates
            .iter()
            .map(|candidate| CommandCandidate {
                text: candidate.text.clone(),
                command_typed: candidate.command_typed,
            })
            .collect(),
        ActionGuardProfile::ProtectedConfig,
        &ActionGuardConfig::default(),
    );
    if let Some(matched) = matched
        .as_ref()
        .filter(|matched| matched.category == CATEGORY)
    {
        return Some(ProtectedConfigWrite::new(matched.reason.clone()));
    }
    // The parser splits `>|` and `&>` at their `|` and `&`; the text
    // as written is read for them.
    if let Some(target) = candidates
        .iter()
        .find_map(|candidate| redirected_protected_file(&candidate.text))
    {
        return Some(ProtectedConfigWrite::new(format!("output to {target}")));
    }
    // The parser also answers that it could not see the script a shell runs
    // (`printf … | sh`) or could not finish (nesting too deep, a budget run
    // out). Where the command names protected configuration, that is taken
    // for a write to it.
    (matched.is_some() && names_protected_path).then(|| ProtectedConfigWrite::new(UNREAD_COMMAND))
}

/// The command texts with each loop variable in `pending` replaced by each
/// protected path its list stands for, for the texts that use the variable.
/// `None` when a use cannot be replaced (`${f%.toml}`) or the texts would be
/// too many.
fn loop_body_candidates(
    candidates: &[CommandCandidate],
    pending: &[(String, Vec<String>)],
) -> Option<Vec<CommandCandidate>> {
    let mut rewritten = Vec::new();
    for candidate in candidates {
        for (name, paths) in pending {
            for path in paths {
                match replace_variable(&candidate.text, name, path)? {
                    Some(_) if rewritten.len() == LOOP_TEXT_LIMIT => return None,
                    Some(text) => rewritten.push(CommandCandidate {
                        text,
                        command_typed: candidate.command_typed,
                    }),
                    None => break,
                }
            }
        }
    }
    Some(rewritten)
}

/// `text` with `$name` and `${name}` replaced by `value`: `Some(None)` when
/// the variable is not used, `None` when it is used in a form whose result
/// the text does not show (`${name%.toml}`, `${name:-x}`, `${!name}`).
fn replace_variable(text: &str, name: &str, value: &str) -> Option<Option<String>> {
    let is_name_char = |ch: char| ch.is_ascii_alphanumeric() || ch == '_';
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    let mut used = false;
    while let Some(dollar) = rest.find('$') {
        out.push_str(&rest[..dollar]);
        let after = &rest[dollar + 1..];
        if let Some(braced) = after.strip_prefix('{') {
            let inner = braced.trim_start_matches(['!', '#']);
            if let Some(tail) = inner.strip_prefix(name)
                && !tail.starts_with(is_name_char)
            {
                if inner.len() != braced.len() || !tail.starts_with('}') {
                    return None;
                }
                out.push_str(value);
                rest = &tail[1..];
                used = true;
                continue;
            }
        } else if let Some(tail) = after.strip_prefix(name)
            && !tail.starts_with(is_name_char)
        {
            // zsh also reads `$f:h` and `$f[1]` as changes to the value.
            if tail.starts_with([':', '[']) {
                return None;
            }
            out.push_str(value);
            rest = tail;
            used = true;
            continue;
        }
        out.push('$');
        rest = after;
    }
    out.push_str(rest);
    Some(used.then_some(out))
}

/// The first file an output redirection in `text` writes that reaches
/// protected configuration. Read from the text as written, apart from the
/// parser, so that every spelling of the operator counts (`>`, `>>`, `>|`,
/// `>&`, `&>`, `&>>`, with or without a file descriptor and spaces).
fn redirected_protected_file(text: &str) -> Option<String> {
    let mut context = CommandContext::current();
    let targets = redirection_targets(text);
    context.globs = targets
        .iter()
        .filter(|target| target.glob)
        .map(|target| target.text.clone())
        .collect();
    context.braces = targets
        .iter()
        .filter(|target| target.brace)
        .map(|target| target.text.clone())
        .collect();
    targets
        .into_iter()
        .map(|target| target.text)
        .find(|target| context.reaches_protected_file(target))
}

/// A file named after an output redirection operator.
struct RedirectionTarget {
    text: String,
    /// The name holds an unquoted glob character.
    glob: bool,
    /// The name holds an unquoted `{`.
    brace: bool,
}

/// The files the output redirections in `text` name, quotes removed. Text
/// in quotes and in comments is skipped; a duplication of a file
/// descriptor (`2>&1`, `>&-`) names no file. Command substitutions still
/// run inside double quotes, so their bodies are read too.
fn redirection_targets(text: &str) -> Vec<RedirectionTarget> {
    redirection_targets_at(text, 0)
}

fn redirection_targets_at(text: &str, depth: usize) -> Vec<RedirectionTarget> {
    let chars: Vec<char> = text.chars().collect();
    let mut targets = Vec::new();
    let mut quote: Option<char> = None;
    let mut heredocs: Vec<String> = Vec::new();
    let mut index = 0;
    while let Some(&ch) = chars.get(index) {
        index += 1;
        if let Some(open) = quote {
            if ch == open {
                quote = None;
            } else if open == '"' {
                if ch == '\\' {
                    index += 1;
                } else if depth < 16
                    && let Some((body, next)) = command_substitution_body(&chars, index - 1)
                {
                    targets.extend(redirection_targets_at(&body, depth + 1));
                    index = next;
                }
            }
            continue;
        }
        match ch {
            // A here-string (`<<< word`) is one word, not a heredoc.
            '<' if chars.get(index) == Some(&'<') && chars.get(index + 1) == Some(&'<') => {
                index += 2;
            }
            // A heredoc's body is text for the command, not shell: it is
            // skipped up to the delimiter line.
            '<' if chars.get(index) == Some(&'<') => {
                index += 1;
                if chars.get(index) == Some(&'-') {
                    index += 1;
                }
                while chars
                    .get(index)
                    .is_some_and(|next| matches!(next, ' ' | '\t'))
                {
                    index += 1;
                }
                let (delimiter, next) = read_redirection_word(&chars, index);
                index = next;
                if !delimiter.text.is_empty() {
                    heredocs.push(delimiter.text);
                }
            }
            '\n' if !heredocs.is_empty() => {
                for delimiter in std::mem::take(&mut heredocs) {
                    while index < chars.len() {
                        let end = chars[index..]
                            .iter()
                            .position(|next| *next == '\n')
                            .map_or(chars.len(), |offset| index + offset);
                        let line: String = chars[index..end].iter().collect();
                        index = (end + 1).min(chars.len());
                        if line.trim() == delimiter {
                            break;
                        }
                    }
                }
            }
            '\\' => index += 1,
            '\'' | '"' => quote = Some(ch),
            '#' if index == 1
                || chars
                    .get(index - 2)
                    .is_some_and(|before| before.is_whitespace() || ";&|(".contains(*before)) =>
            {
                while chars.get(index).is_some_and(|next| *next != '\n') {
                    index += 1;
                }
            }
            '>' => {
                let mut duplicates = false;
                while let Some(next) = chars
                    .get(index)
                    .filter(|next| matches!(next, '>' | '|' | '&'))
                {
                    duplicates |= *next == '&';
                    index += 1;
                }
                while chars
                    .get(index)
                    .is_some_and(|next| matches!(next, ' ' | '\t'))
                {
                    index += 1;
                }
                let (target, next) = read_redirection_word(&chars, index);
                index = next;
                let descriptor = target.text.is_empty()
                    || target.text == "-"
                    || target.text.chars().all(|c| c.is_ascii_digit());
                if target.text.is_empty() || (duplicates && descriptor) {
                    continue;
                }
                targets.push(target);
            }
            _ => {}
        }
    }
    targets
}

/// The shell word that starts at `start`, quotes and backslashes removed,
/// and the index after it.
fn read_redirection_word(chars: &[char], start: usize) -> (RedirectionTarget, usize) {
    let mut text = String::new();
    let mut glob = false;
    let mut brace = false;
    let mut quote: Option<char> = None;
    let mut index = start;
    while let Some(&ch) = chars.get(index) {
        if let Some(open) = quote {
            index += 1;
            if ch == open {
                quote = None;
            } else {
                text.push(ch);
            }
            continue;
        }
        if ch.is_whitespace() || ";&|()<>".contains(ch) {
            break;
        }
        index += 1;
        match ch {
            '\'' | '"' => quote = Some(ch),
            '\\' => {
                if let Some(&next) = chars.get(index) {
                    text.push(next);
                    index += 1;
                }
            }
            _ => {
                glob |= matches!(ch, '*' | '?' | '[');
                brace |= ch == '{';
                text.push(ch);
            }
        }
    }
    (RedirectionTarget { text, glob, brace }, index)
}

/// The body of a `$(…)` or backtick substitution that starts at `start`,
/// and the index after it. Nested substitutions stay in the body so the
/// caller can read them on the next pass.
fn command_substitution_body(chars: &[char], start: usize) -> Option<(String, usize)> {
    match chars.get(start).copied()? {
        '`' => {
            let mut index = start + 1;
            while index < chars.len() {
                if chars[index] == '\\' {
                    index += 2;
                    continue;
                }
                if chars[index] == '`' {
                    return Some((chars[start + 1..index].iter().collect(), index + 1));
                }
                index += 1;
            }
            None
        }
        '$' if chars.get(start + 1) == Some(&'(') => {
            let mut index = start + 2;
            let mut depth = 1;
            let mut quote: Option<char> = None;
            while index < chars.len() {
                let ch = chars[index];
                index += 1;
                if let Some(open) = quote {
                    if ch == open {
                        quote = None;
                    } else if ch == '\\' && open == '"' {
                        index += 1;
                    }
                    continue;
                }
                match ch {
                    '\'' | '"' => quote = Some(ch),
                    '\\' => index += 1,
                    '(' => depth += 1,
                    ')' => {
                        depth -= 1;
                        if depth == 0 {
                            return Some((chars[start + 2..index - 1].iter().collect(), index));
                        }
                    }
                    _ => {}
                }
            }
            None
        }
        _ => None,
    }
}

fn mentions_protected_config(text: &str) -> bool {
    if markers_in(text) {
        return true;
    }
    // Continuations and ANSI-C quoting can hide a marker in the raw text
    // (`sh\` newline `k.toml`, `$'\x73hk.toml'`). Try both shell readings.
    if text.contains("\\\n") {
        for ansi_c in [false, true] {
            let joined = join_line_continuations(text, ansi_c);
            if markers_in(&joined) || decoded_markers_in(&joined) {
                return true;
            }
        }
        return false;
    }
    decoded_markers_in(text)
}

fn decoded_markers_in(text: &str) -> bool {
    text.contains("$'") && markers_in(&decode_ansi_c_quotes(text))
}

fn markers_in(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    if COMMAND_MARKERS.iter().any(|marker| lower.contains(marker)) {
        return true;
    }
    if !lower.contains(['\'', '"', '\\']) {
        return false;
    }
    let unquoted = lower.replace(['\'', '"', '\\'], "");
    COMMAND_MARKERS
        .iter()
        .any(|marker| unquoted.contains(marker))
}

fn names_protected_path(text: &str) -> bool {
    shell_words(&text.to_ascii_lowercase())
        .iter()
        .any(|word| is_protected_config_path(word) || is_protected_config_ancestor(word))
}

/// Where the relative paths of a command lead, while the parser runs.
#[derive(Clone, Default)]
struct CommandContext {
    /// Directories a relative path is resolved in on disk: the project, the
    /// payload's working directory, and those joined with each directory
    /// the command changes to.
    bases: Vec<PathBuf>,
    /// Directories the command changes to (`cd .claude && …`), as written:
    /// a relative path is also read as one inside them.
    directories: Vec<String>,
    /// Words of the command being read that hold an unquoted glob, which
    /// the shell expands; a quoted `'*.toml'` is a pattern for the command.
    globs: HashSet<String>,
    /// Words that hold an unquoted `{`, so a brace list in them is expanded.
    /// A quoted `'s{hk,x}.toml'` is a literal name.
    braces: HashSet<String>,
    /// The command changes directory more often than
    /// [`DIRECTORY_CHANGE_LIMIT`], so `directories` is not all of them.
    directories_cut: bool,
}

thread_local! {
    static COMMAND_CONTEXT: RefCell<CommandContext> = RefCell::new(CommandContext::default());
    static LOOP_STATE: RefCell<LoopState> = RefCell::new(LoopState::default());
}

/// Directory changes of one command that are followed. Every relative path
/// is tried in each of them, so the cost of a command grows with their
/// number times its words; a command with more is not read to the end.
const DIRECTORY_CHANGE_LIMIT: usize = 8;

/// The `for` and `select` loops of the command being read whose word list
/// reaches protected configuration.
#[derive(Default)]
struct LoopState {
    /// Loop variables with the protected paths their lists stand for, as
    /// the parser met them and not yet read with the paths put in.
    pending: Vec<(String, Vec<String>)>,
    /// Loop variables whose paths were already put into the command text.
    expanded: HashSet<String>,
    /// A loop that cannot be read that way.
    unreadable: bool,
}

/// Protected paths one loop list may stand for before the loop counts as
/// unreadable.
const LOOP_PATH_LIMIT: usize = 16;

/// Command texts one payload's loops may be rewritten into.
const LOOP_TEXT_LIMIT: usize = 64;

/// Times the command is read again with loop variables replaced: a loop
/// inside a loop takes one more.
const LOOP_PASS_LIMIT: usize = 3;

/// Words that may stand in front of a command in its segment
/// (`if cd .claude; then …`, `builtin cd .claude`).
const COMMAND_PREFIX_WORDS: &[&str] = &[
    "then", "do", "else", "if", "elif", "while", "until", "!", "time", "builtin", "command",
];

/// Commands that change the working directory of the commands after them.
const DIRECTORY_CHANGE_COMMANDS: &[&str] = &["cd", "pushd", "chdir", "set-location", "sl"];

impl CommandContext {
    fn new(bases: &[PathBuf], candidates: &[CommandCandidate]) -> Self {
        let mut directories: Vec<String> = Vec::new();
        let mut directories_cut = false;
        for candidate in candidates {
            // A directory change is a command of its own: the first word
            // after a separator, or after a keyword that starts a body.
            for segment in candidate.text.split([';', '&', '|', '\n', '(', '{']) {
                let words = shell_words(segment);
                let start = words
                    .iter()
                    .take_while(|word| COMMAND_PREFIX_WORDS.contains(*word))
                    .count();
                let (Some(command), Some(directory)) = (words.get(start), words.get(start + 1))
                else {
                    continue;
                };
                if DIRECTORY_CHANGE_COMMANDS.contains(&command.to_ascii_lowercase().as_str())
                    && !directory.starts_with('-')
                    && !directories.iter().any(|known| known == directory)
                {
                    if directories.len() == DIRECTORY_CHANGE_LIMIT {
                        directories_cut = true;
                        break;
                    }
                    directories.push(directory.to_string());
                }
            }
        }
        let mut all_bases = bases.to_vec();
        for directory in &directories {
            let path = Path::new(directory);
            if path.is_absolute() {
                all_bases.push(path.to_path_buf());
            } else if !path.starts_with("~") {
                all_bases.extend(bases.iter().map(|base| base.join(path)));
            }
        }
        Self {
            bases: all_bases,
            directories,
            globs: HashSet::new(),
            braces: HashSet::new(),
            directories_cut,
        }
    }

    fn enter<T>(self, run: impl FnOnce() -> T) -> T {
        struct Reset(CommandContext);
        impl Drop for Reset {
            fn drop(&mut self) {
                let previous = std::mem::take(&mut self.0);
                COMMAND_CONTEXT.with(|current| *current.borrow_mut() = previous);
            }
        }
        let previous = COMMAND_CONTEXT.with(|current| current.replace(self));
        let _reset = Reset(previous);
        GLOB_STATE.with(|state| *state.borrow_mut() = GlobState::new());
        LOOP_STATE.with(|state| *state.borrow_mut() = LoopState::default());
        run()
    }

    fn current() -> Self {
        let mut context = COMMAND_CONTEXT.with(|current| current.borrow().clone());
        if context.bases.is_empty() {
            context.bases.push(PathBuf::from("."));
        }
        context
    }

    /// The paths `word` may stand for: each form an unquoted brace list in
    /// it expands to (`s{hk,x}.toml`), the same inside each directory the
    /// command changes to, and what a glob in it matches on disk.
    fn forms(&self, word: &str) -> Vec<String> {
        let glob = self.globs.contains(word);
        let expanded = if self.braces.contains(word) {
            brace_expansions(word)
        } else {
            vec![word.to_string()]
        };
        let mut forms = Vec::new();
        for word in expanded {
            let relative = !Path::new(&word).is_absolute() && !word.starts_with('~');
            if relative {
                forms.extend(
                    self.directories
                        .iter()
                        .map(|directory| format!("{}/{word}", directory.trim_end_matches('/'))),
                );
            }
            if glob {
                forms.extend(expand_glob(&word, &self.bases));
                forms.extend(protected_glob_matches(&word));
            }
            forms.push(word);
        }
        forms
    }

    fn reaches_protected_file(&self, word: &str) -> bool {
        self.forms(word)
            .iter()
            .any(|form| reaches_protected_config(form, &self.bases))
    }

    fn holds_protected_files(&self, word: &str, look_inside: bool) -> bool {
        self.forms(word).iter().any(|form| {
            is_protected_config_ancestor(form)
                || (look_inside && contains_protected_config(form, &self.bases))
        })
    }
}

/// The protected files a glob in the last component of a path may match
/// inside a directory of protected configuration (`rm .claude/*`), read
/// from the path alone: the directory need not exist where shk looks.
fn protected_glob_matches(word: &str) -> Vec<String> {
    let normalized = word.replace('\\', "/");
    let Some((parent, name)) = normalized.rsplit_once('/') else {
        return Vec::new();
    };
    if has_glob(parent) || !is_protected_config_ancestor(parent) {
        return Vec::new();
    }
    PROTECTED_FILE_SUFFIXES
        .iter()
        .filter_map(|suffix| suffix.last())
        .filter(|file| glob_matches_any(&name.to_ascii_lowercase(), &[*file]))
        .map(|file| format!("{parent}/{file}"))
        .collect()
}

fn has_glob(word: &str) -> bool {
    word.contains(['*', '?', '['])
}

/// Most paths a glob is expanded to; a glob that matches more is not
/// followed further.
const GLOB_EXPANSION_LIMIT: usize = 1024;

/// Most entries read from one directory while expanding a glob.
const GLOB_DIRECTORY_ENTRY_LIMIT: usize = 4096;

/// Most directory entries read for one payload, over all its globs.
const GLOB_ENTRY_BUDGET: usize = 16384;

/// The directory reading done for one payload: what is left of
/// [`GLOB_ENTRY_BUDGET`], and the globs already expanded.
struct GlobState {
    budget: usize,
    expanded: HashMap<String, Vec<String>>,
}

impl GlobState {
    fn new() -> Self {
        Self {
            budget: GLOB_ENTRY_BUDGET,
            expanded: HashMap::new(),
        }
    }
}

thread_local! {
    static GLOB_STATE: RefCell<GlobState> = RefCell::new(GlobState::new());
}

/// The names in `directory`, at most [`GLOB_DIRECTORY_ENTRY_LIMIT`] of them
/// and no more than the payload's budget has left.
fn directory_names(directory: &Path) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(directory) else {
        return Vec::new();
    };
    let allowed = GLOB_STATE.with(|state| state.borrow().budget.min(GLOB_DIRECTORY_ENTRY_LIMIT));
    let names: Vec<String> = entries
        .take(allowed)
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    GLOB_STATE.with(|state| {
        let mut state = state.borrow_mut();
        state.budget = state.budget.saturating_sub(names.len().max(1));
    });
    names
}

/// The paths on disk a shell glob matches, component by component, tried
/// against each of `bases` for a relative glob. A leading `.` is matched
/// only by a pattern that starts with one, as in the shell.
fn expand_glob(pattern: &str, bases: &[PathBuf]) -> Vec<String> {
    if let Some(known) = GLOB_STATE.with(|state| state.borrow().expanded.get(pattern).cloned()) {
        return known;
    }
    let matches = expand_glob_uncached(pattern, bases);
    GLOB_STATE.with(|state| {
        state
            .borrow_mut()
            .expanded
            .insert(pattern.to_string(), matches.clone());
    });
    matches
}

fn expand_glob_uncached(pattern: &str, bases: &[PathBuf]) -> Vec<String> {
    let path = Path::new(pattern);
    let roots: Vec<PathBuf> = if path.is_absolute() {
        vec![PathBuf::from("/")]
    } else if pattern.starts_with('~') {
        return Vec::new();
    } else {
        bases.to_vec()
    };
    let components: Vec<&str> = pattern
        .split(['/', '\\'])
        .filter(|component| !component.is_empty() && *component != ".")
        .collect();
    let mut matches = Vec::new();
    for root in roots {
        let mut current = vec![root];
        for component in &components {
            let mut next = Vec::new();
            for directory in &current {
                if !has_glob(component) {
                    let joined = directory.join(component);
                    if joined.exists() {
                        next.push(joined);
                    }
                    continue;
                }
                for name in directory_names(directory) {
                    if name.starts_with('.') && !component.starts_with('.') {
                        continue;
                    }
                    if glob_matches_any(component, &[name.as_str()]) {
                        next.push(directory.join(name));
                    }
                    if next.len() >= GLOB_EXPANSION_LIMIT {
                        break;
                    }
                }
            }
            current = next;
            if current.is_empty() {
                break;
            }
        }
        matches.extend(
            current
                .into_iter()
                .map(|path| path.to_string_lossy().into_owned()),
        );
        if matches.len() >= GLOB_EXPANSION_LIMIT {
            break;
        }
    }
    matches
}

/// The protected config write one simple command makes, as the action it is
/// reported by. `command` is the command text as written, `cmd` the
/// command's basename in lower case and `words` its lower-case words split
/// at quotes and punctuation, command first.
///
/// A command that names a protected file is a write unless it only reads
/// (see [`read_only_command`]); an output redirection to one is a write
/// whatever the command. Commands that remove, move, copy, link or extract
/// also change protected files when they name a directory that holds some.
pub(in crate::action_guard) fn command_write(
    command: &str,
    cmd: &str,
    words: &[&str],
    ansi_c: bool,
) -> Option<String> {
    command_write_at(command, cmd, words, ansi_c, 0)
}

/// Words in front of a command that are read through before the command
/// counts as one shk does not know.
const COMMAND_PREFIX_DEPTH: usize = 16;

fn command_write_at(
    command: &str,
    cmd: &str,
    words: &[&str],
    ansi_c: bool,
    depth: usize,
) -> Option<String> {
    if cmd == "shk"
        && let Some(action) = shk_subcommand_write(words.get(1..).unwrap_or_default())
    {
        return Some(action);
    }
    let text = command.trim();
    let mut parsed = shell_words_unquoted(text, ansi_c);
    // A comment is not part of the command (`cargo build # see shk.toml`).
    if let Some(comment) = parsed
        .iter()
        .position(|word| text[word.start..].starts_with('#'))
    {
        if comment == 0 {
            return None;
        }
        let start = parsed[comment].start;
        let end = text[start..].find('\n').map(|offset| start + offset);
        parsed.retain(|word| word.start < start || end.is_some_and(|end| word.start > end));
    }
    let mut context = CommandContext::current();
    context.globs = parsed
        .iter()
        .filter(|word| word.glob)
        .map(|word| word.text.clone())
        .collect();
    context.braces = parsed
        .iter()
        .filter(|word| word.brace)
        .map(|word| word.text.clone())
        .collect();
    // A word that opens with a quote is text, even one that reads `> FILE`.
    let quoted: Vec<bool> = parsed
        .iter()
        .map(|word| {
            let raw = &text[word.start..];
            let raw = raw.strip_prefix('$').unwrap_or(raw);
            raw.starts_with(['\'', '"']) && !raw.starts_with("''") && !raw.starts_with("\"\"")
        })
        .collect();
    let starts: Vec<usize> = parsed.iter().map(|word| word.start).collect();
    let unquoted: Vec<String> = parsed.into_iter().map(|word| word.text).collect();
    let arguments = CommandArguments::read(
        unquoted.get(1..).unwrap_or_default(),
        quoted.get(1..).unwrap_or_default(),
    );
    let lower: Vec<String> = arguments
        .operands
        .iter()
        .map(|word| word.to_ascii_lowercase())
        .collect();
    let lower: Vec<&str> = lower.iter().map(String::as_str).collect();

    if let Some(target) = arguments
        .outputs
        .iter()
        .find(|path| context.reaches_protected_file(path))
    {
        return Some(format!("`{cmd}` output to {target}"));
    }
    if read_only_command(cmd, &lower, &arguments.operands) {
        return None;
    }
    let first_word = unquoted.first().map(String::as_str).unwrap_or_default();
    let first_quoted = quoted.first().copied().unwrap_or(false);
    // A loop header writes nothing itself: what its body does with the
    // words is read with each protected path in the variable's place.
    if !first_quoted
        && matches!(first_word, "for" | "select")
        && let Some(header) = LoopHeader::read(&arguments.operands)
    {
        header.note(&context);
        return None;
    }
    // Neither does a word in front of a command: the command behind it is
    // read as the command it is.
    if !first_quoted
        && depth < COMMAND_PREFIX_DEPTH
        && let Some(prefix) = CommandPrefix::of(first_word, &arguments.operands)
    {
        let inner = match prefix {
            CommandPrefix::Alone => None,
            CommandPrefix::Before => (1..unquoted.len())
                .find(|index| quoted[*index] || !is_prefix_argument(&unquoted[*index])),
        };
        let inner = inner?;
        // A redirection among the prefix's own words is left to the rule
        // for commands shk does not know.
        if !unquoted[1..=inner]
            .iter()
            .any(|word| word.contains(['<', '>']))
        {
            let inner_text = &text[starts[inner]..];
            let normalized = normalize_shell(inner_text);
            let inner_words = shell_words(&normalized);
            let inner_cmd = command_basename(inner_words.first().copied().unwrap_or_default());
            return command_write_at(inner_text, inner_cmd, &inner_words, ansi_c, depth + 1);
        }
    }
    // The script a shell is handed on its command line (`bash -c '… 2>|
    // shk.toml'`), read for redirections as written.
    if SHELL_COMMANDS.contains(&cmd)
        && let Some(target) = arguments
            .operands
            .iter()
            .filter(|operand| operand.contains('>'))
            .find_map(|operand| redirected_protected_file(operand))
    {
        return Some(format!("`{cmd}` output to {target}"));
    }
    let written = written_paths(cmd, &arguments.operands, &lower, &context);
    if let Some(path) = written
        .iter()
        .find(|path| context.reaches_protected_file(&path.path))
    {
        return Some(format!("`{cmd}` on {}", path.path));
    }
    // A script names its files inside one quoted word:
    // `python3 -c "open('shk.toml', 'w')"`, also behind a runner
    // (`uv run python -c …`), and `sed`'s `w FILE` or `awk`'s `print > FILE`.
    if (words.iter().any(|word| is_interpreter(word)) || SCRIPT_WRITING_COMMANDS.contains(&cmd))
        && let Some(path) = lower
            .iter()
            .flat_map(|operand| shell_words(operand))
            .find(|word| is_protected_config_path(word))
    {
        return Some(format!("`{cmd}` on {path}"));
    }
    if let Some(reach) = replaces_paths(cmd, &lower) {
        let look_inside = reach == Reach::Contents;
        if let Some(path) = written
            .iter()
            .filter(|path| path.replaced)
            .find(|path| context.holds_protected_files(&path.path, look_inside))
        {
            return Some(format!("`{cmd}` on {}", path.path));
        }
    }
    None
}

/// A simple command's words after the command, sorted by what the command
/// does with them.
struct CommandArguments<'w> {
    /// Files written by a redirection (`>`, `>>`, `>|`, `&>`) or an output
    /// option (`--output FILE`, `of=FILE`).
    outputs: Vec<&'w str>,
    /// Every other word but the files read by an input redirection:
    /// options and operands.
    operands: Vec<&'w str>,
}

impl<'w> CommandArguments<'w> {
    /// `quoted` tells, word by word, whether the word opens with a quote.
    fn read(words: &'w [String], quoted: &[bool]) -> Self {
        let mut arguments = Self {
            outputs: Vec::new(),
            operands: Vec::new(),
        };
        let mut index = 0;
        while let Some(word) = words.get(index) {
            let literal = quoted.get(index).copied().unwrap_or(false);
            index += 1;
            if let Some(rest) = strip_redirection_operator(word).filter(|_| !literal) {
                // The operator is ASCII, so this is a char boundary.
                let operator = &word[..word.len() - rest.len()];
                let target = if rest.is_empty() {
                    let next = words.get(index).map(String::as_str);
                    index += usize::from(next.is_some());
                    next
                } else {
                    Some(rest)
                };
                // `<<EOF` and `<<<word` read no file, `< FILE` reads one.
                if let Some(target) = target
                    && operator.contains('>')
                {
                    arguments.outputs.push(target);
                }
                continue;
            }
            let lower = word.to_ascii_lowercase();
            if OUTPUT_OPTIONS.contains(&lower.as_str()) {
                if let Some(target) = words.get(index) {
                    index += 1;
                    arguments.outputs.push(target);
                }
                continue;
            }
            let glued = OUTPUT_OPTIONS
                .iter()
                .find(|option| lower.starts_with(*option) && lower[option.len()..].starts_with('='))
                .map(|option| option.len() + 1)
                .or_else(|| lower.starts_with("of=").then_some(3));
            match glued {
                Some(start) => arguments.outputs.push(&word[start..]),
                None => arguments.operands.push(word),
            }
        }
        arguments
    }
}

/// Shell keywords in front of a command (`if cat shk.toml; then …`).
const KEYWORD_PREFIXES: &[&str] = &[
    "then", "do", "else", "elif", "if", "while", "until", "{", "!",
];

/// Keywords that end a compound command, a `case` header, which names
/// patterns, and `[[ … ]]`, which only tests.
const KEYWORDS_ALONE: &[&str] = &["}", "fi", "done", "esac", "case", "[["];

/// Wrappers that run the words after their own options as a command. Their
/// options take numbers or nothing, so the command is the first word that
/// is not an option, an assignment or a number. `sudo` and `doas` (options
/// that take names), `xargs` and `watch` (what they run is not all on their
/// command line) are left to the rule for commands shk does not know.
const WRAPPER_PREFIXES: &[&str] = &[
    "time",
    "timeout",
    "gtimeout",
    "nice",
    "stdbuf",
    "caffeinate",
    "setsid",
    "ionice",
    "chrt",
    "taskset",
    "unbuffer",
    "command",
    "exec",
    "nohup",
    "env",
];

/// A word in front of a command that names no file of its own, so that the
/// command behind it decides what is written: `env cat shk.toml` is the
/// read `cat shk.toml` is, and `env rm shk.toml` the write `rm shk.toml` is.
enum CommandPrefix {
    /// The command starts behind this word and its arguments.
    Before,
    /// No command follows in this segment.
    Alone,
}

impl CommandPrefix {
    /// `operands` are the words after `word`, as written.
    fn of(word: &str, operands: &[&str]) -> Option<Self> {
        if KEYWORDS_ALONE.contains(&word) {
            return Some(Self::Alone);
        }
        if KEYWORD_PREFIXES.contains(&word) || is_assignment(word) {
            return Some(Self::Before);
        }
        let name = word.rsplit('/').next().unwrap_or(word);
        // `env -C DIR` runs the command in another directory and `env -S`
        // takes it as one string; `exec -a NAME` and `command -v` take a
        // word that is not the command.
        let takes_words = operands.iter().any(|operand| {
            operand.starts_with("--chdir")
                || operand.starts_with("--split-string")
                || (is_short_options(operand) && operand.contains(['C', 'S', 'a', 'v', 'V']))
        });
        (WRAPPER_PREFIXES.contains(&name) && !takes_words).then_some(Self::Before)
    }
}

/// A word between a prefix and its command: an option, an assignment
/// (`env FOO=1 …`), or a number, duration, range or CPU mask
/// (`timeout 5s`, `nice -n 5`, `taskset -c 0-3`, `taskset 0x3`).
fn is_prefix_argument(word: &str) -> bool {
    let number = |text: &str| {
        text.chars()
            .all(|ch| ch.is_ascii_hexdigit() || matches!(ch, 'x' | 'X' | '.' | ',' | '-'))
    };
    word.starts_with('-')
        || is_assignment(word)
        || (word.starts_with(|ch: char| ch.is_ascii_digit())
            && number(word.strip_suffix(['s', 'm', 'h', 'd']).unwrap_or(word)))
}

/// `NAME=value` or `NAME+=value` as the shell reads it in front of a command.
fn is_assignment(word: &str) -> bool {
    let Some((name, _)) = word.split_once('=') else {
        return false;
    };
    is_variable_name(name.strip_suffix('+').unwrap_or(name))
}

fn is_variable_name(name: &str) -> bool {
    name.starts_with(|ch: char| ch.is_ascii_alphabetic() || ch == '_')
        && name
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
}

/// The header of a `for NAME in WORDS` or `select NAME in WORDS` loop.
struct LoopHeader<'w> {
    name: &'w str,
    words: &'w [&'w str],
}

impl<'w> LoopHeader<'w> {
    /// `operands` are the header's words after `for`. `None` for a header
    /// of another form (`for ((i = 0; …))`, zsh's `for f (…)`), which is
    /// left to the rule for commands shk does not know.
    fn read(operands: &'w [&'w str]) -> Option<Self> {
        match operands {
            [name] if is_variable_name(name) => Some(Self { name, words: &[] }),
            [name, keyword, words @ ..] if *keyword == "in" && is_variable_name(name) => {
                Some(Self { name, words })
            }
            _ => None,
        }
    }

    /// Records the protected paths the list stands for, to be read in the
    /// variable's place once the parser is through with the command.
    fn note(&self, context: &CommandContext) {
        let mut paths: Vec<String> = Vec::new();
        let mut readable = true;
        for word in self.words {
            for form in context.forms(word) {
                let protected = reaches_protected_config(&form, &context.bases)
                    || is_protected_config_ancestor(&form)
                    || contains_protected_config(&form, &context.bases);
                if !protected {
                    continue;
                }
                // What a glob matched comes back under the directory shk
                // looked in, which may hold characters the check below
                // refuses (a space, `C:\`). The body is read from the
                // same directory, so the path inside it says the same.
                let form = context
                    .bases
                    .iter()
                    .find_map(|base| {
                        let inside = Path::new(&form).strip_prefix(base).ok()?;
                        let inside = inside.to_string_lossy().replace(MAIN_SEPARATOR, "/");
                        (!inside.is_empty()).then_some(inside)
                    })
                    .unwrap_or(form);
                if paths.contains(&form) {
                    continue;
                }
                // The path is put into the command text as it is.
                readable &= paths.len() < LOOP_PATH_LIMIT
                    && form.chars().all(|ch| {
                        ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-' | '/' | '~')
                    });
                paths.push(form);
            }
        }
        if paths.is_empty() {
            return;
        }
        LOOP_STATE.with(|state| {
            let mut state = state.borrow_mut();
            if !readable {
                state.unreadable = true;
            } else if !state.expanded.contains(self.name) {
                state.pending.push((self.name.to_string(), paths));
            }
        });
    }
}

/// Long options that name a file the command writes its output to
/// (`git diff --output=FILE`, `less --log-file=FILE`).
const OUTPUT_OPTIONS: &[&str] = &["--output", "--output-file", "--out-file", "--log-file"];

/// Commands that only read the files they name. A protected file they name
/// is a read.
const READ_ONLY_COMMANDS: &[&str] = &[
    "cat",
    "bat",
    "batcat",
    "more",
    "head",
    "tail",
    "nl",
    "grep",
    "egrep",
    "fgrep",
    "rg",
    "ag",
    "ack",
    "wc",
    "diff",
    "cmp",
    "file",
    "stat",
    "ls",
    "dir",
    "jq",
    "echo",
    "printf",
    "test",
    "[",
    "realpath",
    "readlink",
    "basename",
    "dirname",
    "sha1sum",
    "sha256sum",
    "sha512sum",
    "md5sum",
    "shasum",
    "cksum",
    "od",
    "hexdump",
    "strings",
    "du",
    "cd",
    "pushd",
    "type",
    "which",
    "cut",
    "tr",
    "column",
    "mkdir",
];

/// `find` primaries that delete, run a command or write a file.
const FIND_WRITE_PRIMARIES: &[&str] = &[
    "-delete", "-exec", "-execdir", "-ok", "-okdir", "-fprint", "-fprint0", "-fprintf", "-fls",
];

/// Git subcommands that do not write the working tree files they name.
const GIT_READ_ONLY_SUBCOMMANDS: &[&str] = &[
    "diff",
    "log",
    "show",
    "blame",
    "annotate",
    "status",
    "add",
    "commit",
    "ls-files",
    "ls-tree",
    "grep",
    "rev-parse",
    "cat-file",
    "check-ignore",
    "check-attr",
    "shortlog",
];

/// Git options that take the next word as their value.
const GIT_VALUE_OPTIONS: &[&str] = &["-c", "-C", "--git-dir", "--work-tree", "--namespace"];

/// `shk` subcommands that only read the files they name.
const SHK_READ_ONLY_SUBCOMMANDS: &[&str] = &["scan", "doctor", "audit", "mcp", "deps", "help"];

/// True when the command reads the files it names and writes none of them.
/// `operands` are its lower-case words after the command, output targets
/// taken out, and `raw` the same words as written.
fn read_only_command(cmd: &str, operands: &[&str], raw: &[&str]) -> bool {
    let has_short = |letter: char| {
        operands
            .iter()
            .any(|word| is_short_options(word) && word.contains(letter))
    };
    match cmd {
        // `less -o FILE` and `tree -o FILE` copy their output to FILE;
        // `sort -o FILE` and `base64 -o FILE` write it there.
        "less" | "tree" | "sort" | "base64" => !has_short('o'),
        // `xxd -r IN OUT` writes OUT.
        "xxd" => !has_short('r'),
        // `uniq IN OUT` writes OUT.
        "uniq" => uniq_file_operands(operands) < 2,
        // `yq -i` edits in place; `-I` sets the indent.
        "yq" => {
            !raw.iter()
                .any(|word| is_short_options(word) && word.contains('i'))
                && !operands.contains(&"--inplace")
        }
        // `sed -i` edits in place (`-I` on BSD; the words are lower case),
        // and a script may write a file (`w FILE`).
        "sed" => {
            !operands.iter().any(|word| word.starts_with("--in-place"))
                && !has_short('i')
                && !script_names_protected_path(operands)
        }
        // `gawk -i inplace` edits in place; `print > FILE` writes.
        "awk" | "gawk" | "mawk" | "nawk" => {
            !operands.contains(&"inplace") && !script_names_protected_path(operands)
        }
        "find" => !operands
            .iter()
            .any(|word| FIND_WRITE_PRIMARIES.contains(word)),
        "git" => match git_subcommand(operands) {
            // `git rm --cached` leaves the working tree alone.
            Some("rm") => operands.contains(&"--cached"),
            Some(sub) => GIT_READ_ONLY_SUBCOMMANDS.contains(&sub),
            None => true,
        },
        "shk" => subcommand_words(operands)
            .first()
            .is_some_and(|sub| SHK_READ_ONLY_SUBCOMMANDS.contains(sub)),
        "tar" | "bsdtar" | "gtar" => tar_lists_only(operands),
        cmd => READ_ONLY_COMMANDS.contains(&cmd),
    }
}

/// How many files a `uniq` command line names: its words that are not
/// options or the values of `-f`, `-s`, `-w` and their long forms.
fn uniq_file_operands(operands: &[&str]) -> usize {
    uniq_files(operands).len()
}

/// The file operands of `uniq`, in order. `uniq IN OUT` reads IN and writes
/// OUT.
fn uniq_files<'a>(operands: &'a [&'a str]) -> Vec<&'a str> {
    let mut files = Vec::new();
    let mut index = 0;
    let mut end_options = false;
    while let Some(word) = operands.get(index).copied() {
        index += 1;
        if !end_options && word == "--" {
            end_options = true;
            continue;
        }
        if !end_options
            && matches!(
                word,
                "-f" | "-s" | "-w" | "--skip-fields" | "--skip-chars" | "--check-chars"
            )
        {
            index += 1;
            continue;
        }
        if !end_options && word.starts_with('-') && word != "-" {
            continue;
        }
        files.push(word);
    }
    files
}

/// Shells, which run the script they are handed.
const SHELL_COMMANDS: &[&str] = &["sh", "bash", "zsh", "dash", "ksh", "mksh", "fish", "eval"];

/// Text processors whose script may write a file it names.
const SCRIPT_WRITING_COMMANDS: &[&str] = &["sed", "awk", "gawk", "mawk", "nawk"];

/// True when a script word (not itself a path) names a protected file:
/// `sed -n 'w shk.toml'`, `awk '{print > "shk.toml"}'`.
fn script_names_protected_path(operands: &[&str]) -> bool {
    // A script has spaces in it (`s/a/b/w shk.toml`); a file name rarely.
    operands.iter().any(|operand| {
        operand.contains(char::is_whitespace)
            && shell_words(operand)
                .iter()
                .any(|word| is_protected_config_path(word))
    })
}

fn is_short_options(word: &str) -> bool {
    word.starts_with('-') && !word.starts_with("--")
}

/// The git subcommand of `git`'s words after the command.
fn git_subcommand<'w>(operands: &[&'w str]) -> Option<&'w str> {
    let mut index = 0;
    while let Some(word) = operands.get(index).copied() {
        if GIT_VALUE_OPTIONS
            .iter()
            .any(|option| option.eq_ignore_ascii_case(word))
        {
            index += 2;
        } else if word.starts_with('-') {
            index += 1;
        } else {
            return Some(word);
        }
    }
    None
}

/// How far a command that replaces the paths it names reaches.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Reach {
    /// A directory named by its own name (`.claude`, `.shk`).
    Name,
    /// Also a directory that holds protected files (`rm -rf sub` with
    /// `sub/shk.toml` in it).
    Contents,
}

/// Commands that remove, move, copy over or link a path: a directory they
/// name takes the files in it along.
const REPLACING_COMMANDS: &[&str] = &[
    "rm",
    "rmdir",
    "unlink",
    "mv",
    "cp",
    "ln",
    "install",
    "shred",
    "trash",
    "rsync",
    "ditto",
    "del",
    "erase",
    "rd",
    "move",
    "copy",
    "ren",
    "rename",
    "remove-item",
    "move-item",
    "copy-item",
    "rename-item",
    "unzip",
];

/// Archivers that extract over a directory when given `-x` / `x`.
const ARCHIVE_COMMANDS: &[&str] = &["tar", "bsdtar", "gtar", "7z", "7za"];

/// How far `cmd` reaches into the directories it names, or `None` when it
/// does not replace them.
fn replaces_paths(cmd: &str, operands: &[&str]) -> Option<Reach> {
    if REPLACING_COMMANDS.contains(&cmd) {
        return Some(Reach::Contents);
    }
    if ARCHIVE_COMMANDS.contains(&cmd) {
        return archive_extracts(operands).then_some(Reach::Contents);
    }
    // These name a directory by a pattern more often than they mean it:
    // only a directory of a protected name counts (`find .claude -delete`,
    // `git checkout -- .claude`), not one that merely holds protected files
    // (`git checkout .`, `find . -name '*.pyc' -delete`).
    if cmd == "find" {
        return Some(Reach::Name);
    }
    (cmd == "git"
        && git_subcommand(operands)
            .is_some_and(|sub| matches!(sub, "rm" | "mv" | "clean" | "checkout" | "restore")))
    .then_some(Reach::Name)
}

/// True when `tar`'s words (lower case) only list the archive (`-t`,
/// `--list`) and do not create, extract, update or append.
fn tar_lists_only(operands: &[&str]) -> bool {
    tar_has_operation(operands, 't', "--list")
        && !archive_extracts(operands)
        && !tar_has_operation(operands, 'c', "--create")
        && !tar_has_operation(operands, 'r', "--append")
        && !tar_has_operation(operands, 'u', "--update")
}

fn tar_has_operation(operands: &[&str], letter: char, long: &str) -> bool {
    operands.iter().enumerate().any(|(index, word)| {
        *word == long
            || (is_short_options(word) && word.contains(letter))
            || (index == 0 && !word.starts_with('-') && word.contains(letter))
    })
}

/// True when an archiver's words (lower case) ask it to extract.
fn archive_extracts(operands: &[&str]) -> bool {
    operands.iter().any(|word| {
        matches!(*word, "--extract" | "--get" | "x" | "e")
            || (word.starts_with('-') && !word.starts_with("--") && word.contains('x'))
            || (!word.starts_with('-') && operands.first() == Some(word) && word.contains('x'))
    })
}

/// The archive an archiver that does not extract writes: the value of
/// `-f` (`tar -czf out.tgz *`, `tar cf out.tar …`, `--file=out.tar`) or
/// the first operand of `zip` and the second of `7z a`. The files it packs
/// are only read.
fn created_archive<'w>(cmd: &str, operands: &[&'w str]) -> Option<&'w str> {
    let plain: Vec<&str> = operands
        .iter()
        .copied()
        .filter(|word| !word.starts_with('-'))
        .collect();
    match cmd {
        "zip" => plain.first().copied(),
        "7z" | "7za" => plain.get(1).copied(),
        _ => operands.iter().enumerate().find_map(|(index, word)| {
            if let Some(value) = word.strip_prefix("--file=") {
                return Some(value);
            }
            let bundled = (word.starts_with('-') && !word.starts_with("--"))
                || (index == 0 && !word.starts_with('-'));
            (*word == "--file" || (bundled && word.ends_with('f')))
                .then(|| operands.get(index + 1).copied())
                .flatten()
        }),
    }
}

/// Commands that copy or link their sources to a destination.
const COPY_COMMANDS: &[&str] = &["cp", "ln", "install", "rsync", "ditto", "copy", "copy-item"];

/// Commands that move their sources to a destination: the sources go away.
const MOVE_COMMANDS: &[&str] = &["mv", "move", "move-item", "ren", "rename", "rename-item"];

/// Options of the copy and move commands that name the destination
/// directory (`cp -t DIR SOURCE...`).
const TARGET_DIRECTORY_OPTIONS: &[&str] = &["-t", "--target-directory", "-destination"];

/// A path a command writes.
struct WrittenPath {
    path: String,
    /// The path itself is replaced or removed, so a directory of that path
    /// takes its files along. A directory a copy only writes into is not.
    replaced: bool,
}

impl WrittenPath {
    fn new(path: impl Into<String>, replaced: bool) -> Self {
        Self {
            path: path.into(),
            replaced,
        }
    }
}

/// The paths a command may write. A copy or a move writes its destination,
/// or the sources' names in it when that is a directory (`cp -r src/.claude
/// .` writes `./.claude`); the destination is the `-t` directory, else the
/// last operand (`ln -s TARGET` with one operand links TARGET's name here).
/// A copy of a directory's contents (`cp -r bak/. .claude`, `cp -T`,
/// `ditto`, `rsync src/ dst`) writes the names in that directory, or, when
/// they cannot be listed, replaces the destination. A move also removes its
/// sources, and a link (`ln`, `cp -l`, `cp -s`) makes a second name for them
/// through which they can be written. Any other command may write any of
/// its words.
fn written_paths(
    cmd: &str,
    operands: &[&str],
    lower: &[&str],
    context: &CommandContext,
) -> Vec<WrittenPath> {
    // `tar --remove-files`, `zip -m` and `7z a -sdel` delete what they pack.
    let removes_packed = lower.iter().any(|word| {
        matches!(*word, "--remove-files" | "--move" | "-sdel")
            || (cmd == "zip" && is_short_options(word) && word.contains('m'))
    });
    if matches!(cmd, "tar" | "bsdtar" | "gtar") && tar_lists_only(lower) {
        return Vec::new();
    }
    if (ARCHIVE_COMMANDS.contains(&cmd) || cmd == "zip")
        && !archive_extracts(lower)
        && !removes_packed
    {
        return created_archive(cmd, operands)
            .map(|archive| WrittenPath::new(archive, true))
            .into_iter()
            .collect();
    }
    // `uniq IN OUT` writes only OUT; IN is read.
    if cmd == "uniq" {
        return uniq_files(operands)
            .get(1)
            .map(|output| WrittenPath::new(*output, true))
            .into_iter()
            .collect();
    }
    let moves = MOVE_COMMANDS.contains(&cmd);
    if !moves && !COPY_COMMANDS.contains(&cmd) {
        return operands
            .iter()
            .map(|word| WrittenPath::new(*word, true))
            .collect();
    }
    let links = cmd == "ln"
        || (cmd == "cp"
            && lower.iter().any(|word| {
                matches!(*word, "--link" | "--symbolic-link")
                    || (is_short_options(word) && (word.contains('l') || word.contains('s')))
            }));
    // `-T` (`--no-target-directory`) copies onto the destination itself.
    let onto = operands.iter().any(|word| {
        word.eq_ignore_ascii_case("--no-target-directory")
            || (is_short_options(word) && word.contains('T'))
    });
    let mut sources = Vec::new();
    let mut destination = None;
    let mut index = 0;
    while let Some(word) = operands.get(index).copied() {
        index += 1;
        let lower_word = word.to_ascii_lowercase();
        // `-t` is case-sensitive (`-T` is the opposite); the long and
        // PowerShell spellings are not.
        if word == "-t" || matches!(lower_word.as_str(), "--target-directory" | "-destination") {
            destination = operands.get(index).copied();
            index += 1;
        } else if let Some(option) = TARGET_DIRECTORY_OPTIONS.iter().find(|option| {
            lower_word.starts_with(*option) && lower_word[option.len()..].starts_with('=')
        }) {
            destination = Some(&word[option.len() + 1..]);
        } else if !word.starts_with('-') {
            sources.push(word);
        }
    }
    let (destination, directory) = match destination {
        Some(destination) => (destination, true),
        None if sources.len() == 1 && cmd == "ln" => (".", true),
        None => match sources.pop() {
            Some(destination) => (destination, sources.len() > 1),
            None => return Vec::new(),
        },
    };
    let directory = !onto
        && (directory
            || destination.ends_with(['/', '\\'])
            || matches!(destination, "." | "..")
            || is_directory(destination, &context.bases));
    let into = destination.trim_end_matches(['/', '\\']);
    let mut written = vec![WrittenPath::new(destination, !directory)];
    for source in &sources {
        let contents = onto
            || cmd == "ditto"
            || matches!(*source, "." | "./")
            || source.ends_with("/.")
            || source.ends_with("\\.")
            || (cmd == "rsync" && source.len() > 1 && source.ends_with('/'));
        // `cp -r src/ dst` copies src's contents on macOS and src itself
        // into dst with GNU cp: both are counted.
        let either = cmd == "cp" && source.len() > 1 && source.ends_with('/');
        if contents || either {
            match directory_entries(source, context) {
                Some(names) => written.extend(
                    names
                        .into_iter()
                        .map(|name| WrittenPath::new(format!("{into}/{name}"), true)),
                ),
                None => written.push(WrittenPath::new(destination, true)),
            }
        }
        if directory && !contents {
            for name in source_names(source, context) {
                written.push(WrittenPath::new(format!("{into}/{name}"), true));
            }
        }
        if moves || links {
            written.push(WrittenPath::new(*source, true));
        }
    }
    written
}

/// The names a copied source takes in the destination directory: its last
/// component, or for a glob the last components of what it matches.
fn source_names(source: &str, context: &CommandContext) -> Vec<String> {
    let last = |path: &str| {
        path.trim_end_matches(['/', '\\'])
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or(path)
            .to_string()
    };
    let names = if context.globs.contains(source) {
        expand_glob(source, &context.bases)
            .iter()
            .map(|path| last(path))
            .collect()
    } else {
        vec![last(source)]
    };
    names
        .into_iter()
        .filter(|name| !name.is_empty() && name != "." && name != "..")
        .collect()
}

/// The names in the directory `source` leads to, or `None` when it is not
/// a directory shk can list.
fn directory_entries(source: &str, context: &CommandContext) -> Option<Vec<String>> {
    let path = Path::new(source);
    if source.starts_with('~') {
        return None;
    }
    let directory = if path.is_absolute() {
        Some(path.to_path_buf())
    } else {
        context
            .bases
            .iter()
            .map(|base| base.join(path))
            .find(|joined| joined.is_dir())
    }?;
    directory.is_dir().then(|| directory_names(&directory))
}

/// True when `path`, tried against each of `bases`, is a directory.
fn is_directory(path: &str, bases: &[PathBuf]) -> bool {
    let path = Path::new(path);
    if path.is_absolute() {
        return path.is_dir();
    }
    !path.starts_with("~") && bases.iter().any(|base| base.join(path).is_dir())
}

/// Commands that run a script given on the command line, whose file names
/// sit inside one quoted word.
const INTERPRETER_COMMANDS: &[&str] = &[
    "node",
    "nodejs",
    "deno",
    "bun",
    "perl",
    "ruby",
    "php",
    "lua",
    "awk",
    "gawk",
    "mawk",
    "nawk",
    "osascript",
    "pwsh",
    "powershell",
];

fn is_interpreter(word: &str) -> bool {
    let name = word.rsplit(['/', '\\']).next().unwrap_or(word);
    INTERPRETER_COMMANDS.contains(&name) || name.starts_with("python")
}

/// Options of `shk` itself that take a value (`--project-root DIR`).
const SHK_GLOBAL_VALUE_OPTIONS: &[&str] = &["--project-root"];

/// Options of `shk` subcommands that take a value, so that the value is not
/// read as the next subcommand word.
const SHK_SUBCOMMAND_VALUE_OPTIONS: &[&str] = &["--tool"];

/// The `shk` subcommands that rewrite protected configuration:
/// - `hooks install-ai` replaces the managed hook entries, so a run without
///   the options of the current install (`--log-blocked`, `--fail-closed`)
///   weakens it, and `--audit` makes every hook non-blocking. A `--dry-run`
///   only prints.
/// - `init` installs AI hooks (unless `--no-ai-hooks`) and with `--force`
///   overwrites `shk.toml`.
/// - `policy init --force` overwrites `shk.toml` with the starter policy.
/// - `skills install` writes the bundled skill, which tells agents how to
///   treat the guard.
///
/// Other subcommands either only read it or, like `env key migrate`, change
/// settings the guard does not use.
fn shk_subcommand_write(arguments: &[&str]) -> Option<String> {
    let subcommands = subcommand_words(arguments);
    let has = |option: &str| arguments.contains(&option);
    match subcommands.as_slice() {
        ["hooks", "install-ai", ..] if !has("--dry-run") => Some("shk hooks install-ai".into()),
        ["init", ..] if has("--force") || !has("--no-ai-hooks") => Some("shk init".into()),
        ["policy", "init", ..] if has("--force") => Some("shk policy init --force".into()),
        ["skills", "install", ..] => Some("shk skills install".into()),
        _ => None,
    }
}

/// The words of a `shk` command line that are not options or their values.
fn subcommand_words<'w>(arguments: &[&'w str]) -> Vec<&'w str> {
    let mut words = Vec::new();
    let mut index = 0;
    while let Some(word) = arguments.get(index).copied() {
        if SHK_GLOBAL_VALUE_OPTIONS.contains(&word) || SHK_SUBCOMMAND_VALUE_OPTIONS.contains(&word)
        {
            index += 2;
            continue;
        }
        if !word.starts_with('-') {
            words.push(word);
        }
        index += 1;
    }
    words
}
