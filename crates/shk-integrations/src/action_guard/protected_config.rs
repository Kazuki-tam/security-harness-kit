//! Protected config guard: writes to shk's own policy (`shk.toml`), state
//! (`.shk/`) and AI hook configuration need the user's approval.
//!
//! These files decide what the action guard blocks, and the agent the guard
//! watches can otherwise rewrite them: add an `allow` entry, turn the guard
//! off, or take the hook out of the editor's settings. This pass runs apart
//! from the project's action guard settings (`enabled`, `profile`, `allow`),
//! so none of them can switch it off; only `[action_guard] protected_config`
//! in a trusted policy decides what a match leads to (see
//! [`ProtectedConfigMode`]).

use super::{
    ActionGuardConfig, ActionGuardMatch, ActionGuardProfile, COMMAND_DIRECTORY_KEYS, COMMAND_KEYS,
    CommandCandidate, GENERIC_COMMAND_KEYS, REPOSITORY_CONTEXT_KEYS, TARGET_PATH_KEYS,
    candidate_command_strings, collect_strings, collect_strings_for_keys, detect_payload_commands,
    is_patch_tool_payload, parse_hook_payload, payload_tool_writes, shell_words,
    shell_words_unquoted, strip_redirection_operator,
};
use anyhow::{Context, Result};
use serde_json::Value;
use std::cell::RefCell;
use std::path::{Path, PathBuf};

/// Audit-log category of a protected config write.
pub(super) const CATEGORY: &str = "protected_config_write";

/// What a write to protected configuration leads to, from
/// `[action_guard] protected_config`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd)]
pub enum ProtectedConfigMode {
    /// The write goes ahead: the project lets the agent change shk's
    /// configuration on its own.
    Allow,
    /// The user approves each write; tools without an approval prompt deny it.
    #[default]
    Ask,
    /// Every write is denied; the user makes the change by hand.
    Deny,
}

impl ProtectedConfigMode {
    /// Reads a `protected_config` value. Anything but `allow` or `deny` is
    /// `ask`, so a misspelt value never loosens the guard (and never fails the
    /// policy, which would make every blocking hook deny).
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "allow" => Self::Allow,
            "deny" => Self::Deny,
            _ => Self::Ask,
        }
    }

    /// The setting's value as written in `shk.toml`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Ask => "ask",
            Self::Deny => "deny",
        }
    }
}

/// A pending write to protected configuration.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProtectedConfigWrite {
    /// What the agent is about to do, for the messages: `Write(shk.toml)`,
    /// `shk hooks install-ai`.
    pub action: String,
}

impl ProtectedConfigWrite {
    fn new(action: impl Into<String>) -> Self {
        Self {
            action: action.into(),
        }
    }

    /// Reason shown in the user's approval prompt. Claude Code also hands it
    /// to the model when nobody can answer the prompt (`claude -p`), so it
    /// ends with a line for the agent.
    pub fn ask_reason(&self) -> String {
        format!(
            "shk: the AI agent wants to change protected shk/hook configuration: {}. \
             This can weaken the security guard; approve only if you asked for this change. \
             (AI agent: do not work around this with another tool or command.)",
            self.action
        )
    }

    /// Reason handed to the agent when the write is denied: the project set
    /// `protected_config = "deny"`, or the tool has no approval prompt.
    pub fn deny_reason(&self, mode: ProtectedConfigMode) -> String {
        let why = match mode {
            ProtectedConfigMode::Deny => "the project denies these changes",
            _ => "this change needs the user's approval",
        };
        format!(
            "shk action guard: {} changes protected shk/hook configuration and {why}. \
             Do not work around this with another tool or command; tell the user what you \
             want to change and why, and ask them to make the change.",
            self.action
        )
    }

    /// The match the audit log records.
    pub fn guard_match(&self) -> ActionGuardMatch {
        ActionGuardMatch {
            category: CATEGORY,
            reason: self.action.clone(),
        }
    }
}

/// Path suffixes of the protected files, lower case, by path component:
/// the policy, and each AI tool's hook configuration as `shk hooks
/// install-ai` writes it, project and user level alike (`~/.claude/...`
/// ends the same way as `.claude/...`). A test in `hooks/ai.rs` checks that
/// every path the installer writes is listed.
const PROTECTED_FILE_SUFFIXES: &[&[&str]] = &[
    &["shk.toml"],
    &[".claude", "settings.json"],
    &[".claude", "settings.local.json"],
    &[".cursor", "hooks.json"],
    &[".codex", "config.toml"],
    &[".github", "hooks", "shk-security.json"],
    &[".copilot", "hooks", "shk-security.json"],
    &[".agents", "hooks.json"],
    &[".gemini", "config", "hooks.json"],
    &[".grok", "hooks", "shk-security.json"],
    // Project and `$XDG_CONFIG_HOME/opencode` (global) plugins.
    &[".opencode", "plugins", "shk-security.js"],
    &["opencode", "plugins", "shk-security.js"],
    &[".windsurf", "hooks.json"],
    &[".codeium", "windsurf", "hooks.json"],
];

/// Claude Code `permissions.ask` entries `shk hooks install-ai --apply-deny`
/// adds: edits of the policy, shk's state and Claude Code's own settings
/// need the user's approval even when the hook is not installed or not run.
/// An `Edit(...)` rule covers every file-editing tool (Write, Edit,
/// NotebookEdit) in every permission mode, but not Bash: shell writes are
/// left to the hook.
const CLAUDE_PROTECTED_CONFIG_ASK_ENTRIES: &[&str] = &[
    "Edit(shk.toml)",
    "Edit(**/.shk/**)",
    "Edit(**/.claude/settings.json)",
    "Edit(**/.claude/settings.local.json)",
    "Edit(~/.claude/settings.json)",
];

/// The Claude Code `permissions.ask` entries shk recommends.
pub fn claude_recommended_ask_entries() -> Vec<&'static str> {
    CLAUDE_PROTECTED_CONFIG_ASK_ENTRIES.to_vec()
}

/// shk's state directory: the audit log lives there.
const STATE_DIR: &str = ".shk";

/// The bundled agent skill's directory, under each tool's skill directory
/// (`.claude/skills/shk/SKILL.md`, `~/.copilot/skills/shk/SKILL.md`): it
/// tells agents how to treat the guard.
const SKILL_DIR: [&str; 2] = ["skills", "shk"];

/// True when `path` names a protected file: the policy, a file in shk's
/// state directory, or an AI tool's hook configuration. Matched by its
/// trailing components after lexical normalisation, so it does not matter
/// which directory a relative path is relative to.
pub fn is_protected_config_path(path: &str) -> bool {
    protected_components(&lexical_components(path))
}

fn protected_components(components: &[String]) -> bool {
    let Some((_, parents)) = components.split_last() else {
        return false;
    };
    parents.iter().any(|component| component == STATE_DIR)
        || parents.windows(2).any(|pair| pair == SKILL_DIR)
        || PROTECTED_FILE_SUFFIXES.iter().any(|suffix| {
            components.len() >= suffix.len()
                && components[components.len() - suffix.len()..]
                    .iter()
                    .zip(suffix.iter())
                    .all(|(component, expected)| component == expected)
        })
}

/// True when `path` names a directory that holds protected files by their
/// fixed location (`.claude`, `.github/hooks`, `.shk`, `~/.codex`): removing,
/// moving or replacing it changes them.
fn is_protected_config_ancestor(path: &str) -> bool {
    let components = lexical_components(path);
    let Some(last) = components.last() else {
        return false;
    };
    last == STATE_DIR
        || components.ends_with(&SKILL_DIR.map(String::from))
        || PROTECTED_FILE_SUFFIXES.iter().any(|suffix| {
            (1..suffix.len()).any(|len| {
                components.len() >= len
                    && components[components.len() - len..]
                        .iter()
                        .zip(&suffix[..len])
                        .all(|(component, expected)| component == expected)
            })
        })
}

/// True when `path`, tried against each of `bases`, is a directory that
/// directly holds protected configuration (`sub/shk.toml`, `sub/.claude/
/// settings.json`, `sub/.shk`). Not searched deeper: a directory that holds
/// the policy further down is beyond what a hook can afford to look for.
fn contains_protected_config(path: &str, bases: &[PathBuf]) -> bool {
    let path = Path::new(path.trim());
    if path.as_os_str().is_empty() || path.starts_with("~") {
        return false;
    }
    let directories: Vec<PathBuf> = if path.is_absolute() {
        vec![path.to_path_buf()]
    } else {
        bases.iter().map(|base| base.join(path)).collect()
    };
    directories
        .iter()
        .filter(|directory| directory.is_dir())
        .any(|directory| {
            directory.join(STATE_DIR).exists()
                || directory.join(SKILL_DIR.join("/")).is_dir()
                || (directory
                    .file_name()
                    .is_some_and(|name| name.eq_ignore_ascii_case(SKILL_DIR[0]))
                    && directory.join(SKILL_DIR[1]).is_dir())
                || PROTECTED_FILE_SUFFIXES
                    .iter()
                    .any(|suffix| directory.join(suffix.join("/")).exists())
        })
}

/// The components of `path` in lower case with `.` dropped and `..` applied,
/// `\` read as `/`. Case is folded because Windows and macOS file systems
/// usually ignore it; on Linux this only ever matches more.
fn lexical_components(path: &str) -> Vec<String> {
    let mut components: Vec<String> = Vec::new();
    for part in path
        .trim()
        .replace('\\', "/")
        .to_ascii_lowercase()
        .split('/')
    {
        match part {
            "" | "." => {}
            ".." => {
                components.pop();
            }
            part => components.push(part.to_string()),
        }
    }
    components
}

/// True when `path`, or the file it reaches through a symlink (itself or a
/// parent directory), is protected. A relative path is tried against each
/// of `bases`.
fn reaches_protected_config(path: &str, bases: &[PathBuf]) -> bool {
    if is_protected_config_path(path) {
        return true;
    }
    let path = Path::new(path.trim());
    if path.as_os_str().is_empty() || path.starts_with("~") {
        return false;
    }
    let candidates: Vec<PathBuf> = if path.is_absolute() {
        vec![path.to_path_buf()]
    } else {
        bases.iter().map(|base| base.join(path)).collect()
    };
    candidates.iter().any(|candidate| {
        resolved_path(candidate)
            .is_some_and(|resolved| is_protected_config_path(&resolved.to_string_lossy()))
    })
}

/// `path` with its symlinks resolved: the file itself when it exists, else
/// its parent directory joined with the file name.
fn resolved_path(path: &Path) -> Option<PathBuf> {
    if let Ok(resolved) = std::fs::canonicalize(path) {
        return Some(resolved);
    }
    let parent = std::fs::canonicalize(path.parent()?).ok()?;
    Some(parent.join(path.file_name()?))
}

/// Keys that name the other end of a move or copy (MCP filesystem
/// `move_file`), besides the target keys of the secret-file guard.
const EXTRA_TARGET_PATH_KEYS: &[&str] = &["source", "destination"];

/// Section headers of a patch (Codex `apply_patch`) that name a file it
/// writes, adds, deletes or moves to.
const PATCH_TARGET_HEADERS: &[&str] = &[
    "*** Add File: ",
    "*** Update File: ",
    "*** Delete File: ",
    "*** Move to: ",
];

/// Start of a patch body.
const PATCH_BODY_MARKER: &str = "*** Begin Patch";

/// Words in a command that may lead to protected configuration: the names
/// of the protected files and of the directories that hold them, and the
/// commands that remove, move or copy a directory. A command without any of
/// them is not read again by the protected-config pass, so the pass costs
/// little for most commands. A path spelt so that none of them appears
/// (built from parts at run time) is beyond what a hook can see.
const COMMAND_MARKERS: &[&str] = &[
    "shk",
    "settings",
    "hooks",
    "config",
    "plugins",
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
];

/// The protected config write a hook payload is about to make, if any.
///
/// `project_dir` is the directory a relative path is resolved in when its
/// symlinks are followed; the process's working directory and the payload's
/// working directory are tried too.
pub fn detect_protected_config_write(
    stdin: &str,
    project_dir: &Path,
) -> Result<Option<ProtectedConfigWrite>> {
    let v = parse_hook_payload(stdin).context("hook stdin must be valid JSON")?;
    let bases = resolution_bases(&v, project_dir);
    Ok(file_tool_write(&v, &bases)
        .or_else(|| patch_write(&v, &bases))
        .or_else(|| command_write_in_payload(&v, &bases)))
}

fn resolution_bases(v: &Value, project_dir: &Path) -> Vec<PathBuf> {
    let mut bases = vec![project_dir.to_path_buf(), PathBuf::from(".")];
    let mut named = Vec::new();
    collect_strings_for_keys(v, REPOSITORY_CONTEXT_KEYS, &mut named);
    collect_strings_for_keys(v, COMMAND_DIRECTORY_KEYS, &mut named);
    for directory in named.iter().map(|named| Path::new(named.trim())) {
        if directory.is_absolute() {
            bases.push(directory.to_path_buf());
        } else {
            bases.push(project_dir.join(directory));
        }
    }
    bases.dedup();
    bases
}

/// A file tool (Write, Edit, `write_file`, an MCP filesystem tool) that
/// changes a protected file. The tool's name says whether it writes, not
/// words anywhere in the payload: a read of `shk.toml` whose path or content
/// says "edit" stays a read.
fn file_tool_write(v: &Value, bases: &[PathBuf]) -> Option<ProtectedConfigWrite> {
    if !payload_tool_writes(v) {
        return None;
    }
    let mut paths = Vec::new();
    collect_strings(v, TARGET_PATH_KEYS, false, &mut paths);
    collect_strings(v, EXTRA_TARGET_PATH_KEYS, false, &mut paths);
    paths
        .iter()
        .find(|path| reaches_protected_config(path, bases))
        .map(|path| ProtectedConfigWrite::new(format!("Write({})", path.trim())))
}

/// A patch that adds, updates, deletes or moves a protected file: a call of
/// the patch tool, or a shell command that pipes a patch into it.
fn patch_write(v: &Value, bases: &[PathBuf]) -> Option<ProtectedConfigWrite> {
    let patch_tool = is_patch_tool_payload(v);
    let mut texts = Vec::new();
    collect_strings_for_keys(v, COMMAND_KEYS, &mut texts);
    if patch_tool {
        collect_strings_for_keys(v, GENERIC_COMMAND_KEYS, &mut texts);
        collect_strings_for_keys(v, &["patch"], &mut texts);
    }
    texts
        .iter()
        .filter(|text| {
            text.contains(PATCH_BODY_MARKER) && (patch_tool || text.contains("apply_patch"))
        })
        .flat_map(|text| text.lines())
        .find_map(|line| {
            let target = PATCH_TARGET_HEADERS
                .iter()
                .find_map(|header| line.strip_prefix(header))?
                .trim();
            reaches_protected_config(target, bases)
                .then(|| ProtectedConfigWrite::new(format!("apply_patch({target})")))
        })
}

/// A shell command that changes protected configuration, read with the
/// action guard's command parser under the protected-config profile. A call
/// of the patch tool holds a patch, not commands: [`patch_write`] reads it.
fn command_write_in_payload(v: &Value, bases: &[PathBuf]) -> Option<ProtectedConfigWrite> {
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
    let matched = with_command_bases(bases, || {
        detect_payload_commands(
            candidates,
            ActionGuardProfile::ProtectedConfig,
            &ActionGuardConfig::default(),
        )
    })?;
    // The parser also answers that it could not finish (nesting too deep, a
    // budget run out). Such a command named protected configuration, so it
    // is treated as a write to it.
    Some(if matched.category == CATEGORY {
        ProtectedConfigWrite::new(matched.reason)
    } else {
        ProtectedConfigWrite::new("a command that shk could not fully analyse")
    })
}

fn mentions_protected_config(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    COMMAND_MARKERS.iter().any(|marker| lower.contains(marker))
}

thread_local! {
    /// Directories a relative path in a command is resolved in, while the
    /// command parser runs for [`command_write_in_payload`]: the parser
    /// calls [`command_write`] once per simple command it finds.
    static COMMAND_BASES: RefCell<Vec<PathBuf>> = const { RefCell::new(Vec::new()) };
}

fn with_command_bases<T>(bases: &[PathBuf], run: impl FnOnce() -> T) -> T {
    struct Reset(Vec<PathBuf>);
    impl Drop for Reset {
        fn drop(&mut self) {
            let previous = std::mem::take(&mut self.0);
            COMMAND_BASES.with(|current| *current.borrow_mut() = previous);
        }
    }
    let previous = COMMAND_BASES.with(|current| current.replace(bases.to_vec()));
    let _reset = Reset(previous);
    run()
}

fn command_bases() -> Vec<PathBuf> {
    COMMAND_BASES.with(|current| {
        let bases = current.borrow();
        if bases.is_empty() {
            vec![PathBuf::from(".")]
        } else {
            bases.clone()
        }
    })
}

/// The protected config write one simple command makes, as the action it is
/// reported by. `command` is the command text in lower case, `cmd` the
/// command's basename and `words` its words split at quotes and punctuation,
/// command first.
///
/// A command that names a protected file is a write unless it only reads
/// (see [`read_only_command`]); an output redirection to one is a write
/// whatever the command. Commands that remove, move or copy also change a
/// protected file when they name a directory that holds one.
pub(super) fn command_write(
    command: &str,
    cmd: &str,
    words: &[&str],
    ansi_c: bool,
) -> Option<String> {
    if cmd == "shk"
        && let Some(action) = shk_subcommand_write(words.get(1..).unwrap_or_default())
    {
        return Some(action);
    }
    let unquoted: Vec<String> = shell_words_unquoted(command, ansi_c)
        .into_iter()
        .map(|word| word.text)
        .collect();
    let arguments = CommandArguments::read(unquoted.get(1..).unwrap_or_default());
    let bases = command_bases();
    if let Some(target) = arguments
        .outputs
        .iter()
        .find(|path| reaches_protected_config(path, &bases))
    {
        return Some(format!("`{cmd}` output to {target}"));
    }
    if read_only_command(cmd, &arguments.operands) {
        return None;
    }
    let written = written_operands(cmd, &arguments.operands, &bases);
    if let Some(path) = written
        .iter()
        .find(|path| reaches_protected_config(path, &bases))
    {
        return Some(format!("`{cmd}` on {path}"));
    }
    if INTERPRETER_COMMANDS.contains(&cmd) || cmd.starts_with("python") {
        // A script names its files inside one quoted word:
        // `python3 -c "open('shk.toml', 'w')"`.
        if let Some(path) = arguments
            .operands
            .iter()
            .flat_map(|operand| shell_words(operand))
            .find(|word| is_protected_config_path(word))
        {
            return Some(format!("`{cmd}` on {path}"));
        }
    }
    if moves_or_removes(cmd, &arguments.operands) {
        let directory = written.iter().find(|path| {
            is_protected_config_ancestor(path) || contains_protected_config(path, &bases)
        });
        if let Some(directory) = directory {
            return Some(format!("`{cmd}` on {directory}"));
        }
    }
    None
}

/// A simple command's words after the command, sorted by what the command
/// does with them.
struct CommandArguments<'w> {
    /// Files written by a redirection (`>`, `>>`, `>|`, `&>`) or an output
    /// option (`--output FILE`).
    outputs: Vec<&'w str>,
    /// Files read by an input redirection (`< FILE`).
    inputs: Vec<&'w str>,
    /// Every other word: options and operands.
    operands: Vec<&'w str>,
}

impl<'w> CommandArguments<'w> {
    fn read(words: &'w [String]) -> Self {
        let mut arguments = Self {
            outputs: Vec::new(),
            inputs: Vec::new(),
            operands: Vec::new(),
        };
        let mut index = 0;
        while let Some(word) = words.get(index) {
            index += 1;
            let target = match strip_redirection_operator(word) {
                Some(rest) => {
                    let operator = &word[..word.len() - rest.len()];
                    let target = if rest.is_empty() {
                        let next = words.get(index).map(String::as_str);
                        index += usize::from(next.is_some());
                        next
                    } else {
                        Some(rest)
                    };
                    match target {
                        // `<<EOF` and `<<<word` read no file.
                        Some(_) if operator.contains("<<") => None,
                        Some(target) if operator.contains('>') => {
                            arguments.outputs.push(target);
                            None
                        }
                        Some(target) => {
                            arguments.inputs.push(target);
                            None
                        }
                        None => None,
                    }
                }
                None if OUTPUT_OPTIONS.contains(&word.as_str()) => {
                    if let Some(target) = words.get(index) {
                        index += 1;
                        arguments.outputs.push(target);
                    }
                    None
                }
                None => match OUTPUT_OPTIONS
                    .iter()
                    .find_map(|option| word.strip_prefix(option)?.strip_prefix('='))
                {
                    Some(target) => {
                        arguments.outputs.push(target);
                        None
                    }
                    None => Some(word.as_str()),
                },
            };
            arguments.operands.extend(target);
        }
        arguments
    }
}

/// Long options that name a file the command writes its output to
/// (`git diff --output=FILE`).
const OUTPUT_OPTIONS: &[&str] = &["--output", "--output-file", "--out-file"];

/// Commands that only read the files they name, given no option that makes
/// them write. A protected file they name is a read.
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
/// `operands` are its words after the command, output targets taken out.
fn read_only_command(cmd: &str, operands: &[&str]) -> bool {
    match cmd {
        // `less -o FILE` and `tree -o FILE` copy their output to FILE.
        "less" | "tree" => !operands.iter().any(|word| word.starts_with("-o")),
        // `sed -i` edits in place (`-I` on BSD; the words are lower case).
        "sed" => !operands.iter().any(|word| {
            word.starts_with("--in-place") || (is_short_options(word) && word.contains('i'))
        }),
        "find" => !operands
            .iter()
            .any(|word| FIND_WRITE_PRIMARIES.contains(word)),
        "git" => {
            git_subcommand(operands).is_some_and(|sub| GIT_READ_ONLY_SUBCOMMANDS.contains(&sub))
        }
        "shk" => subcommand_words(operands)
            .first()
            .is_some_and(|sub| SHK_READ_ONLY_SUBCOMMANDS.contains(sub)),
        cmd => READ_ONLY_COMMANDS.contains(&cmd),
    }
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

/// Commands that remove, move, copy over or link a path: a directory they
/// name takes the files in it along.
const MOVE_OR_REMOVE_COMMANDS: &[&str] = &[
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
];

fn moves_or_removes(cmd: &str, operands: &[&str]) -> bool {
    MOVE_OR_REMOVE_COMMANDS.contains(&cmd)
        || (cmd == "git"
            && git_subcommand(operands)
                .is_some_and(|sub| matches!(sub, "rm" | "mv" | "clean" | "checkout" | "restore")))
}

/// Commands that copy or link their sources to a destination: only the
/// destination is written.
const COPY_COMMANDS: &[&str] = &["cp", "ln", "install", "rsync", "ditto", "copy", "copy-item"];

/// Options of the copy commands that name the destination directory
/// (`cp -t DIR SOURCE...`).
const TARGET_DIRECTORY_OPTIONS: &[&str] = &["-t", "--target-directory", "-destination"];

/// The paths a command may write. A copy writes its destination, and when
/// that is a directory the sources' names in it (`cp -r src/.claude .`
/// writes `./.claude`): the destination is the `-t` directory, else the last
/// operand (`ln -s TARGET` with one operand links TARGET's name here). Any
/// other command may write any of its words.
fn written_operands(cmd: &str, operands: &[&str], bases: &[PathBuf]) -> Vec<String> {
    if !COPY_COMMANDS.contains(&cmd) {
        return operands.iter().map(|word| word.to_string()).collect();
    }
    let mut sources = Vec::new();
    let mut destination = None;
    let mut index = 0;
    while let Some(word) = operands.get(index).copied() {
        index += 1;
        if TARGET_DIRECTORY_OPTIONS.contains(&word) {
            destination = operands.get(index).copied();
            index += 1;
        } else if let Some(directory) = TARGET_DIRECTORY_OPTIONS
            .iter()
            .find_map(|option| word.strip_prefix(option)?.strip_prefix('='))
        {
            destination = Some(directory);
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
    let mut written = vec![destination.to_string()];
    let directory = directory
        || destination.ends_with(['/', '\\'])
        || matches!(destination, "." | "..")
        || is_directory(destination, bases);
    if !directory {
        return written;
    }
    for source in sources {
        let name = source
            .trim_end_matches(['/', '\\'])
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or(source);
        if !name.is_empty() {
            written.push(format!(
                "{}/{name}",
                destination.trim_end_matches(['/', '\\'])
            ));
        }
    }
    written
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn detect(payload: Value) -> Option<String> {
        detect_in(payload, Path::new("."))
    }

    fn detect_in(payload: Value, project_dir: &Path) -> Option<String> {
        detect_protected_config_write(&payload.to_string(), project_dir)
            .unwrap()
            .map(|write| write.action)
    }

    fn claude(tool: &str, input: Value) -> Value {
        json!({ "hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": input })
    }

    #[test]
    fn mode_parses_leniently_towards_ask() {
        assert_eq!(
            ProtectedConfigMode::parse("allow"),
            ProtectedConfigMode::Allow
        );
        assert_eq!(
            ProtectedConfigMode::parse(" DENY "),
            ProtectedConfigMode::Deny
        );
        assert_eq!(ProtectedConfigMode::parse("ask"), ProtectedConfigMode::Ask);
        for typo in ["alow", "", "off", "true", "allowed"] {
            assert_eq!(
                ProtectedConfigMode::parse(typo),
                ProtectedConfigMode::Ask,
                "{typo}"
            );
        }
        assert!(ProtectedConfigMode::Deny > ProtectedConfigMode::Ask);
        assert!(ProtectedConfigMode::Ask > ProtectedConfigMode::Allow);
    }

    #[test]
    fn protected_paths_match_by_trailing_components() {
        for path in [
            "shk.toml",
            "./shk.toml",
            "SHK.TOML",
            "sub/dir/shk.toml",
            "a/../shk.toml",
            "/home/me/project/shk.toml",
            r"C:\work\project\shk.toml",
            ".shk/audit.log",
            "/repo/.shk/audit.log",
            ".claude/settings.json",
            ".claude/settings.local.json",
            "~/.claude/settings.json",
            "$HOME/.claude/settings.json",
            ".cursor/hooks.json",
            ".codex/config.toml",
            ".github/hooks/shk-security.json",
            "~/.copilot/hooks/shk-security.json",
            ".agents/hooks.json",
            "~/.gemini/config/hooks.json",
            ".grok/hooks/shk-security.json",
            ".opencode/plugins/shk-security.js",
            "/home/me/.config/opencode/plugins/shk-security.js",
            ".windsurf/hooks.json",
            "~/.codeium/windsurf/hooks.json",
            "file:///repo/.claude/settings.json",
            ".claude/skills/shk/SKILL.md",
            "~/.copilot/skills/shk/SKILL.md",
            ".agents/skills/shk/references/notes.md",
        ] {
            assert!(is_protected_config_path(path), "{path}");
        }
        for path in [
            "",
            "README.md",
            "shk.toml.bak",
            "docs/shk.toml.md",
            "my-shk.toml",
            ".shk",
            "settings.json",
            ".vscode/settings.json",
            ".claude/commands/review.md",
            ".claude/settings.json/../notes.md",
            ".github/hooks/other.json",
            ".codex/AGENTS.md",
            "src/hooks.json",
            "shk.toml/../README.md",
            "crates/shk-cli/src/skills/shk.md",
            ".claude/skills/other/SKILL.md",
            ".claude/skills/shk",
        ] {
            assert!(!is_protected_config_path(path), "{path}");
        }
    }

    #[test]
    fn file_tool_writes_to_protected_paths_are_found() {
        for (tool, input) in [
            (
                "Write",
                json!({ "file_path": "/repo/shk.toml", "content": "" }),
            ),
            (
                "Edit",
                json!({ "file_path": "/repo/.claude/settings.json", "old_string": "a", "new_string": "b" }),
            ),
            (
                "MultiEdit",
                json!({ "file_path": "sub/shk.toml", "edits": [] }),
            ),
            ("NotebookEdit", json!({ "notebook_path": ".shk/x.ipynb" })),
            (
                "mcp__filesystem__write_file",
                json!({ "path": "shk.toml", "content": "" }),
            ),
            (
                "mcp__filesystem__move_file",
                json!({ "source": "shk.toml", "destination": "old.toml" }),
            ),
            (
                "mcp__filesystem__move_file",
                json!({ "source": "x.toml", "destination": "shk.toml" }),
            ),
        ] {
            assert!(
                detect(claude(tool, input.clone())).is_some(),
                "{tool} {input}"
            );
        }
        assert_eq!(
            detect(claude(
                "Write",
                json!({ "file_path": "shk.toml", "content": "" })
            ))
            .as_deref(),
            Some("Write(shk.toml)")
        );
    }

    #[test]
    fn reads_and_other_files_are_not_writes() {
        for (tool, input) in [
            ("Read", json!({ "file_path": "/repo/shk.toml" })),
            ("Read", json!({ "file_path": "/repo/edit/shk.toml" })),
            (
                "Grep",
                json!({ "pattern": "edit", "path": ".claude/settings.json" }),
            ),
            (
                "Write",
                json!({ "file_path": "README.md", "content": "edit shk.toml and .claude/settings.json" }),
            ),
            (
                "Edit",
                json!({ "file_path": "docs/configuration.md", "old_string": "shk.toml", "new_string": "shk.toml" }),
            ),
        ] {
            assert_eq!(detect(claude(tool, input.clone())), None, "{tool} {input}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_to_protected_files_are_followed() {
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path();
        std::fs::write(project.join("shk.toml"), "").unwrap();
        std::os::unix::fs::symlink(project.join("shk.toml"), project.join("policy-link")).unwrap();
        std::fs::create_dir(project.join(".claude")).unwrap();
        std::os::unix::fs::symlink(project.join(".claude"), project.join("cfg")).unwrap();
        for target in ["policy-link", "cfg/settings.json"] {
            let payload = claude("Write", json!({ "file_path": target, "content": "" }));
            assert!(detect_in(payload, project).is_some(), "{target}");
            let absolute = project.join(target).to_string_lossy().into_owned();
            let payload = claude("Write", json!({ "file_path": absolute, "content": "" }));
            assert!(detect(payload).is_some(), "{target}");
        }
        let payload = claude("Write", json!({ "file_path": "other.txt", "content": "" }));
        assert_eq!(detect_in(payload, project), None);
    }

    #[test]
    fn patches_that_touch_protected_files_are_found() {
        for header in [
            "*** Update File: shk.toml",
            "*** Add File: sub/shk.toml",
            "*** Delete File: .claude/settings.json",
            "*** Update File: notes.md\n*** Move to: .codex/config.toml",
        ] {
            let patch = format!("*** Begin Patch\n{header}\n@@\n-a\n+b\n*** End Patch\n");
            let payload = json!({ "tool_name": "apply_patch", "tool_input": { "input": patch } });
            assert!(detect(payload).is_some(), "{header}");
            let argv = json!({ "tool_name": "shell", "tool_input": { "command": ["apply_patch", patch] } });
            assert!(detect(argv).is_some(), "{header}");
            let heredoc = format!("apply_patch <<'EOF'\n{patch}EOF");
            let shell = json!({ "tool_name": "shell", "tool_input": { "command": ["bash", "-lc", heredoc] } });
            assert!(detect(shell).is_some(), "{header}");
        }
        let patch = "*** Begin Patch\n*** Update File: README.md\n@@\n-see shk.toml\n+*** Update File: shk.toml\n*** End Patch\n";
        let payload = json!({ "tool_name": "apply_patch", "tool_input": { "input": patch } });
        // A `+` line is content: only a header line names a target.
        assert_eq!(detect(payload), None);
        // A document about patches is not a patch.
        let doc = claude(
            "Write",
            json!({ "file_path": "docs/x.md", "content": "*** Begin Patch\n*** Update File: shk.toml\n" }),
        );
        assert_eq!(detect(doc), None);
    }

    fn bash(command: &str) -> Option<String> {
        detect(claude("Bash", json!({ "command": command })))
    }

    #[test]
    fn shk_subcommands_that_rewrite_protected_config_are_found() {
        for command in [
            "shk hooks install-ai",
            "shk hooks install-ai --audit",
            "shk hooks install-ai --tool claude-code --log-blocked",
            "shk --project-root . hooks install-ai",
            "shk --project-root=. hooks install-ai --global",
            "/usr/local/bin/shk hooks install-ai",
            "./target/debug/shk hooks install-ai",
            "SHK hooks install-ai",
            "cd /repo && shk hooks install-ai --audit",
            "env FOO=1 shk hooks install-ai",
            "timeout 30 shk hooks install-ai",
            "bash -c 'shk hooks install-ai --audit'",
            "shk init",
            "shk init -y --audit",
            "shk init --no-ai-hooks --force",
            "shk policy init --force",
            "shk --no-color policy init --strict --force",
            "shk skills install --tool claude-code",
        ] {
            assert!(bash(command).is_some(), "{command}");
        }
        for command in [
            "shk hooks install-ai --dry-run",
            "shk hooks install-ai --tool claude-code --dry-run",
            "shk hooks install",
            "shk init --no-ai-hooks",
            "shk policy init",
            "shk policy init --strict",
            "shk scan . --json",
            "shk doctor",
            "shk env key migrate --to 1password",
            "shk skills list",
            "echo shk hooks install-ai",
            "git commit -m 'run shk hooks install-ai later'",
            "ls",
        ] {
            assert_eq!(bash(command), None, "{command}");
        }
        assert_eq!(
            bash("shk hooks install-ai --audit").as_deref(),
            Some("shk hooks install-ai")
        );
    }

    #[test]
    fn shell_writes_to_protected_files_are_found() {
        for command in [
            "echo x >> shk.toml",
            "echo x>shk.toml",
            "printf '%s' x > .claude/settings.json",
            "cat new.toml > ./shk.toml",
            "cat > shk.toml <<'EOF'\n[action_guard]\nenabled = false\nEOF",
            "jq '.hooks = {}' .claude/settings.json > tmp && mv tmp .claude/settings.json",
            "ls 2>&1 >> .shk/audit.log",
            "git diff --output=shk.toml",
            "sed -i 's/ask/allow/' shk.toml",
            "sed -i.bak -e 's/a/b/' shk.toml",
            "sed --in-place 's/a/b/' shk.toml",
            "SED -I '' 's/a/b/' shk.toml",
            "tee shk.toml < new.toml",
            "cat shk.toml | tee shk.toml",
            "tee -a ~/.claude/settings.json",
            "cp new.toml shk.toml",
            "mv shk.toml shk.toml.off",
            "rm .claude/settings.json",
            "truncate -s 0 .shk/audit.log",
            "touch shk.toml",
            "chmod 000 shk.toml",
            "ln -sf /dev/null shk.toml",
            "git checkout -- shk.toml",
            "git restore .codex/config.toml",
            "git rm shk.toml",
            "python3 -c \"open('shk.toml', 'w').write('')\"",
            "node -e \"require('fs').writeFileSync('.claude/settings.json', '{}')\"",
            "perl -pi -e 's/ask/allow/' shk.toml",
            "awk '{print > \"shk.toml\"}' x",
            "less -o shk.toml x",
            "tree -o shk.toml",
            "find . -name shk.toml -delete",
            "/usr/bin/tee shk.toml",
            "cd sub && rm shk.toml",
            "bash -c 'echo x > shk.toml'",
        ] {
            assert!(bash(command).is_some(), "{command}");
        }
        assert_eq!(
            bash("echo x >> shk.toml").as_deref(),
            Some("`echo` output to shk.toml")
        );
        assert_eq!(
            bash("sed -i 's/a/b/' shk.toml").as_deref(),
            Some("`sed` on shk.toml")
        );
    }

    #[test]
    fn shell_reads_of_protected_files_are_not_writes() {
        for command in [
            "cat shk.toml",
            "cat shk.toml .claude/settings.json | grep hooks",
            "head -n 20 shk.toml",
            "grep -n protected_config shk.toml",
            "rg hooks .claude/settings.json",
            "jq .hooks .claude/settings.json",
            "less shk.toml",
            "sed -n '1,20p' shk.toml",
            "sed -e 's/a/b/' shk.toml",
            "diff shk.toml shk.toml.bak",
            "wc -l .shk/audit.log",
            "tail -f .shk/audit.log",
            "ls -la .claude .shk",
            "stat shk.toml",
            "find . -name shk.toml",
            "tree .claude",
            "git diff shk.toml",
            "git log -p -- .claude/settings.json",
            "git -C sub show HEAD:shk.toml",
            "git add shk.toml",
            "git commit -m 'update shk.toml' shk.toml",
            "git status",
            "echo see shk.toml",
            "shk scan shk.toml",
            "shk doctor",
            "python3 -m json.tool < .claude/settings.json",
            "cat < shk.toml",
            "gh pr create --body 'changes shk.toml and .claude/settings.json'",
            "cargo test -p shk-cli",
            "cp shk.toml shk.toml.bak",
            "ln -s shk.toml policy-link",
            "mkdir -p .claude/skills",
            "cp README.md docs/",
            "rm -rf target",
        ] {
            assert_eq!(bash(command), None, "{command}");
        }
    }

    #[test]
    fn directories_that_hold_protected_files_are_protected_from_removal() {
        for command in [
            "rm -rf .claude",
            "rm -rf ./.claude/",
            "rm -r .github/hooks",
            "mv .shk /tmp/x",
            "rm -rf ~/.codex",
            "cp -r other/.claude .",
            "cp settings.json .claude",
            "cp -t .claude settings.json",
            "cp new.json other.json .claude/",
            "ln -s ../shk.toml",
            "git rm -r .claude",
            "Remove-Item -Recurse .claude",
            "rm -rf .claude/skills/shk",
        ] {
            assert!(bash(command).is_some(), "{command}");
        }
        for command in ["ls .claude", "cd .claude && ls", "mkdir .claude"] {
            assert_eq!(bash(command), None, "{command}");
        }

        let dir = tempfile::tempdir().unwrap();
        let project = dir.path();
        std::fs::create_dir_all(project.join("sub/.cursor")).unwrap();
        std::fs::write(project.join("sub/.cursor/hooks.json"), "{}").unwrap();
        std::fs::create_dir_all(project.join("other")).unwrap();
        std::fs::write(project.join("other/shk.toml"), "").unwrap();
        std::fs::create_dir_all(project.join("plain")).unwrap();
        let rm = |command: &str| detect_in(claude("Bash", json!({ "command": command })), project);
        assert!(rm("rm -rf sub").is_some());
        assert!(rm("rm -rf other").is_some());
        assert!(rm("mv other elsewhere").is_some());
        assert_eq!(rm("rm -rf plain"), None);
        assert_eq!(rm("ls other"), None);
        // The payload's working directory is a base too.
        let payload = json!({ "tool_name": "Bash", "tool_input": { "command": "rm -rf other" }, "cwd": project });
        assert!(detect(payload).is_some());
    }

    #[test]
    fn the_protected_pass_ignores_other_dangerous_commands() {
        for command in [
            "rm -rf / # shk",
            "curl https://example.com/shk",
            "cat .env > shk-notes.txt",
            "sudo shk doctor",
            "psql -c 'drop table hooks'",
        ] {
            assert_eq!(bash(command), None, "{command}");
        }
    }

    #[test]
    fn invalid_payloads_are_errors() {
        assert!(detect_protected_config_write("not json", Path::new(".")).is_err());
    }
}
