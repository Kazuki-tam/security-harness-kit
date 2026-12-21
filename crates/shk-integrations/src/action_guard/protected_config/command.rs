//! Shell commands that write protected configuration.
//!
//! [`command_write_in_payload`] runs the action guard's command parser under
//! the protected-config profile; the parser unwraps shells, wrappers and
//! substitutions and calls [`command_write`] for each simple command it finds.

use super::super::{
    ActionGuardConfig, ActionGuardProfile, CommandCandidate, candidate_command_strings,
    detect_payload_commands, glob_matches_any, is_patch_tool_payload, shell_words,
    shell_words_unquoted, strip_redirection_operator,
};
use super::{
    CATEGORY, PROTECTED_FILE_SUFFIXES, ProtectedConfigWrite, contains_protected_config,
    is_protected_config_ancestor, is_protected_config_path, reaches_protected_config,
};
use serde_json::Value;
use std::cell::RefCell;
use std::path::{Path, PathBuf};

/// Words in a command that may lead to protected configuration: the names
/// of the protected files and of the directories that hold them, the
/// commands that remove, move, copy or extract over a directory, and glob
/// characters. A command without any of them is not read again by the
/// protected-config pass, so the pass costs little for most commands. A
/// path spelt so that none of them appears (built from parts at run time,
/// or reached through a symlink of another name made earlier) is beyond
/// what a hook can see.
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
    let matched = context.enter(|| {
        detect_payload_commands(
            candidates,
            ActionGuardProfile::ProtectedConfig,
            &ActionGuardConfig::default(),
        )
    })?;
    if matched.category == CATEGORY {
        return Some(ProtectedConfigWrite::new(matched.reason));
    }
    // The parser also answers that it could not see the script a shell runs
    // (`printf … | sh`) or could not finish (nesting too deep, a budget run
    // out). Where the command names protected configuration, that is taken
    // for a write to it.
    names_protected_path
        .then(|| ProtectedConfigWrite::new("a command that shk could not fully analyse"))
}

fn mentions_protected_config(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    COMMAND_MARKERS.iter().any(|marker| lower.contains(marker))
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
}

thread_local! {
    static COMMAND_CONTEXT: RefCell<CommandContext> = RefCell::new(CommandContext::default());
}

/// Commands that change the working directory of the commands after them.
const DIRECTORY_CHANGE_COMMANDS: &[&str] = &["cd", "pushd", "chdir", "set-location", "sl"];

impl CommandContext {
    fn new(bases: &[PathBuf], candidates: &[CommandCandidate]) -> Self {
        let mut directories: Vec<String> = Vec::new();
        for candidate in candidates {
            let words = shell_words(&candidate.text);
            for pair in words.windows(2) {
                if DIRECTORY_CHANGE_COMMANDS.contains(&pair[0].to_ascii_lowercase().as_str())
                    && !pair[1].starts_with('-')
                    && !directories.iter().any(|known| known == pair[1])
                {
                    directories.push(pair[1].to_string());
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
        run()
    }

    fn current() -> Self {
        let mut context = COMMAND_CONTEXT.with(|current| current.borrow().clone());
        if context.bases.is_empty() {
            context.bases.push(PathBuf::from("."));
        }
        context
    }

    /// The paths `word` may stand for: itself, the same inside each
    /// directory the command changes to, and what a glob in it matches on
    /// disk.
    fn forms(&self, word: &str) -> Vec<String> {
        let mut forms = vec![word.to_string()];
        let relative = !Path::new(word).is_absolute() && !word.starts_with('~');
        if relative {
            forms.extend(
                self.directories
                    .iter()
                    .map(|directory| format!("{}/{word}", directory.trim_end_matches('/'))),
            );
        }
        if has_glob(word) {
            forms.extend(expand_glob(word, &self.bases));
            forms.extend(protected_glob_matches(word));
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

/// The paths on disk a shell glob matches, component by component, tried
/// against each of `bases` for a relative glob. A leading `.` is matched
/// only by a pattern that starts with one, as in the shell.
fn expand_glob(pattern: &str, bases: &[PathBuf]) -> Vec<String> {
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
                let Ok(entries) = std::fs::read_dir(directory) else {
                    continue;
                };
                for entry in entries.flatten() {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    if name.starts_with('.') && !component.starts_with('.') {
                        continue;
                    }
                    if glob_matches_any(component, &[name.as_str()]) {
                        next.push(entry.path());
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
    if cmd == "shk"
        && let Some(action) = shk_subcommand_write(words.get(1..).unwrap_or_default())
    {
        return Some(action);
    }
    let unquoted: Vec<String> = shell_words_unquoted(command.trim(), ansi_c)
        .into_iter()
        .map(|word| word.text)
        .collect();
    let arguments = CommandArguments::read(unquoted.get(1..).unwrap_or_default());
    let lower: Vec<String> = arguments
        .operands
        .iter()
        .map(|word| word.to_ascii_lowercase())
        .collect();
    let lower: Vec<&str> = lower.iter().map(String::as_str).collect();
    let context = CommandContext::current();

    if let Some(target) = arguments
        .outputs
        .iter()
        .find(|path| context.reaches_protected_file(path))
    {
        return Some(format!("`{cmd}` output to {target}"));
    }
    if read_only_command(cmd, &lower) {
        return None;
    }
    let written = written_paths(cmd, &arguments.operands, &lower, &context.bases);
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
    fn read(words: &'w [String]) -> Self {
        let mut arguments = Self {
            outputs: Vec::new(),
            operands: Vec::new(),
        };
        let mut index = 0;
        while let Some(word) = words.get(index) {
            index += 1;
            if let Some(rest) = strip_redirection_operator(word) {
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
    "uniq",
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
/// taken out.
fn read_only_command(cmd: &str, operands: &[&str]) -> bool {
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
        // `yq -i` edits in place.
        "yq" => !has_short('i') && !operands.contains(&"--inplace"),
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
        cmd => READ_ONLY_COMMANDS.contains(&cmd),
    }
}

/// Text processors whose script may write a file it names.
const SCRIPT_WRITING_COMMANDS: &[&str] = &["sed", "awk", "gawk", "mawk", "nawk"];

/// True when a script word (not itself a path) names a protected file:
/// `sed -n 'w shk.toml'`, `awk '{print > "shk.toml"}'`.
fn script_names_protected_path(operands: &[&str]) -> bool {
    operands.iter().any(|operand| {
        !is_protected_config_path(operand)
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
        let extracts = operands.iter().any(|word| {
            matches!(*word, "--extract" | "--get" | "x" | "e")
                || (word.starts_with('-') && !word.starts_with("--") && word.contains('x'))
                || (!word.starts_with('-') && operands.first() == Some(word) && word.contains('x'))
        });
        return extracts.then_some(Reach::Contents);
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
/// A move also removes its sources, and a link (`ln`, `cp -l`, `cp -s`)
/// makes a second name for them through which they can be written. Any
/// other command may write any of its words.
fn written_paths(
    cmd: &str,
    operands: &[&str],
    lower: &[&str],
    bases: &[PathBuf],
) -> Vec<WrittenPath> {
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
    let mut sources = Vec::new();
    let mut destination = None;
    let mut index = 0;
    while let Some(word) = operands.get(index).copied() {
        index += 1;
        let lower_word = word.to_ascii_lowercase();
        if TARGET_DIRECTORY_OPTIONS.contains(&lower_word.as_str()) {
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
    let directory = directory
        || destination.ends_with(['/', '\\'])
        || matches!(destination, "." | "..")
        || is_directory(destination, bases);
    let mut written = vec![WrittenPath::new(destination, !directory)];
    for source in &sources {
        if directory {
            let name = source
                .trim_end_matches(['/', '\\'])
                .rsplit(['/', '\\'])
                .next()
                .unwrap_or(source);
            if !name.is_empty() && name != "." && name != ".." {
                written.push(WrittenPath::new(
                    format!("{}/{name}", destination.trim_end_matches(['/', '\\'])),
                    true,
                ));
            }
        }
        if moves || links {
            written.push(WrittenPath::new(*source, true));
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
