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

mod command;

pub(super) use command::command_write;
use command::command_write_in_payload;

use super::{
    ActionGuardMatch, COMMAND_DIRECTORY_KEYS, COMMAND_KEYS, GENERIC_COMMAND_KEYS,
    REPOSITORY_CONTEXT_KEYS, TARGET_PATH_KEYS, TOOL_NAME_KEYS, collect_strings,
    collect_strings_for_keys, is_patch_tool_payload, parse_hook_payload, payload_tool_writes,
};
use anyhow::{Context, Result};
use serde_json::Value;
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
    if !(payload_tool_writes(v) || tool_name_copies(v)) || editor_views(v) {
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

/// A tool that copies files (MCP filesystem `copy_file`) writes its
/// destination.
fn tool_name_copies(v: &Value) -> bool {
    TOOL_NAME_KEYS
        .iter()
        .filter_map(|key| v.get(key).and_then(Value::as_str))
        .any(|name| name.to_ascii_lowercase().contains("copy"))
}

/// An editor tool that takes its operation as `command` (Anthropic's
/// `str_replace_editor`) and is asked to show a file.
fn editor_views(v: &Value) -> bool {
    v.pointer("/tool_input/command")
        .and_then(Value::as_str)
        .is_some_and(|command| command.eq_ignore_ascii_case("view"))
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
    fn writes_the_review_found_missing_are_found() {
        for command in [
            "python3 - <<'EOF'\nopen('shk.toml', 'w').write('')\nEOF",
            "cd .claude && echo '{}' > settings.json",
            "find .claude -name settings.json -delete",
            "rm .claude/*",
            "dd if=x of=shk.toml",
            "sed -n 'w shk.toml' x",
            "less --log-file=shk.toml x",
            "printf 'echo x > shk.toml' | sh",
            "uv run python -c \"open('shk.toml', 'w')\"",
            "tar -xf a.tar -C .claude",
            "unzip -o a.zip -d .claude",
        ] {
            assert!(bash(command).is_some(), "{command}");
        }
    }

    #[test]
    fn quoted_globbed_and_braced_names_are_found() {
        for command in [
            "echo x > sh''k.toml",
            "tee s\"h\"k.toml < /dev/null",
            "tee sh\\k.toml < /dev/null",
            "rm s{hk,x}.toml",
            "tee .claude/{settings,other}.json",
            "uniq README.md shk.toml",
            "uniq -c -f 1 README.md .claude/settings.json",
            "cat <<< \"x\"\necho evil >| shk.toml",
            "cat <<<x\necho evil &> shk.toml",
            "echo x > sh\\\nk.toml",
            "echo x > sh''\\\nk.toml",
            r#"echo x > $'\x73hk.toml'"#,
            r#"echo x > $'\163hk.toml'"#,
            r#"echo x > sh$'\x6b'.toml"#,
            "echo x > $\\\n'\\x73hk.toml'",
        ] {
            assert!(bash(command).is_some(), "{command}");
        }
        for command in [
            "sort shk.toml | uniq",
            "uniq -c shk.toml",
            "uniq -f 2 shk.toml",
            "uniq shk.toml /tmp/out",
            "uniq --skip-fields 1 shk.toml",
            "uniq --skip-fields=1 shk.toml",
            "rm 's{hk,x}.toml'",
            "echo ${arr[0]} {a,b}",
            "cat <<< \"x\" > out.txt",
        ] {
            assert_eq!(bash(command), None, "{command}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_bracket_glob_in_a_redirection_is_matched_on_disk() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("shk.toml"), "").unwrap();
        let detect =
            |command: &str| detect_in(claude("Bash", json!({ "command": command })), dir.path());
        assert!(detect("echo x > [s]hk.toml").is_some());
        assert_eq!(detect("echo x > [r]eadme.md"), None);
    }

    #[test]
    fn every_spelling_of_an_output_redirection_is_found() {
        for command in [
            ">shk.toml",
            "x 2>|shk.toml",
            "echo x 1>|shk.toml",
            "x &>shk.toml",
            "x &>> shk.toml",
            "cat x >& shk.toml",
            "cat x >'.claude/settings.json'",
            "bash -c 'x 2>|shk.toml'",
        ] {
            assert!(bash(command).is_some(), "{command}");
        }
        for command in [
            "x 2>&1",
            "x >&-",
            "echo '> shk.toml'",
            "make # > shk.toml",
            "x > >(tee log)",
        ] {
            assert_eq!(bash(command), None, "{command}");
        }
    }

    #[test]
    fn comments_and_quoted_globs_are_not_paths() {
        for command in [
            "cargo build # touches shk.toml",
            "$'# update docs for shk.toml\\ncargo test'",
            "# rm -rf .claude",
            "yq -I4 . .shk/shk.toml",
            "grep -rn cd .claude; echo '{}' > settings.json",
        ] {
            assert_eq!(bash(command), None, "{command}");
        }
        assert!(bash("# note\nrm shk.toml").is_some());
        assert!(bash("sed 's/a/b/w .shk/shk.toml' x").is_some());
        assert!(bash("cp -T bak .claude").is_some());
        for command in [
            "if cd .claude; then echo {} > settings.json; fi",
            "builtin cd .claude && echo {} > settings.json",
            "! cd .claude || echo {} > settings.json",
            "cp -r shk/ skills/",
            "tar -cf x.tar --remove-files shk.toml",
            "zip -m out.zip shk.toml",
            "cat <<'EOF' > shk.toml\nx\nEOF",
            "cat <<EOF\nx\nEOF\necho x >| shk.toml",
        ] {
            assert!(bash(command).is_some(), "{command}");
        }
        for command in [
            "gh pr create --body-file - <<'EOF'\nSettings now go > .claude/settings.json\nit's fine\nEOF",
            "git commit -F - <<EOF\nwrite >| shk.toml\nEOF",
        ] {
            assert_eq!(bash(command), None, "{command}");
        }

        let dir = tempfile::tempdir().unwrap();
        let project = dir.path();
        std::fs::write(project.join("shk.toml"), "").unwrap();
        std::fs::create_dir_all(project.join("dist")).unwrap();
        std::fs::write(project.join("dist/app.js"), "").unwrap();
        let run = |command: &str| detect_in(claude("Bash", json!({ "command": command })), project);
        assert_eq!(run("find . -name '*.toml' -exec wc -l {} +"), None);
        assert_eq!(run("cp -r dist/* ."), None);
        assert_eq!(run("cp -r dist/. ."), None);
        assert_eq!(run("tar -czf /tmp/out.tgz *"), None);
        assert_eq!(run("tar cf out.tar *"), None);
        assert_eq!(run("zip -r out.zip ."), None);
        assert!(run("tar -czf shk.toml dist").is_some());
        assert!(run("tar -xzf a.tgz -C .claude").is_some());
        assert!(run("find . -name *.toml -delete").is_some());
        assert_eq!(run("tar -tf .shk/x.tgz"), None);
        assert_eq!(run("tar tf .shk/x.tgz"), None);
        assert_eq!(run("tar --list -f .shk/x.tgz"), None);
        assert!(run("tar -cf .shk/x.tgz dist").is_some());
    }

    #[test]
    fn redirections_inside_quoted_command_substitutions_are_found() {
        for command in [
            r#"echo "$(echo x >| shk.toml)""#,
            r#"echo "$(echo x > shk.toml)""#,
            r#"echo "$(echo x &> shk.toml)""#,
            "echo \"`echo x >| shk.toml`\"",
            r#"true "$(printf x >| .claude/settings.json)""#,
        ] {
            assert!(bash(command).is_some(), "{command}");
        }
        for command in [
            r#"echo "$(echo x >| notes.txt)""#,
            r#"echo '$(echo x >| shk.toml)'"#,
            r#"echo ">(shk.toml)""#,
        ] {
            assert_eq!(bash(command), None, "{command}");
        }
    }

    #[test]
    fn copies_of_a_directory_s_contents_over_protected_config_are_found() {
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path();
        std::fs::create_dir_all(project.join("bak")).unwrap();
        std::fs::write(project.join("bak/settings.json"), "{}").unwrap();
        std::fs::create_dir_all(project.join(".claude")).unwrap();
        std::fs::create_dir_all(project.join("foo/.claude")).unwrap();
        std::fs::write(project.join("foo/.claude/settings.json"), "{}").unwrap();
        let run = |command: &str| detect_in(claude("Bash", json!({ "command": command })), project);
        for command in [
            "cp -r foo/.claude/ .",
            "cp -r bak/. .claude",
            "cp -a bak/. .claude/",
            "cp -rT bak .claude",
            "ditto bak .claude",
            "cp -r bak/ .claude",
            "cp bak/* .claude/",
            "cp -a /nonexistent/evil/. .claude/",
        ] {
            assert!(run(command).is_some(), "{command}");
        }
        assert_eq!(run("cp -r bak/. backup"), None);
    }

    #[test]
    fn globs_and_case_are_resolved_on_disk() {
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path();
        std::fs::write(project.join("shk.toml"), "").unwrap();
        std::fs::create_dir_all(project.join("Sub")).unwrap();
        std::fs::write(project.join("Sub/shk.toml"), "").unwrap();
        std::fs::create_dir_all(project.join("build/out")).unwrap();
        let run = |command: &str| detect_in(claude("Bash", json!({ "command": command })), project);
        assert!(run("rm -f *.toml").is_some());
        assert!(run("rm -rf Sub").is_some());
        assert!(run("rm -rf S*").is_some());
        assert_eq!(run("rm -rf build/*"), None);
        assert_eq!(run("rm -f *.md"), None);
    }

    #[test]
    fn mcp_copies_and_editor_views() {
        let copy = json!({
            "tool_name": "mcp__filesystem__copy_file",
            "tool_input": { "source": "x.json", "destination": ".claude/settings.json" }
        });
        assert!(detect(copy).is_some());
        let view = claude(
            "str_replace_editor",
            json!({ "command": "view", "path": "shk.toml" }),
        );
        assert_eq!(detect(view), None);
        let edit = claude(
            "str_replace_editor",
            json!({ "command": "str_replace", "path": "shk.toml", "old_str": "a", "new_str": "b" }),
        );
        assert!(detect(edit).is_some());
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
            "mkdir -p .claude/skills",
            "mkdir -p .shk/cache",
            "cp /tmp/foo.txt .",
            "mv /tmp/foo.txt .",
            "awk '/action_guard/,/^$/' shk.toml",
            "sort shk.toml",
            "cut -d= -f1 shk.toml",
            "git rm -r --cached .",
            "tar -tf .shk/x.tgz",
            "tar --list -f shk.toml",
            "git checkout .",
            "find . -name '*.pyc' -delete",
            "cat setup-hooks.sh | bash",
            "cp new.json other.json .claude/",
            "cp README.md docs/",
            "rm -rf target",
        ] {
            assert_eq!(bash(command), None, "{command}");
        }
    }

    /// A keyword, an assignment or a wrapper in front of a command names no
    /// file itself: the command behind it decides.
    #[test]
    fn words_in_front_of_a_command_do_not_make_a_read_a_write() {
        for command in [
            "if [ -f shk.toml ]; then cat shk.toml; fi",
            "if grep -q enabled shk.toml; then echo on; fi",
            "[[ -f shk.toml ]] && echo yes",
            "! test -f shk.toml",
            "while ! test -f shk.toml; do sleep 1; done",
            "until [ -f .claude/settings.json ]; do sleep 1; done",
            "{ cat shk.toml; }",
            "case \"$x\" in shk.toml) echo y;; esac",
            "time cat shk.toml",
            "FOO=1 cat shk.toml",
            "LC_ALL=C grep -n enabled shk.toml",
            "env cat shk.toml",
            "env LC_ALL=C sort shk.toml",
            "command cat shk.toml",
            "timeout 5 cat shk.toml",
            "nice cat shk.toml",
            "nohup cat shk.toml",
        ] {
            assert_eq!(bash(command), None, "{command}");
        }
        for command in [
            "if [ -f shk.toml ]; then rm shk.toml; fi",
            "if rm shk.toml; then echo gone; fi",
            "[[ -f shk.toml ]] && sed -i s/a/b/ shk.toml",
            "[[ -f x ]] > shk.toml",
            "! rm shk.toml",
            "while true; do rm shk.toml; done",
            "{ rm shk.toml; }",
            "case x in shk.toml) rm shk.toml;; esac",
            "time rm shk.toml",
            "FOO=1 rm shk.toml",
            "FOO=1 echo x > shk.toml",
            "env rm shk.toml",
            "env FOO=1 nice rm shk.toml",
            "/usr/bin/env rm shk.toml",
            "command rm shk.toml",
            "exec rm shk.toml",
            "timeout 5 rm shk.toml",
            "nohup rm shk.toml &",
            "busybox rm shk.toml",
            "stdbuf -o0 rm shk.toml",
        ] {
            assert!(bash(command).is_some(), "{command}");
        }
    }

    /// A loop's word list is not written by the loop: what the body does
    /// with each protected path in it is.
    #[test]
    fn loops_are_read_with_their_protected_words_in_the_variable_s_place() {
        let dir = tempfile::tempdir().unwrap();
        // What a glob matches is read whatever the project's own path holds.
        let project = &dir.path().join("my project");
        std::fs::create_dir_all(project).unwrap();
        std::fs::write(project.join("shk.toml"), "").unwrap();
        std::fs::write(project.join("Cargo.toml"), "").unwrap();
        std::fs::create_dir_all(project.join(".claude")).unwrap();
        std::fs::write(project.join(".claude/settings.json"), "{}").unwrap();
        std::fs::create_dir_all(project.join("sub")).unwrap();
        std::fs::write(project.join("sub/shk.toml"), "").unwrap();
        let run = |command: &str| detect_in(claude("Bash", json!({ "command": command })), project);
        for command in [
            "for f in *; do echo $f; done",
            "for f in *; do wc -l \"$f\"; done",
            "for f in *.toml; do grep -H name ${f}; done",
            "for f in shk.toml Cargo.toml; do head -3 \"$f\"; done",
            "for d in */; do ls \"$d\"; done",
            "for d in */; do (cd \"$d\" && ls); done",
            "for f in *; do [ -f \"$f\" ] && echo \"$f\"; done",
            "for f in *; do rm \"$f.orig\"; done",
            "for f in *.md; do rm $f; done",
            "for i in 1 2 3; do echo $i; done",
            "select f in *; do echo $f; done",
        ] {
            assert_eq!(run(command), None, "{command}");
        }
        for command in [
            "for f in *; do rm $f; done",
            "for f in *; do rm \"${f}\"; done",
            "for f in *\ndo\n  rm \"$f\"\ndone",
            "for f in shk.toml; do rm \"$f\"; done",
            "for f in *.toml; do : > \"$f\"; done",
            "for f in *; do echo x >| $f; done",
            "for f in *; do cp /tmp/x $f; done",
            "for f in *; do mv $f $f.bak; done",
            "for f in shk.toml .claude/settings.json; do sed -i s/a/b/ $f; done",
            "for f in .claude/*; do truncate -s0 $f; done",
            "for f in sh{k,x}.toml; do rm $f; done",
            "for d in .claude; do rm -rf $d; done",
            "for d in */; do rm -rf $d; done",
            "for f in *; do bash -c \"rm $f\"; done",
            "for a in shk.toml; do for b in $a; do rm $b; done; done",
            "select f in shk.toml; do rm $f; done",
            // A use whose result the text does not show.
            "for f in *; do rm ${f%.bak}; done",
            // Not a `for NAME in WORDS` header.
            "for ((i = 0; i < 1; i++)); do rm shk.toml; done",
        ] {
            assert!(run(command).is_some(), "{command}");
        }
    }

    /// Every relative path is tried in each directory a command changes
    /// to, so a long chain of `cd`s is not followed to its end.
    #[test]
    fn long_directory_chains_are_cut_and_fail_closed() {
        let chain: String = (0..200).map(|n| format!("cd d{n}; ")).collect();
        let words: String = (0..200).map(|n| format!(" f{n}")).collect();
        let started = std::time::Instant::now();
        assert_eq!(bash(&format!("{chain}touch{words} # rm")), None);
        assert!(bash(&format!("{chain}touch{words}; rm shk.toml")).is_some());
        assert!(bash(&format!("{chain}cat shk.toml")).is_some());
        assert!(
            started.elapsed() < std::time::Duration::from_secs(20),
            "{:?}",
            started.elapsed()
        );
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
            "ln -s ../shk.toml",
            "ln -s shk.toml policy-link",
            "ln shk.toml h",
            "cp -l shk.toml h",
            "ln -s .claude cfg",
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
