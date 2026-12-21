use crate::safety;
use anyhow::{Context, Result, bail};
use std::path::{Path, PathBuf};

const SKILL_NAME: &str = "shk";
const SKILL_CONTENT: &str = include_str!("../skills/shk.md");

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SkillTool {
    ClaudeCode,
    Codex,
    Cursor,
    Copilot,
    Antigravity,
    Grok,
    Opencode,
    Windsurf,
    All,
}

pub struct SkillsInstallArgs {
    pub tool: Option<SkillTool>,
    pub global: bool,
    pub dry_run: bool,
    pub force: bool,
}

pub struct SkillStatus {
    pub label: &'static str,
    pub path: Option<PathBuf>,
    pub installed: bool,
}

/// What to do with a skill file that already exists at a destination.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ExistingSkill {
    /// Fail before writing anything (`shk skills install`).
    Refuse,
    /// Replace it (`--force`).
    Overwrite,
    /// Leave it alone and report it (`shk init` re-runs).
    Keep,
}

struct InstallPlan {
    tool: SkillTool,
    dest: PathBuf,
    /// Existing pre-0.3.18 flat skill file superseded by `dest`; removed on install.
    legacy: Option<PathBuf>,
}

pub fn install(args: SkillsInstallArgs) -> Result<()> {
    let root = std::env::current_dir().context("current directory")?;
    for line in install_for(&root, args)? {
        println!("{line}");
    }
    Ok(())
}

pub(crate) fn selected_tools(tool: SkillTool) -> Vec<SkillTool> {
    match tool {
        // Codex, Cursor, and Antigravity all read the open agent skills
        // directory (`.agents/skills/`) at project level; Antigravity is listed
        // separately because its global directory is `~/.gemini/config/skills/`.
        // Copilot reads `.github/skills/` at project level and `~/.copilot/skills/`.
        // OpenCode reads `.agents/skills/` and `~/.agents/skills/` too.
        // Duplicate destinations are collapsed in `install_for`.
        SkillTool::All => vec![
            SkillTool::ClaudeCode,
            SkillTool::Codex,
            SkillTool::Cursor,
            SkillTool::Copilot,
            SkillTool::Antigravity,
            SkillTool::Grok,
            SkillTool::Opencode,
            SkillTool::Windsurf,
        ],
        t => vec![t],
    }
}

fn ensure_no_existing_destinations(plans: &[InstallPlan]) -> Result<()> {
    if let Some(plan) = plans.iter().find(|plan| plan.dest.exists()) {
        bail!(
            "{} already exists - use --force to overwrite",
            plan.dest.display()
        );
    }
    Ok(())
}

pub fn list() -> Result<()> {
    println!("Available skills:");
    println!("  {SKILL_NAME}  ({} bytes embedded)", SKILL_CONTENT.len());
    Ok(())
}

pub fn status() -> Result<()> {
    println!("shk skill status:");
    for entry in status_entries() {
        print_status_line(entry.label, entry.path.as_deref());
    }
    Ok(())
}

pub fn status_entries_for(root: &Path) -> Vec<SkillStatus> {
    let tools = [
        ("claude-code (project)", SkillTool::ClaudeCode, false),
        ("claude-code (global)", SkillTool::ClaudeCode, true),
        (
            "codex/cursor/antigravity/opencode (project)",
            SkillTool::Codex,
            false,
        ),
        ("codex/cursor/opencode (global)", SkillTool::Codex, true),
        ("copilot (project)", SkillTool::Copilot, false),
        ("copilot (global)", SkillTool::Copilot, true),
        ("antigravity (global)", SkillTool::Antigravity, true),
        ("grok (project)", SkillTool::Grok, false),
        ("grok (global)", SkillTool::Grok, true),
        ("windsurf (project)", SkillTool::Windsurf, false),
        ("windsurf (global)", SkillTool::Windsurf, true),
    ];

    tools
        .into_iter()
        .map(|(label, tool, global)| {
            match resolve_base_for(root, global).and_then(|base| dest_path_for(&base, tool, global))
            {
                Ok(path) => SkillStatus {
                    label,
                    installed: path.exists(),
                    path: Some(path),
                },
                Err(_) => SkillStatus {
                    label,
                    installed: false,
                    path: None,
                },
            }
        })
        .collect()
}

pub fn install_for(root: &Path, args: SkillsInstallArgs) -> Result<Vec<String>> {
    install_selected_tools_for(
        root,
        &selected_tools(args.tool.unwrap_or(SkillTool::All)),
        args.global,
        args.dry_run,
        if args.force {
            ExistingSkill::Overwrite
        } else {
            ExistingSkill::Refuse
        },
    )
}

pub(crate) fn install_selected_tools_for(
    root: &Path,
    tools: &[SkillTool],
    global: bool,
    dry_run: bool,
    existing: ExistingSkill,
) -> Result<Vec<String>> {
    let mut plans = tools
        .iter()
        .copied()
        .map(|tool| {
            let base = resolve_base_for(root, global)?;
            Ok(InstallPlan {
                legacy: legacy_path_for(&base, tool).filter(|path| path.exists()),
                dest: dest_path_for(&base, tool, global)?,
                tool,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    // Tools sharing a destination (e.g. Codex and Antigravity both use
    // `.agents/skills/` at project level) collapse into a single write.
    let mut seen_dests = std::collections::HashSet::new();
    plans.retain(|plan| seen_dests.insert(plan.dest.clone()));

    if !dry_run && existing == ExistingSkill::Refuse {
        ensure_no_existing_destinations(&plans)?;
    }

    let mut details = Vec::new();
    for plan in &plans {
        if dry_run {
            details.push(format!(
                "[dry-run] would write {} skill to {} ({} bytes)",
                plan.tool.label(),
                plan.dest.display(),
                SKILL_CONTENT.len()
            ));
            if let Some(legacy) = &plan.legacy {
                details.push(format!(
                    "[dry-run] would remove legacy {} skill file {}",
                    plan.tool.label(),
                    legacy.display()
                ));
            }
            continue;
        }

        if existing == ExistingSkill::Keep && plan.dest.exists() {
            let up_to_date =
                std::fs::read(&plan.dest).is_ok_and(|bytes| bytes == SKILL_CONTENT.as_bytes());
            details.push(if up_to_date {
                format!(
                    "{} skill already up to date -> {}",
                    plan.tool.label(),
                    plan.dest.display()
                )
            } else {
                format!(
                    "Skipped {} skill: {} differs from the bundled skill (run `shk skills install --force` to replace it)",
                    plan.tool.label(),
                    plan.dest.display()
                )
            });
            continue;
        }

        let base = resolve_base_for(root, global)?;
        safety::ensure_write_path_within(&base, &plan.dest)?;
        if let Some(legacy) = &plan.legacy {
            safety::ensure_write_path_within(&base, legacy)?;
        }

        let parent = plan.dest.parent().expect("destination has parent");
        std::fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
        crate::fs_atomic::write_atomic(&plan.dest, SKILL_CONTENT.as_bytes())
            .with_context(|| format!("write {}", plan.dest.display()))?;
        details.push(format!(
            "Installed {} skill -> {}",
            plan.tool.label(),
            plan.dest.display()
        ));
        if let Some(legacy) = &plan.legacy {
            std::fs::remove_file(legacy).with_context(|| format!("remove {}", legacy.display()))?;
            details.push(format!(
                "Removed legacy {} skill file {}",
                plan.tool.label(),
                legacy.display()
            ));
        }
    }
    Ok(details)
}

pub fn status_entries() -> Vec<SkillStatus> {
    status_entries_for(&std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")))
}

fn print_status_line(label: &str, path: Option<&Path>) {
    match path {
        Some(p) if p.exists() => println!("  {label}  installed  ({})", p.display()),
        Some(p) => println!("  {label}  not installed  ({})", p.display()),
        None => println!("  {label}  unavailable"),
    }
}

fn resolve_base_for(root: &Path, global: bool) -> Result<PathBuf> {
    if global {
        dirs::home_dir().context("home directory not found")
    } else {
        Ok(root.to_path_buf())
    }
}

fn dest_path_for(base: &Path, tool: SkillTool, global: bool) -> Result<PathBuf> {
    Ok(match tool {
        SkillTool::ClaudeCode => base
            .join(".claude")
            .join("skills")
            .join(SKILL_NAME)
            .join("SKILL.md"),
        // OpenCode reads `.agents/skills/` and `~/.agents/skills/` alongside
        // its own `.opencode/skills/` directories, so it shares this destination.
        SkillTool::Codex | SkillTool::Cursor | SkillTool::Opencode => base
            .join(".agents")
            .join("skills")
            .join(SKILL_NAME)
            .join("SKILL.md"),
        SkillTool::Copilot => {
            let dir = if global { ".copilot" } else { ".github" };
            base.join(dir)
                .join("skills")
                .join(SKILL_NAME)
                .join("SKILL.md")
        }
        // Antigravity reads workspace `.agents/skills/` but its global skills
        // directory is `~/.gemini/config/skills/`.
        SkillTool::Antigravity if global => base
            .join(".gemini")
            .join("config")
            .join("skills")
            .join(SKILL_NAME)
            .join("SKILL.md"),
        SkillTool::Antigravity => base
            .join(".agents")
            .join("skills")
            .join(SKILL_NAME)
            .join("SKILL.md"),
        // Grok Build reads `.grok/skills/` and `~/.grok/skills/`.
        SkillTool::Grok => base
            .join(".grok")
            .join("skills")
            .join(SKILL_NAME)
            .join("SKILL.md"),
        // Cascade (Windsurf) reads workspace `.windsurf/skills/`
        // and user-level `~/.codeium/windsurf/skills/`.
        SkillTool::Windsurf if global => base
            .join(".codeium")
            .join("windsurf")
            .join("skills")
            .join(SKILL_NAME)
            .join("SKILL.md"),
        SkillTool::Windsurf => base
            .join(".windsurf")
            .join("skills")
            .join(SKILL_NAME)
            .join("SKILL.md"),
        SkillTool::All => unreachable!("All is resolved before dest_path"),
    })
}

// shk <= 0.3.17 wrote the Claude Code skill as a flat `.claude/skills/shk.md`,
// a layout Claude Code never loads; installs replace it with the directory form.
fn legacy_path_for(base: &Path, tool: SkillTool) -> Option<PathBuf> {
    match tool {
        SkillTool::ClaudeCode => Some(
            base.join(".claude")
                .join("skills")
                .join(format!("{SKILL_NAME}.md")),
        ),
        _ => None,
    }
}

impl SkillTool {
    fn label(self) -> &'static str {
        match self {
            Self::ClaudeCode => "claude-code",
            Self::Codex => "codex/cursor",
            Self::Cursor => "cursor",
            Self::Copilot => "copilot",
            Self::Antigravity => "antigravity",
            Self::Grok => "grok",
            Self::Opencode => "opencode",
            Self::Windsurf => "windsurf",
            Self::All => "all",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_selection_includes_every_supported_skill_tool() {
        assert_eq!(
            selected_tools(SkillTool::All),
            vec![
                SkillTool::ClaudeCode,
                SkillTool::Codex,
                SkillTool::Cursor,
                SkillTool::Copilot,
                SkillTool::Antigravity,
                SkillTool::Grok,
                SkillTool::Opencode,
                SkillTool::Windsurf,
            ]
        );
    }

    #[test]
    fn every_skill_destination_is_protected_config() {
        let base = Path::new("/home/me/project");
        for tool in selected_tools(SkillTool::All) {
            for global in [false, true] {
                let path = dest_path_for(base, tool, global).unwrap();
                assert!(
                    shk_integrations::is_protected_config_path(&path.to_string_lossy()),
                    "{}",
                    path.display()
                );
            }
        }
    }

    #[test]
    fn all_install_collapses_shared_skill_destinations() {
        let dir = tempfile::tempdir().unwrap();

        let details = install_for(
            dir.path(),
            SkillsInstallArgs {
                tool: Some(SkillTool::All),
                global: false,
                dry_run: true,
                force: false,
            },
        )
        .unwrap();
        let normalized_details: Vec<String> =
            details.iter().map(|line| line.replace('\\', "/")).collect();

        assert!(
            normalized_details
                .iter()
                .any(|line| line.contains(".agents/skills/shk/SKILL.md")),
            "{details:?}"
        );
        assert_eq!(
            normalized_details
                .iter()
                .filter(|line| line.contains(".agents/skills/shk/SKILL.md"))
                .count(),
            1,
            "Codex, Cursor, Antigravity, and OpenCode should share one project destination: {details:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn project_install_rejects_symlinked_skill_directory() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(outside.path(), root.path().join(".agents")).unwrap();

        let err = install_selected_tools_for(
            root.path(),
            &[SkillTool::Codex],
            false,
            false,
            ExistingSkill::Overwrite,
        )
        .unwrap_err();

        assert!(err.to_string().contains("symbolic link"), "{err}");
        assert!(!outside.path().join("skills/shk/SKILL.md").exists());
    }
}
