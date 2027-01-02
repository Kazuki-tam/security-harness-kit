use crate::args::{
    DotenvxDeleteArgs, DotenvxRunArgs, EnvDecryptArgs, EnvEncryptArgs, EnvKeyDeleteArgs,
    EnvKeyExportArgs, EnvKeyImportArgs, EnvKeyMigrateArgs, EnvRunArgs,
};
#[cfg(unix)]
use crate::env_redact::reraise;
use crate::env_redact::{
    MIN_REDACT_LEN, OutputContext, RedactionSet, effective_setting, notice, plan_streams,
    run_redacted,
};
use crate::env_store::{
    EnvStores, ProjectIdentity, SecretStore, open_env_stores, open_pseudonymize_store,
    with_secret_store_lock,
};
use crate::exit::CliExit;
use crate::{fs_atomic, safety};
use anyhow::{Context, Result, anyhow, bail, ensure};
use dialoguer::Password;
use dotenvx::{Keypair, decrypt as dotenvx_decrypt, encrypt as dotenvx_encrypt};
use serde::{Deserialize, Serialize};
use shk_core::policy::{Policy, SecretStoreBackend};
use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use tempfile::NamedTempFile;
use zeroize::{Zeroize, Zeroizing};

const PRIVATE_KEY_PREFIX: &str = "DOTENV_PRIVATE_KEY";
const DOTENV_PUBLIC_KEY_PREFIX: &str = "DOTENV_PUBLIC_KEY";
const DOTENV_ENCRYPTED_PREFIX: &str = "encrypted:";
const MAX_MIGRATION_CANDIDATE_BYTES: u64 = 1024 * 1024;
const SHK_NATIVE_ENV_HEADER_START: &str =
    "#/----------------------[SHK_NATIVE_ENV]----------------------/";
const SHK_NATIVE_ENV_HEADER_BODY: &str =
    "#/ encrypted dotenv values managed by shk native env           /";
const SHK_NATIVE_ENV_HEADER_END: &str =
    "#/------------------------------------------------------------/";
const DOTENV_PUBLIC_KEY_HEADER_START: &str =
    "#/-------------------[DOTENV_PUBLIC_KEY]--------------------/";
const SHK_PUBLIC_KEY_HEADER_BODY: &str =
    "#/           public key for shk native env encryption       /";
const SHK_PUBLIC_KEY_HEADER_DETAIL: &str =
    "#/       private key is stored in the OS credential store   /";
const SHK_PUBLIC_KEY_HEADER_END: &str =
    "#/----------------------------------------------------------/";
const LEGACY_DOTENV_PUBLIC_KEY_HEADER_BODY: &str =
    "#/            public-key encryption for .env files          /";
const LEGACY_DOTENV_PUBLIC_KEY_HEADER_LINK: &str =
    "#/       [how it works](https://dotenvx.com/encryption)     /";
const SHK_NATIVE_ENV_HEADER_LINES: [&str; 3] = [
    SHK_NATIVE_ENV_HEADER_START,
    SHK_NATIVE_ENV_HEADER_BODY,
    SHK_NATIVE_ENV_HEADER_END,
];
const SHK_PUBLIC_KEY_HEADER_LINES: [&str; 4] = [
    DOTENV_PUBLIC_KEY_HEADER_START,
    SHK_PUBLIC_KEY_HEADER_BODY,
    SHK_PUBLIC_KEY_HEADER_DETAIL,
    SHK_PUBLIC_KEY_HEADER_END,
];
const LEGACY_DOTENV_PUBLIC_KEY_HEADER_LINES: [&str; 4] = [
    DOTENV_PUBLIC_KEY_HEADER_START,
    LEGACY_DOTENV_PUBLIC_KEY_HEADER_BODY,
    LEGACY_DOTENV_PUBLIC_KEY_HEADER_LINK,
    SHK_PUBLIC_KEY_HEADER_END,
];

#[derive(Deserialize, Serialize)]
struct NativeEnvKeyMaterial {
    public_key: String,
    private_key: String,
}

impl Drop for NativeEnvKeyMaterial {
    fn drop(&mut self) {
        self.private_key.zeroize();
    }
}

type EnvStoreOpener<'a> = &'a dyn Fn(&ProjectIdentity, &Policy) -> Result<EnvStores>;
type PseudonymizeStoreOpener<'a> =
    &'a dyn Fn(&ProjectIdentity, &Policy) -> Result<(Box<dyn SecretStore>, SecretStoreBackend)>;

fn load_env_context_with(
    cwd: &Path,
    open_stores: EnvStoreOpener<'_>,
) -> Result<(PathBuf, ProjectIdentity, EnvStores)> {
    let (project_root, project) = load_env_project(cwd)?;
    let (policy, _) = Policy::load_from_dir(&project_root)?;
    let stores = open_stores(&project, &policy)?;
    Ok((project_root, project, stores))
}

fn load_env_project(cwd: &Path) -> Result<(PathBuf, ProjectIdentity)> {
    let project_root = project_root(cwd)?;
    let (policy, _) = Policy::load_from_dir(&project_root)?;
    let project = ProjectIdentity::from_root_and_policy(project_root.clone(), &policy);
    Ok((project_root, project))
}

fn credential_store_label(stores: &EnvStores) -> &'static str {
    match stores.backend {
        SecretStoreBackend::Keyring => "OS credential store",
        SecretStoreBackend::OnePassword => "1Password vault",
    }
}

pub fn dotenvx_import_keys(cwd: &Path, file: &Path) -> Result<()> {
    dotenvx_import_keys_with(cwd, file, &open_env_stores)
}

fn dotenvx_import_keys_with(
    cwd: &Path,
    file: &Path,
    open_stores: EnvStoreOpener<'_>,
) -> Result<()> {
    let (_project_root, project, stores) = load_env_context_with(cwd, open_stores)?;
    let body = Zeroizing::new(
        std::fs::read_to_string(file).with_context(|| format!("read {}", file.display()))?,
    );
    let entries = parse_dotenvx_keys(&body)?;
    if entries.is_empty() {
        bail!("no DOTENV_PRIVATE_KEY* entries found in {}", file.display());
    }
    let imported = entries.len();

    with_secret_store_lock(&project, "env-project", || {
        dotenvx_import_keys_with_store(
            stores.dotenvx.as_ref(),
            stores.native.as_ref(),
            &project,
            entries,
        )
    })?;

    println!(
        "Imported {imported} dotenvx private key(s) into the {}",
        credential_store_label(&stores)
    );
    println!("Raw key values were not printed.");
    Ok(())
}

pub fn encrypt(cwd: &Path, args: EnvEncryptArgs) -> Result<()> {
    encrypt_with(cwd, args, &open_env_stores)
}

fn encrypt_with(cwd: &Path, args: EnvEncryptArgs, open_stores: EnvStoreOpener<'_>) -> Result<()> {
    ensure_regular_env_encrypt_input(&args.file)?;
    let (_project_root, project, stores) = load_env_context_with(cwd, open_stores)?;
    let private_key_name = env_key_name(args.key.as_ref(), &args.env)?;
    if args.remove_source {
        ensure!(
            !args.in_place,
            "--remove-source cannot be combined with --in-place"
        );
    }
    let output = env_encrypt_output_path(&args)?;
    if args.remove_source {
        ensure_remove_source_output_differs(cwd, &args.file, output)?;
    }
    with_secret_store_lock(&project, "env-project", || {
        encrypt_env_file_with_stores(
            stores.native.as_ref(),
            stores.dotenvx.as_ref(),
            &project,
            &private_key_name,
            &args.file,
            output,
            args.force || args.in_place,
        )?;
        println!(
            "Encrypted {} to {} with {private_key_name}",
            args.file.display(),
            output.display()
        );
        println!(
            "Public key was written to the env file; private key was stored in the {} and was not printed.",
            credential_store_label(&stores)
        );
        if args.remove_source {
            std::fs::remove_file(&args.file)
                .with_context(|| format!("remove source {}", args.file.display()))?;
            println!("Removed plaintext source {}", args.file.display());
        }
        Ok(())
    })
}

pub fn decrypt(cwd: &Path, args: EnvDecryptArgs) -> Result<()> {
    decrypt_with(cwd, args, &open_env_stores)
}

fn decrypt_with(cwd: &Path, args: EnvDecryptArgs, open_stores: EnvStoreOpener<'_>) -> Result<()> {
    let output = &args.output;
    let (_project_root, project, stores) = load_env_context_with(cwd, open_stores)?;
    let private_key_name = env_key_name(args.key.as_ref(), &args.env)?;
    let body = std::fs::read_to_string(&args.file)
        .with_context(|| format!("read {}", args.file.display()))?;
    let mut key_material = read_or_adopt_env_key_material(
        stores.native.as_ref(),
        stores.dotenvx.as_ref(),
        &project,
        &private_key_name,
    )?
    .ok_or_else(|| {
        anyhow!(
            "no stored {private_key_name}; run `shk env encrypt` or `shk env dotenvx import-keys .env.keys` first"
        )
    })?;
    let plaintext = decrypt_dotenv_body(&body, &key_material.private_key)?;
    key_material.private_key.zeroize();
    write_output(output, &plaintext, args.force)?;
    drop(plaintext);
    println!(
        "Decrypted {} to {} with {}",
        args.file.display(),
        output.display(),
        private_key_name
    );
    Ok(())
}

pub fn run(cwd: &Path, args: EnvRunArgs) -> Result<()> {
    run_with(cwd, args, &open_env_stores)
}

fn run_with(cwd: &Path, args: EnvRunArgs, open_stores: EnvStoreOpener<'_>) -> Result<()> {
    run_with_output(
        cwd,
        args,
        open_stores,
        OutputContext::detect(),
        Box::new(std::io::stdout()),
        Box::new(std::io::stderr()),
    )
}

/// `run_with`, with the facts about this process's output and the writers
/// that receive the command's redacted output passed in.
fn run_with_output(
    cwd: &Path,
    args: EnvRunArgs,
    open_stores: EnvStoreOpener<'_>,
    output: OutputContext,
    stdout: Box<dyn Write + Send>,
    stderr: Box<dyn Write + Send>,
) -> Result<()> {
    let (project_root, project, stores) = load_env_context_with(cwd, open_stores)?;
    let (policy, _) = Policy::load_from_dir(&project_root)?;
    // Before any key is read: a mistyped setting fails early.
    let setting = effective_setting(args.redact, args.no_redact, || policy.env_redact_output())?;
    let mut key_materials = read_native_env_run_keys(
        stores.native.as_ref(),
        stores.dotenvx.as_ref(),
        &project,
        &args,
    )?;
    let (mut cmd, encrypted_values) = build_native_env_run_command(cwd, &args, &key_materials)?;
    for key in &mut key_materials {
        key.private_key.zeroize();
    }

    if args.no_redact {
        notice(format_args!(
            "output redaction is off (--no-redact); decrypted values can appear in the command's output"
        ));
    }
    let plan = plan_streams(setting, output);
    let redaction = RedactionSet::new(encrypted_values);
    // Not into stderr that a script captures or compares; an agent is told,
    // since these values reach its context.
    if plan.any()
        && redaction.skipped_short() > 0
        && (output.stderr_is_terminal || output.agent_detected)
    {
        notice(format_args!(
            "{} encrypted value(s) shorter than {MIN_REDACT_LEN} bytes are not redacted",
            redaction.skipped_short()
        ));
    }

    let context = || format!("run `{}`", args.command.join(" "));
    let status = if plan.any() && !redaction.is_empty() {
        let exit = run_redacted(cmd, std::sync::Arc::new(redaction), plan, stdout, stderr)
            .with_context(context)?;
        // `shk` outlived a SIGINT / SIGTERM to let the command finish; end
        // the way the command did, as `shk` would have without redaction.
        // Output that is data for a file or another program has changed:
        // say so, since nothing else marks the run as different.
        if exit.replaced > 0 {
            notice(format_args!(
                "replaced {} occurrence(s) of encrypted values in the command's output with [REDACTED:<KEY>]",
                exit.replaced
            ));
        }
        #[cfg(unix)]
        if let Some(signal) = exit.signal_to_reraise() {
            reraise(signal);
        }
        exit.status
    } else {
        cmd.status().with_context(context)?
    };
    if !status.success() {
        return Err(CliExit::silent(status.code().unwrap_or(2)).into());
    }
    Ok(())
}

pub fn key_import(cwd: &Path, args: EnvKeyImportArgs) -> Result<()> {
    key_import_with(cwd, args, std::io::stdin(), &open_env_stores)
}

fn key_import_with(
    cwd: &Path,
    args: EnvKeyImportArgs,
    stdin: impl Read,
    open_stores: EnvStoreOpener<'_>,
) -> Result<()> {
    let (_project_root, project, stores) = load_env_context_with(cwd, open_stores)?;
    let private_key_name = env_key_name(args.key.as_ref(), &args.env)?;
    let mut private_key = read_private_key_for_import(&private_key_name, args.stdin, stdin)?;
    let result = import_native_env_key_with_store(
        stores.native.as_ref(),
        &project,
        &private_key_name,
        &private_key,
        args.force,
    );
    private_key.zeroize();
    result?;

    println!(
        "Imported {private_key_name} into the shk native {} for {}",
        credential_store_label(&stores),
        project.root.display()
    );
    println!("Raw key value was not printed.");
    Ok(())
}

pub fn key_list(cwd: &Path) -> Result<()> {
    key_list_with(cwd, &open_env_stores)
}

fn key_list_with(cwd: &Path, open_stores: EnvStoreOpener<'_>) -> Result<()> {
    let (_project_root, project, stores) = load_env_context_with(cwd, open_stores)?;
    let index = stores.native.list_keys(&project)?;
    if index.is_empty() {
        println!(
            "native env: no indexed private keys for {}",
            project.root.display()
        );
        println!(
            "Keys created by older versions can still be removed with `shk env key delete --key <DOTENV_PRIVATE_KEY*>`."
        );
    } else {
        println!("native env private keys for {}:", project.root.display());
        for key in index {
            println!("  - {key}");
        }
    }
    print_unindexed_keys(stores.native.as_ref(), &project)
}

/// Shows stored keys that the index lacks. They may still be in use: native
/// commands read a key by its name.
fn print_unindexed_keys(store: &dyn SecretStore, project: &ProjectIdentity) -> Result<()> {
    let keys = unindexed_keys(store, project)?;
    if !keys.is_empty() {
        println!("Also stored, but missing from the index:");
        for key in keys {
            println!("  - {key}");
        }
        println!("They may still be in use. `--all` deletes them too; `--key` deletes only one.");
    }
    Ok(())
}

fn unindexed_keys(store: &dyn SecretStore, project: &ProjectIdentity) -> Result<BTreeSet<String>> {
    let mut keys = store.list_unindexed_keys(project)?;
    keys.retain(|key| is_dotenvx_private_key_name(key));
    Ok(keys)
}

pub fn key_delete(cwd: &Path, args: EnvKeyDeleteArgs) -> Result<()> {
    key_delete_with(cwd, args, &open_env_stores)
}

fn key_delete_with(
    cwd: &Path,
    args: EnvKeyDeleteArgs,
    open_stores: EnvStoreOpener<'_>,
) -> Result<()> {
    let (_project_root, project, stores) = load_env_context_with(cwd, open_stores)?;
    with_secret_store_lock(&project, "env-project", || {
        key_delete_with_store(
            stores.native.as_ref(),
            stores.dotenvx.as_ref(),
            &project,
            args,
        )
    })
}

pub fn key_migrate(cwd: &Path, args: EnvKeyMigrateArgs) -> Result<()> {
    key_migrate_with(cwd, args, &open_env_stores, &open_pseudonymize_store)
}

fn key_migrate_with(
    cwd: &Path,
    args: EnvKeyMigrateArgs,
    open_env: EnvStoreOpener<'_>,
    open_pseudonymize: PseudonymizeStoreOpener<'_>,
) -> Result<()> {
    let (project_root, project) = load_env_project(cwd)?;
    let lock_project = project.clone();
    with_secret_store_lock(&lock_project, "env-project", move || {
        // The pseudonymize key moves with the others, so no pseudonymize run
        // may read or create one in between.
        let operation_project = project.clone();
        with_secret_store_lock(
            &operation_project,
            crate::commands::pseudonymize::OPERATION_LOCK,
            move || key_migrate_locked(project_root, project, args, open_env, open_pseudonymize),
        )
    })
}

fn key_migrate_locked(
    project_root: PathBuf,
    project: ProjectIdentity,
    args: EnvKeyMigrateArgs,
    open_env: EnvStoreOpener<'_>,
    open_pseudonymize: PseudonymizeStoreOpener<'_>,
) -> Result<()> {
    let (policy, policy_path) = Policy::load_from_dir(&project_root)?;
    let to_backend = args.to;
    let source_backend = policy
        .env
        .secret_store
        .parse()
        .map_err(anyhow::Error::msg)?;

    if source_backend == to_backend {
        bail!(
            "env.secret_store is already \"{}\"; choose the other backend with --to",
            args.to
        );
    }
    let mut target_policy = policy.clone();
    target_policy.env.secret_store = to_backend.as_config_value().to_string();
    target_policy.validate_env_config(&project_root)?;

    let source_stores = open_env(&project, &policy)?;
    let target_stores = open_env(&project, &target_policy)?;
    // The pseudonymize key follows `env.secret_store` too. Left behind, the
    // next pseudonymize run would find no key in the new backend and create
    // another one: tokens would stop matching earlier output and existing
    // restore maps could no longer be decrypted.
    let (source_pseudonymize, _) = open_pseudonymize(&project, &policy)?;
    let (target_pseudonymize, _) = open_pseudonymize(&project, &target_policy)?;
    // Planned before anything is written, so a conflict stops the migration
    // with both backends untouched.
    let pseudonymize = plan_pseudonymize_migration(
        source_pseudonymize.as_ref(),
        target_pseudonymize.as_ref(),
        &project,
    )?;

    let migration = copy_keys_between_stores(
        &project_root,
        &project,
        source_stores.native.as_ref(),
        source_stores.dotenvx.as_ref(),
        target_stores.native.as_ref(),
        target_stores.dotenvx.as_ref(),
    )?;
    if pseudonymize.is_empty() {
        ensure_migration_has_keys(&migration, source_backend, to_backend)?;
    }
    let rollback_env_keys = || {
        rollback_migration_copy(
            &migration,
            &project,
            target_stores.native.as_ref(),
            target_stores.dotenvx.as_ref(),
        )
    };
    let pseudonymize_applied = match apply_store_migration(
        PSEUDONYMIZE_STORE_NAME,
        target_pseudonymize.as_ref(),
        &project,
        &pseudonymize,
    ) {
        Ok(applied) => applied,
        Err(err) => return migration_error_with_rollback(err, rollback_env_keys()),
    };
    let migrated = migration.migrated() + pseudonymize_applied.len();
    let found = migration.found() + pseudonymize.len();

    if migrated == 0 {
        println!(
            "All {found} key(s) already exist in the {} backend with matching values",
            to_backend.as_config_value()
        );
    } else {
        println!(
            "Migrated {migrated} key(s) from {} to {}",
            source_backend.as_config_value(),
            to_backend.as_config_value()
        );
    }

    if let Some(path) = policy_path {
        let update_result = safety::ensure_write_path_within(&project_root, &path)
            .and_then(|()| update_policy_secret_store(&path, to_backend.as_config_value()));
        if let Err(err) = update_result {
            if migrated > 0 {
                let pseudonymize_rollback = rollback_store_migration(
                    target_pseudonymize.as_ref(),
                    &project,
                    &pseudonymize,
                    &pseudonymize_applied,
                );
                let rollback = finish_rollback(
                    [pseudonymize_rollback, rollback_env_keys()]
                        .into_iter()
                        .filter_map(Result::err)
                        .collect(),
                );
                return migration_error_with_rollback(
                    err.context("update shk.toml after copying destination keys"),
                    rollback,
                );
            }
            return Err(err.context("update shk.toml after migration"));
        }
        println!(
            "Updated {} to set env.secret_store = \"{}\"",
            path.display(),
            args.to
        );
    } else {
        println!(
            "Create shk.toml with env.secret_store = \"{}\" so env commands use the destination backend",
            args.to
        );
    }

    Ok(())
}

struct MigrationCopy {
    native: Vec<MigrationEntry>,
    dotenvx: Vec<MigrationEntry>,
    native_applied: Vec<usize>,
    dotenvx_applied: Vec<usize>,
}

impl std::fmt::Debug for MigrationCopy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MigrationCopy")
            .field("found", &self.found())
            .field("migrated", &self.migrated())
            .finish()
    }
}

impl MigrationCopy {
    fn found(&self) -> usize {
        self.native.len() + self.dotenvx.len()
    }

    fn migrated(&self) -> usize {
        self.native_applied.len() + self.dotenvx_applied.len()
    }
}

fn ensure_migration_has_keys(
    migration: &MigrationCopy,
    source_backend: SecretStoreBackend,
    target_backend: SecretStoreBackend,
) -> Result<()> {
    if migration.found() == 0 {
        bail!(
            "no keys found in the {} backend to migrate to {}; env.secret_store was not changed",
            source_backend.as_config_value(),
            target_backend.as_config_value()
        );
    }
    Ok(())
}

struct MigrationEntry {
    key: String,
    source_value: Zeroizing<String>,
    needs_write: bool,
}

const PSEUDONYMIZE_STORE_NAME: &str = "pseudonymize";

/// What copying the project's pseudonymize key from one backend to the other
/// involves: nothing when there is no key, an error when the destination
/// already holds a different one.
fn plan_pseudonymize_migration(
    from: &dyn SecretStore,
    to: &dyn SecretStore,
    project: &ProjectIdentity,
) -> Result<Vec<MigrationEntry>> {
    let item = BTreeSet::from([crate::commands::pseudonymize::STORE_ITEM.to_string()]);
    plan_store_migration(PSEUDONYMIZE_STORE_NAME, from, to, project, &item)
}

fn copy_keys_between_stores(
    project_root: &Path,
    project: &ProjectIdentity,
    from_native: &dyn SecretStore,
    from_dotenvx: &dyn SecretStore,
    to_native: &dyn SecretStore,
    to_dotenvx: &dyn SecretStore,
) -> Result<MigrationCopy> {
    let candidates = discover_private_key_candidates(project_root)?;
    let native = plan_store_migration("native env", from_native, to_native, project, &candidates)?;
    let dotenvx = plan_store_migration("dotenvx", from_dotenvx, to_dotenvx, project, &candidates)?;

    let native_applied = apply_store_migration("native env", to_native, project, &native)?;
    let dotenvx_applied = match apply_store_migration("dotenvx", to_dotenvx, project, &dotenvx) {
        Ok(applied) => applied,
        Err(err) => {
            let rollback = rollback_store_migration(to_native, project, &native, &native_applied);
            return migration_error_with_rollback(err, rollback);
        }
    };

    Ok(MigrationCopy {
        native,
        dotenvx,
        native_applied,
        dotenvx_applied,
    })
}

fn plan_store_migration(
    store_name: &str,
    from: &dyn SecretStore,
    to: &dyn SecretStore,
    project: &ProjectIdentity,
    candidates: &BTreeSet<String>,
) -> Result<Vec<MigrationEntry>> {
    let mut entries = Vec::new();
    for key in keys_for_migration(from, project, candidates)? {
        let Some(value) = from.get(project, &key)? else {
            continue;
        };
        let source_value = Zeroizing::new(value);
        let target_value = to.get(project, &key).with_context(|| {
            format!("check destination {store_name} key {key} before migration")
        })?;
        let needs_write = if let Some(existing) = target_value {
            let existing = Zeroizing::new(existing);
            if existing.as_str() != source_value.as_str() {
                bail!(
                    "destination {store_name} already contains a different value for {key}; resolve the conflict before migrating"
                );
            }
            false
        } else {
            true
        };
        entries.push(MigrationEntry {
            key,
            source_value,
            needs_write,
        });
    }
    Ok(entries)
}

fn apply_store_migration(
    store_name: &str,
    to: &dyn SecretStore,
    project: &ProjectIdentity,
    entries: &[MigrationEntry],
) -> Result<Vec<usize>> {
    let mut applied = Vec::new();
    for (index, entry) in entries.iter().enumerate() {
        if !entry.needs_write {
            continue;
        }
        match to
            .get(project, &entry.key)
            .with_context(|| format!("recheck destination {store_name} key {}", entry.key))
        {
            Ok(Some(existing)) => {
                let existing = Zeroizing::new(existing);
                if existing.as_str() == entry.source_value.as_str() {
                    continue;
                }
                let rollback = rollback_store_migration(to, project, entries, &applied);
                let err = anyhow!(
                    "destination {store_name} key {} changed during migration; refusing to overwrite it",
                    entry.key
                );
                return migration_error_with_rollback(err, rollback);
            }
            Ok(None) => {}
            Err(err) => {
                let rollback = rollback_store_migration(to, project, entries, &applied);
                return migration_error_with_rollback(err, rollback);
            }
        }
        if let Err(err) = to.put(project, &entry.key, entry.source_value.as_str()) {
            let rollback = rollback_store_migration(to, project, entries, &applied);
            let err = err.context(format!(
                "copy {store_name} key {} to destination",
                entry.key
            ));
            return migration_error_with_rollback(err, rollback);
        }
        applied.push(index);
    }
    Ok(applied)
}

fn rollback_store_migration(
    store: &dyn SecretStore,
    project: &ProjectIdentity,
    entries: &[MigrationEntry],
    applied: &[usize],
) -> Result<()> {
    let mut errors = Vec::new();
    for index in applied.iter().rev() {
        let entry = &entries[*index];
        match store.delete_if_value(project, &entry.key, entry.source_value.as_str()) {
            Ok(true) => {}
            Ok(false) => errors.push(anyhow!(
                "destination backend cannot safely roll back key {} because the value changed",
                entry.key
            )),
            Err(err) => errors.push(err.context(format!(
                "delete destination key {} during rollback",
                entry.key
            ))),
        }
    }
    finish_rollback(errors)
}

fn rollback_migration_copy(
    migration: &MigrationCopy,
    project: &ProjectIdentity,
    target_native: &dyn SecretStore,
    target_dotenvx: &dyn SecretStore,
) -> Result<()> {
    let dotenvx_result = rollback_store_migration(
        target_dotenvx,
        project,
        &migration.dotenvx,
        &migration.dotenvx_applied,
    );
    let native_result = rollback_store_migration(
        target_native,
        project,
        &migration.native,
        &migration.native_applied,
    );
    finish_rollback(
        [dotenvx_result, native_result]
            .into_iter()
            .filter_map(Result::err)
            .collect(),
    )
}

fn finish_rollback(errors: Vec<anyhow::Error>) -> Result<()> {
    if errors.is_empty() {
        return Ok(());
    }
    let count = errors.len();
    let details = errors
        .into_iter()
        .map(|err| format!("{err:#}"))
        .collect::<Vec<_>>()
        .join("; ");
    bail!("{count} rollback operation(s) failed: {details}")
}

fn migration_error_with_rollback<T>(error: anyhow::Error, rollback: Result<()>) -> Result<T> {
    match rollback {
        Ok(()) => Err(error.context("migration write failed; copied destination keys rolled back")),
        Err(rollback_err) => bail!(
            "{error:#}; additionally failed to roll back copied destination keys: {rollback_err:#}"
        ),
    }
}

fn update_policy_secret_store(path: &Path, backend: &str) -> Result<()> {
    let body = std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    let mut document = body
        .parse::<toml_edit::DocumentMut>()
        .with_context(|| format!("parse {} for update", path.display()))?;
    let env = document
        .entry("env")
        .or_insert_with(|| toml_edit::Item::Table(toml_edit::Table::new()));
    if let Some(table) = env.as_table_mut() {
        table["secret_store"] = toml_edit::value(backend);
    } else if let Some(table) = env.as_inline_table_mut() {
        table.insert("secret_store", toml_edit::Value::from(backend));
    } else {
        bail!("[env] in {} must be a TOML table", path.display());
    }
    fs_atomic::write_atomic(path, document.to_string().as_bytes())
        .with_context(|| format!("update {}", path.display()))
}

fn keys_for_migration(
    store: &dyn SecretStore,
    project: &ProjectIdentity,
    candidates: &BTreeSet<String>,
) -> Result<BTreeSet<String>> {
    let mut keys = store.list_keys(project)?;
    for candidate in candidates {
        if store_has_key(store, project, candidate)? {
            keys.insert(candidate.clone());
        }
    }
    Ok(keys)
}

fn discover_private_key_candidates(project_root: &Path) -> Result<BTreeSet<String>> {
    let mut candidates = BTreeSet::new();
    if !project_root.exists() {
        return Ok(candidates);
    }
    let mut builder = ignore::WalkBuilder::new(project_root);
    builder
        .hidden(false)
        .ignore(false)
        .git_ignore(false)
        .git_global(false)
        .git_exclude(false)
        .follow_links(false)
        .filter_entry(|entry| {
            if entry.depth() == 0 || !entry.file_type().is_some_and(|kind| kind.is_dir()) {
                return true;
            }
            let name = entry.file_name().to_str();
            !matches!(name, Some(".git" | "node_modules" | "target"))
                && !name.is_some_and(|name| name == ".env" || name.starts_with(".env."))
        });
    for entry in builder.build() {
        let entry = entry?;
        if entry.depth() == 0 {
            continue;
        }
        let name = entry.file_name().to_string_lossy();
        if name == ".env.keys" {
            let body = read_migration_candidate(entry.path())?;
            for (key, _) in parse_dotenvx_keys(&body)? {
                candidates.insert(key);
            }
            continue;
        }
        if name == ".env" || name.starts_with(".env.") {
            if name == ".env.vault" {
                continue;
            }
            let body = read_migration_candidate(entry.path())?;
            candidates.extend(public_keys_from_env_body(&body));
        }
    }
    Ok(candidates)
}

fn read_migration_candidate(path: &Path) -> Result<Zeroizing<String>> {
    let metadata = std::fs::symlink_metadata(path)
        .with_context(|| format!("inspect migration candidate {}", path.display()))?;
    if metadata.file_type().is_symlink() {
        bail!(
            "refusing to inspect symlinked env file during key migration: {}",
            path.display()
        );
    }
    if !metadata.file_type().is_file() {
        bail!(
            "refusing to inspect non-regular env file during key migration: {}",
            path.display()
        );
    }
    if metadata.len() > MAX_MIGRATION_CANDIDATE_BYTES {
        bail!(
            "refusing to inspect env file larger than {} bytes during key migration: {}",
            MAX_MIGRATION_CANDIDATE_BYTES,
            path.display()
        );
    }

    let file = std::fs::File::open(path).with_context(|| format!("open {}", path.display()))?;
    // Reserve the whole budget up front so the buffer never reallocates and
    // leaves an unwiped copy of the file body behind.
    let mut body = Zeroizing::new(String::with_capacity(
        (metadata.len() as usize).saturating_add(1),
    ));
    file.take(MAX_MIGRATION_CANDIDATE_BYTES + 1)
        .read_to_string(&mut body)
        .with_context(|| format!("read {}", path.display()))?;
    if body.len() as u64 > MAX_MIGRATION_CANDIDATE_BYTES {
        bail!(
            "env file grew beyond {} bytes during key migration: {}",
            MAX_MIGRATION_CANDIDATE_BYTES,
            path.display()
        );
    }
    Ok(body)
}

fn public_keys_from_env_body(body: &str) -> BTreeSet<String> {
    let mut keys = BTreeSet::new();
    for raw_line in body.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").unwrap_or(line).trim_start();
        let Some((raw_key, _)) = line.split_once('=') else {
            continue;
        };
        let key = raw_key.trim();
        if let Some(private_key) = public_to_private_key_name(key) {
            keys.insert(private_key);
        }
    }
    keys
}

fn public_to_private_key_name(public_key: &str) -> Option<String> {
    if public_key == DOTENV_PUBLIC_KEY_PREFIX {
        return Some(PRIVATE_KEY_PREFIX.to_string());
    }
    let suffix = public_key.strip_prefix(&format!("{DOTENV_PUBLIC_KEY_PREFIX}_"))?;
    if suffix.is_empty() || !suffix.chars().all(is_env_key_char) {
        return None;
    }
    Some(format!("{PRIVATE_KEY_PREFIX}_{suffix}"))
}

pub fn key_export(cwd: &Path, args: EnvKeyExportArgs) -> Result<()> {
    key_export_with(cwd, args, &open_env_stores)
}

fn key_export_with(
    cwd: &Path,
    args: EnvKeyExportArgs,
    open_stores: EnvStoreOpener<'_>,
) -> Result<()> {
    ensure!(
        args.instructions,
        "--instructions is required; raw key export is intentionally not supported"
    );
    let (_project_root, project, stores) = load_env_context_with(cwd, open_stores)?;
    let private_key_name = env_key_name(args.key.as_ref(), &args.env)?;
    let status = stored_key_status(
        stores.native.as_ref(),
        stores.dotenvx.as_ref(),
        &project,
        &private_key_name,
    )?;
    println!(
        "{}",
        key_export_instructions(
            &project.root,
            &private_key_name,
            &args.env,
            args.key.as_deref(),
            status,
            stores.backend,
        )
    );
    Ok(())
}

fn key_delete_with_store(
    store: &dyn SecretStore,
    dotenvx_store: &dyn SecretStore,
    project: &ProjectIdentity,
    args: EnvKeyDeleteArgs,
) -> Result<()> {
    let index = store.list_keys(project)?;
    let targets = native_delete_targets(store, project, args, &index)?;
    if targets.is_empty() {
        println!(
            "native env: no matching private keys for {}",
            project.root.display()
        );
        return Ok(());
    }

    let (deleted, result) = delete_keys(store, project, targets);
    println!("Deleted {} native env private key(s)", deleted.len());
    for note in dotenvx_readoption_notes(dotenvx_store, project, &deleted) {
        println!("{note}");
    }
    result
}

/// Deletes every key it can, so that one refused deletion does not keep the
/// others stored. Returns the deleted keys, and the first error if any failed.
fn delete_keys(
    store: &dyn SecretStore,
    project: &ProjectIdentity,
    keys: Vec<String>,
) -> (Vec<String>, Result<()>) {
    let mut deleted = Vec::new();
    let mut failed = Vec::new();
    let mut first_error = None;
    for key in keys {
        match store.delete(project, &key) {
            Ok(()) => deleted.push(key),
            Err(err) => {
                failed.push(key);
                first_error.get_or_insert(err);
            }
        }
    }
    let result = match first_error {
        Some(err) => Err(err.context(format!("delete {}", failed.join(", ")))),
        None => Ok(()),
    };
    (deleted, result)
}

/// After native keys were deleted, describe imported dotenvx copies that are
/// still stored: the next native env command would silently adopt them again.
fn dotenvx_readoption_notes(
    dotenvx_store: &dyn SecretStore,
    project: &ProjectIdentity,
    deleted: &[String],
) -> Vec<String> {
    let mut notes = Vec::new();
    for key in deleted {
        match store_has_key(dotenvx_store, project, key) {
            Ok(true) => notes.push(format!(
                "note: an imported dotenvx copy of {key} is still stored and will be re-adopted by the next `shk env` command; remove it with `shk env dotenvx delete --key {key}`"
            )),
            Ok(false) => {}
            Err(err) => notes.push(format!(
                "warning: could not check for an imported dotenvx copy of {key}: {err}"
            )),
        }
    }
    notes
}

fn dotenvx_import_keys_with_store(
    store: &dyn SecretStore,
    native_store: &dyn SecretStore,
    project: &ProjectIdentity,
    entries: Vec<(String, Zeroizing<String>)>,
) -> Result<()> {
    // Check every entry before writing anything so a conflict leaves both
    // stores untouched.
    for (key, value) in &entries {
        ensure_native_copy_matches_import(native_store, project, key, value)?;
    }
    for (key, value) in entries {
        store
            .put(project, &key, &value)
            .with_context(|| format!("store {key}"))?;
    }
    Ok(())
}

/// Native commands prefer the native copy of a key. Importing a rotated
/// dotenvx key next to a different native copy would leave them on the stale
/// one, so refuse instead of importing a key that would not be used.
fn ensure_native_copy_matches_import(
    native_store: &dyn SecretStore,
    project: &ProjectIdentity,
    key: &str,
    imported_private_key: &str,
) -> Result<()> {
    let Some(native) = read_native_env_key(native_store, project, key)? else {
        return Ok(());
    };
    let matches = match Keypair::from_private_key(imported_private_key) {
        Ok(keypair) => keypair.public_key() == native.public_key,
        Err(_) => imported_private_key == native.private_key,
    };
    ensure!(
        matches,
        "the shk native store already holds a different {key} (for example adopted from an earlier import), \
         and `shk env` commands would keep using it; nothing was imported. \
         Run `shk env key delete --key {key}` and import again, \
         or replace the native copy with `shk env key import --key {key} --force`"
    );
    Ok(())
}

pub fn dotenvx_list(cwd: &Path) -> Result<()> {
    dotenvx_list_with(cwd, &open_env_stores)
}

fn dotenvx_list_with(cwd: &Path, open_stores: EnvStoreOpener<'_>) -> Result<()> {
    let (_project_root, project, stores) = load_env_context_with(cwd, open_stores)?;
    let index = stores.dotenvx.list_keys(&project)?;
    if index.is_empty() {
        println!(
            "dotenvx: no stored private keys for {}",
            project.root.display()
        );
    } else {
        println!("dotenvx private keys for {}:", project.root.display());
        for key in index {
            println!("  - {key}");
        }
    }
    print_unindexed_keys(stores.dotenvx.as_ref(), &project)
}

pub fn dotenvx_delete(cwd: &Path, args: DotenvxDeleteArgs) -> Result<()> {
    dotenvx_delete_with(cwd, args, &open_env_stores)
}

fn dotenvx_delete_with(
    cwd: &Path,
    args: DotenvxDeleteArgs,
    open_stores: EnvStoreOpener<'_>,
) -> Result<()> {
    let (_project_root, project, stores) = load_env_context_with(cwd, open_stores)?;
    with_secret_store_lock(&project, "env-project", || {
        dotenvx_delete_with_store(stores.dotenvx.as_ref(), &project, args)
    })
}

fn dotenvx_delete_with_store(
    store: &dyn SecretStore,
    project: &ProjectIdentity,
    args: DotenvxDeleteArgs,
) -> Result<()> {
    let index = store.list_keys(project)?;
    let targets = delete_targets(store, project, args, &index)?;
    if targets.is_empty() {
        println!(
            "dotenvx: no matching private keys for {}",
            project.root.display()
        );
        return Ok(());
    }

    let (deleted, result) = delete_keys(store, project, targets);
    println!("Deleted {} dotenvx private key(s)", deleted.len());
    result
}

pub fn dotenvx_run(cwd: &Path, args: DotenvxRunArgs) -> Result<()> {
    dotenvx_run_with(cwd, args, &open_env_stores)
}

fn dotenvx_run_with(
    cwd: &Path,
    args: DotenvxRunArgs,
    open_stores: EnvStoreOpener<'_>,
) -> Result<()> {
    let (_project_root, project, stores) = load_env_context_with(cwd, open_stores)?;
    let mut cmd = build_dotenvx_run_command(stores.dotenvx.as_ref(), &project, cwd, &args)?;
    let status = cmd.status().with_context(|| {
        format!(
            "run `{}`; install dotenvx or pass --dotenvx-bin",
            args.dotenvx_bin
        )
    })?;
    if !status.success() {
        return Err(CliExit::silent(status.code().unwrap_or(2)).into());
    }
    Ok(())
}

fn build_dotenvx_run_command(
    store: &dyn SecretStore,
    project: &ProjectIdentity,
    cwd: &Path,
    args: &DotenvxRunArgs,
) -> Result<Command> {
    let index = store.list_keys(project)?;
    let selected = run_targets(args, &index)?;
    if selected.is_empty() {
        bail!(
            "no stored dotenvx private keys for {}; run `shk env dotenvx import-keys .env.keys` first",
            project.root.display()
        );
    }

    let mut cmd = Command::new(&args.dotenvx_bin);
    cmd.arg("run");
    for file in &args.files {
        cmd.arg("-f").arg(file);
    }
    cmd.arg("--");
    cmd.args(&args.command);
    cmd.current_dir(cwd);
    remove_inherited_private_key_env(&mut cmd);

    for key in selected {
        let mut value = store
            .get(project, &key)
            .with_context(|| format!("read {key}"))?
            .ok_or_else(|| {
                anyhow!("stored index references {key}, but the credential is missing")
            })?;
        cmd.env(&key, &value);
        value.zeroize();
    }
    Ok(cmd)
}

fn read_native_env_run_keys(
    native_store: &dyn SecretStore,
    dotenvx_store: &dyn SecretStore,
    project: &ProjectIdentity,
    args: &EnvRunArgs,
) -> Result<Vec<NativeEnvKeyMaterial>> {
    let selected = native_run_targets(args)?;
    let mut keys = Vec::new();
    for key in selected {
        let material =
            match read_or_adopt_env_key_material(native_store, dotenvx_store, project, &key) {
                Ok(Some(material)) => material,
                Ok(None) => return Err(missing_env_key_error(&key)),
                Err(err) if crate::env_store::is_secret_store_unavailable(&err) => {
                    return Err(err.context(missing_env_key_message(&key)));
                }
                Err(err) => return Err(err),
            };
        keys.push(material);
    }
    Ok(keys)
}

fn missing_env_key_error(private_key_name: &str) -> anyhow::Error {
    anyhow!(missing_env_key_message(private_key_name))
}

fn missing_env_key_message(private_key_name: &str) -> String {
    format!(
        "no stored {private_key_name}; run `shk env encrypt` or `shk env dotenvx import-keys .env.keys` first"
    )
}

fn native_run_targets(args: &EnvRunArgs) -> Result<Vec<String>> {
    let mut selected = BTreeSet::new();
    for key in &args.keys {
        validate_private_key_name(key)?;
        selected.insert(key.clone());
    }
    for env in &args.envs {
        let key = env_to_key(env);
        validate_private_key_name(&key)?;
        selected.insert(key);
    }
    if selected.is_empty() {
        selected.insert(PRIVATE_KEY_PREFIX.to_string());
    }
    Ok(selected.into_iter().collect())
}

/// `(KEY, value)` pairs whose values were encrypted in their dotenv file.
type EncryptedValues = Vec<(String, Zeroizing<String>)>;

/// The command with the decrypted values set, and the final value of every
/// variable that was encrypted in its file (the values to redact), in load
/// order. A later file or line overrides an earlier one, as in the command's
/// environment.
fn build_native_env_run_command(
    cwd: &Path,
    args: &EnvRunArgs,
    key_materials: &[NativeEnvKeyMaterial],
) -> Result<(Command, EncryptedValues)> {
    let (program, command_args) = args
        .command
        .split_first()
        .ok_or_else(|| anyhow!("command is required"))?;
    let mut cmd = Command::new(program);
    cmd.args(command_args);
    cmd.current_dir(cwd);
    remove_inherited_private_key_env(&mut cmd);

    let mut loaded: Vec<(String, Option<Zeroizing<String>>)> = Vec::new();
    let files = native_run_files(args);
    for file in files {
        let file_path = if file.is_absolute() {
            file
        } else {
            cwd.join(file)
        };
        let body = std::fs::read_to_string(&file_path)
            .with_context(|| format!("read {}", file_path.display()))?;
        for entry in decrypt_dotenv_env_entries(&body, key_materials)
            .with_context(|| format!("load {}", file_path.display()))?
        {
            cmd.env(&entry.key, entry.value.as_str());
            let redact = entry.encrypted.then_some(entry.value);
            match loaded.iter_mut().find(|(key, _)| *key == entry.key) {
                Some((_, slot)) => *slot = redact,
                None => loaded.push((entry.key, redact)),
            }
        }
    }
    let encrypted_values = loaded
        .into_iter()
        .filter_map(|(key, value)| value.map(|value| (key, value)))
        .collect();
    Ok((cmd, encrypted_values))
}

fn remove_inherited_private_key_env(cmd: &mut Command) {
    remove_private_key_env_vars(cmd, std::env::vars_os());
}

fn remove_private_key_env_vars<I, K, V>(cmd: &mut Command, vars: I)
where
    I: IntoIterator<Item = (K, V)>,
    K: AsRef<std::ffi::OsStr>,
{
    for (key, _) in vars {
        let key = key.as_ref();
        if key.to_str().is_some_and(is_dotenvx_private_key_name) {
            cmd.env_remove(key);
        }
    }
}

fn native_run_files(args: &EnvRunArgs) -> Vec<PathBuf> {
    if args.files.is_empty() {
        vec![PathBuf::from(".env")]
    } else {
        args.files.clone()
    }
}

fn comparable_path(cwd: &Path, path: &Path) -> PathBuf {
    let path = if path.is_absolute() {
        path.to_path_buf()
    } else {
        cwd.join(path)
    };
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                normalized.pop();
            }
            other => normalized.push(other.as_os_str()),
        }
    }
    normalized
}

/// `--remove-source` deletes the input after the output is written, so the two
/// must be different files. A lexical comparison misses case-insensitive
/// filesystems and symlinked directories; compare file identity as well.
fn ensure_remove_source_output_differs(cwd: &Path, input: &Path, output: &Path) -> Result<()> {
    let same = comparable_path(cwd, input) == comparable_path(cwd, output)
        || is_same_existing_file(input, output)?;
    ensure!(
        !same,
        "--remove-source requires input and output to be different files"
    );
    Ok(())
}

fn is_same_existing_file(input: &Path, output: &Path) -> Result<bool> {
    let output_metadata = match std::fs::metadata(output) {
        Ok(metadata) => metadata,
        // Nothing exists at the output path yet, so it cannot be the input.
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(err) => {
            return Err(err).with_context(|| format!("inspect env output {}", output.display()));
        }
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let input_metadata = std::fs::metadata(input)
            .with_context(|| format!("inspect env input {}", input.display()))?;
        Ok(input_metadata.dev() == output_metadata.dev()
            && input_metadata.ino() == output_metadata.ino())
    }
    #[cfg(not(unix))]
    {
        let _ = output_metadata;
        let input = std::fs::canonicalize(input)
            .with_context(|| format!("canonicalize env input {}", input.display()))?;
        let output = std::fs::canonicalize(output)
            .with_context(|| format!("canonicalize env output {}", output.display()))?;
        Ok(input == output)
    }
}

fn read_private_key_for_import(
    private_key_name: &str,
    from_stdin: bool,
    mut stdin: impl Read,
) -> Result<String> {
    let mut input = String::new();
    if from_stdin {
        stdin
            .read_to_string(&mut input)
            .context("read private key from stdin")?;
    } else {
        input = Password::new()
            .with_prompt(format!("Paste {private_key_name}"))
            .interact()
            .context("read private key from prompt")?;
    }
    let mut private_key = input.trim().to_string();
    input.zeroize();
    if private_key.is_empty() {
        private_key.zeroize();
        bail!("{private_key_name} is empty");
    }
    Ok(private_key)
}

fn import_native_env_key_with_store(
    store: &dyn SecretStore,
    project: &ProjectIdentity,
    private_key_name: &str,
    private_key: &str,
    force: bool,
) -> Result<()> {
    validate_private_key_name(private_key_name)?;
    with_secret_store_lock(project, "env-project", || {
        if !force && read_native_env_key(store, project, private_key_name)?.is_some() {
            bail!("stored {private_key_name} already exists; pass --force to replace it");
        }
        let keypair = Keypair::from_private_key(private_key)
            .with_context(|| format!("validate {private_key_name} private key"))?;
        let key = NativeEnvKeyMaterial {
            public_key: keypair.public_key(),
            private_key: private_key.to_string(),
        };
        store_native_env_key(store, project, private_key_name, &key)
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum KeyStoreStatus {
    Native,
    DotenvxImported,
    Missing,
}

fn stored_key_status(
    native_store: &dyn SecretStore,
    dotenvx_store: &dyn SecretStore,
    project: &ProjectIdentity,
    private_key_name: &str,
) -> Result<KeyStoreStatus> {
    if store_has_key(native_store, project, private_key_name)? {
        return Ok(KeyStoreStatus::Native);
    }
    if store_has_key(dotenvx_store, project, private_key_name)? {
        return Ok(KeyStoreStatus::DotenvxImported);
    }
    Ok(KeyStoreStatus::Missing)
}

fn store_has_key(store: &dyn SecretStore, project: &ProjectIdentity, key: &str) -> Result<bool> {
    let Some(mut value) = store.get(project, key)? else {
        return Ok(false);
    };
    value.zeroize();
    Ok(true)
}

fn key_export_instructions(
    project_root: &Path,
    private_key_name: &str,
    env: &str,
    exact_key: Option<&str>,
    status: KeyStoreStatus,
    backend: SecretStoreBackend,
) -> String {
    let import_cmd = match exact_key {
        Some(key) => format!("shk env key import --key {key}"),
        None if env.eq_ignore_ascii_case("default") => "shk env key import".to_string(),
        None => format!("shk env key import --env {env}"),
    };
    let backend_label = match backend {
        SecretStoreBackend::Keyring => "shk native OS credential store",
        SecretStoreBackend::OnePassword => "configured 1Password vault",
    };
    let status = match status {
        KeyStoreStatus::Native => format!("found in the {backend_label}"),
        KeyStoreStatus::DotenvxImported => {
            "found as an imported dotenvx key; running a native env command can adopt it"
                .to_string()
        }
        KeyStoreStatus::Missing => format!("not found in the {backend_label}"),
    };

    format!(
        "Key: {private_key_name}\n\
Project: {}\n\
Status: {status}\n\n\
Local team handoff:\n\
1. Store {private_key_name} in your team password manager or another approved secret vault.\n\
2. Share access only with teammates who need this project's local env access.\n\
3. Ask each recipient to retrieve the value from the vault and run:\n\n\
   {import_cmd}\n\n\
For stdin-based imports from a password manager CLI:\n\n\
   <password-manager-read-command> | {import_cmd} --stdin\n\n\
If the only copy is in the {backend_label}, retrieve it using your approved credential-store workflow; shk does not print private keys.\n\
Avoid committing .env.keys, pasting private keys into issue trackers, or sending keys in public channels.\n\
This command intentionally does not print raw key material.",
        project_root.display()
    )
}

fn project_root(cwd: &Path) -> Result<PathBuf> {
    let root = shk_core::git::discover_repo_root(cwd).unwrap_or_else(|| cwd.to_path_buf());
    std::fs::canonicalize(&root).with_context(|| format!("canonicalize {}", root.display()))
}

fn parse_dotenvx_keys(body: &str) -> Result<Vec<(String, Zeroizing<String>)>> {
    let mut out = Vec::new();
    for (idx, raw_line) in body.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").unwrap_or(line).trim_start();
        let Some((raw_key, raw_value)) = line.split_once('=') else {
            continue;
        };
        let key = raw_key.trim();
        if !is_dotenvx_private_key_name(key) {
            continue;
        }
        let value = parse_env_value(raw_value)
            .with_context(|| format!("parse {} on line {}", key, idx + 1))?;
        if value.is_empty() {
            bail!("{key} on line {} is empty", idx + 1);
        }
        out.push((key.to_string(), value));
    }
    Ok(out)
}

fn parse_env_value(raw: &str) -> Result<Zeroizing<String>> {
    let value = raw.trim();
    if let Some(quote) = value.chars().next().filter(|ch| *ch == '"' || *ch == '\'') {
        return parse_quoted_env_value(value, quote);
    }
    Ok(Zeroizing::new(
        value
            .split_once(" #")
            .map(|(before, _)| before.trim_end())
            .unwrap_or(value)
            .to_string(),
    ))
}

fn parse_quoted_env_value(value: &str, quote: char) -> Result<Zeroizing<String>> {
    // The parsed value is never longer than its source, so this buffer does
    // not reallocate and is wiped on every return path.
    let mut out = Zeroizing::new(String::with_capacity(value.len()));
    let mut chars = value[quote.len_utf8()..].char_indices().peekable();
    while let Some((idx, ch)) = chars.next() {
        if ch == quote {
            let rest = value[quote.len_utf8() + idx + ch.len_utf8()..].trim();
            if rest.is_empty() || rest.starts_with('#') {
                return Ok(out);
            }
            bail!("unexpected characters after quoted value");
        }
        if quote == '"' && ch == '\\' {
            let Some((_, escaped)) = chars.next() else {
                bail!("unterminated escape sequence");
            };
            match escaped {
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                '$' => out.push('$'),
                other => {
                    out.push('\\');
                    out.push(other);
                }
            }
        } else {
            out.push(ch);
        }
    }
    bail!("unterminated quoted value");
}

fn is_dotenvx_private_key_name(key: &str) -> bool {
    key == PRIVATE_KEY_PREFIX
        || key
            .strip_prefix(&format!("{PRIVATE_KEY_PREFIX}_"))
            .is_some_and(|suffix| !suffix.is_empty() && suffix.chars().all(is_env_key_char))
}

fn is_dotenvx_public_key_name(key: &str) -> bool {
    key == DOTENV_PUBLIC_KEY_PREFIX
        || key
            .strip_prefix(&format!("{DOTENV_PUBLIC_KEY_PREFIX}_"))
            .is_some_and(|suffix| !suffix.is_empty() && suffix.chars().all(is_env_key_char))
}

fn is_env_key_char(ch: char) -> bool {
    ch.is_ascii_uppercase() || ch.is_ascii_digit() || ch == '_'
}

fn env_to_key(env: &str) -> String {
    if env.eq_ignore_ascii_case("default") {
        PRIVATE_KEY_PREFIX.to_string()
    } else {
        format!("{PRIVATE_KEY_PREFIX}_{}", env.to_ascii_uppercase())
    }
}

/// Returns the keys to delete. A named key is looked up in the store too, in case
/// the index misses it.
fn delete_targets(
    store: &dyn SecretStore,
    project: &ProjectIdentity,
    args: DotenvxDeleteArgs,
    index: &BTreeSet<String>,
) -> Result<Vec<String>> {
    let listed = index | &unindexed_keys(store, project)?;
    if args.all {
        return Ok(listed.into_iter().collect());
    }
    let key = match (args.key, args.env) {
        (Some(key), None) => key,
        (None, Some(env)) => env_to_key(&env),
        (None, None) => bail!("pass --all, --key, or --env to choose private keys to delete"),
        (Some(_), Some(_)) => bail!("pass only one of --key or --env"),
    };
    validate_private_key_name(&key)?;
    let stored = listed.contains(&key) || store_has_key(store, project, &key)?;
    Ok(stored.then_some(key).into_iter().collect())
}

fn native_delete_targets(
    store: &dyn SecretStore,
    project: &ProjectIdentity,
    args: EnvKeyDeleteArgs,
    index: &BTreeSet<String>,
) -> Result<Vec<String>> {
    let EnvKeyDeleteArgs { all, key, env } = args;
    delete_targets(store, project, DotenvxDeleteArgs { all, key, env }, index)
}

fn run_targets(args: &DotenvxRunArgs, index: &BTreeSet<String>) -> Result<Vec<String>> {
    let mut selected = BTreeSet::new();
    for key in &args.keys {
        validate_private_key_name(key)?;
        selected.insert(key.clone());
    }
    for env in &args.envs {
        selected.insert(env_to_key(env));
    }
    if selected.is_empty() {
        selected = index.clone();
    }
    let missing: Vec<String> = selected
        .iter()
        .filter(|key| !index.contains(*key))
        .cloned()
        .collect();
    if !missing.is_empty() {
        bail!(
            "dotenvx private key(s) not imported: {}",
            missing.join(", ")
        );
    }
    Ok(selected.into_iter().collect())
}

fn validate_private_key_name(key: &str) -> Result<()> {
    if is_dotenvx_private_key_name(key) {
        Ok(())
    } else {
        bail!("expected DOTENV_PRIVATE_KEY or DOTENV_PRIVATE_KEY_<ENV>, got {key}")
    }
}

fn env_key_name(key: Option<&String>, env: &str) -> Result<String> {
    if key.is_some() && !env.eq_ignore_ascii_case("default") {
        bail!("pass only one of --key or --env");
    }
    let key = match key {
        Some(key) => key.clone(),
        None => env_to_key(env),
    };
    validate_private_key_name(&key)?;
    Ok(key)
}

fn env_encrypt_output_path(args: &EnvEncryptArgs) -> Result<&Path> {
    if args.in_place {
        return Ok(&args.file);
    }
    args.output
        .as_deref()
        .ok_or_else(|| anyhow!("--output or --in-place is required for `shk env encrypt`"))
}

fn ensure_regular_env_encrypt_input(path: &Path) -> Result<()> {
    let metadata = std::fs::symlink_metadata(path)
        .with_context(|| format!("inspect env input {}", path.display()))?;
    ensure!(
        metadata.file_type().is_file(),
        "refusing to encrypt non-regular env file {}",
        path.display()
    );
    Ok(())
}

fn private_to_public_key_name(private_key_name: &str) -> String {
    if private_key_name == PRIVATE_KEY_PREFIX {
        DOTENV_PUBLIC_KEY_PREFIX.to_string()
    } else {
        private_key_name.replacen(PRIVATE_KEY_PREFIX, DOTENV_PUBLIC_KEY_PREFIX, 1)
    }
}

/// Encrypt `input` into `output`. The output path is checked before anything
/// else so a first run that cannot write its result (existing file, no
/// `--force`) fails before a new key is generated and stored.
fn encrypt_env_file_with_stores(
    native_store: &dyn SecretStore,
    dotenvx_store: &dyn SecretStore,
    project: &ProjectIdentity,
    private_key_name: &str,
    input: &Path,
    output: &Path,
    overwrite: bool,
) -> Result<()> {
    ensure_output_can_be_written(output, overwrite)?;
    let plaintext = Zeroizing::new(
        std::fs::read_to_string(input).with_context(|| format!("read {}", input.display()))?,
    );
    let encrypted = encrypt_env_plaintext_with_stores(
        native_store,
        dotenvx_store,
        project,
        private_key_name,
        &plaintext,
    )?;
    drop(plaintext);
    write_output(output, encrypted.as_bytes(), overwrite)
}

/// Encrypt `plaintext` with the stored key for `private_key_name`, creating
/// the key only when none exists. The input is validated and encrypted before
/// a newly generated key is persisted, so a rejected input never leaves a
/// fresh key behind.
fn encrypt_env_plaintext_with_stores(
    native_store: &dyn SecretStore,
    dotenvx_store: &dyn SecretStore,
    project: &ProjectIdentity,
    private_key_name: &str,
    plaintext: &str,
) -> Result<String> {
    let public_key_name = private_to_public_key_name(private_key_name);
    if let Some(key) =
        read_or_adopt_env_key_material(native_store, dotenvx_store, project, private_key_name)?
    {
        return encrypt_dotenv_body(plaintext, &public_key_name, &key.public_key);
    }
    // The file was prepared for a key this machine does not have. Generating
    // a new one would silently fork the project's key.
    ensure!(
        !dotenv_body_declares_key(plaintext, &public_key_name),
        "refusing to encrypt: the input already carries a {public_key_name} header but no {private_key_name} is stored locally; \
         import the matching private key (`shk env key import` / `shk env dotenvx import-keys`), \
         or remove the stale header line if every value is still plaintext"
    );
    let keypair = Keypair::generate();
    let key = NativeEnvKeyMaterial {
        public_key: keypair.public_key(),
        private_key: keypair.private_key(),
    };
    let encrypted = encrypt_dotenv_body(plaintext, &public_key_name, &key.public_key)?;
    store_native_env_key(native_store, project, private_key_name, &key)?;
    Ok(encrypted)
}

fn dotenv_body_declares_key(body: &str, key_name: &str) -> bool {
    body.lines()
        .filter_map(split_dotenv_assignment)
        .any(|(raw_key, _)| raw_key.trim() == key_name)
}

fn read_or_adopt_env_key_material(
    native_store: &dyn SecretStore,
    dotenvx_store: &dyn SecretStore,
    project: &ProjectIdentity,
    private_key_name: &str,
) -> Result<Option<NativeEnvKeyMaterial>> {
    if let Some(key) = read_native_env_key(native_store, project, private_key_name)? {
        return Ok(Some(key));
    }
    let Some(key) = read_dotenvx_env_key(dotenvx_store, project, private_key_name)? else {
        return Ok(None);
    };
    match store_native_env_key(native_store, project, private_key_name, &key) {
        Ok(()) => eprintln!("Adopted imported dotenvx {private_key_name} into shk native store."),
        Err(err) => eprintln!(
            "warning: could not adopt imported dotenvx {private_key_name} into shk native store: {err}"
        ),
    }
    Ok(Some(key))
}

fn store_native_env_key(
    store: &dyn SecretStore,
    project: &ProjectIdentity,
    private_key_name: &str,
    key: &NativeEnvKeyMaterial,
) -> Result<()> {
    let mut encoded = serde_json::to_string(key).context("serialize env key material")?;
    let result = store
        .put(project, private_key_name, &encoded)
        .with_context(|| format!("store {private_key_name}"));
    encoded.zeroize();
    result
}

fn read_native_env_key(
    store: &dyn SecretStore,
    project: &ProjectIdentity,
    private_key_name: &str,
) -> Result<Option<NativeEnvKeyMaterial>> {
    let Some(mut encoded) = store.get(project, private_key_name)? else {
        return Ok(None);
    };
    let key: NativeEnvKeyMaterial = match serde_json::from_str(&encoded)
        .with_context(|| format!("parse stored {private_key_name}"))
    {
        Ok(key) => key,
        Err(err) => {
            encoded.zeroize();
            return Err(err);
        }
    };
    encoded.zeroize();
    ensure!(
        !key.public_key.is_empty(),
        "stored {private_key_name} has no public key"
    );
    ensure!(
        !key.private_key.is_empty(),
        "stored {private_key_name} has no private key"
    );
    Ok(Some(key))
}

fn read_dotenvx_env_key(
    store: &dyn SecretStore,
    project: &ProjectIdentity,
    private_key_name: &str,
) -> Result<Option<NativeEnvKeyMaterial>> {
    let Some(mut private_key) = store.get(project, private_key_name)? else {
        return Ok(None);
    };
    let public_key = match Keypair::from_private_key(&private_key)
        .with_context(|| format!("derive public key from stored dotenvx {private_key_name}"))
    {
        Ok(keypair) => keypair.public_key(),
        Err(err) => {
            private_key.zeroize();
            return Err(err);
        }
    };
    Ok(Some(NativeEnvKeyMaterial {
        public_key,
        private_key,
    }))
}

const UTF8_BOM: char = '\u{FEFF}';

/// `raw_line` without a byte-order mark at its start (after any indentation).
/// A line without one is returned unchanged.
fn strip_line_bom(raw_line: &str) -> &str {
    raw_line
        .trim_start()
        .strip_prefix(UTF8_BOM)
        .unwrap_or(raw_line)
}

fn encrypt_dotenv_body(body: &str, public_key_name: &str, public_key: &str) -> Result<String> {
    let mut out = Vec::new();
    // Keep the managed marker at the top, before preserving original comments or blank lines.
    push_shk_public_key_header(&mut out, public_key_name, public_key);
    let mut existing_public_key_differs = false;
    let mut saw_public_key = false;
    let mut saw_encrypted_value = false;

    for (idx, raw_line) in body.lines().enumerate() {
        let line_no = idx + 1;
        // A UTF-8 byte-order mark is not part of a line's content: left in
        // place it would make a comment or key look like a malformed line.
        // It is dropped rather than copied, since the output starts with the
        // managed header and a mark below it means nothing. Earlier releases
        // did copy it, so it can sit on any line of an already encrypted file.
        let raw_line = strip_line_bom(raw_line);
        let line = raw_line.trim();
        if is_managed_env_header_line(line) {
            continue;
        }
        if line.is_empty() || line.starts_with('#') {
            out.push(raw_line.to_string());
            continue;
        }
        // Anything else that is not an assignment (for example the
        // continuation lines of an unquoted multi-line value) would be copied
        // into the output unencrypted. Fail closed, and never echo the line.
        let Some((raw_key, raw_value)) = split_dotenv_assignment(raw_line) else {
            bail!(
                "refusing to encrypt: line {line_no} is not a KEY=VALUE assignment and would be written unencrypted; \
                 multi-line values are not supported, so keep each value on one line \
                 (for example with \\n escapes inside double quotes)"
            );
        };
        let key = raw_key.trim();
        validate_dotenv_assignment_key(key, line_no)?;
        if is_dotenvx_private_key_name(key) {
            bail!(
                "refusing to encrypt dotenv file containing {key}; store private keys outside the env file"
            );
        }
        if is_dotenvx_public_key_name(key) {
            saw_public_key = true;
            let existing = parse_env_value(raw_value)
                .with_context(|| format!("parse existing {key} while encrypting dotenv"))?;
            if key != public_key_name || existing.as_str() != public_key {
                existing_public_key_differs = true;
            }
            continue;
        }
        let value = parse_env_value(raw_value)
            .with_context(|| format!("parse {key} while encrypting dotenv"))?;
        if value.starts_with(DOTENV_ENCRYPTED_PREFIX) {
            saw_encrypted_value = true;
            out.push(format!("{key}=\"{}\"", value.as_str()));
            continue;
        }
        let encrypted = dotenvx_encrypt(&value, public_key)
            .map_err(|err| anyhow!("encrypt {key} with dotenvx ECIES: {err}"))?;
        let encrypted_value = if encrypted.starts_with(DOTENV_ENCRYPTED_PREFIX) {
            encrypted
        } else {
            format!("{DOTENV_ENCRYPTED_PREFIX}{encrypted}")
        };
        out.push(format!("{key}=\"{encrypted_value}\""));
    }
    // Re-encrypting a file whose existing ciphertext was produced under a
    // different public key would rewrite the header while keeping values that
    // the stored private key cannot decrypt. Refuse instead of producing an
    // undecryptable file. (A stale header over all-plaintext values is fine.)
    if saw_encrypted_value && !saw_public_key {
        bail!(
            "refusing to encrypt: file contains encrypted values but no DOTENV_PUBLIC_KEY* header; \
             restore the matching public-key header or decrypt the file with its original key first"
        );
    }
    if existing_public_key_differs && saw_encrypted_value {
        bail!(
            "refusing to encrypt: file already contains values encrypted for a different {public_key_name}; \
             import the matching private key (`shk env key import` / `shk env dotenvx import-keys`) \
             or decrypt the file with its original key first"
        );
    }
    Ok(format!("{}\n", out.join("\n")))
}

fn decrypt_dotenv_body(body: &str, private_key: &str) -> Result<Zeroizing<Vec<u8>>> {
    // Plaintext is shorter than its ciphertext, so reserving the input length
    // keeps the buffer from reallocating in practice; it is wiped on every
    // path, including errors part-way through the file.
    let mut out = Zeroizing::new(String::with_capacity(body.len() + 1));
    fn push_line(out: &mut String, line: &str) {
        out.push_str(line);
        out.push('\n');
    }
    for (idx, raw_line) in body.lines().enumerate() {
        if is_managed_env_header_line(strip_line_bom(raw_line).trim()) {
            continue;
        }
        let Some((raw_key, raw_value)) = split_dotenv_assignment(raw_line) else {
            push_line(&mut out, raw_line);
            continue;
        };
        let key = raw_key.trim();
        validate_dotenv_assignment_key(key, idx + 1)?;
        if is_dotenvx_private_key_name(key) {
            bail!(
                "refusing to decrypt dotenv file containing {key}; private keys must stay outside env files"
            );
        }
        if is_dotenvx_public_key_name(key) {
            continue;
        }
        let value = parse_env_value(raw_value)
            .with_context(|| format!("parse {key} while decrypting dotenv"))?;
        if value.starts_with(DOTENV_ENCRYPTED_PREFIX) {
            let decrypted = Zeroizing::new(
                dotenvx_decrypt(&value, private_key)
                    .map_err(|err| anyhow!("decrypt {key} with dotenvx ECIES: {err}"))?,
            );
            let quoted = quote_env_value(&decrypted);
            out.push_str(key);
            out.push('=');
            push_line(&mut out, &quoted);
        } else {
            push_line(&mut out, raw_line);
        }
    }
    if out.is_empty() {
        out.push('\n');
    }
    Ok(Zeroizing::new(std::mem::take(&mut *out).into_bytes()))
}

#[cfg(test)]
fn decrypt_dotenv_env_pairs(
    body: &str,
    key_materials: &[NativeEnvKeyMaterial],
) -> Result<Vec<(String, Zeroizing<String>)>> {
    Ok(decrypt_dotenv_env_entries(body, key_materials)?
        .into_iter()
        .map(|entry| (entry.key, entry.value))
        .collect())
}

/// One assignment of a dotenv file, decrypted.
struct DecryptedEnvEntry {
    key: String,
    value: Zeroizing<String>,
    /// The file held the value as `encrypted:...`.
    encrypted: bool,
}

fn decrypt_dotenv_env_entries(
    body: &str,
    key_materials: &[NativeEnvKeyMaterial],
) -> Result<Vec<DecryptedEnvEntry>> {
    ensure!(
        !key_materials.is_empty(),
        "at least one stored native env key is required"
    );
    let mut out = Vec::new();
    for (idx, raw_line) in body.lines().enumerate() {
        let Some((raw_key, raw_value)) = split_dotenv_assignment(raw_line) else {
            continue;
        };
        let key = raw_key.trim();
        validate_dotenv_assignment_key(key, idx + 1)?;
        if is_dotenvx_private_key_name(key) {
            bail!(
                "refusing to load dotenv file containing {key}; private keys must stay outside env files"
            );
        }
        if is_dotenvx_public_key_name(key) {
            continue;
        }
        let value = parse_env_value(raw_value)
            .with_context(|| format!("parse {key} while loading dotenv"))?;
        let encrypted = value.starts_with(DOTENV_ENCRYPTED_PREFIX);
        let value = decrypt_env_value(key, &value, key_materials)?;
        out.push(DecryptedEnvEntry {
            key: key.to_string(),
            value,
            encrypted,
        });
    }
    Ok(out)
}

/// The `KEY` and `VALUE` halves of an assignment line; `None` for a blank
/// line, a comment, or a line without `=`. A byte-order mark at the start of
/// the line is ignored (see [`strip_line_bom`]), so it never ends up in a key.
fn split_dotenv_assignment(raw_line: &str) -> Option<(&str, &str)> {
    let line = strip_line_bom(raw_line).trim_start();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let line = line
        .strip_prefix("export ")
        .map(str::trim_start)
        .unwrap_or(line);
    line.split_once('=')
}

fn decrypt_env_value(
    key: &str,
    value: &str,
    key_materials: &[NativeEnvKeyMaterial],
) -> Result<Zeroizing<String>> {
    if !value.starts_with(DOTENV_ENCRYPTED_PREFIX) {
        return Ok(Zeroizing::new(value.to_string()));
    }

    let mut last_error = None;
    for material in key_materials {
        match dotenvx_decrypt(value, &material.private_key) {
            Ok(decrypted) => return Ok(Zeroizing::new(decrypted)),
            Err(err) => last_error = Some(err.to_string()),
        }
    }
    let detail = last_error.unwrap_or_else(|| "no key attempted".to_string());
    bail!("decrypt {key} with stored native env keys: {detail}")
}

/// Errors name the line number only: the text before `=` on a malformed line
/// can be secret material (for example part of a multi-line value).
fn validate_dotenv_assignment_key(key: &str, line_no: usize) -> Result<()> {
    let mut chars = key.chars();
    let Some(first) = chars.next() else {
        bail!("empty dotenv key on line {line_no}");
    };
    ensure!(
        (first.is_ascii_alphabetic() || first == '_')
            && chars.all(|ch| ch.is_ascii_alphanumeric() || ch == '_'),
        "invalid dotenv key on line {line_no}"
    );
    Ok(())
}

fn is_managed_env_header_line(line: &str) -> bool {
    SHK_NATIVE_ENV_HEADER_LINES.contains(&line)
        || SHK_PUBLIC_KEY_HEADER_LINES.contains(&line)
        || LEGACY_DOTENV_PUBLIC_KEY_HEADER_LINES.contains(&line)
}

fn push_shk_public_key_header(out: &mut Vec<String>, public_key_name: &str, public_key: &str) {
    out.extend(
        SHK_NATIVE_ENV_HEADER_LINES
            .iter()
            .map(|line| line.to_string()),
    );
    out.extend(
        SHK_PUBLIC_KEY_HEADER_LINES
            .iter()
            .map(|line| line.to_string()),
    );
    out.push(format!("{public_key_name}=\"{public_key}\""));
}

/// Quote a decrypted value so dotenv readers get the exact bytes back.
///
/// Single quotes avoid `$` expansion and are used when the value is plain
/// enough to be read the same way everywhere. They are not literal for every
/// reader, though: some treat a backslash inside single quotes as an escape,
/// which can change the value or, when it ends in a backslash, swallow the
/// closing quote. Values containing a backslash, a single quote or a line
/// break therefore use double quotes with escapes, which `parse_env_value`
/// reads back identically.
fn quote_env_value(value: &str) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(value.len() * 2 + 2));
    if !value.contains(['\'', '\\', '\n', '\r']) {
        out.push('\'');
        out.push_str(value);
        out.push('\'');
        return out;
    }
    out.push('"');
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

fn ensure_output_can_be_written(path: &Path, force: bool) -> Result<()> {
    if path.exists() && !force {
        bail!(
            "{} already exists; pass --force to overwrite",
            path.display()
        );
    }
    Ok(())
}

fn write_output(path: &Path, body: &[u8], force: bool) -> Result<()> {
    ensure_output_can_be_written(path, force)?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut tmp = NamedTempFile::new_in(parent)
        .with_context(|| format!("create temp file in {}", parent.display()))?;
    tmp.write_all(body)
        .with_context(|| format!("write temp output for {}", path.display()))?;
    tmp.flush()
        .with_context(|| format!("flush temp output for {}", path.display()))?;

    if force {
        shk_core::fs_atomic::persist_named_temp_file(tmp, path)
    } else {
        shk_core::fs_atomic::persist_named_temp_file_noclobber(tmp, path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::env_store::{ProjectIdentity, test_support::MockSecretStore};
    use std::sync::Mutex;

    fn test_project(root: &Path) -> ProjectIdentity {
        ProjectIdentity {
            root: root.to_path_buf(),
            project_id: None,
        }
    }

    /// Import into `store` with an empty native store alongside it.
    fn import_dotenvx_keys(
        store: &dyn SecretStore,
        project: &ProjectIdentity,
        entries: Vec<(String, String)>,
    ) -> Result<()> {
        dotenvx_import_keys_with_store(
            store,
            &MockSecretStore::keyring(),
            project,
            zeroizing_entries(entries),
        )
    }

    fn zeroizing_entries(entries: Vec<(String, String)>) -> Vec<(String, Zeroizing<String>)> {
        entries
            .into_iter()
            .map(|(key, value)| (key, Zeroizing::new(value)))
            .collect()
    }

    fn plain_entries(entries: Vec<(String, Zeroizing<String>)>) -> Vec<(String, String)> {
        entries
            .into_iter()
            .map(|(key, value)| (key, value.to_string()))
            .collect()
    }

    struct FailingPutSecretStore;

    impl SecretStore for FailingPutSecretStore {
        fn put(&self, _project: &ProjectIdentity, _key: &str, _value: &str) -> Result<()> {
            bail!("simulated credential store write failure")
        }

        fn get(&self, _project: &ProjectIdentity, _key: &str) -> Result<Option<String>> {
            Ok(None)
        }

        fn delete(&self, _project: &ProjectIdentity, _key: &str) -> Result<()> {
            Ok(())
        }

        fn list_keys(&self, _project: &ProjectIdentity) -> Result<BTreeSet<String>> {
            Ok(BTreeSet::new())
        }
    }

    struct FailingKeySecretStore {
        inner: MockSecretStore,
        fail_key: &'static str,
    }

    impl SecretStore for FailingKeySecretStore {
        fn put(&self, project: &ProjectIdentity, key: &str, value: &str) -> Result<()> {
            if key == self.fail_key {
                bail!("simulated write failure for {key}");
            }
            self.inner.put(project, key, value)
        }

        fn get(&self, project: &ProjectIdentity, key: &str) -> Result<Option<String>> {
            self.inner.get(project, key)
        }

        fn delete(&self, project: &ProjectIdentity, key: &str) -> Result<()> {
            self.inner.delete(project, key)
        }

        fn list_keys(&self, project: &ProjectIdentity) -> Result<BTreeSet<String>> {
            self.inner.list_keys(project)
        }

        fn delete_if_value(
            &self,
            project: &ProjectIdentity,
            key: &str,
            expected: &str,
        ) -> Result<bool> {
            self.inner.delete_if_value(project, key, expected)
        }
    }

    struct FailingRollbackSecretStore {
        inner: MockSecretStore,
        fail_key: &'static str,
        attempts: Mutex<Vec<String>>,
    }

    impl FailingRollbackSecretStore {
        fn new(fail_key: &'static str) -> Self {
            Self {
                inner: MockSecretStore::keyring(),
                fail_key,
                attempts: Mutex::new(Vec::new()),
            }
        }
    }

    impl SecretStore for FailingRollbackSecretStore {
        fn put(&self, project: &ProjectIdentity, key: &str, value: &str) -> Result<()> {
            self.inner.put(project, key, value)
        }

        fn get(&self, project: &ProjectIdentity, key: &str) -> Result<Option<String>> {
            self.inner.get(project, key)
        }

        fn delete(&self, project: &ProjectIdentity, key: &str) -> Result<()> {
            if key == self.fail_key {
                bail!("simulated deletion failure for {key}");
            }
            self.inner.delete(project, key)
        }

        fn list_keys(&self, project: &ProjectIdentity) -> Result<BTreeSet<String>> {
            self.inner.list_keys(project)
        }

        fn delete_if_value(
            &self,
            project: &ProjectIdentity,
            key: &str,
            expected: &str,
        ) -> Result<bool> {
            self.attempts.lock().unwrap().push(key.to_string());
            if key == self.fail_key {
                bail!("simulated rollback failure for {key}");
            }
            self.inner.delete_if_value(project, key, expected)
        }
    }

    #[test]
    fn write_output_noclobber_preserves_existing_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("output.env");
        std::fs::write(&path, b"old").unwrap();

        let err = write_output(&path, b"new", false).unwrap_err();

        assert!(err.to_string().contains("--force"), "{err}");
        assert_eq!(std::fs::read(&path).unwrap(), b"old");
    }

    #[test]
    fn write_output_force_replaces_existing_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("output.env");
        std::fs::write(&path, b"old").unwrap();

        write_output(&path, b"new", true).unwrap();

        assert_eq!(std::fs::read(&path).unwrap(), b"new");
    }

    fn run_args() -> DotenvxRunArgs {
        DotenvxRunArgs {
            dotenvx_bin: "dotenvx-test-bin".to_string(),
            files: vec![PathBuf::from(".env"), PathBuf::from(".env.production")],
            keys: Vec::new(),
            envs: Vec::new(),
            command: vec!["npm".to_string(), "test".to_string()],
        }
    }

    #[test]
    fn parses_dotenvx_keys_without_values_in_output() {
        let parsed = parse_dotenvx_keys(
            r#"
            # comment
            export DOTENV_PRIVATE_KEY="dotenvx-default-value"
            DOTENV_PRIVATE_KEY_PRODUCTION='dotenvx-prod-value'
            NOT_PRIVATE=value
            "#,
        )
        .unwrap();
        assert_eq!(
            plain_entries(parsed),
            vec![
                (
                    "DOTENV_PRIVATE_KEY".to_string(),
                    "dotenvx-default-value".to_string()
                ),
                (
                    "DOTENV_PRIVATE_KEY_PRODUCTION".to_string(),
                    "dotenvx-prod-value".to_string()
                ),
            ]
        );
    }

    #[test]
    fn parses_quoted_dotenvx_values_with_escapes_and_comments() {
        let parsed = parse_dotenvx_keys(
            r#"
            DOTENV_PRIVATE_KEY="value with \"escaped quote\"" # trailing comment
            DOTENV_PRIVATE_KEY_PRODUCTION='single quoted value' # trailing comment
            "#,
        )
        .unwrap();
        assert_eq!(
            plain_entries(parsed),
            vec![
                (
                    "DOTENV_PRIVATE_KEY".to_string(),
                    "value with \"escaped quote\"".to_string()
                ),
                (
                    "DOTENV_PRIVATE_KEY_PRODUCTION".to_string(),
                    "single quoted value".to_string()
                ),
            ]
        );
    }

    #[test]
    fn import_and_delete_update_store_index() {
        let store = MockSecretStore::keyring();
        let root = Path::new("/repo/app");
        let project = test_project(root);
        import_dotenvx_keys(
            &store,
            &project,
            vec![
                (
                    "DOTENV_PRIVATE_KEY".to_string(),
                    "dotenvx-default-value".to_string(),
                ),
                (
                    "DOTENV_PRIVATE_KEY_PRODUCTION".to_string(),
                    "dotenvx-production-value".to_string(),
                ),
            ],
        )
        .unwrap();

        assert_eq!(
            store.get(&project, "DOTENV_PRIVATE_KEY").unwrap(),
            Some("dotenvx-default-value".to_string())
        );
        assert_eq!(
            store.list_keys(&project).unwrap(),
            BTreeSet::from([
                "DOTENV_PRIVATE_KEY".to_string(),
                "DOTENV_PRIVATE_KEY_PRODUCTION".to_string()
            ])
        );

        dotenvx_delete_with_store(
            &store,
            &project,
            DotenvxDeleteArgs {
                all: false,
                key: None,
                env: Some("production".to_string()),
            },
        )
        .unwrap();

        assert_eq!(
            store
                .get(&project, "DOTENV_PRIVATE_KEY_PRODUCTION")
                .unwrap(),
            None
        );
        assert_eq!(
            store.list_keys(&project).unwrap(),
            BTreeSet::from(["DOTENV_PRIVATE_KEY".to_string()])
        );
    }

    #[test]
    fn a_failed_deletion_does_not_keep_the_other_keys() {
        let project = ProjectIdentity {
            root: PathBuf::from("/repo/app"),
            project_id: None,
        };
        let store = FailingRollbackSecretStore::new("A");
        for key in ["A", "B"] {
            store.put(&project, key, "value").unwrap();
        }
        let keys = vec!["A".to_string(), "B".to_string()];
        let (deleted, result) = delete_keys(&store, &project, keys);
        assert_eq!(deleted, ["B"]);
        let err = format!("{:#}", result.unwrap_err());
        assert!(err.starts_with("delete A: simulated"), "{err}");
        assert!(store.get(&project, "A").unwrap().is_some());
        assert!(store.get(&project, "B").unwrap().is_none());
    }

    #[test]
    fn delete_all_removes_keys_and_index() {
        let store = MockSecretStore::keyring();
        let root = Path::new("/repo/app");
        let project = test_project(root);
        import_dotenvx_keys(
            &store,
            &project,
            vec![
                (
                    "DOTENV_PRIVATE_KEY".to_string(),
                    "dotenvx-default-value".to_string(),
                ),
                (
                    "DOTENV_PRIVATE_KEY_STAGING".to_string(),
                    "dotenvx-staging-value".to_string(),
                ),
            ],
        )
        .unwrap();

        dotenvx_delete_with_store(
            &store,
            &project,
            DotenvxDeleteArgs {
                all: true,
                key: None,
                env: None,
            },
        )
        .unwrap();

        assert!(store.list_keys(&project).unwrap().is_empty());
        assert_eq!(store.get(&project, "DOTENV_PRIVATE_KEY").unwrap(), None);
        assert_eq!(
            store.get(&project, "DOTENV_PRIVATE_KEY_STAGING").unwrap(),
            None
        );
    }

    #[test]
    fn delete_targets_require_explicit_target() {
        let err = delete_targets(
            &MockSecretStore::keyring(),
            &ProjectIdentity {
                root: PathBuf::from("/repo/app"),
                project_id: None,
            },
            DotenvxDeleteArgs {
                all: false,
                key: None,
                env: None,
            },
            &BTreeSet::new(),
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("pass --all, --key, or --env"),
            "{err}"
        );
    }

    #[test]
    fn delete_targets_validate_explicit_key_names() {
        let err = delete_targets(
            &MockSecretStore::keyring(),
            &ProjectIdentity {
                root: PathBuf::from("/repo/app"),
                project_id: None,
            },
            DotenvxDeleteArgs {
                all: false,
                key: Some("DOTENV_PUBLIC_KEY".to_string()),
                env: None,
            },
            &BTreeSet::new(),
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("expected DOTENV_PRIVATE_KEY"),
            "{err}"
        );
    }

    #[test]
    fn run_targets_default_to_all_index_keys() {
        let args = run_args();
        let index = BTreeSet::from([
            "DOTENV_PRIVATE_KEY".to_string(),
            "DOTENV_PRIVATE_KEY_PRODUCTION".to_string(),
        ]);

        assert_eq!(
            run_targets(&args, &index).unwrap(),
            vec![
                "DOTENV_PRIVATE_KEY".to_string(),
                "DOTENV_PRIVATE_KEY_PRODUCTION".to_string()
            ]
        );
    }

    #[test]
    fn run_targets_validate_and_report_missing_keys() {
        let mut args = run_args();
        args.keys = vec!["DOTENV_PRIVATE_KEY_PRODUCTION".to_string()];
        args.envs = vec!["staging".to_string()];

        let err = run_targets(
            &args,
            &BTreeSet::from(["DOTENV_PRIVATE_KEY_PRODUCTION".to_string()]),
        )
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("dotenvx private key(s) not imported: DOTENV_PRIVATE_KEY_STAGING"),
            "{err}"
        );
    }

    #[test]
    fn build_run_command_injects_selected_keys_and_args() {
        let store = MockSecretStore::keyring();
        let root = Path::new("/repo/app");
        let project = test_project(root);
        import_dotenvx_keys(
            &store,
            &project,
            vec![
                (
                    "DOTENV_PRIVATE_KEY".to_string(),
                    "dotenvx-default-value".to_string(),
                ),
                (
                    "DOTENV_PRIVATE_KEY_PRODUCTION".to_string(),
                    "dotenvx-production-value".to_string(),
                ),
            ],
        )
        .unwrap();
        let mut args = run_args();
        args.envs = vec!["production".to_string()];

        let cmd = build_dotenvx_run_command(&store, &project, Path::new("/repo/app/subdir"), &args)
            .unwrap();
        assert_eq!(cmd.get_program(), "dotenvx-test-bin");
        assert_eq!(cmd.get_current_dir(), Some(Path::new("/repo/app/subdir")));
        assert_eq!(
            cmd.get_args().collect::<Vec<_>>(),
            vec![
                "run",
                "-f",
                ".env",
                "-f",
                ".env.production",
                "--",
                "npm",
                "test"
            ]
        );

        let envs = cmd.get_envs().collect::<Vec<_>>();
        assert!(envs.iter().any(|(key, value)| {
            *key == "DOTENV_PRIVATE_KEY_PRODUCTION"
                && value.as_deref() == Some(std::ffi::OsStr::new("dotenvx-production-value"))
        }));
        assert!(!envs.iter().any(|(key, _)| *key == "DOTENV_PRIVATE_KEY"));
    }

    #[test]
    fn build_run_command_reports_empty_index_and_missing_credential() {
        let store = MockSecretStore::keyring();
        let root = Path::new("/repo/app");
        let project = test_project(root);
        let empty_err = build_dotenvx_run_command(&store, &project, root, &run_args()).unwrap_err();
        assert!(
            empty_err
                .to_string()
                .contains("no stored dotenvx private keys"),
            "{empty_err}"
        );

        store
            .put(&project, "__index", r#"{"keys":["DOTENV_PRIVATE_KEY"]}"#)
            .unwrap();
        let missing_err =
            build_dotenvx_run_command(&store, &project, root, &run_args()).unwrap_err();
        assert!(
            missing_err
                .to_string()
                .contains("stored index references DOTENV_PRIVATE_KEY"),
            "{missing_err}"
        );
    }

    #[test]
    fn parse_env_value_rejects_malformed_quotes() {
        assert!(parse_env_value(r#""unterminated"#).is_err());
        assert!(parse_env_value(r#""value" trailing"#).is_err());
        assert!(parse_env_value(r#""dangling\"#).is_err());
    }

    #[test]
    fn rejects_invalid_private_key_name() {
        assert!(is_dotenvx_private_key_name("DOTENV_PRIVATE_KEY"));
        assert!(is_dotenvx_private_key_name("DOTENV_PRIVATE_KEY_PRODUCTION"));
        assert!(!is_dotenvx_private_key_name(
            "DOTENV_PRIVATE_KEY_production"
        ));
        assert!(!is_dotenvx_private_key_name("DOTENV_PUBLIC_KEY"));
    }

    #[test]
    fn maps_env_to_key() {
        assert_eq!(env_to_key("default"), "DOTENV_PRIVATE_KEY");
        assert_eq!(env_to_key("production"), "DOTENV_PRIVATE_KEY_PRODUCTION");
    }

    #[test]
    fn encrypt_decrypt_env_roundtrip_without_printing_key_material() {
        let keypair = Keypair::generate();
        let encrypted = encrypt_dotenv_body(
            "API_KEY=secret\nPUBLIC_VALUE=ok\n",
            "DOTENV_PUBLIC_KEY",
            &keypair.public_key(),
        )
        .unwrap();
        assert!(encrypted.contains("[SHK_NATIVE_ENV]"), "{encrypted}");
        assert!(encrypted.contains("DOTENV_PUBLIC_KEY="), "{encrypted}");
        assert!(encrypted.contains("API_KEY=\"encrypted:"), "{encrypted}");
        assert!(!encrypted.contains("API_KEY=secret"), "{encrypted}");
        assert!(!encrypted.contains(&keypair.private_key()), "{encrypted}");
        let plaintext = decrypt_dotenv_body(&encrypted, &keypair.private_key()).unwrap();
        let plaintext = String::from_utf8(plaintext.to_vec()).unwrap();
        assert!(plaintext.contains("API_KEY='secret'"), "{plaintext}");
        assert!(plaintext.contains("PUBLIC_VALUE='ok'"), "{plaintext}");
    }

    #[test]
    fn encrypt_decrypt_preserve_commented_dotenv_assignments() {
        let keypair = Keypair::generate();
        // shk-ignore-next-line secret.generic_api_key
        let commented = "  # API_KEY=commented-secret";
        let body = format!("{commented}\nexport   ACTIVE=secret\n");
        let encrypted =
            encrypt_dotenv_body(&body, "DOTENV_PUBLIC_KEY", &keypair.public_key()).unwrap();

        assert!(encrypted.contains(commented), "{encrypted}");
        assert!(encrypted.contains("ACTIVE=\"encrypted:"), "{encrypted}");
        assert!(!encrypted.contains("# API_KEY=\"encrypted:"), "{encrypted}");

        let plaintext = decrypt_dotenv_body(&encrypted, &keypair.private_key()).unwrap();
        let plaintext = String::from_utf8(plaintext.to_vec()).unwrap();

        assert!(plaintext.contains(commented), "{plaintext}");
        assert!(plaintext.contains("ACTIVE='secret'"), "{plaintext}");
    }

    #[test]
    fn encrypt_places_native_header_before_leading_comments() {
        let keypair = Keypair::generate();
        let public_key = keypair.public_key();
        let encrypted = encrypt_dotenv_body(
            "# leading comment\n\nAPI_KEY=secret\n",
            "DOTENV_PUBLIC_KEY",
            &public_key,
        )
        .unwrap();

        assert!(
            encrypted.starts_with(SHK_NATIVE_ENV_HEADER_START),
            "{encrypted}"
        );
        assert!(
            encrypted.contains(&format!(
                "DOTENV_PUBLIC_KEY=\"{public_key}\"\n# leading comment\n\nAPI_KEY=\"encrypted:"
            )),
            "{encrypted}"
        );
    }

    #[test]
    fn encrypt_marks_native_output_without_duplicating_header() {
        let keypair = Keypair::generate();
        let encrypted = encrypt_dotenv_body(
            "API_KEY=secret\n",
            "DOTENV_PUBLIC_KEY",
            &keypair.public_key(),
        )
        .unwrap();
        let encrypted_again =
            encrypt_dotenv_body(&encrypted, "DOTENV_PUBLIC_KEY", &keypair.public_key()).unwrap();

        assert_eq!(encrypted_again.matches("[SHK_NATIVE_ENV]").count(), 1);
        assert_eq!(encrypted_again.matches("[DOTENV_PUBLIC_KEY]").count(), 1);
        assert_eq!(
            encrypted_again.matches("shk native env encryption").count(),
            1
        );
        assert_eq!(encrypted_again.matches("dotenvx.com").count(), 0);
        assert_eq!(encrypted_again.matches("DOTENV_PUBLIC_KEY=").count(), 1);
        assert!(
            encrypted_again.contains("API_KEY=\"encrypted:"),
            "{encrypted_again}"
        );
    }

    #[test]
    fn encrypt_replaces_legacy_dotenvx_public_key_header() {
        let keypair = Keypair::generate();
        let encrypted = format!(
            "{}\n{}\n{}\n{}\nDOTENV_PUBLIC_KEY=\"{}\"\nAPI_KEY=\"encrypted:already\"\n",
            DOTENV_PUBLIC_KEY_HEADER_START,
            LEGACY_DOTENV_PUBLIC_KEY_HEADER_BODY,
            LEGACY_DOTENV_PUBLIC_KEY_HEADER_LINK,
            SHK_PUBLIC_KEY_HEADER_END,
            keypair.public_key(),
        );

        let encrypted_again =
            encrypt_dotenv_body(&encrypted, "DOTENV_PUBLIC_KEY", &keypair.public_key()).unwrap();

        assert!(
            encrypted_again.contains("[DOTENV_PUBLIC_KEY]"),
            "{encrypted_again}"
        );
        assert!(encrypted_again.contains("shk native env encryption"));
        assert!(!encrypted_again.contains("public-key encryption"));
        assert!(
            !encrypted_again.contains("dotenvx.com"),
            "{encrypted_again}"
        );
        assert!(encrypted_again.contains("API_KEY=\"encrypted:already\""));
    }

    #[test]
    fn encrypt_rejects_ciphertext_from_a_different_public_key() {
        let keypair = Keypair::generate();
        let other = Keypair::generate();
        let body = format!(
            "DOTENV_PUBLIC_KEY=\"{}\"\nAPI_KEY=\"encrypted:made-with-other-key\"\nNEW_KEY=plain\n",
            other.public_key(),
        );

        let err = encrypt_dotenv_body(&body, "DOTENV_PUBLIC_KEY", &keypair.public_key())
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("different DOTENV_PUBLIC_KEY"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn encrypt_rejects_ciphertext_with_a_different_public_key_name() {
        let keypair = Keypair::generate();
        let body = format!(
            "DOTENV_PUBLIC_KEY_PRODUCTION=\"{}\"\nAPI_KEY=\"encrypted:made-for-production\"\nNEW_KEY=plain\n",
            keypair.public_key(),
        );

        let err = encrypt_dotenv_body(&body, "DOTENV_PUBLIC_KEY", &keypair.public_key())
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("different DOTENV_PUBLIC_KEY"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn encrypt_rejects_ciphertext_without_a_public_key_header() {
        let keypair = Keypair::generate();
        let err = encrypt_dotenv_body(
            "TOKEN=\"encrypted:ciphertext\"\nNEW_KEY=plain\n",
            "DOTENV_PUBLIC_KEY",
            &keypair.public_key(),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("no DOTENV_PUBLIC_KEY"), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn encrypt_rejects_symlinked_input() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("source.env");
        let link = dir.path().join(".env");
        std::fs::write(&source, "API_KEY=plain\n").unwrap();
        symlink(&source, &link).unwrap();

        let err = ensure_regular_env_encrypt_input(&link)
            .unwrap_err()
            .to_string();
        assert!(err.contains("non-regular env file"), "{err}");
    }

    #[test]
    fn encrypt_allows_stale_public_key_header_over_plaintext_values() {
        let keypair = Keypair::generate();
        let other = Keypair::generate();
        let body = format!(
            "DOTENV_PUBLIC_KEY=\"{}\"\nAPI_KEY=plain\n",
            other.public_key(),
        );

        let encrypted =
            encrypt_dotenv_body(&body, "DOTENV_PUBLIC_KEY", &keypair.public_key()).unwrap();
        assert!(
            encrypted.contains(&format!("DOTENV_PUBLIC_KEY=\"{}\"", keypair.public_key())),
            "{encrypted}"
        );
        assert!(encrypted.contains("API_KEY=\"encrypted:"), "{encrypted}");
    }

    #[test]
    fn decrypt_removes_managed_headers() {
        let keypair = Keypair::generate();
        let encrypted = encrypt_dotenv_body(
            "API_KEY=secret\n",
            "DOTENV_PUBLIC_KEY",
            &keypair.public_key(),
        )
        .unwrap();
        let plaintext = decrypt_dotenv_body(&encrypted, &keypair.private_key()).unwrap();
        let plaintext = String::from_utf8(plaintext.to_vec()).unwrap();

        assert!(!plaintext.contains("[SHK_NATIVE_ENV]"), "{plaintext}");
        assert!(!plaintext.contains("[DOTENV_PUBLIC_KEY]"), "{plaintext}");
        assert!(
            !plaintext.contains("shk native env encryption"),
            "{plaintext}"
        );
        assert!(!plaintext.contains("dotenvx.com"), "{plaintext}");
        assert!(plaintext.contains("API_KEY='secret'"), "{plaintext}");
    }

    #[test]
    fn decrypt_rejects_wrong_private_key() {
        let keypair = Keypair::generate();
        let wrong_keypair = Keypair::generate();
        let encrypted =
            encrypt_dotenv_body("SECRET=value\n", "DOTENV_PUBLIC_KEY", &keypair.public_key())
                .unwrap();
        let err = decrypt_dotenv_body(&encrypted, &wrong_keypair.private_key()).unwrap_err();
        assert!(err.to_string().contains("decrypt SECRET"), "{err:#}");
    }

    #[test]
    fn env_root_key_is_created_once_in_store() {
        let native_store = MockSecretStore::keyring();
        let dotenvx_store = MockSecretStore::keyring();
        let root = Path::new("/repo");
        let project = test_project(root);
        encrypt_env_plaintext_with_stores(
            &native_store,
            &dotenvx_store,
            &project,
            "DOTENV_PRIVATE_KEY",
            "NAME=value\n",
        )
        .unwrap();
        let first = read_native_env_key(&native_store, &project, "DOTENV_PRIVATE_KEY")
            .unwrap()
            .unwrap();
        encrypt_env_plaintext_with_stores(
            &native_store,
            &dotenvx_store,
            &project,
            "DOTENV_PRIVATE_KEY",
            "NAME=value\n",
        )
        .unwrap();
        let second = read_native_env_key(&native_store, &project, "DOTENV_PRIVATE_KEY")
            .unwrap()
            .unwrap();
        assert_eq!(first.public_key, second.public_key);
        assert_eq!(first.private_key, second.private_key);
    }

    #[test]
    fn encrypt_does_not_persist_a_new_key_when_the_input_is_rejected() {
        let native_store = MockSecretStore::keyring();
        let dotenvx_store = MockSecretStore::keyring();
        let project = test_project(Path::new("/repo"));

        let err = encrypt_env_plaintext_with_stores(
            &native_store,
            &dotenvx_store,
            &project,
            "DOTENV_PRIVATE_KEY",
            "NAME=value\nnot an assignment\n",
        )
        .unwrap_err();

        assert!(format!("{err:#}").contains("line 2"), "{err:#}");
        assert!(native_store.list_keys(&project).unwrap().is_empty());
        assert_eq!(
            native_store.get(&project, "DOTENV_PRIVATE_KEY").unwrap(),
            None
        );
    }

    #[test]
    fn encrypt_refuses_to_generate_a_key_for_input_with_a_public_key_header() {
        let native_store = MockSecretStore::keyring();
        let dotenvx_store = MockSecretStore::keyring();
        let project = test_project(Path::new("/repo"));
        let other_machine = Keypair::generate();
        let body = format!(
            "DOTENV_PUBLIC_KEY=\"{}\"\nNAME=value\n",
            other_machine.public_key()
        );

        let err = encrypt_env_plaintext_with_stores(
            &native_store,
            &dotenvx_store,
            &project,
            "DOTENV_PRIVATE_KEY",
            &body,
        )
        .unwrap_err();

        let message = format!("{err:#}");
        assert!(message.contains("DOTENV_PUBLIC_KEY header"), "{message}");
        assert!(message.contains("no DOTENV_PRIVATE_KEY"), "{message}");
        assert!(native_store.list_keys(&project).unwrap().is_empty());

        // A header for another key name does not block key creation.
        encrypt_env_plaintext_with_stores(
            &native_store,
            &dotenvx_store,
            &project,
            "DOTENV_PRIVATE_KEY_STAGING",
            &body,
        )
        .unwrap();
        assert!(
            read_native_env_key(&native_store, &project, "DOTENV_PRIVATE_KEY_STAGING")
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn encrypt_fails_without_output_when_the_new_key_cannot_be_stored() {
        let dotenvx_store = MockSecretStore::keyring();
        let project = test_project(Path::new("/repo"));

        let err = encrypt_env_plaintext_with_stores(
            &FailingPutSecretStore,
            &dotenvx_store,
            &project,
            "DOTENV_PRIVATE_KEY",
            "NAME=value\n",
        )
        .unwrap_err();

        assert!(format!("{err:#}").contains("store DOTENV_PRIVATE_KEY"));
    }

    #[test]
    fn encrypt_does_not_persist_a_new_key_when_the_output_exists_without_force() {
        let native_store = MockSecretStore::keyring();
        let dotenvx_store = MockSecretStore::keyring();
        let dir = tempfile::tempdir().unwrap();
        let project = test_project(dir.path());
        let input = dir.path().join("input.env");
        let output = dir.path().join("output.env");
        std::fs::write(&input, "NAME=value\n").unwrap();
        std::fs::write(&output, "existing\n").unwrap();

        let err = encrypt_env_file_with_stores(
            &native_store,
            &dotenvx_store,
            &project,
            "DOTENV_PRIVATE_KEY",
            &input,
            &output,
            false,
        )
        .unwrap_err();

        assert!(err.to_string().contains("--force"), "{err}");
        assert!(native_store.list_keys(&project).unwrap().is_empty());
        assert_eq!(std::fs::read(&output).unwrap(), b"existing\n");

        // With overwrite allowed the same call stores a key and writes.
        encrypt_env_file_with_stores(
            &native_store,
            &dotenvx_store,
            &project,
            "DOTENV_PRIVATE_KEY",
            &input,
            &output,
            true,
        )
        .unwrap();
        assert!(
            read_native_env_key(&native_store, &project, "DOTENV_PRIVATE_KEY")
                .unwrap()
                .is_some()
        );
        let written = std::fs::read_to_string(&output).unwrap();
        assert!(written.contains("NAME=\"encrypted:"), "{written}");
    }

    #[test]
    fn encrypt_accepts_a_byte_order_mark_before_a_comment_or_blank_line() {
        let keypair = Keypair::generate();
        for first_line in ["# heading", ""] {
            let body = format!("\u{FEFF}{first_line}\nNAME=value\n");
            let encrypted =
                encrypt_dotenv_body(&body, "DOTENV_PUBLIC_KEY", &keypair.public_key()).unwrap();
            // The managed header stays first and the mark is not carried
            // into the middle of the file.
            assert!(!encrypted.contains('\u{FEFF}'), "{encrypted}");
            assert!(
                encrypted.contains(&format!("\n{first_line}\nNAME=\"encrypted:")),
                "{encrypted}"
            );

            // The documented re-encrypt flow accepts its own output.
            let again = encrypt_dotenv_body(&encrypted, "DOTENV_PUBLIC_KEY", &keypair.public_key())
                .unwrap();
            assert!(!again.contains('\u{FEFF}'), "{again}");

            let plaintext = decrypt_dotenv_body(&again, &keypair.private_key()).unwrap();
            assert_eq!(
                String::from_utf8(plaintext.to_vec()).unwrap(),
                format!("{first_line}\nNAME='value'\n")
            );
        }
    }

    #[test]
    fn reencrypt_accepts_a_byte_order_mark_left_mid_file_by_earlier_releases() {
        let keypair = Keypair::generate();
        let encrypted = encrypt_dotenv_body(
            "# heading = text\nNAME=value\n",
            "DOTENV_PUBLIC_KEY",
            &keypair.public_key(),
        )
        .unwrap();
        // Earlier releases wrote the mark back in front of the first comment
        // or blank line, below the managed header.
        for marked in [
            "\n\u{FEFF}# heading = text\n",
            "\n \u{FEFF}# heading = text\n",
        ] {
            let legacy = encrypted.replacen("\n# heading = text\n", marked, 1);
            assert!(legacy.contains('\u{FEFF}') && !legacy.starts_with('\u{FEFF}'));

            let again =
                encrypt_dotenv_body(&legacy, "DOTENV_PUBLIC_KEY", &keypair.public_key()).unwrap();
            assert!(!again.contains('\u{FEFF}'), "{again}");
            assert!(
                again.contains("\n# heading = text\nNAME=\"encrypted:"),
                "{again}"
            );
            let plaintext = decrypt_dotenv_body(&again, &keypair.private_key()).unwrap();
            assert_eq!(plaintext.as_slice(), b"# heading = text\nNAME='value'\n");

            // Reading the legacy file does not take the marked comment for an
            // assignment either.
            let material = NativeEnvKeyMaterial {
                public_key: keypair.public_key(),
                private_key: keypair.private_key(),
            };
            let pairs = decrypt_dotenv_env_pairs(&legacy, &[material]).unwrap();
            assert_eq!(pairs.len(), 1);
            assert_eq!(pairs[0].0, "NAME");
            let plaintext = decrypt_dotenv_body(&legacy, &keypair.private_key()).unwrap();
            assert!(plaintext.ends_with(b"NAME='value'\n"));
        }

        // A mark in front of a mid-file assignment is not part of the key.
        let body = "FIRST=one\n\u{FEFF}NAME=value\n";
        let encrypted =
            encrypt_dotenv_body(body, "DOTENV_PUBLIC_KEY", &keypair.public_key()).unwrap();
        assert!(!encrypted.contains('\u{FEFF}'), "{encrypted}");
        let plaintext = decrypt_dotenv_body(&encrypted, &keypair.private_key()).unwrap();
        assert_eq!(plaintext.as_slice(), b"FIRST='one'\nNAME='value'\n");
    }

    #[test]
    fn encrypt_accepts_a_byte_order_mark_before_an_assignment() {
        let keypair = Keypair::generate();
        let body = "\u{FEFF}NAME=value\nOTHER=ok\n";
        let encrypted =
            encrypt_dotenv_body(body, "DOTENV_PUBLIC_KEY", &keypair.public_key()).unwrap();
        assert!(!encrypted.contains('\u{FEFF}'), "{encrypted}");
        assert!(encrypted.contains("\nNAME=\"encrypted:"), "{encrypted}");

        let plaintext = decrypt_dotenv_body(&encrypted, &keypair.private_key()).unwrap();
        assert_eq!(plaintext.as_slice(), b"NAME='value'\nOTHER='ok'\n");
    }

    #[test]
    fn a_byte_order_mark_does_not_hide_a_public_key_header() {
        let other_machine = Keypair::generate();
        let body = format!(
            "\u{FEFF}DOTENV_PUBLIC_KEY=\"{}\"\nNAME=value\n",
            other_machine.public_key()
        );
        assert!(dotenv_body_declares_key(&body, "DOTENV_PUBLIC_KEY"));
    }

    #[test]
    fn encrypt_output_decrypts_with_the_newly_stored_key() {
        let native_store = MockSecretStore::keyring();
        let dotenvx_store = MockSecretStore::keyring();
        let project = test_project(Path::new("/repo"));

        let encrypted = encrypt_env_plaintext_with_stores(
            &native_store,
            &dotenvx_store,
            &project,
            "DOTENV_PRIVATE_KEY",
            "NAME=value\n",
        )
        .unwrap();
        let stored = read_native_env_key(&native_store, &project, "DOTENV_PRIVATE_KEY")
            .unwrap()
            .unwrap();
        let plaintext = decrypt_dotenv_body(&encrypted, &stored.private_key).unwrap();
        assert_eq!(plaintext.as_slice(), b"NAME='value'\n");
    }

    #[test]
    fn key_import_stores_native_key_material_without_printing_value() {
        let store = MockSecretStore::keyring();
        let root = Path::new("/repo");
        let project = test_project(root);
        let keypair = Keypair::generate();

        import_native_env_key_with_store(
            &store,
            &project,
            "DOTENV_PRIVATE_KEY",
            &keypair.private_key(),
            false,
        )
        .unwrap();

        let stored = read_native_env_key(&store, &project, "DOTENV_PRIVATE_KEY")
            .unwrap()
            .unwrap();
        assert_eq!(stored.public_key, keypair.public_key());
        assert_eq!(stored.private_key, keypair.private_key());
        assert_eq!(
            store.list_keys(&project).unwrap(),
            BTreeSet::from(["DOTENV_PRIVATE_KEY".to_string()])
        );
    }

    #[test]
    fn key_import_requires_force_for_existing_native_key() {
        let store = MockSecretStore::keyring();
        let root = Path::new("/repo");
        let project = test_project(root);
        let first = Keypair::generate();
        let second = Keypair::generate();
        import_native_env_key_with_store(
            &store,
            &project,
            "DOTENV_PRIVATE_KEY",
            &first.private_key(),
            false,
        )
        .unwrap();

        let err = import_native_env_key_with_store(
            &store,
            &project,
            "DOTENV_PRIVATE_KEY",
            &second.private_key(),
            false,
        )
        .unwrap_err();
        assert!(err.to_string().contains("--force"), "{err}");

        import_native_env_key_with_store(
            &store,
            &project,
            "DOTENV_PRIVATE_KEY",
            &second.private_key(),
            true,
        )
        .unwrap();
        let stored = read_native_env_key(&store, &project, "DOTENV_PRIVATE_KEY")
            .unwrap()
            .unwrap();
        assert_eq!(stored.private_key, second.private_key());
    }

    #[test]
    fn native_key_delete_updates_store_index() {
        let store = MockSecretStore::keyring();
        let root = Path::new("/repo");
        let project = test_project(root);
        let default = Keypair::generate();
        let production = Keypair::generate();
        import_native_env_key_with_store(
            &store,
            &project,
            "DOTENV_PRIVATE_KEY",
            &default.private_key(),
            false,
        )
        .unwrap();
        import_native_env_key_with_store(
            &store,
            &project,
            "DOTENV_PRIVATE_KEY_PRODUCTION",
            &production.private_key(),
            false,
        )
        .unwrap();

        key_delete_with_store(
            &store,
            &MockSecretStore::keyring(),
            &project,
            EnvKeyDeleteArgs {
                all: false,
                key: None,
                env: Some("production".to_string()),
            },
        )
        .unwrap();

        assert!(
            read_native_env_key(&store, &project, "DOTENV_PRIVATE_KEY_PRODUCTION")
                .unwrap()
                .is_none()
        );
        assert_eq!(
            store.list_keys(&project).unwrap(),
            BTreeSet::from(["DOTENV_PRIVATE_KEY".to_string()])
        );

        key_delete_with_store(
            &store,
            &MockSecretStore::keyring(),
            &project,
            EnvKeyDeleteArgs {
                all: true,
                key: None,
                env: None,
            },
        )
        .unwrap();
        assert!(store.list_keys(&project).unwrap().is_empty());
        assert!(
            read_native_env_key(&store, &project, "DOTENV_PRIVATE_KEY")
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn unindexed_keys_are_deleted_with_all_but_not_used() {
        struct UnindexedKeyStore(MockSecretStore);

        impl SecretStore for UnindexedKeyStore {
            fn put(&self, project: &ProjectIdentity, key: &str, value: &str) -> Result<()> {
                self.0.put(project, key, value)
            }

            fn get(&self, project: &ProjectIdentity, key: &str) -> Result<Option<String>> {
                self.0.get(project, key)
            }

            fn delete(&self, project: &ProjectIdentity, key: &str) -> Result<()> {
                self.0.delete(project, key)
            }

            fn list_keys(&self, _project: &ProjectIdentity) -> Result<BTreeSet<String>> {
                Ok(BTreeSet::new())
            }

            fn list_unindexed_keys(&self, project: &ProjectIdentity) -> Result<BTreeSet<String>> {
                self.0.list_keys(project)
            }
        }

        let store = UnindexedKeyStore(MockSecretStore::keyring());
        let project = test_project(Path::new("/repo"));
        for key in ["DOTENV_PRIVATE_KEY", "NODE_OPTIONS"] {
            store.put(&project, key, "value").unwrap();
        }
        let index = store.list_keys(&project).unwrap();
        assert!(run_targets(&run_args(), &index).unwrap().is_empty());
        let migrated = keys_for_migration(&store, &project, &BTreeSet::new()).unwrap();
        assert!(migrated.is_empty());

        let args = DotenvxDeleteArgs {
            all: true,
            key: None,
            env: None,
        };
        dotenvx_delete_with_store(&store, &project, args).unwrap();
        assert!(!store_has_key(&store, &project, "DOTENV_PRIVATE_KEY").unwrap());
        assert!(store_has_key(&store, &project, "NODE_OPTIONS").unwrap());
    }

    #[test]
    fn dotenvx_delete_can_remove_unindexed_explicit_key() {
        let store = MockSecretStore::keyring();
        let project = test_project(Path::new("/repo"));
        store
            .put(&project, "DOTENV_PRIVATE_KEY_STAGING", "value")
            .unwrap();
        // Lose the index.
        store.delete(&project, "__index").unwrap();
        assert!(store.list_keys(&project).unwrap().is_empty());

        let args = DotenvxDeleteArgs {
            all: false,
            key: None,
            env: Some("staging".to_string()),
        };
        dotenvx_delete_with_store(&store, &project, args).unwrap();
        assert!(!store_has_key(&store, &project, "DOTENV_PRIVATE_KEY_STAGING").unwrap());
    }

    #[test]
    fn native_key_delete_can_remove_unindexed_explicit_key() {
        let store = MockSecretStore::keyring();
        let root = Path::new("/repo");
        let project = test_project(root);
        let keypair = Keypair::generate();
        let material = NativeEnvKeyMaterial {
            public_key: keypair.public_key(),
            private_key: keypair.private_key(),
        };
        store
            .put(
                &project,
                "DOTENV_PRIVATE_KEY_STAGING",
                &serde_json::to_string(&material).unwrap(),
            )
            .unwrap();

        key_delete_with_store(
            &store,
            &MockSecretStore::keyring(),
            &project,
            EnvKeyDeleteArgs {
                all: false,
                key: Some("DOTENV_PRIVATE_KEY_STAGING".to_string()),
                env: None,
            },
        )
        .unwrap();

        assert_eq!(
            store.get(&project, "DOTENV_PRIVATE_KEY_STAGING").unwrap(),
            None
        );
    }

    #[test]
    fn key_export_instructions_do_not_include_raw_key_material() {
        let keypair = Keypair::generate();
        let default_body = key_export_instructions(
            Path::new("/repo"),
            "DOTENV_PRIVATE_KEY",
            "default",
            None,
            KeyStoreStatus::Missing,
            SecretStoreBackend::Keyring,
        );
        assert!(
            default_body.contains("shk env key import"),
            "{default_body}"
        );
        assert!(
            !default_body.contains("shk env key import --env default"),
            "{default_body}"
        );

        let body = key_export_instructions(
            Path::new("/repo"),
            "DOTENV_PRIVATE_KEY_PRODUCTION",
            "production",
            None,
            KeyStoreStatus::Native,
            SecretStoreBackend::OnePassword,
        );

        assert!(
            body.contains("shk env key import --env production"),
            "{body}"
        );
        assert!(body.contains("configured 1Password vault"), "{body}");
        assert!(!body.contains("OS credential store"), "{body}");
        assert!(body.contains("does not print raw key material"), "{body}");
        assert!(!body.contains(&keypair.private_key()), "{body}");
    }

    #[test]
    fn env_key_name_rejects_key_and_non_default_env_together() {
        let err = env_key_name(
            Some(&"DOTENV_PRIVATE_KEY_PRODUCTION".to_string()),
            "staging",
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("only one of --key or --env"),
            "{err}"
        );
        assert_eq!(
            env_key_name(
                Some(&"DOTENV_PRIVATE_KEY_PRODUCTION".to_string()),
                "default"
            )
            .unwrap(),
            "DOTENV_PRIVATE_KEY_PRODUCTION"
        );
    }

    #[test]
    fn stored_key_status_prefers_native_store() {
        let native_store = MockSecretStore::keyring();
        let dotenvx_store = MockSecretStore::keyring();
        let root = Path::new("/repo");
        let project = test_project(root);
        let native = Keypair::generate();
        let imported = Keypair::generate();
        import_native_env_key_with_store(
            &native_store,
            &project,
            "DOTENV_PRIVATE_KEY",
            &native.private_key(),
            false,
        )
        .unwrap();
        dotenvx_store
            .put(&project, "DOTENV_PRIVATE_KEY", &imported.private_key())
            .unwrap();

        assert_eq!(
            stored_key_status(
                &native_store,
                &dotenvx_store,
                &project,
                "DOTENV_PRIVATE_KEY"
            )
            .unwrap(),
            KeyStoreStatus::Native
        );
    }

    #[test]
    fn native_env_adopts_imported_dotenvx_keys_for_migration() {
        let native_store = MockSecretStore::keyring();
        let dotenvx_store = MockSecretStore::keyring();
        let root = Path::new("/repo");
        let project = test_project(root);
        let keypair = Keypair::generate();
        dotenvx_store
            .put(&project, "DOTENV_PRIVATE_KEY", &keypair.private_key())
            .unwrap();

        let key = read_or_adopt_env_key_material(
            &native_store,
            &dotenvx_store,
            &project,
            "DOTENV_PRIVATE_KEY",
        )
        .unwrap()
        .unwrap();
        assert_eq!(key.public_key, keypair.public_key());
        assert_eq!(key.private_key, keypair.private_key());
        let adopted = read_native_env_key(&native_store, &project, "DOTENV_PRIVATE_KEY")
            .unwrap()
            .unwrap();
        assert_eq!(adopted.public_key, keypair.public_key());
        assert_eq!(adopted.private_key, keypair.private_key());
    }

    #[test]
    fn native_env_uses_imported_dotenvx_key_when_adoption_fails() {
        let native_store = FailingPutSecretStore;
        let dotenvx_store = MockSecretStore::keyring();
        let root = Path::new("/repo");
        let project = test_project(root);
        let keypair = Keypair::generate();
        dotenvx_store
            .put(&project, "DOTENV_PRIVATE_KEY", &keypair.private_key())
            .unwrap();

        let key = read_or_adopt_env_key_material(
            &native_store,
            &dotenvx_store,
            &project,
            "DOTENV_PRIVATE_KEY",
        )
        .unwrap()
        .unwrap();

        assert_eq!(key.public_key, keypair.public_key());
        assert_eq!(key.private_key, keypair.private_key());
    }

    #[test]
    fn native_env_prefers_native_key_over_imported_dotenvx_key() {
        let native_store = MockSecretStore::keyring();
        let dotenvx_store = MockSecretStore::keyring();
        let root = Path::new("/repo");
        let project = test_project(root);
        let native = Keypair::generate();
        let imported = Keypair::generate();
        let native_material = NativeEnvKeyMaterial {
            public_key: native.public_key(),
            private_key: native.private_key(),
        };
        native_store
            .put(
                &project,
                "DOTENV_PRIVATE_KEY",
                &serde_json::to_string(&native_material).unwrap(),
            )
            .unwrap();
        dotenvx_store
            .put(&project, "DOTENV_PRIVATE_KEY", &imported.private_key())
            .unwrap();

        let key = read_or_adopt_env_key_material(
            &native_store,
            &dotenvx_store,
            &project,
            "DOTENV_PRIVATE_KEY",
        )
        .unwrap()
        .unwrap();
        assert_eq!(key.public_key, native.public_key());
        assert_eq!(key.private_key, native.private_key());
    }

    #[test]
    fn encrypt_rejects_private_key_entries() {
        let keypair = Keypair::generate();
        let err = encrypt_dotenv_body(
            "DOTENV_PRIVATE_KEY=dotenvx-secret-demo-value\n",
            "DOTENV_PUBLIC_KEY",
            &keypair.public_key(),
        )
        .unwrap_err();
        assert!(err.to_string().contains("refusing to encrypt"), "{err}");
    }

    #[test]
    fn native_run_command_decrypts_values_without_key_env_injection() {
        let keypair = Keypair::generate();
        let encrypted = encrypt_dotenv_body(
            "API_KEY=secret\n",
            "DOTENV_PUBLIC_KEY",
            &keypair.public_key(),
        )
        .unwrap();
        let material = NativeEnvKeyMaterial {
            public_key: keypair.public_key(),
            private_key: keypair.private_key(),
        };
        let args = EnvRunArgs {
            files: Vec::new(),
            keys: Vec::new(),
            envs: Vec::new(),
            redact: false,
            no_redact: false,
            command: vec!["npm".to_string(), "test".to_string()],
        };
        let pairs = decrypt_dotenv_env_pairs(&encrypted, &[material]).unwrap();
        assert_eq!(
            plain_entries(pairs),
            vec![("API_KEY".to_string(), "secret".to_string())]
        );

        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(".env"), encrypted).unwrap();
        let keypair = Keypair::generate();
        let encrypted = encrypt_dotenv_body(
            "API_KEY=secret\n",
            "DOTENV_PUBLIC_KEY",
            &keypair.public_key(),
        )
        .unwrap();
        std::fs::write(dir.path().join(".env"), encrypted).unwrap();
        let material = NativeEnvKeyMaterial {
            public_key: keypair.public_key(),
            private_key: keypair.private_key(),
        };
        let (cmd, encrypted_values) =
            build_native_env_run_command(dir.path(), &args, &[material]).unwrap();
        assert_eq!(
            plain_entries(encrypted_values),
            vec![("API_KEY".to_string(), "secret".to_string())]
        );
        let envs = cmd.get_envs().collect::<Vec<_>>();
        assert!(envs.iter().any(|(key, value)| {
            *key == "API_KEY" && value.as_deref() == Some(std::ffi::OsStr::new("secret"))
        }));
        assert!(!envs.iter().any(|(key, _)| *key == "DOTENV_PRIVATE_KEY"));
    }

    #[test]
    fn run_commands_remove_inherited_private_key_env_vars() {
        let mut cmd = Command::new("npm");
        remove_private_key_env_vars(
            &mut cmd,
            [
                ("DOTENV_PRIVATE_KEY", "default-secret"),
                ("DOTENV_PRIVATE_KEY_PRODUCTION", "production-secret"),
                ("DOTENV_PRIVATE_KEY_production", "invalid-lowercase"),
                ("APP_SECRET", "app-secret"),
            ],
        );

        let envs = cmd.get_envs().collect::<Vec<_>>();
        assert!(
            envs.iter()
                .any(|(key, value)| { *key == "DOTENV_PRIVATE_KEY" && value.is_none() })
        );
        assert!(
            envs.iter()
                .any(|(key, value)| { *key == "DOTENV_PRIVATE_KEY_PRODUCTION" && value.is_none() })
        );
        assert!(!envs.iter().any(|(key, _)| *key == "APP_SECRET"));
        assert!(
            !envs
                .iter()
                .any(|(key, _)| *key == "DOTENV_PRIVATE_KEY_production")
        );
    }

    #[test]
    fn native_run_targets_default_to_project_key() {
        let args = EnvRunArgs {
            files: Vec::new(),
            keys: Vec::new(),
            envs: Vec::new(),
            redact: false,
            no_redact: false,
            command: vec!["echo".to_string(), "ok".to_string()],
        };
        assert_eq!(
            native_run_targets(&args).unwrap(),
            vec!["DOTENV_PRIVATE_KEY".to_string()]
        );
    }

    #[test]
    fn comparable_path_normalizes_relative_segments() {
        assert_eq!(
            comparable_path(Path::new("/repo/app"), Path::new("./.env")),
            comparable_path(Path::new("/repo/app"), Path::new(".env"))
        );
        assert_eq!(
            comparable_path(Path::new("/repo/app/sub"), Path::new("../.env")),
            PathBuf::from("/repo/app/.env")
        );
    }

    #[test]
    fn keys_for_migration_includes_unindexed_legacy_keys() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join(".env"),
            "DOTENV_PUBLIC_KEY=\"public-demo-key\"\n",
        )
        .unwrap();
        let project = test_project(dir.path());
        let store = MockSecretStore::keyring();
        store.insert_legacy_key(&project, "DOTENV_PRIVATE_KEY", "secret");
        assert!(store.list_keys(&project).unwrap().is_empty());

        let candidates = discover_private_key_candidates(dir.path()).unwrap();
        let keys = keys_for_migration(&store, &project, &candidates).unwrap();
        assert_eq!(keys, BTreeSet::from(["DOTENV_PRIVATE_KEY".to_string()]));
    }

    #[test]
    fn migration_discovers_unindexed_keys_referenced_by_subprojects() {
        let dir = tempfile::tempdir().unwrap();
        let subproject = dir.path().join("services/api");
        std::fs::create_dir_all(&subproject).unwrap();
        std::fs::write(
            subproject.join(".env.production"),
            "DOTENV_PUBLIC_KEY_PRODUCTION=\"public-demo-key\"\n",
        )
        .unwrap();
        let project = test_project(dir.path());
        let store = MockSecretStore::keyring();
        store.insert_legacy_key(&project, "DOTENV_PRIVATE_KEY_PRODUCTION", "secret");

        let candidates = discover_private_key_candidates(dir.path()).unwrap();
        let keys = keys_for_migration(&store, &project, &candidates).unwrap();

        assert_eq!(
            keys,
            BTreeSet::from(["DOTENV_PRIVATE_KEY_PRODUCTION".to_string()])
        );
    }

    #[test]
    fn migration_ignores_env_directories() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join(".env/bin")).unwrap();
        std::fs::write(
            dir.path().join(".env/bin/activate"),
            "export VIRTUAL_ENV=/tmp/demo\n",
        )
        .unwrap();

        assert!(
            discover_private_key_candidates(dir.path())
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn migration_candidate_rejects_oversized_env_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(".env.large");
        let file = std::fs::File::create(&path).unwrap();
        file.set_len(MAX_MIGRATION_CANDIDATE_BYTES + 1).unwrap();

        let err = discover_private_key_candidates(dir.path()).unwrap_err();
        assert!(err.to_string().contains("larger than"), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn migration_candidate_rejects_symlinks_and_special_files() {
        use std::os::unix::fs::{FileTypeExt, symlink};

        let symlink_dir = tempfile::tempdir().unwrap();
        let target = symlink_dir.path().join("target");
        std::fs::write(&target, "DOTENV_PUBLIC_KEY=public-demo-key\n").unwrap();
        symlink(&target, symlink_dir.path().join(".env.link")).unwrap();
        let err = discover_private_key_candidates(symlink_dir.path()).unwrap_err();
        assert!(err.to_string().contains("symlinked env file"), "{err}");

        let fifo_dir = tempfile::tempdir().unwrap();
        let fifo = fifo_dir.path().join(".env.fifo");
        let status = Command::new("mkfifo").arg(&fifo).status().unwrap();
        assert!(status.success());
        assert!(
            std::fs::symlink_metadata(&fifo)
                .unwrap()
                .file_type()
                .is_fifo()
        );
        let err = discover_private_key_candidates(fifo_dir.path()).unwrap_err();
        assert!(err.to_string().contains("non-regular env file"), "{err}");
    }

    #[test]
    fn public_to_private_key_name_maps_env_suffixes() {
        assert_eq!(
            public_to_private_key_name("DOTENV_PUBLIC_KEY").as_deref(),
            Some("DOTENV_PRIVATE_KEY")
        );
        assert_eq!(
            public_to_private_key_name("DOTENV_PUBLIC_KEY_PRODUCTION").as_deref(),
            Some("DOTENV_PRIVATE_KEY_PRODUCTION")
        );
        assert!(public_to_private_key_name("DOTENV_PUBLIC_KEY_production").is_none());
    }

    #[test]
    fn the_pseudonymize_key_is_planned_and_copied_like_an_env_key() {
        let project = test_project(Path::new("/repo/app"));
        let item = crate::commands::pseudonymize::STORE_ITEM;
        let source = MockSecretStore::keyring();
        let target = MockSecretStore::keyring();

        // No key: nothing to do.
        assert!(
            plan_pseudonymize_migration(&source, &target, &project)
                .unwrap()
                .is_empty()
        );

        source.put(&project, item, "key-material").unwrap();
        let plan = plan_pseudonymize_migration(&source, &target, &project).unwrap();
        assert_eq!(plan.len(), 1);
        let applied =
            apply_store_migration(PSEUDONYMIZE_STORE_NAME, &target, &project, &plan).unwrap();
        assert_eq!(applied, [0]);
        assert_eq!(
            target.get(&project, item).unwrap().as_deref(),
            Some("key-material")
        );
        // The source copy stays until the user deletes it.
        assert_eq!(
            source.get(&project, item).unwrap().as_deref(),
            Some("key-material")
        );

        // Already there with the same value: found, nothing written.
        let plan = plan_pseudonymize_migration(&source, &target, &project).unwrap();
        assert_eq!(plan.len(), 1);
        assert!(
            apply_store_migration(PSEUDONYMIZE_STORE_NAME, &target, &project, &plan)
                .unwrap()
                .is_empty()
        );

        // A different key in the destination stops the migration before any
        // write.
        let other = MockSecretStore::keyring();
        other.put(&project, item, "another-key").unwrap();
        let err = plan_pseudonymize_migration(&source, &other, &project)
            .err()
            .expect("conflicting destination key");
        assert!(format!("{err:#}").contains("different value"), "{err:#}");

        // Rolling back removes only what this migration wrote.
        let fresh = MockSecretStore::keyring();
        let plan = plan_pseudonymize_migration(&source, &fresh, &project).unwrap();
        let applied =
            apply_store_migration(PSEUDONYMIZE_STORE_NAME, &fresh, &project, &plan).unwrap();
        rollback_store_migration(&fresh, &project, &plan, &applied).unwrap();
        assert_eq!(fresh.get(&project, item).unwrap(), None);
    }

    #[test]
    fn copy_keys_between_mock_stores_preserves_source() {
        let project = test_project(Path::new("/repo/app"));
        let source_native = MockSecretStore::keyring();
        let source_dotenvx = MockSecretStore::keyring();
        let target_native = MockSecretStore::keyring();
        let target_dotenvx = MockSecretStore::keyring();
        source_native
            .put(&project, "DOTENV_PRIVATE_KEY", "value-a")
            .unwrap();
        source_dotenvx
            .put(&project, "DOTENV_PRIVATE_KEY_PRODUCTION", "value-b")
            .unwrap();

        let migration = copy_keys_between_stores(
            Path::new("/repo/app"),
            &project,
            &source_native,
            &source_dotenvx,
            &target_native,
            &target_dotenvx,
        )
        .unwrap();
        assert_eq!(migration.migrated(), 2);
        assert_eq!(
            source_native.list_keys(&project).unwrap(),
            BTreeSet::from(["DOTENV_PRIVATE_KEY".to_string()])
        );
        assert_eq!(
            source_dotenvx.list_keys(&project).unwrap(),
            BTreeSet::from(["DOTENV_PRIVATE_KEY_PRODUCTION".to_string()])
        );
        assert_eq!(
            target_native.list_keys(&project).unwrap(),
            BTreeSet::from(["DOTENV_PRIVATE_KEY".to_string()])
        );
        assert_eq!(
            target_dotenvx.list_keys(&project).unwrap(),
            BTreeSet::from(["DOTENV_PRIVATE_KEY_PRODUCTION".to_string()])
        );
    }

    #[test]
    fn copy_keys_between_stores_rejects_destination_conflicts() {
        let project = test_project(Path::new("/repo/app"));
        let source_native = MockSecretStore::keyring();
        let source_dotenvx = MockSecretStore::keyring();
        let target_native = MockSecretStore::keyring();
        let target_dotenvx = MockSecretStore::keyring();
        source_native
            .put(&project, "DOTENV_PRIVATE_KEY", "source-value")
            .unwrap();
        target_native
            .put(&project, "DOTENV_PRIVATE_KEY", "destination-value")
            .unwrap();

        let err = copy_keys_between_stores(
            Path::new("/repo/app"),
            &project,
            &source_native,
            &source_dotenvx,
            &target_native,
            &target_dotenvx,
        )
        .unwrap_err();

        assert!(err.to_string().contains("different value"), "{err}");
        assert!(!err.to_string().contains("source-value"));
        assert!(!err.to_string().contains("destination-value"));
        assert_eq!(
            source_native
                .get(&project, "DOTENV_PRIVATE_KEY")
                .unwrap()
                .as_deref(),
            Some("source-value")
        );
        assert_eq!(
            target_native
                .get(&project, "DOTENV_PRIVATE_KEY")
                .unwrap()
                .as_deref(),
            Some("destination-value")
        );
    }

    #[test]
    fn migration_preflights_all_conflicts_before_writing() {
        let project = test_project(Path::new("/repo/app"));
        let source_native = MockSecretStore::keyring();
        let source_dotenvx = MockSecretStore::keyring();
        let target_native = MockSecretStore::keyring();
        let target_dotenvx = MockSecretStore::keyring();
        source_native
            .put(&project, "DOTENV_PRIVATE_KEY", "value-a")
            .unwrap();
        source_dotenvx
            .put(&project, "DOTENV_PRIVATE_KEY_PRODUCTION", "source-value")
            .unwrap();
        target_dotenvx
            .put(
                &project,
                "DOTENV_PRIVATE_KEY_PRODUCTION",
                "destination-value",
            )
            .unwrap();

        let err = copy_keys_between_stores(
            Path::new("/repo/app"),
            &project,
            &source_native,
            &source_dotenvx,
            &target_native,
            &target_dotenvx,
        )
        .unwrap_err();

        assert!(err.to_string().contains("different value"), "{err}");
        assert!(
            target_native
                .get(&project, "DOTENV_PRIVATE_KEY")
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn migration_rolls_back_keys_written_before_a_later_failure() {
        let project = test_project(Path::new("/repo/app"));
        let source_native = MockSecretStore::keyring();
        let source_dotenvx = MockSecretStore::keyring();
        let target_native = FailingKeySecretStore {
            inner: MockSecretStore::keyring(),
            fail_key: "DOTENV_PRIVATE_KEY_PRODUCTION",
        };
        let target_dotenvx = MockSecretStore::keyring();
        source_native
            .put(&project, "DOTENV_PRIVATE_KEY", "value-a")
            .unwrap();
        source_native
            .put(&project, "DOTENV_PRIVATE_KEY_PRODUCTION", "value-b")
            .unwrap();

        let err = copy_keys_between_stores(
            Path::new("/repo/app"),
            &project,
            &source_native,
            &source_dotenvx,
            &target_native,
            &target_dotenvx,
        )
        .unwrap_err();

        assert!(err.to_string().contains("rolled back"), "{err:#}");
        assert!(target_native.list_keys(&project).unwrap().is_empty());
        assert!(
            target_native
                .get(&project, "DOTENV_PRIVATE_KEY")
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn rollback_attempts_every_applied_key_after_a_delete_failure() {
        let project = test_project(Path::new("/repo/app"));
        let store = FailingRollbackSecretStore::new("DOTENV_PRIVATE_KEY_PRODUCTION");
        let entries = [
            ("DOTENV_PRIVATE_KEY", "value-a"),
            ("DOTENV_PRIVATE_KEY_PRODUCTION", "value-b"),
            ("DOTENV_PRIVATE_KEY_STAGING", "value-c"),
        ]
        .into_iter()
        .map(|(key, value)| MigrationEntry {
            key: key.to_string(),
            source_value: Zeroizing::new(value.to_string()),
            needs_write: true,
        })
        .collect::<Vec<_>>();
        for entry in &entries {
            store
                .put(&project, &entry.key, entry.source_value.as_str())
                .unwrap();
        }

        let err = rollback_store_migration(&store, &project, &entries, &[0, 1, 2]).unwrap_err();

        assert!(err.to_string().contains("DOTENV_PRIVATE_KEY_PRODUCTION"));
        assert!(!err.to_string().contains("value-b"));
        assert_eq!(
            *store.attempts.lock().unwrap(),
            [
                "DOTENV_PRIVATE_KEY_STAGING",
                "DOTENV_PRIVATE_KEY_PRODUCTION",
                "DOTENV_PRIVATE_KEY",
            ]
        );
        assert_eq!(
            store.list_keys(&project).unwrap(),
            BTreeSet::from(["DOTENV_PRIVATE_KEY_PRODUCTION".to_string()])
        );
    }

    #[test]
    fn rollback_attempts_native_store_after_dotenvx_failure() {
        let project = test_project(Path::new("/repo/app"));
        let target_native = MockSecretStore::keyring();
        let target_dotenvx = FailingRollbackSecretStore::new("DOTENV_PRIVATE_KEY_PRODUCTION");
        target_native
            .put(&project, "DOTENV_PRIVATE_KEY", "value-a")
            .unwrap();
        target_dotenvx
            .put(&project, "DOTENV_PRIVATE_KEY_PRODUCTION", "value-b")
            .unwrap();
        let migration = MigrationCopy {
            native: vec![MigrationEntry {
                key: "DOTENV_PRIVATE_KEY".to_string(),
                source_value: Zeroizing::new("value-a".to_string()),
                needs_write: true,
            }],
            dotenvx: vec![MigrationEntry {
                key: "DOTENV_PRIVATE_KEY_PRODUCTION".to_string(),
                source_value: Zeroizing::new("value-b".to_string()),
                needs_write: true,
            }],
            native_applied: vec![0],
            dotenvx_applied: vec![0],
        };

        let err = rollback_migration_copy(&migration, &project, &target_native, &target_dotenvx)
            .unwrap_err();

        assert!(err.to_string().contains("DOTENV_PRIVATE_KEY_PRODUCTION"));
        assert!(target_native.list_keys(&project).unwrap().is_empty());
        assert_eq!(
            target_dotenvx.list_keys(&project).unwrap(),
            BTreeSet::from(["DOTENV_PRIVATE_KEY_PRODUCTION".to_string()])
        );
    }

    #[test]
    fn migration_without_keys_does_not_update_policy() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("shk.toml");
        std::fs::write(
            &path,
            "[env]\nsecret_store = \"keyring\"\nproject_id = \"acme/app\"\n\n[env.onepassword]\nvault = \"shk-project-keys\"\n",
        )
        .unwrap();

        let project_root = dir.path().to_path_buf();
        let project = test_project(&project_root);
        let source_native = MockSecretStore::keyring();
        let source_dotenvx = MockSecretStore::keyring();
        let target_native = MockSecretStore::keyring();
        let target_dotenvx = MockSecretStore::keyring();
        let migration = copy_keys_between_stores(
            &project_root,
            &project,
            &source_native,
            &source_dotenvx,
            &target_native,
            &target_dotenvx,
        )
        .unwrap();
        assert_eq!(migration.migrated(), 0);
        assert_eq!(migration.found(), 0);
        let err = ensure_migration_has_keys(
            &migration,
            SecretStoreBackend::Keyring,
            SecretStoreBackend::OnePassword,
        )
        .unwrap_err();
        assert!(err.to_string().contains("was not changed"), "{err}");

        let updated = Policy::load_from_dir(&project_root).unwrap().0;
        assert_eq!(updated.env.secret_store, "keyring");
    }

    #[test]
    fn update_policy_secret_store_preserves_comments_and_other_values() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("shk.toml");
        std::fs::write(
            &path,
            "# project policy\n[env]\n# backend choice\nsecret_store = \"keyring\"\nproject_id = \"acme/app\"\n\n[rules]\nsecrets = true # keep me\n",
        )
        .unwrap();

        update_policy_secret_store(&path, "1password").unwrap();

        let updated = std::fs::read_to_string(path).unwrap();
        assert!(updated.contains("# project policy"));
        assert!(updated.contains("# backend choice"));
        assert!(updated.contains("secret_store = \"1password\""));
        assert!(updated.contains("project_id = \"acme/app\""));
        assert!(updated.contains("secrets = true # keep me"));
    }

    /// Reads `name` the way the reference `dotenvx` crate parser does.
    fn reference_read(body: &str, name: &str) -> String {
        let mut parser = dotenvx::DotenvParser::new();
        parser
            .parse(body)
            .expect("reference parser accepts body")
            .get(name)
            .cloned()
            .expect("reference parser found the variable")
    }

    /// Mirror of the raw quote stripping the reference crate's encrypt/decrypt
    /// services apply (no escape processing at all).
    fn reference_raw_read(body: &str, name: &str) -> String {
        let line = body
            .lines()
            .find(|line| line.starts_with(&format!("{name}=")))
            .expect("assignment line present");
        let value = line[name.len() + 1..].trim();
        if value.len() >= 2
            && ((value.starts_with('"') && value.ends_with('"'))
                || (value.starts_with('\'') && value.ends_with('\'')))
        {
            return value[1..value.len() - 1].to_string();
        }
        value.to_string()
    }

    fn assert_reference_round_trip(source_value: &str) {
        let keypair = Keypair::generate();
        let source = format!("VALUE={source_value}\n");
        let expected = reference_read(&source, "VALUE");

        let encrypted =
            encrypt_dotenv_body(&source, "DOTENV_PUBLIC_KEY", &keypair.public_key()).unwrap();
        let ciphertext = reference_read(&encrypted, "VALUE");
        assert!(ciphertext.starts_with(DOTENV_ENCRYPTED_PREFIX));
        let stored = dotenvx_decrypt(&ciphertext, &keypair.private_key()).unwrap();
        assert_eq!(stored, expected, "encrypted value for {source_value:?}");

        let plaintext = decrypt_dotenv_body(&encrypted, &keypair.private_key()).unwrap();
        let plaintext = String::from_utf8(plaintext.to_vec()).unwrap();
        assert_eq!(
            reference_read(&plaintext, "VALUE"),
            expected,
            "decrypted output {plaintext:?} for {source_value:?}"
        );
        // Double-quoted output carries escapes the raw reader does not undo.
        if !expected.contains(['\'', '\\', '\n', '\r']) {
            assert_eq!(
                reference_raw_read(&plaintext, "VALUE"),
                expected,
                "raw reader on decrypted output {plaintext:?} for {source_value:?}"
            );
        }
    }

    #[test]
    fn round_trip_preserves_backslashes() {
        assert_reference_round_trip(r"C:\dir\name");
        assert_reference_round_trip(r#""C:\\dir\\name""#);
    }

    #[test]
    fn round_trip_preserves_double_quotes() {
        assert_reference_round_trip(r#"'say "hi" twice'"#);
        assert_reference_round_trip(r#""say \"hi\" twice""#);
    }

    #[test]
    fn round_trip_preserves_dollar_signs() {
        assert_reference_round_trip("'cost$5 and $HOME'");
        assert_reference_round_trip(r#""cost$5""#);
    }

    #[test]
    fn round_trip_preserves_single_quoted_json() {
        assert_reference_round_trip(r#"'{"name":"demo","count":1}'"#);
    }

    #[test]
    fn round_trip_preserves_hash_without_preceding_space() {
        assert_reference_round_trip("abc#def");
        assert_reference_round_trip(r#""abc #def""#);
    }

    #[test]
    fn round_trip_preserves_single_quote_and_newline() {
        assert_reference_round_trip(r#""it's here""#);
        assert_reference_round_trip(r#""first\nsecond""#);
    }

    /// Encrypt a one-assignment body, decrypt it, and read the result back
    /// with shk's own parser. Returns the emitted form and the re-read value.
    fn shk_round_trip(source_value: &str) -> (String, String) {
        let keypair = Keypair::generate();
        let source = format!("VALUE={source_value}\n");
        let encrypted =
            encrypt_dotenv_body(&source, "DOTENV_PUBLIC_KEY", &keypair.public_key()).unwrap();
        let plaintext = decrypt_dotenv_body(&encrypted, &keypair.private_key()).unwrap();
        let plaintext = String::from_utf8(plaintext.to_vec()).unwrap();
        let emitted = plaintext
            .trim_end_matches('\n')
            .strip_prefix("VALUE=")
            .expect("single VALUE assignment")
            .to_string();
        let reread = parse_env_value(&emitted).unwrap().to_string();
        (emitted, reread)
    }

    #[test]
    fn backslash_apostrophe_in_double_quotes_keeps_the_backslash() {
        // Same as previous releases and POSIX shells: inside double quotes a
        // backslash before an apostrophe is not an escape.
        let source = r#""it\'s here""#;
        let parsed = parse_env_value(source).unwrap();
        assert_eq!(parsed.as_str(), r"it\'s here");

        let (emitted, reread) = shk_round_trip(source);
        assert_eq!(emitted, r#""it\\'s here""#);
        assert_eq!(reread, parsed.as_str());
    }

    #[test]
    fn round_trip_preserves_consecutive_and_trailing_backslashes() {
        for value in [
            r"a\\b",
            r"\\server\share",
            r"ends with\",
            r"ends with\\",
            r"\",
        ] {
            let quoted = quote_env_value(value);
            assert!(
                quoted.starts_with('"') && quoted.ends_with('"'),
                "{value:?}"
            );
            assert_eq!(parse_env_value(&quoted).unwrap().as_str(), value);

            // Single-quoted source is literal for shk, so it stores `value`.
            let (emitted, reread) = shk_round_trip(&format!("'{value}'"));
            assert_eq!(emitted, quoted.as_str());
            assert_eq!(reread, value);
            assert_eq!(
                reference_read(&format!("VALUE={emitted}\n"), "VALUE"),
                value,
                "reference reader on {emitted:?}"
            );
        }
    }

    #[test]
    fn encrypt_rejects_lines_without_assignment_naming_only_the_line_number() {
        let keypair = Keypair::generate();
        let body = "CERT=first-part\ncontinuation-material\nOTHER=ok\n";
        let err =
            encrypt_dotenv_body(body, "DOTENV_PUBLIC_KEY", &keypair.public_key()).unwrap_err();
        let message = format!("{err:#}");
        assert!(message.contains("line 2"), "{message}");
        assert!(!message.contains("continuation-material"), "{message}");
    }

    #[test]
    fn invalid_key_errors_name_the_line_without_echoing_text() {
        let keypair = Keypair::generate();
        let body = "OK=1\nleft hand material=rest\n";
        let err =
            encrypt_dotenv_body(body, "DOTENV_PUBLIC_KEY", &keypair.public_key()).unwrap_err();
        let message = format!("{err:#}");
        assert!(message.contains("line 2"), "{message}");
        assert!(!message.contains("left hand material"), "{message}");

        let err = decrypt_dotenv_body(body, &keypair.private_key()).unwrap_err();
        let message = format!("{err:#}");
        assert!(message.contains("line 2"), "{message}");
        assert!(!message.contains("left hand material"), "{message}");

        let material = NativeEnvKeyMaterial {
            public_key: keypair.public_key(),
            private_key: keypair.private_key(),
        };
        let err = decrypt_dotenv_env_pairs(body, &[material]).unwrap_err();
        let message = format!("{err:#}");
        assert!(message.contains("line 2"), "{message}");
        assert!(!message.contains("left hand material"), "{message}");
    }

    #[test]
    fn encrypt_keeps_blank_and_comment_lines() {
        let keypair = Keypair::generate();
        let body = "# heading\n\n   \nNAME=value\n  # trailing note\n";
        let encrypted =
            encrypt_dotenv_body(body, "DOTENV_PUBLIC_KEY", &keypair.public_key()).unwrap();
        assert!(encrypted.contains("# heading\n\n   \nNAME=\"encrypted:"));
        assert!(encrypted.ends_with("  # trailing note\n"));
    }

    #[test]
    fn quote_env_value_prefers_single_quotes_when_exact() {
        assert_eq!(quote_env_value("plain").as_str(), "'plain'");
        assert_eq!(quote_env_value("").as_str(), "''");
        assert_eq!(quote_env_value(r#"a"b$d"#).as_str(), r#"'a"b$d'"#);
        assert_eq!(quote_env_value(r#"a"b\c$d"#).as_str(), r#""a\"b\\c$d""#);
        assert_eq!(quote_env_value(r"tail\").as_str(), r#""tail\\""#);
        assert_eq!(
            quote_env_value(r#"it's "x"\y"#).as_str(),
            r#""it's \"x\"\\y""#
        );
        assert_eq!(quote_env_value("a\nb\rc").as_str(), r#""a\nb\rc""#);
    }

    #[test]
    fn import_rejects_rotated_key_when_native_copy_differs() {
        let native_store = MockSecretStore::keyring();
        let dotenvx_store = MockSecretStore::keyring();
        let project = test_project(Path::new("/repo"));
        let old = Keypair::generate();
        let rotated = Keypair::generate();
        let entry = |keypair: &Keypair| {
            vec![(
                "DOTENV_PRIVATE_KEY".to_string(),
                Zeroizing::new(keypair.private_key()),
            )]
        };
        dotenvx_import_keys_with_store(&dotenvx_store, &native_store, &project, entry(&old))
            .unwrap();
        read_or_adopt_env_key_material(
            &native_store,
            &dotenvx_store,
            &project,
            "DOTENV_PRIVATE_KEY",
        )
        .unwrap()
        .unwrap();

        // Re-importing the key the native store already holds is fine.
        dotenvx_import_keys_with_store(&dotenvx_store, &native_store, &project, entry(&old))
            .unwrap();

        let mut entries = vec![(
            "DOTENV_PRIVATE_KEY_STAGING".to_string(),
            Zeroizing::new(Keypair::generate().private_key()),
        )];
        entries.extend(entry(&rotated));
        let err = dotenvx_import_keys_with_store(&dotenvx_store, &native_store, &project, entries)
            .unwrap_err();
        let message = format!("{err:#}");
        assert!(
            message.contains("already holds a different DOTENV_PRIVATE_KEY"),
            "{message}"
        );
        assert!(message.contains("shk env key delete"), "{message}");
        assert!(!message.contains(&old.private_key()), "{message}");
        assert!(!message.contains(&rotated.private_key()), "{message}");

        // Nothing was written: neither the rotated key nor the other entry.
        assert_eq!(
            dotenvx_store.get(&project, "DOTENV_PRIVATE_KEY").unwrap(),
            Some(old.private_key())
        );
        assert_eq!(
            dotenvx_store
                .get(&project, "DOTENV_PRIVATE_KEY_STAGING")
                .unwrap(),
            None
        );
        let used = read_or_adopt_env_key_material(
            &native_store,
            &dotenvx_store,
            &project,
            "DOTENV_PRIVATE_KEY",
        )
        .unwrap()
        .unwrap();
        assert_eq!(used.public_key, old.public_key());
    }

    #[test]
    fn key_delete_reports_dotenvx_copies_that_will_be_readopted() {
        let native_store = MockSecretStore::keyring();
        let dotenvx_store = MockSecretStore::keyring();
        let project = test_project(Path::new("/repo"));
        let keypair = Keypair::generate();
        dotenvx_store
            .put(&project, "DOTENV_PRIVATE_KEY", &keypair.private_key())
            .unwrap();
        read_or_adopt_env_key_material(
            &native_store,
            &dotenvx_store,
            &project,
            "DOTENV_PRIVATE_KEY",
        )
        .unwrap()
        .unwrap();

        let deleted = vec![
            "DOTENV_PRIVATE_KEY".to_string(),
            "DOTENV_PRIVATE_KEY_STAGING".to_string(),
        ];
        let notes = dotenvx_readoption_notes(&dotenvx_store, &project, &deleted);
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(notes[0].contains("DOTENV_PRIVATE_KEY "), "{notes:?}");
        assert!(notes[0].contains("re-adopted"), "{notes:?}");
        assert!(
            notes[0].contains("shk env dotenvx delete --key DOTENV_PRIVATE_KEY"),
            "{notes:?}"
        );
        assert!(!notes[0].contains(&keypair.private_key()), "{notes:?}");

        key_delete_with_store(
            &native_store,
            &dotenvx_store,
            &project,
            EnvKeyDeleteArgs {
                all: false,
                key: Some("DOTENV_PRIVATE_KEY".to_string()),
                env: None,
            },
        )
        .unwrap();
        assert_eq!(
            native_store.get(&project, "DOTENV_PRIVATE_KEY").unwrap(),
            None
        );
    }

    #[cfg(unix)]
    #[test]
    fn remove_source_guard_detects_same_file_through_symlinked_directory() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real");
        std::fs::create_dir(&real).unwrap();
        std::os::unix::fs::symlink(&real, dir.path().join("link")).unwrap();
        let input = real.join("app.env");
        std::fs::write(&input, "NAME=value\n").unwrap();
        let output = dir.path().join("link").join("app.env");
        assert_ne!(
            comparable_path(dir.path(), &input),
            comparable_path(dir.path(), &output),
            "the paths differ lexically"
        );

        let err = ensure_remove_source_output_differs(dir.path(), &input, &output).unwrap_err();
        assert!(err.to_string().contains("different files"), "{err}");
    }

    #[test]
    fn remove_source_guard_detects_same_file_by_case_on_insensitive_filesystems() {
        let dir = tempfile::tempdir().unwrap();
        let input = dir.path().join("app.env");
        std::fs::write(&input, "NAME=value\n").unwrap();
        let output = dir.path().join("APP.ENV");
        if !output.exists() {
            // Case-sensitive filesystem: these are two different files.
            ensure_remove_source_output_differs(dir.path(), &input, &output).unwrap();
            return;
        }
        let err = ensure_remove_source_output_differs(dir.path(), &input, &output).unwrap_err();
        assert!(err.to_string().contains("different files"), "{err}");
    }

    #[test]
    fn remove_source_guard_allows_distinct_and_missing_outputs() {
        let dir = tempfile::tempdir().unwrap();
        let input = dir.path().join("app.env");
        std::fs::write(&input, "NAME=value\n").unwrap();
        let existing = dir.path().join("app.env.encrypted");
        std::fs::write(&existing, "old\n").unwrap();

        ensure_remove_source_output_differs(dir.path(), &input, &existing).unwrap();
        ensure_remove_source_output_differs(dir.path(), &input, &dir.path().join("new.env"))
            .unwrap();
        let err = ensure_remove_source_output_differs(dir.path(), &input, &input).unwrap_err();
        assert!(err.to_string().contains("different files"), "{err}");
    }

    #[test]
    fn secret_carrying_buffers_are_zeroizing() {
        // Compile-time contract: these buffers wipe themselves on every path,
        // including early returns through `?`.
        let keypair = Keypair::generate();
        let _: Zeroizing<String> = parse_env_value("'value'").unwrap();
        let _: Zeroizing<String> = quote_env_value("value");
        let _: Vec<(String, Zeroizing<String>)> =
            parse_dotenvx_keys("DOTENV_PRIVATE_KEY=placeholder\n").unwrap();
        let encrypted =
            encrypt_dotenv_body("NAME=value\n", "DOTENV_PUBLIC_KEY", &keypair.public_key())
                .unwrap();
        let _: Zeroizing<Vec<u8>> =
            decrypt_dotenv_body(&encrypted, &keypair.private_key()).unwrap();
        let material = NativeEnvKeyMaterial {
            public_key: keypair.public_key(),
            private_key: keypair.private_key(),
        };
        let _: Vec<(String, Zeroizing<String>)> =
            decrypt_dotenv_env_pairs(&encrypted, &[material]).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(".env.keys");
        std::fs::write(&path, "DOTENV_PRIVATE_KEY=placeholder\n").unwrap();
        let _: Zeroizing<String> = read_migration_candidate(&path).unwrap();
    }

    struct SharedSecretStore(std::sync::Arc<dyn SecretStore>);

    impl SecretStore for SharedSecretStore {
        fn put(&self, project: &ProjectIdentity, key: &str, value: &str) -> Result<()> {
            self.0.put(project, key, value)
        }

        fn get(&self, project: &ProjectIdentity, key: &str) -> Result<Option<String>> {
            self.0.get(project, key)
        }

        fn delete(&self, project: &ProjectIdentity, key: &str) -> Result<()> {
            self.0.delete(project, key)
        }

        fn list_keys(&self, project: &ProjectIdentity) -> Result<BTreeSet<String>> {
            self.0.list_keys(project)
        }

        fn delete_if_value(
            &self,
            project: &ProjectIdentity,
            key: &str,
            expected: &str,
        ) -> Result<bool> {
            self.0.delete_if_value(project, key, expected)
        }
    }

    fn shared_env_opener(
        native: std::sync::Arc<dyn SecretStore>,
        dotenvx: std::sync::Arc<dyn SecretStore>,
        backend: SecretStoreBackend,
    ) -> impl Fn(&ProjectIdentity, &Policy) -> Result<EnvStores> {
        move |_, _| {
            Ok(EnvStores {
                native: Box::new(SharedSecretStore(std::sync::Arc::clone(&native))),
                dotenvx: Box::new(SharedSecretStore(std::sync::Arc::clone(&dotenvx))),
                backend,
            })
        }
    }

    fn write_migration_policy(dir: &Path, secret_store: &str) -> PathBuf {
        let path = dir.join("shk.toml");
        std::fs::write(
            &path,
            format!(
                "[env]\nsecret_store = \"{secret_store}\"\nproject_id = \"acme/app\"\n\n[env.onepassword]\nvault = \"shk-project-keys\"\n"
            ),
        )
        .unwrap();
        path
    }

    #[cfg(unix)]
    fn shell_command(script: &str) -> Vec<String> {
        vec!["sh".to_string(), "-c".to_string(), script.to_string()]
    }

    #[cfg(windows)]
    fn shell_command(script: &str) -> Vec<String> {
        vec!["cmd".to_string(), "/C".to_string(), script.to_string()]
    }

    #[cfg(unix)]
    fn write_fake_dotenvx_bin(dir: &Path, name: &str, exit_code: i32) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join(name);
        std::fs::write(&path, format!("#!/bin/sh\nexit {exit_code}\n")).unwrap();
        let mut perms = std::fs::metadata(&path).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&path, perms).unwrap();
        path
    }

    #[cfg(windows)]
    fn write_fake_dotenvx_bin(dir: &Path, name: &str, exit_code: i32) -> PathBuf {
        let path = dir.join(format!("{name}.cmd"));
        std::fs::write(&path, format!("@echo off\r\nexit /b {exit_code}\r\n")).unwrap();
        path
    }

    struct FailingGetSecretStore {
        unavailable: bool,
    }

    impl SecretStore for FailingGetSecretStore {
        fn put(&self, _project: &ProjectIdentity, _key: &str, _value: &str) -> Result<()> {
            Ok(())
        }

        fn get(&self, _project: &ProjectIdentity, _key: &str) -> Result<Option<String>> {
            if self.unavailable {
                Err(anyhow::Error::new(keyring_core::Error::NoStorageAccess(
                    Box::new(std::io::Error::other("locked")),
                )))
            } else {
                bail!("simulated credential store read failure")
            }
        }

        fn delete(&self, _project: &ProjectIdentity, _key: &str) -> Result<()> {
            Ok(())
        }

        fn list_keys(&self, _project: &ProjectIdentity) -> Result<BTreeSet<String>> {
            Ok(BTreeSet::new())
        }
    }

    struct IndexedMissingKeyStore {
        keys: BTreeSet<String>,
    }

    impl SecretStore for IndexedMissingKeyStore {
        fn put(&self, _project: &ProjectIdentity, _key: &str, _value: &str) -> Result<()> {
            Ok(())
        }

        fn get(&self, _project: &ProjectIdentity, _key: &str) -> Result<Option<String>> {
            Ok(None)
        }

        fn delete(&self, _project: &ProjectIdentity, _key: &str) -> Result<()> {
            Ok(())
        }

        fn list_keys(&self, _project: &ProjectIdentity) -> Result<BTreeSet<String>> {
            Ok(self.keys.clone())
        }
    }

    struct ScriptedRecheckStore {
        inner: MockSecretStore,
        on_get: Mutex<Vec<Result<Option<String>>>>,
        delete_if_value_result: Option<bool>,
    }

    impl SecretStore for ScriptedRecheckStore {
        fn put(&self, project: &ProjectIdentity, key: &str, value: &str) -> Result<()> {
            self.inner.put(project, key, value)
        }

        fn get(&self, project: &ProjectIdentity, key: &str) -> Result<Option<String>> {
            let mut queue = self.on_get.lock().unwrap();
            if !queue.is_empty() {
                return queue.remove(0);
            }
            self.inner.get(project, key)
        }

        fn delete(&self, project: &ProjectIdentity, key: &str) -> Result<()> {
            self.inner.delete(project, key)
        }

        fn list_keys(&self, project: &ProjectIdentity) -> Result<BTreeSet<String>> {
            self.inner.list_keys(project)
        }

        fn delete_if_value(
            &self,
            project: &ProjectIdentity,
            key: &str,
            expected: &str,
        ) -> Result<bool> {
            if let Some(result) = self.delete_if_value_result {
                return Ok(result);
            }
            self.inner.delete_if_value(project, key, expected)
        }
    }

    struct OnPutActionStore {
        inner: MockSecretStore,
        action: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    }

    impl SecretStore for OnPutActionStore {
        fn put(&self, project: &ProjectIdentity, key: &str, value: &str) -> Result<()> {
            self.inner.put(project, key, value)?;
            if let Some(action) = self.action.lock().unwrap().take() {
                action();
            }
            Ok(())
        }

        fn get(&self, project: &ProjectIdentity, key: &str) -> Result<Option<String>> {
            self.inner.get(project, key)
        }

        fn delete(&self, project: &ProjectIdentity, key: &str) -> Result<()> {
            self.inner.delete(project, key)
        }

        fn list_keys(&self, project: &ProjectIdentity) -> Result<BTreeSet<String>> {
            self.inner.list_keys(project)
        }

        fn delete_if_value(
            &self,
            project: &ProjectIdentity,
            key: &str,
            expected: &str,
        ) -> Result<bool> {
            self.inner.delete_if_value(project, key, expected)
        }
    }

    #[test]
    fn dotenvx_import_list_delete_and_run_commands_work_with_injected_stores() {
        let dir = tempfile::tempdir().unwrap();
        let canonical = std::fs::canonicalize(dir.path()).unwrap();
        let project = test_project(&canonical);
        let native = std::sync::Arc::new(MockSecretStore::keyring());
        let dotenvx = std::sync::Arc::new(MockSecretStore::keyring());
        let open = shared_env_opener(
            std::sync::Arc::clone(&native) as _,
            std::sync::Arc::clone(&dotenvx) as _,
            SecretStoreBackend::OnePassword,
        );

        dotenvx_list_with(dir.path(), &open).unwrap();
        dotenvx_delete_with(
            dir.path(),
            DotenvxDeleteArgs {
                all: false,
                key: Some("DOTENV_PRIVATE_KEY".to_string()),
                env: None,
            },
            &open,
        )
        .unwrap();

        let empty_keys = dir.path().join("empty.keys");
        std::fs::write(&empty_keys, "# no keys here\nAPP_MODE=demo\n").unwrap();
        let empty_err = dotenvx_import_keys_with(dir.path(), &empty_keys, &open).unwrap_err();
        assert!(
            empty_err.to_string().contains("no DOTENV_PRIVATE_KEY*"),
            "{empty_err}"
        );

        let keypair = Keypair::generate();
        let keys_file = dir.path().join(".env.keys");
        std::fs::write(
            &keys_file,
            format!("DOTENV_PRIVATE_KEY=\"{}\"\n", keypair.private_key()),
        )
        .unwrap();
        dotenvx_import_keys_with(dir.path(), &keys_file, &open).unwrap();
        assert_eq!(
            dotenvx.list_keys(&project).unwrap(),
            BTreeSet::from(["DOTENV_PRIVATE_KEY".to_string()])
        );
        dotenvx_list_with(dir.path(), &open).unwrap();

        let ok_bin = write_fake_dotenvx_bin(dir.path(), "fake-dotenvx-ok", 0);
        dotenvx_run_with(
            dir.path(),
            DotenvxRunArgs {
                dotenvx_bin: ok_bin.to_string_lossy().into_owned(),
                files: vec![],
                keys: vec![],
                envs: vec![],
                command: vec!["echo".to_string(), "ok".to_string()],
            },
            &open,
        )
        .unwrap();

        let fail_bin = write_fake_dotenvx_bin(dir.path(), "fake-dotenvx-fail", 5);
        let exit_err = dotenvx_run_with(
            dir.path(),
            DotenvxRunArgs {
                dotenvx_bin: fail_bin.to_string_lossy().into_owned(),
                files: vec![],
                keys: vec![],
                envs: vec![],
                command: vec!["echo".to_string(), "fail".to_string()],
            },
            &open,
        )
        .unwrap_err();
        assert_eq!(crate::exit::code_for(&exit_err), 5);

        let missing_bin_err = dotenvx_run_with(
            dir.path(),
            DotenvxRunArgs {
                dotenvx_bin: dir
                    .path()
                    .join("nonexistent-dotenvx-bin")
                    .to_string_lossy()
                    .into_owned(),
                files: vec![],
                keys: vec![],
                envs: vec![],
                command: vec!["echo".to_string()],
            },
            &open,
        )
        .unwrap_err();
        assert!(
            missing_bin_err.to_string().contains("--dotenvx-bin"),
            "{missing_bin_err}"
        );

        dotenvx_delete_with(
            dir.path(),
            DotenvxDeleteArgs {
                all: true,
                key: None,
                env: None,
            },
            &open,
        )
        .unwrap();
        assert!(dotenvx.list_keys(&project).unwrap().is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn run_redacts_encrypted_values_in_redirected_output() {
        #[derive(Clone, Default)]
        struct Captured(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
        impl Write for Captured {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        impl Captured {
            fn text(&self) -> String {
                String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let native = std::sync::Arc::new(MockSecretStore::keyring());
        let dotenvx = std::sync::Arc::new(MockSecretStore::keyring());
        let open = shared_env_opener(
            std::sync::Arc::clone(&native) as _,
            std::sync::Arc::clone(&dotenvx) as _,
            SecretStoreBackend::Keyring,
        );
        let source = dir.path().join(".env.plain");
        let encrypted_path = dir.path().join(".env");
        std::fs::write(
            &source,
            "DEMO_TOKEN=demo-token-value-0001\nSHORT_VALUE=abc\n",
        )
        .unwrap();
        encrypt_with(
            dir.path(),
            EnvEncryptArgs {
                file: source,
                output: Some(encrypted_path.clone()),
                in_place: false,
                env: "default".to_string(),
                key: None,
                force: false,
                remove_source: true,
            },
            &open,
        )
        .unwrap();
        // A value left in plaintext is not treated as a secret.
        let mut body = std::fs::read_to_string(&encrypted_path).unwrap();
        body.push_str("APP_MODE=development-mode\n");
        std::fs::write(&encrypted_path, body).unwrap();

        let script = "echo \"$DEMO_TOKEN $SHORT_VALUE $APP_MODE\"; echo \"err $DEMO_TOKEN\" >&2";
        let run = |redact: bool, output: OutputContext| {
            let out = Captured::default();
            let err = Captured::default();
            run_with_output(
                dir.path(),
                EnvRunArgs {
                    files: Vec::new(),
                    keys: Vec::new(),
                    envs: Vec::new(),
                    redact,
                    no_redact: false,
                    command: shell_command(script),
                },
                &open,
                output,
                Box::new(out.clone()),
                Box::new(err.clone()),
            )
            .unwrap();
            (out.text(), err.text())
        };
        let expected = (
            "[REDACTED:DEMO_TOKEN] abc development-mode\n".to_string(),
            "err [REDACTED:DEMO_TOKEN]\n".to_string(),
        );

        // Redirected output (auto).
        assert_eq!(run(false, OutputContext::default()), expected);
        // `--redact` on a terminal.
        let terminal = OutputContext {
            stdout_is_terminal: true,
            stderr_is_terminal: true,
            agent_detected: false,
            same_target: false,
        };
        assert_eq!(run(true, terminal), expected);
        // An agent on a terminal (auto).
        let agent = OutputContext {
            agent_detected: true,
            ..terminal
        };
        assert_eq!(run(false, agent), expected);
        // `[env].redact_output = "always"` on a terminal.
        std::fs::write(
            dir.path().join("shk.toml"),
            "[env]\nredact_output = \"always\"\n",
        )
        .unwrap();
        assert_eq!(run(false, terminal), expected);
    }

    #[test]
    fn encrypt_decrypt_run_and_key_commands_work_with_injected_stores() {
        let dir = tempfile::tempdir().unwrap();
        let canonical = std::fs::canonicalize(dir.path()).unwrap();
        let project = test_project(&canonical);
        let native = std::sync::Arc::new(MockSecretStore::keyring());
        let dotenvx = std::sync::Arc::new(MockSecretStore::keyring());
        let open = shared_env_opener(
            std::sync::Arc::clone(&native) as _,
            std::sync::Arc::clone(&dotenvx) as _,
            SecretStoreBackend::Keyring,
        );

        key_list_with(dir.path(), &open).unwrap();
        key_delete_with(
            dir.path(),
            EnvKeyDeleteArgs {
                all: false,
                key: Some("DOTENV_PRIVATE_KEY".to_string()),
                env: None,
            },
            &open,
        )
        .unwrap();

        let export_err = key_export_with(
            dir.path(),
            EnvKeyExportArgs {
                env: "default".to_string(),
                key: None,
                instructions: false,
            },
            &open,
        )
        .unwrap_err();
        assert!(
            export_err.to_string().contains("--instructions"),
            "{export_err}"
        );

        key_export_with(
            dir.path(),
            EnvKeyExportArgs {
                env: "default".to_string(),
                key: None,
                instructions: true,
            },
            &open,
        )
        .unwrap();

        let source = dir.path().join(".env.plain");
        let encrypted_path = dir.path().join(".env.encrypted");
        let decrypted_path = dir.path().join(".env.decrypted");
        std::fs::write(&source, "APP_MODE=demo-value\n").unwrap();

        let missing_decrypt_err = decrypt_with(
            dir.path(),
            EnvDecryptArgs {
                file: source.clone(),
                output: decrypted_path.clone(),
                env: "default".to_string(),
                key: None,
                force: false,
            },
            &open,
        )
        .unwrap_err();
        assert!(
            missing_decrypt_err
                .to_string()
                .contains("no stored DOTENV_PRIVATE_KEY"),
            "{missing_decrypt_err}"
        );

        let remove_in_place_err = encrypt_with(
            dir.path(),
            EnvEncryptArgs {
                file: source.clone(),
                output: None,
                in_place: true,
                env: "default".to_string(),
                key: None,
                force: false,
                remove_source: true,
            },
            &open,
        )
        .unwrap_err();
        assert!(
            remove_in_place_err
                .to_string()
                .contains("--remove-source cannot be combined with --in-place"),
            "{remove_in_place_err}"
        );

        let same_file_err = encrypt_with(
            dir.path(),
            EnvEncryptArgs {
                file: source.clone(),
                output: Some(source.clone()),
                in_place: false,
                env: "default".to_string(),
                key: None,
                force: true,
                remove_source: true,
            },
            &open,
        )
        .unwrap_err();
        assert!(
            same_file_err.to_string().contains("different files"),
            "{same_file_err}"
        );

        encrypt_with(
            dir.path(),
            EnvEncryptArgs {
                file: source.clone(),
                output: Some(encrypted_path.clone()),
                in_place: false,
                env: "default".to_string(),
                key: None,
                force: false,
                remove_source: true,
            },
            &open,
        )
        .unwrap();
        assert!(!source.exists());
        assert!(encrypted_path.exists());

        key_list_with(dir.path(), &open).unwrap();
        key_export_with(
            dir.path(),
            EnvKeyExportArgs {
                env: "default".to_string(),
                key: Some("DOTENV_PRIVATE_KEY".to_string()),
                instructions: true,
            },
            &open,
        )
        .unwrap();

        decrypt_with(
            dir.path(),
            EnvDecryptArgs {
                file: encrypted_path.clone(),
                output: decrypted_path.clone(),
                env: "default".to_string(),
                key: None,
                force: false,
            },
            &open,
        )
        .unwrap();
        let decrypted = std::fs::read_to_string(&decrypted_path).unwrap();
        assert!(decrypted.contains("APP_MODE='demo-value'"), "{decrypted}");

        #[cfg(unix)]
        let verify_script = "test \"$APP_MODE\" = \"demo-value\"";
        #[cfg(windows)]
        let verify_script = "if not \"%APP_MODE%\"==\"demo-value\" exit /b 1";
        run_with(
            dir.path(),
            EnvRunArgs {
                files: vec![encrypted_path.clone()],
                keys: vec![],
                envs: vec![],
                redact: false,
                no_redact: false,
                command: shell_command(verify_script),
            },
            &open,
        )
        .unwrap();

        #[cfg(unix)]
        let fail_script = "exit 7";
        #[cfg(windows)]
        let fail_script = "exit /b 7";
        let run_err = run_with(
            dir.path(),
            EnvRunArgs {
                files: vec![encrypted_path.clone()],
                keys: vec![],
                envs: vec![],
                redact: false,
                no_redact: false,
                command: shell_command(fail_script),
            },
            &open,
        )
        .unwrap_err();
        assert_eq!(crate::exit::code_for(&run_err), 7);

        let imported_keypair = Keypair::generate();
        let empty_stdin_err = key_import_with(
            dir.path(),
            EnvKeyImportArgs {
                env: "staging".to_string(),
                key: None,
                stdin: true,
                force: false,
            },
            std::io::Cursor::new("   \n"),
            &open,
        )
        .unwrap_err();
        assert!(
            empty_stdin_err.to_string().contains("is empty"),
            "{empty_stdin_err}"
        );

        key_import_with(
            dir.path(),
            EnvKeyImportArgs {
                env: "staging".to_string(),
                key: None,
                stdin: true,
                force: false,
            },
            std::io::Cursor::new(format!("{}\n", imported_keypair.private_key())),
            &open,
        )
        .unwrap();
        assert!(
            native
                .list_keys(&project)
                .unwrap()
                .contains("DOTENV_PRIVATE_KEY_STAGING")
        );

        key_delete_with(
            dir.path(),
            EnvKeyDeleteArgs {
                all: true,
                key: None,
                env: None,
            },
            &open,
        )
        .unwrap();
        assert!(native.list_keys(&project).unwrap().is_empty());
    }

    #[test]
    fn key_migrate_with_handles_success_idempotency_errors_and_rollbacks() {
        let dir = tempfile::tempdir().unwrap();
        let canonical = std::fs::canonicalize(dir.path()).unwrap();
        let policy_path = write_migration_policy(dir.path(), "keyring");
        let project = ProjectIdentity {
            root: canonical,
            project_id: Some("acme/app".to_string()),
        };

        let src_native = std::sync::Arc::new(MockSecretStore::keyring());
        let src_dotenvx = std::sync::Arc::new(MockSecretStore::keyring());
        let src_pseudo = std::sync::Arc::new(MockSecretStore::keyring());
        let dst_native = std::sync::Arc::new(MockSecretStore::keyring());
        let dst_dotenvx = std::sync::Arc::new(MockSecretStore::keyring());
        let dst_pseudo = std::sync::Arc::new(MockSecretStore::keyring());

        let make_openers = |sn: std::sync::Arc<dyn SecretStore>,
                            sd: std::sync::Arc<dyn SecretStore>,
                            sp: std::sync::Arc<dyn SecretStore>,
                            dn: std::sync::Arc<dyn SecretStore>,
                            dd: std::sync::Arc<dyn SecretStore>,
                            dp: std::sync::Arc<dyn SecretStore>| {
            let env_opener = move |_project: &ProjectIdentity, policy: &Policy| {
                let backend: SecretStoreBackend = policy
                    .env
                    .secret_store
                    .parse()
                    .map_err(anyhow::Error::msg)?;
                let (native, dotenvx) = match backend {
                    SecretStoreBackend::Keyring => {
                        (std::sync::Arc::clone(&sn), std::sync::Arc::clone(&sd))
                    }
                    SecretStoreBackend::OnePassword => {
                        (std::sync::Arc::clone(&dn), std::sync::Arc::clone(&dd))
                    }
                };
                Ok(EnvStores {
                    native: Box::new(SharedSecretStore(native)),
                    dotenvx: Box::new(SharedSecretStore(dotenvx)),
                    backend,
                })
            };
            let pseudo_opener = move |_project: &ProjectIdentity, policy: &Policy| {
                let backend: SecretStoreBackend = policy
                    .env
                    .secret_store
                    .parse()
                    .map_err(anyhow::Error::msg)?;
                let store = match backend {
                    SecretStoreBackend::Keyring => std::sync::Arc::clone(&sp),
                    SecretStoreBackend::OnePassword => std::sync::Arc::clone(&dp),
                };
                Ok((
                    Box::new(SharedSecretStore(store)) as Box<dyn SecretStore>,
                    backend,
                ))
            };
            (env_opener, pseudo_opener)
        };

        let (open_env, open_pseudo) = make_openers(
            std::sync::Arc::clone(&src_native) as _,
            std::sync::Arc::clone(&src_dotenvx) as _,
            std::sync::Arc::clone(&src_pseudo) as _,
            std::sync::Arc::clone(&dst_native) as _,
            std::sync::Arc::clone(&dst_dotenvx) as _,
            std::sync::Arc::clone(&dst_pseudo) as _,
        );

        let same_err = key_migrate_with(
            dir.path(),
            EnvKeyMigrateArgs {
                to: SecretStoreBackend::Keyring,
            },
            &open_env,
            &open_pseudo,
        )
        .unwrap_err();
        assert!(same_err.to_string().contains("is already"), "{same_err}");

        let empty_err = key_migrate_with(
            dir.path(),
            EnvKeyMigrateArgs {
                to: SecretStoreBackend::OnePassword,
            },
            &open_env,
            &open_pseudo,
        )
        .unwrap_err();
        assert!(
            empty_err.to_string().contains("no keys found"),
            "{empty_err}"
        );

        let keypair = Keypair::generate();
        let material = NativeEnvKeyMaterial {
            public_key: keypair.public_key(),
            private_key: keypair.private_key(),
        };
        store_native_env_key(
            src_native.as_ref(),
            &project,
            "DOTENV_PRIVATE_KEY",
            &material,
        )
        .unwrap();
        src_pseudo
            .put(
                &project,
                crate::commands::pseudonymize::STORE_ITEM,
                "pseudo-material",
            )
            .unwrap();

        let failing_pseudo = std::sync::Arc::new(FailingPutSecretStore);
        let (open_env_fail_p, open_pseudo_fail_p) = make_openers(
            std::sync::Arc::clone(&src_native) as _,
            std::sync::Arc::clone(&src_dotenvx) as _,
            std::sync::Arc::clone(&src_pseudo) as _,
            std::sync::Arc::clone(&dst_native) as _,
            std::sync::Arc::clone(&dst_dotenvx) as _,
            std::sync::Arc::clone(&failing_pseudo) as _,
        );
        let pseudo_err = key_migrate_with(
            dir.path(),
            EnvKeyMigrateArgs {
                to: SecretStoreBackend::OnePassword,
            },
            &open_env_fail_p,
            &open_pseudo_fail_p,
        )
        .unwrap_err();
        assert!(
            pseudo_err.to_string().contains("rolled back"),
            "{pseudo_err:#}"
        );
        assert!(dst_native.list_keys(&project).unwrap().is_empty());

        let corrupt_policy_path = policy_path.clone();
        let corrupting_dst_pseudo = std::sync::Arc::new(OnPutActionStore {
            inner: MockSecretStore::keyring(),
            action: Mutex::new(Some(Box::new(move || {
                std::fs::write(&corrupt_policy_path, "env = \"not-a-table\"\n").unwrap();
            }))),
        });
        let (open_env_corrupt, open_pseudo_corrupt) = make_openers(
            std::sync::Arc::clone(&src_native) as _,
            std::sync::Arc::clone(&src_dotenvx) as _,
            std::sync::Arc::clone(&src_pseudo) as _,
            std::sync::Arc::clone(&dst_native) as _,
            std::sync::Arc::clone(&dst_dotenvx) as _,
            std::sync::Arc::clone(&corrupting_dst_pseudo) as _,
        );
        let policy_update_err = key_migrate_with(
            dir.path(),
            EnvKeyMigrateArgs {
                to: SecretStoreBackend::OnePassword,
            },
            &open_env_corrupt,
            &open_pseudo_corrupt,
        )
        .unwrap_err();
        assert!(
            policy_update_err.to_string().contains("rolled back"),
            "{policy_update_err:#}"
        );
        assert!(dst_native.list_keys(&project).unwrap().is_empty());
        assert!(
            corrupting_dst_pseudo
                .inner
                .get(&project, crate::commands::pseudonymize::STORE_ITEM)
                .unwrap()
                .is_none()
        );

        write_migration_policy(dir.path(), "keyring");
        key_migrate_with(
            dir.path(),
            EnvKeyMigrateArgs {
                to: SecretStoreBackend::OnePassword,
            },
            &open_env,
            &open_pseudo,
        )
        .unwrap();
        assert_eq!(
            Policy::load_from_dir(dir.path())
                .unwrap()
                .0
                .env
                .secret_store,
            "1password"
        );
        assert_eq!(
            dst_pseudo
                .get(&project, crate::commands::pseudonymize::STORE_ITEM)
                .unwrap()
                .as_deref(),
            Some("pseudo-material")
        );

        write_migration_policy(dir.path(), "keyring");
        key_migrate_with(
            dir.path(),
            EnvKeyMigrateArgs {
                to: SecretStoreBackend::OnePassword,
            },
            &open_env,
            &open_pseudo,
        )
        .unwrap();
        assert_eq!(
            Policy::load_from_dir(dir.path())
                .unwrap()
                .0
                .env
                .secret_store,
            "1password"
        );
    }

    #[test]
    fn migration_edge_cases_cover_recheck_rollback_and_policy_formats() {
        let dir = tempfile::tempdir().unwrap();
        let project = test_project(dir.path());
        let migration = MigrationCopy {
            native: vec![MigrationEntry {
                key: "DOTENV_PRIVATE_KEY".to_string(),
                source_value: Zeroizing::new("val".to_string()),
                needs_write: true,
            }],
            dotenvx: vec![],
            native_applied: vec![0],
            dotenvx_applied: vec![],
        };
        let debug_str = format!("{migration:?}");
        assert!(debug_str.contains("MigrationCopy") && debug_str.contains("found: 1"));
        ensure_migration_has_keys(
            &migration,
            SecretStoreBackend::Keyring,
            SecretStoreBackend::OnePassword,
        )
        .unwrap();

        let from_missing = IndexedMissingKeyStore {
            keys: BTreeSet::from(["DOTENV_PRIVATE_KEY".to_string()]),
        };
        let to_empty = MockSecretStore::keyring();
        let planned = plan_store_migration(
            "native env",
            &from_missing,
            &to_empty,
            &project,
            &BTreeSet::new(),
        )
        .unwrap();
        assert!(planned.is_empty());

        let from_present = MockSecretStore::keyring();
        from_present
            .put(&project, "DOTENV_PRIVATE_KEY", "val")
            .unwrap();
        let to_fail_get = FailingGetSecretStore { unavailable: false };
        let plan_err = plan_store_migration(
            "native env",
            &from_present,
            &to_fail_get,
            &project,
            &BTreeSet::new(),
        )
        .err()
        .expect("plan should fail");
        assert!(
            plan_err
                .to_string()
                .contains("check destination native env key DOTENV_PRIVATE_KEY"),
            "{plan_err:#}"
        );

        let entry = vec![MigrationEntry {
            key: "DOTENV_PRIVATE_KEY".to_string(),
            source_value: Zeroizing::new("val".to_string()),
            needs_write: true,
        }];
        let matching_recheck = ScriptedRecheckStore {
            inner: MockSecretStore::keyring(),
            on_get: Mutex::new(vec![Ok(Some("val".to_string()))]),
            delete_if_value_result: None,
        };
        let applied =
            apply_store_migration("native env", &matching_recheck, &project, &entry).unwrap();
        assert!(applied.is_empty());

        let changed_recheck = ScriptedRecheckStore {
            inner: MockSecretStore::keyring(),
            on_get: Mutex::new(vec![Ok(Some("different".to_string()))]),
            delete_if_value_result: None,
        };
        let changed_err =
            apply_store_migration("native env", &changed_recheck, &project, &entry).unwrap_err();
        assert!(
            changed_err.to_string().contains("rolled back"),
            "{changed_err:#}"
        );

        let err_recheck = ScriptedRecheckStore {
            inner: MockSecretStore::keyring(),
            on_get: Mutex::new(vec![Err(anyhow!("recheck io error"))]),
            delete_if_value_result: None,
        };
        let recheck_err =
            apply_store_migration("native env", &err_recheck, &project, &entry).unwrap_err();
        assert!(
            recheck_err.to_string().contains("rolled back"),
            "{recheck_err:#}"
        );

        let changed_during_rollback = ScriptedRecheckStore {
            inner: MockSecretStore::keyring(),
            on_get: Mutex::new(vec![]),
            delete_if_value_result: Some(false),
        };
        let rb_err =
            rollback_store_migration(&changed_during_rollback, &project, &entry, &[0]).unwrap_err();
        assert!(
            rb_err.to_string().contains("because the value changed"),
            "{rb_err:#}"
        );

        let combined: Result<()> =
            migration_error_with_rollback(anyhow!("copy failed"), Err(anyhow!("delete failed")));
        let combined_err = combined.unwrap_err();
        assert!(
            combined_err
                .to_string()
                .contains("additionally failed to roll back"),
            "{combined_err:#}"
        );

        let from_native = MockSecretStore::keyring();
        let from_dotenvx = MockSecretStore::keyring();
        from_native
            .put(&project, "DOTENV_PRIVATE_KEY", "n-val")
            .unwrap();
        from_dotenvx
            .put(&project, "DOTENV_PRIVATE_KEY", "d-val")
            .unwrap();
        let to_native = MockSecretStore::keyring();
        let to_dotenvx = FailingPutSecretStore;
        let copy_err = copy_keys_between_stores(
            dir.path(),
            &project,
            &from_native,
            &from_dotenvx,
            &to_native,
            &to_dotenvx,
        )
        .unwrap_err();
        assert!(copy_err.to_string().contains("rolled back"), "{copy_err:#}");
        assert!(to_native.list_keys(&project).unwrap().is_empty());

        let inline_policy = dir.path().join("inline.toml");
        std::fs::write(&inline_policy, "env = { secret_store = \"keyring\" }\n").unwrap();
        update_policy_secret_store(&inline_policy, "1password").unwrap();
        assert!(
            std::fs::read_to_string(&inline_policy)
                .unwrap()
                .contains("1password")
        );

        let bad_policy = dir.path().join("bad.toml");
        std::fs::write(&bad_policy, "env = \"not-a-table\"\n").unwrap();
        let bad_err = update_policy_secret_store(&bad_policy, "1password").unwrap_err();
        assert!(
            bad_err.to_string().contains("must be a TOML table"),
            "{bad_err}"
        );
    }

    #[test]
    fn env_helpers_cover_discovery_parsing_validation_and_error_paths() {
        let dir = tempfile::tempdir().unwrap();
        let project = test_project(dir.path());
        std::fs::write(
            dir.path().join(".env.keys"),
            "# comment\nNOT_AN_ASSIGNMENT\nDOTENV_PRIVATE_KEY_QA=placeholder\n",
        )
        .unwrap();
        std::fs::write(dir.path().join(".env.vault"), "DOTENV_VAULT=ignored\n").unwrap();
        std::fs::write(
            dir.path().join(".env"),
            "# header comment\n\nNOT_AN_ASSIGNMENT\nDOTENV_PUBLIC_KEY_DEV=pubval\n",
        )
        .unwrap();
        let candidates = discover_private_key_candidates(dir.path()).unwrap();
        assert!(candidates.contains("DOTENV_PRIVATE_KEY_QA"));
        assert!(candidates.contains("DOTENV_PRIVATE_KEY_DEV"));

        let empty_val_err = parse_dotenvx_keys("DOTENV_PRIVATE_KEY=\n").unwrap_err();
        assert!(
            empty_val_err.to_string().contains("is empty"),
            "{empty_val_err}"
        );

        assert_eq!(
            parse_env_value(r#""a\rb\tc\$d""#).unwrap().as_str(),
            "a\rb\tc$d"
        );

        let notes = dotenvx_readoption_notes(
            &FailingGetSecretStore { unavailable: false },
            &project,
            &["DOTENV_PRIVATE_KEY".to_string()],
        );
        assert_eq!(notes.len(), 1);
        assert!(
            notes[0].contains("warning: could not check"),
            "{}",
            notes[0]
        );

        let native = MockSecretStore::keyring();
        let dotenvx = MockSecretStore::keyring();
        let kp = Keypair::generate();
        store_native_env_key(
            &native,
            &project,
            "DOTENV_PRIVATE_KEY",
            &NativeEnvKeyMaterial {
                public_key: kp.public_key(),
                private_key: "non-hex-stored-value".to_string(),
            },
        )
        .unwrap();
        ensure_native_copy_matches_import(
            &native,
            &project,
            "DOTENV_PRIVATE_KEY",
            "non-hex-stored-value",
        )
        .unwrap();

        let status_native =
            stored_key_status(&native, &dotenvx, &project, "DOTENV_PRIVATE_KEY").unwrap();
        assert_eq!(status_native, KeyStoreStatus::Native);
        dotenvx
            .put(&project, "DOTENV_PRIVATE_KEY_IMPORTED", &kp.private_key())
            .unwrap();
        assert_eq!(
            stored_key_status(&native, &dotenvx, &project, "DOTENV_PRIVATE_KEY_IMPORTED").unwrap(),
            KeyStoreStatus::DotenvxImported
        );
        assert_eq!(
            stored_key_status(&native, &dotenvx, &project, "DOTENV_PRIVATE_KEY_MISSING").unwrap(),
            KeyStoreStatus::Missing
        );
        let instructions = key_export_instructions(
            dir.path(),
            "DOTENV_PRIVATE_KEY_IMPORTED",
            "default",
            Some("DOTENV_PRIVATE_KEY_IMPORTED"),
            KeyStoreStatus::DotenvxImported,
            SecretStoreBackend::OnePassword,
        );
        assert!(instructions.contains("shk env key import --key DOTENV_PRIVATE_KEY_IMPORTED"));
        assert!(instructions.contains("imported dotenvx key"));
        assert!(instructions.contains("1Password vault"));

        let run_args = EnvRunArgs {
            files: vec![dir.path().join(".env")],
            keys: vec!["DOTENV_PRIVATE_KEY_CUSTOM".to_string()],
            envs: vec!["prod".to_string()],
            redact: false,
            no_redact: false,
            command: vec!["echo".to_string()],
        };
        assert_eq!(
            native_run_targets(&run_args).unwrap(),
            vec![
                "DOTENV_PRIVATE_KEY_CUSTOM".to_string(),
                "DOTENV_PRIVATE_KEY_PROD".to_string(),
            ]
        );
        let missing_run_err = read_native_env_run_keys(
            &MockSecretStore::keyring(),
            &MockSecretStore::keyring(),
            &project,
            &run_args,
        )
        .err()
        .expect("missing key should fail");
        assert!(
            missing_run_err.to_string().contains("no stored"),
            "{missing_run_err}"
        );
        let unavail_run_err = read_native_env_run_keys(
            &FailingGetSecretStore { unavailable: true },
            &MockSecretStore::keyring(),
            &project,
            &run_args,
        )
        .err()
        .expect("unavailable store should fail");
        assert!(
            unavail_run_err.to_string().contains("no stored"),
            "{unavail_run_err:#}"
        );
        let other_run_err = read_native_env_run_keys(
            &FailingGetSecretStore { unavailable: false },
            &MockSecretStore::keyring(),
            &project,
            &run_args,
        )
        .err()
        .expect("read error should fail");
        assert!(
            other_run_err.to_string().contains("read failure"),
            "{other_run_err:#}"
        );

        assert_eq!(
            comparable_path(dir.path(), Path::new("./sub/../.env")),
            dir.path().join(".env")
        );

        let conflict_del = delete_targets(
            &MockSecretStore::keyring(),
            &project,
            DotenvxDeleteArgs {
                all: false,
                key: Some("DOTENV_PRIVATE_KEY".to_string()),
                env: Some("prod".to_string()),
            },
            &BTreeSet::new(),
        )
        .unwrap_err();
        assert!(
            conflict_del.to_string().contains("only one"),
            "{conflict_del}"
        );

        assert!(
            native_delete_targets(
                &MockSecretStore::keyring(),
                &project,
                EnvKeyDeleteArgs {
                    all: false,
                    key: None,
                    env: None,
                },
                &BTreeSet::new(),
            )
            .unwrap_err()
            .to_string()
            .contains("pass --all")
        );
        assert!(
            native_delete_targets(
                &MockSecretStore::keyring(),
                &project,
                EnvKeyDeleteArgs {
                    all: false,
                    key: Some("DOTENV_PRIVATE_KEY".to_string()),
                    env: Some("prod".to_string()),
                },
                &BTreeSet::new(),
            )
            .unwrap_err()
            .to_string()
            .contains("only one")
        );
        assert!(
            native_delete_targets(
                &MockSecretStore::keyring(),
                &project,
                EnvKeyDeleteArgs {
                    all: false,
                    key: Some("DOTENV_PRIVATE_KEY_ABSENT".to_string()),
                    env: None,
                },
                &BTreeSet::new(),
            )
            .unwrap()
            .is_empty()
        );

        assert_eq!(
            env_key_name(Some(&"DOTENV_PRIVATE_KEY_CUSTOM".to_string()), "default").unwrap(),
            "DOTENV_PRIVATE_KEY_CUSTOM"
        );
        let no_out_err = env_encrypt_output_path(&EnvEncryptArgs {
            file: dir.path().join(".env"),
            output: None,
            in_place: false,
            env: "default".to_string(),
            key: None,
            force: false,
            remove_source: false,
        })
        .unwrap_err();
        assert!(no_out_err.to_string().contains("--output or --in-place"));

        let bad_store = MockSecretStore::keyring();
        bad_store
            .put(&project, "DOTENV_PRIVATE_KEY", "{not-json")
            .unwrap();
        assert!(
            read_native_env_key(&bad_store, &project, "DOTENV_PRIVATE_KEY")
                .err()
                .expect("invalid json should fail")
                .to_string()
                .contains("parse stored")
        );
        bad_store
            .put(
                &project,
                "DOTENV_PRIVATE_KEY_NOPUB",
                r#"{"public_key":"","private_key":"x"}"#,
            )
            .unwrap();
        assert!(
            read_native_env_key(&bad_store, &project, "DOTENV_PRIVATE_KEY_NOPUB")
                .err()
                .expect("empty public key should fail")
                .to_string()
                .contains("no public key")
        );
        bad_store
            .put(
                &project,
                "DOTENV_PRIVATE_KEY_NOPRIV",
                r#"{"public_key":"x","private_key":""}"#,
            )
            .unwrap();
        assert!(
            read_native_env_key(&bad_store, &project, "DOTENV_PRIVATE_KEY_NOPRIV")
                .err()
                .expect("empty private key should fail")
                .to_string()
                .contains("no private key")
        );
        bad_store
            .put(&project, "DOTENV_PRIVATE_KEY_BADHEX", "not-a-valid-key")
            .unwrap();
        assert!(
            read_dotenvx_env_key(&bad_store, &project, "DOTENV_PRIVATE_KEY_BADHEX")
                .err()
                .expect("bad hex should fail")
                .to_string()
                .contains("derive public key")
        );

        let empty_decrypted = decrypt_dotenv_body("", &kp.private_key()).unwrap();
        assert_eq!(empty_decrypted.as_slice(), b"\n");
        assert!(
            decrypt_dotenv_body("DOTENV_PRIVATE_KEY=abc\n", &kp.private_key())
                .unwrap_err()
                .to_string()
                .contains("refusing to decrypt")
        );
        assert!(
            decrypt_dotenv_env_pairs("APP=1\n", &[])
                .unwrap_err()
                .to_string()
                .contains("at least one stored native env key")
        );
        let kp_material = NativeEnvKeyMaterial {
            public_key: kp.public_key(),
            private_key: kp.private_key(),
        };
        assert!(
            decrypt_dotenv_env_pairs("DOTENV_PRIVATE_KEY=abc\n", &[kp_material])
                .unwrap_err()
                .to_string()
                .contains("refusing to load")
        );
        let wrong_kp = Keypair::generate();
        let encrypted_body =
            encrypt_dotenv_body("APP=demo\n", "DOTENV_PUBLIC_KEY", &kp.public_key()).unwrap();
        let wrong_material = NativeEnvKeyMaterial {
            public_key: wrong_kp.public_key(),
            private_key: wrong_kp.private_key(),
        };
        assert!(
            decrypt_dotenv_env_pairs(&encrypted_body, &[wrong_material])
                .unwrap_err()
                .to_string()
                .contains("decrypt APP")
        );
        assert!(
            validate_dotenv_assignment_key("", 1)
                .unwrap_err()
                .to_string()
                .contains("empty dotenv key")
        );

        let fresh_out = dir.path().join("fresh.env");
        write_output(&fresh_out, b"APP=demo\n", false).unwrap();
        assert_eq!(std::fs::read(&fresh_out).unwrap(), b"APP=demo\n");
    }
}
