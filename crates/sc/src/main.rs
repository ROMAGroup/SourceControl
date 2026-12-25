//! `sc`: command-line interface. Human-readable output by default, `--json`
//! for agents. Exit codes: 0 ok, 1 check failed, 2 usage or setup error.

mod cli_agent;
mod cli_debug;
mod cli_env;
mod cli_files;
mod cli_github;
mod cli_host;
mod cli_language;
mod cli_outside;
mod cli_private;
mod cli_queue;
mod cli_repo;
mod mcp;

use clap::{Parser, Subcommand};
use sc::{config, policy, report, vault};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    name = "sc",
    version,
    about = "SourceControl: version control for AI agents first"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
    #[command(flatten)]
    who: cli_repo::Who,
}

#[derive(Subcommand)]
enum Cmd {
    #[command(flatten)]
    Repo(cli_repo::RepoCmd),
    /// Create key files.
    Key {
        #[command(subcommand)]
        cmd: KeyCmd,
    },
    /// Encrypted store for private files and secrets (uses SC_VAULT_DIR, SC_VAULT_KEY_FILE).
    Vault {
        #[command(subcommand)]
        cmd: VaultCmd,
    },
    /// Read web pages as text, within the limits you set for agents.
    #[command(subcommand)]
    Web(cli_outside::WebCmd),
    /// GitHub: look around, bring in all or a part of a repository, or make
    /// one that follows it.
    #[command(subcommand)]
    Github(cli_github::GithubCmd),
    /// The hosts you joined (docs/host.md): join, test, devices.
    Host {
        #[command(subcommand)]
        cmd: cli_host::HostCmd,
        /// Print JSON instead of text.
        #[arg(long, global = true)]
        json: bool,
    },
    /// Who can read this repository's private files (docs/private-files.md).
    #[command(subcommand)]
    Private(cli_private::PrivateCmd),
    /// Files brought in from elsewhere: where from, which licence, updates.
    Origins {
        #[command(subcommand)]
        cmd: Option<cli_github::OriginsCmd>,
    },
    /// Run an agent on a task, in Claude Code, Codex, Gemini CLI or a
    /// program you name, and see what it did.
    #[command(subcommand)]
    Agent(cli_agent::AgentCmd),
    /// How this project is set up, built and tested: commands, variables,
    /// secrets, and what was changed about them.
    Env {
        #[command(subcommand)]
        cmd: Option<cli_env::EnvCmd>,
    },
    /// Settings of this project on this computer, agents' too.
    Settings {
        #[command(subcommand)]
        cmd: Option<cli_env::SettingsCmd>,
    },
    /// Make a fresh copy of this project ready to build.
    Setup {
        #[command(flatten)]
        how: cli_env::RunArgs,
    },
    /// Build this project, on every core.
    Build {
        #[command(flatten)]
        how: cli_env::RunArgs,
        /// More arguments for the build command.
        #[arg(last = true)]
        more: Vec<String>,
    },
    /// Test this project, on every core.
    Test {
        #[command(flatten)]
        how: cli_env::RunArgs,
        /// More arguments for the test command.
        #[arg(last = true)]
        more: Vec<String>,
    },
    /// Run another command this project names.
    Task {
        name: String,
        #[command(flatten)]
        how: cli_env::RunArgs,
        /// More arguments for it.
        #[arg(last = true)]
        more: Vec<String>,
    },
    /// Run any command in this project's environment.
    Exec {
        #[command(flatten)]
        how: cli_env::RunArgs,
        /// One argument is a line for the shell; several are a program and
        /// its arguments.
        #[arg(required = true, trailing_var_arg = true)]
        command: Vec<String>,
    },
    /// Commands that ran or run for this project, and what they printed.
    Jobs {
        #[command(subcommand)]
        cmd: Option<cli_env::JobsCmd>,
    },
    /// Read, write and search this project's files, for an editor.
    #[command(subcommand)]
    Files(cli_files::FilesCmd),
    /// Errors, types, definitions and completions, from the language servers
    /// on this computer.
    #[command(subcommand)]
    Language(cli_language::LanguageCmd),
    /// Stop a program where you want, go on step by step and see what its
    /// variables hold, with a debugger on this computer (docs/debug.md)
    #[command(subcommand)]
    Debug(cli_debug::DebugCmd),
    /// What agents may reach outside this repository, and what they did reach.
    Reach {
        #[command(subcommand)]
        cmd: Option<cli_outside::ReachCmd>,
    },
    /// Check what a directory would publish: visibility class and secret scan per file.
    Check {
        /// Directory to check (the repository root).
        #[arg(default_value = ".")]
        root: PathBuf,
        /// Print JSON instead of text.
        #[arg(long)]
        json: bool,
        /// Also write a self-contained HTML report to this file.
        #[arg(long)]
        html: Option<PathBuf>,
        /// Fail (exit 1) on files that need review, not only on blocked ones.
        #[arg(long)]
        strict: bool,
    },
}

#[derive(Subcommand)]
enum KeyCmd {
    /// Write a new random vault key to PATH (owner-only permissions; never overwrites).
    New { path: PathBuf },
}

#[derive(Subcommand)]
enum VaultCmd {
    /// Create an empty vault in SC_VAULT_DIR, plus a recovery key.
    Init {
        /// Write the new recovery key here (owner-only). Store it apart from the
        /// everyday key, then delete this file.
        #[arg(long, required_unless_present = "no_recovery")]
        recovery_out: Option<PathBuf>,
        /// Create the vault without a recovery key: losing the key loses the data.
        #[arg(long, conflicts_with = "recovery_out")]
        no_recovery: bool,
    },
    /// Lost the everyday key: unlock with the recovery key and issue a new everyday key.
    Recover {
        /// Recovery key file.
        #[arg(long)]
        recovery_key: PathBuf,
        /// Where to write the new everyday key (owner-only).
        #[arg(long)]
        new_key_out: PathBuf,
    },
    /// Leaked key: re-encrypt everything under new keys. Uses the current
    /// everyday key (or --recovery-key). Keeps the old vault until you delete it.
    Rotate {
        /// Use this recovery key instead of the everyday key to open the vault.
        #[arg(long)]
        recovery_key: Option<PathBuf>,
        /// Where to write the new everyday key.
        #[arg(long)]
        new_key_out: PathBuf,
        /// Where to write the new recovery key.
        #[arg(long)]
        recovery_out: PathBuf,
    },
    /// Show which key slots the vault has.
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Store FILE (or standard input) under NAME.
    Put { name: String, file: Option<PathBuf> },
    /// Write NAME to standard output, or to --out.
    Get {
        name: String,
        #[arg(short, long)]
        out: Option<PathBuf>,
    },
    /// Remove NAME from the index.
    Rm { name: String },
    /// List entries.
    List {
        #[arg(long)]
        json: bool,
    },
    /// Decrypt every object and report any that fail.
    Verify {
        #[arg(long)]
        json: bool,
    },
}

type Res = Result<ExitCode, Box<dyn std::error::Error>>;

/// Stack for the thread that runs a command. Windows gives a program's main
/// thread 1 MiB, Linux and macOS 8 MiB; a debug build of this CLI overflowed
/// 1 MiB once it had enough commands (found by the first Windows CI run, see
/// tests/cli_stack.rs). Running on a thread with a stack of known size makes
/// every OS behave the same.
const STACK_BYTES: usize = 16 << 20;

fn main() -> ExitCode {
    sc::running::keep_own_output();
    let r = match std::thread::Builder::new()
        .name("sc".into())
        .stack_size(STACK_BYTES)
        .spawn(run)
    {
        // A panic has already printed its message; exit as Rust does.
        Ok(h) => h.join().unwrap_or(ExitCode::from(101)),
        Err(e) => {
            eprintln!("sc: could not start: {e}");
            ExitCode::from(2)
        }
    };
    sc::github::fetch::end();
    sc::repo::tidy();
    r
}

fn run() -> ExitCode {
    let cli = Cli::parse();
    config::for_agent(cli.who.by().agent.is_some());
    sc::started::acts_for(cli.who.by().agent);
    let r = match cli.cmd {
        Cmd::Repo(cmd) => return cli_repo::run(cmd, &cli.who),
        Cmd::Web(cmd) => return cli_outside::finish(cli_outside::web(cmd, &cli.who), &cli.who),
        Cmd::Github(cmd) => {
            return cli_outside::finish(cli_github::github(cmd, &cli.who), &cli.who);
        }
        Cmd::Origins { cmd } => {
            return cli_outside::finish(cli_github::origins(cmd, &cli.who), &cli.who);
        }
        Cmd::Host { cmd, json } => return cli_host::run(cmd, json, cli.who.by().person.as_deref()),
        Cmd::Private(cmd) => return cli_private::run(cmd, &cli.who.by()),
        Cmd::Env { cmd } => cli_env::env_cmd(cmd, &cli.who),
        Cmd::Settings { cmd } => cli_env::settings_cmd(cmd, &cli.who),
        Cmd::Setup { how } => cli_env::setup(&how, &cli.who),
        Cmd::Build { how, more } => cli_env::task("build", &more, &how, &cli.who),
        Cmd::Test { how, more } => cli_env::task("test", &more, &how, &cli.who),
        Cmd::Task { name, how, more } => cli_env::task(&name, &more, &how, &cli.who),
        Cmd::Exec { how, command } => cli_env::exec(&command, &how, &cli.who),
        Cmd::Jobs { cmd } => cli_env::jobs_cmd(cmd),
        Cmd::Files(cmd) => cli_files::files_cmd(cmd),
        Cmd::Language(cmd) => cli_language::run(cmd, &cli.who),
        Cmd::Debug(cmd) => cli_debug::run(cmd, &cli.who),
        Cmd::Reach { cmd } => return cli_outside::finish(cli_outside::reach(cmd), &cli.who),
        Cmd::Agent(cmd) => return cli_outside::finish(cli_agent::agent(cmd, &cli.who), &cli.who),
        Cmd::Key {
            cmd: KeyCmd::New { path },
        } => key_new(&path),
        Cmd::Vault { cmd } => vault_cmd(cmd),
        Cmd::Check {
            root,
            json,
            html,
            strict,
        } => check(&root, json, html.as_deref(), strict),
    };
    match r {
        Ok(c) => c,
        Err(e) => {
            eprintln!("sc: {e}");
            ExitCode::from(2)
        }
    }
}

fn key_new(path: &Path) -> Res {
    config::write_new_key(path)?;
    println!(
        "wrote new key to {} (owner-only). Keep it out of every repository.",
        path.display()
    );
    Ok(ExitCode::SUCCESS)
}

fn open_vault(create: bool) -> Result<vault::Vault, Box<dyn std::error::Error>> {
    let dir = config::vault_dir()?;
    let key = config::vault_key_from_env()?;
    Ok(config::remember(if create {
        vault::Vault::init(&dir, &key)?
    } else {
        vault::Vault::open(&dir, &key)?
    })?)
}

const RECOVERY_ADVICE: &str = "Store the recovery key somewhere other than the everyday key \
(printed and locked away, or a separate password-manager account), then delete the file. \
If both keys are lost, the vault cannot be opened by anyone.";

/// Refuses a key output path inside the vault directory, or inside a
/// `<vault>.*` sibling (the rotation copy or a retired vault): the file would
/// be moved or deleted with that directory, and synced to the server with it.
fn refuse_key_inside_vault(vault_dir: &Path, out: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let vdir = std::fs::canonicalize(vault_dir)?;
    let name = vdir
        .file_name()
        .map(|n| format!("{}.", n.to_string_lossy()));
    let parent = out
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let out_parent = std::fs::canonicalize(parent)?;
    for a in out_parent.ancestors() {
        let sibling = a.parent() == vdir.parent()
            && name.as_deref().is_some_and(|n| {
                a.file_name()
                    .is_some_and(|f| f.to_string_lossy().starts_with(n))
            });
        if a == vdir || sibling {
            return Err(format!(
                "refusing to write a key to {}: it is inside the vault directory (or a copy of it), \
which is moved during rotation and synced to the server. Choose a path outside {}.",
                out.display(),
                vault_dir.display()
            )
            .into());
        }
    }
    Ok(())
}

fn vault_cmd(cmd: VaultCmd) -> Res {
    match cmd {
        VaultCmd::Init {
            recovery_out,
            no_recovery,
        } => {
            let dir = config::path_var(config::VAULT_DIR)?;
            let key = config::vault_key_from_env()?;
            if no_recovery {
                vault::Vault::init(&dir, &key)?;
                println!("vault created WITHOUT a recovery key: losing the key loses the data");
            } else if let Some(out) = recovery_out {
                let rk = config::write_new_key_kind(&out, config::KeyKind::Recovery)?;
                if let Err(e) = vault::Vault::init_with_recovery(&dir, &key, &rk) {
                    let _ = std::fs::remove_file(&out);
                    return Err(e.into());
                }
                println!("vault created; recovery key written to {}", out.display());
                println!("{RECOVERY_ADVICE}");
            }
        }
        VaultCmd::Recover {
            recovery_key,
            new_key_out,
        } => {
            let dir = config::vault_dir()?;
            let rk = config::load_key_kind(&recovery_key, config::KeyKind::Recovery)?;
            let v = config::remember(vault::Vault::open(&dir, &rk)?)?;
            if v.opened_with() != vault::Slot::Recovery {
                return Err("that key is not this vault's recovery key".into());
            }
            refuse_key_inside_vault(&dir, &new_key_out)?;
            let nk = config::write_new_key_kind(&new_key_out, config::KeyKind::Vault)?;
            let retired = match v.set_key(vault::Slot::Primary, &nk) {
                Ok(r) => r,
                Err(e) => {
                    // Delete the new key only if the old vault is still the
                    // one in place; otherwise it may be the only way in.
                    if vault::Vault::open(&dir, &rk).is_ok() {
                        let _ = std::fs::remove_file(&new_key_out);
                    }
                    return Err(e.into());
                }
            };
            println!("new everyday key written to {}.", new_key_out.display());
            println!(
                "Every entry was re-encrypted, so the old everyday key no longer opens this vault, \
even with an older copy of vault.json. The recovery key still works."
            );
            println!(
                "The old vault is kept at {} and still opens with the old key: delete it once the \
new key is stored. Copies already made elsewhere (server, backups) stay readable with the old key.",
                retired.display()
            );
            println!("If the recovery key may also have leaked, run `sc vault rotate`.");
        }
        VaultCmd::Rotate {
            recovery_key,
            new_key_out,
            recovery_out,
        } => {
            let dir = config::vault_dir()?;
            let key = match recovery_key {
                Some(p) => config::load_key_kind(&p, config::KeyKind::Recovery)?,
                None => config::vault_key_from_env()?,
            };
            let v = config::remember(vault::Vault::open(&dir, &key)?)?;
            refuse_key_inside_vault(&dir, &new_key_out)?;
            refuse_key_inside_vault(&dir, &recovery_out)?;
            let nk = config::write_new_key_kind(&new_key_out, config::KeyKind::Vault)?;
            let nr = match config::write_new_key_kind(&recovery_out, config::KeyKind::Recovery) {
                Ok(k) => k,
                Err(e) => {
                    let _ = std::fs::remove_file(&new_key_out);
                    return Err(e.into());
                }
            };
            match v.rotate(&nk, Some(&nr)) {
                Ok((_, retired)) => {
                    println!("vault re-encrypted under new keys:");
                    println!("  everyday key: {}", new_key_out.display());
                    println!("  recovery key: {}", recovery_out.display());
                    println!(
                        "old vault kept at {}. Delete it once the new keys are stored safely.",
                        retired.display()
                    );
                    println!("{RECOVERY_ADVICE}");
                }
                Err(e) => {
                    // Delete the new keys only if the old vault is still the
                    // one in place; otherwise they may be the only way in.
                    if vault::Vault::open(&dir, &key).is_ok() {
                        let _ = std::fs::remove_file(&new_key_out);
                        let _ = std::fs::remove_file(&recovery_out);
                    }
                    return Err(e.into());
                }
            }
        }
        VaultCmd::Status { json } => {
            let v = open_vault(false)?;
            let rec = v.has_recovery()?;
            if json {
                println!(
                    "{}",
                    serde_json::json!({ "opened_with": v.opened_with(), "has_recovery": rec, "counter": v.counter()? })
                );
            } else {
                println!("opened with: {:?} key", v.opened_with());
                println!(
                    "recovery key: {}",
                    if rec {
                        "set"
                    } else {
                        "NOT SET (losing the key loses the data)"
                    }
                );
            }
        }
        // Among them are the person's own key and the keys of every repository.
        VaultCmd::Put { name, .. } | VaultCmd::Get { name, .. } | VaultCmd::Rm { name }
            if name.starts_with(sc::ring::OWN) =>
        {
            return Err(format!(
                "names that begin with {} are for what `sc` keeps in the vault itself, such as who can read the private files (`sc private`): take another one",
                sc::ring::OWN
            )
            .into());
        }
        VaultCmd::Put { name, file } => {
            let v = open_vault(false)?;
            let input: Box<dyn Read> = match file {
                Some(p) => Box::new(std::fs::File::open(p)?),
                None => Box::new(io::stdin().lock()),
            };
            let n = v.put(&name, input)?;
            println!("stored {name:?} (index version {n})");
        }
        VaultCmd::Get { name, out } => {
            let v = open_vault(false)?;
            // Decrypt into memory first so a failure never leaves a partial file.
            let mut buf = Vec::new();
            v.get(&name, &mut buf)?;
            // Known to the repository it lands in before it is there, so that
            // a commit asks before it makes these contents public.
            let beside = out.as_deref().and_then(Path::parent);
            let beside = beside.map(|d| {
                if d == Path::new("") {
                    Path::new(".")
                } else {
                    d
                }
            });
            let mut noted = None;
            for dir in [Some(Path::new(".")), beside].into_iter().flatten() {
                if let Ok(r) = sc::repo::Repo::discover(dir)
                    && noted.as_deref() != Some(r.root())
                {
                    r.shown_from_vault(out.as_deref(), &buf)?;
                    noted = Some(r.root().to_path_buf());
                }
            }
            match out {
                Some(p) => write_private_file(&p, &buf)?,
                None => io::stdout().lock().write_all(&buf)?,
            }
        }
        VaultCmd::Rm { name } => {
            let n = open_vault(false)?.remove(&name)?;
            println!("removed {name:?} (index version {n})");
        }
        VaultCmd::List { json } => {
            let entries = open_vault(false)?.list()?;
            if json {
                println!("{}", serde_json::to_string(&entries)?);
            } else if entries.is_empty() {
                println!("vault is empty. Add an entry with `sc vault put <name> <file>`.");
            } else {
                for e in entries {
                    println!("{:>10}  {}", e.len, e.name);
                }
            }
        }
        VaultCmd::Verify { json } => {
            let bad = open_vault(false)?.verify()?;
            if json {
                println!(
                    "{}",
                    serde_json::json!({ "ok": bad.is_empty(), "corrupt": bad })
                );
            } else if bad.is_empty() {
                println!("all objects verified");
            } else {
                for b in &bad {
                    println!("corrupt: {b}");
                }
            }
            if !bad.is_empty() {
                return Ok(ExitCode::from(1));
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// Writes decrypted data to a new owner-only file next to `p`, then renames
/// it over `p`. The rename replaces a symlink at `p` instead of following it,
/// and an existing file's looser permissions are not inherited.
fn write_private_file(p: &Path, data: &[u8]) -> io::Result<()> {
    let dir = match p.parent() {
        Some(d) if !d.as_os_str().is_empty() => d,
        _ => Path::new("."),
    };
    let name = p
        .file_name()
        .ok_or_else(|| io::Error::other("--out must name a file"))?;
    let tmp = dir.join(format!(
        ".{}.sc-tmp-{}",
        name.to_string_lossy(),
        std::process::id()
    ));
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let result = (|| {
        let mut f = opts.open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        std::fs::rename(&tmp, p)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

fn check(root: &Path, json: bool, html: Option<&Path>, strict: bool) -> Res {
    let pol = policy::Policy::load(root)?;
    let reports = policy::check_tree(root, &pol)?;
    let summary = policy::summarize(&reports);
    if json {
        println!(
            "{}",
            serde_json::json!({ "summary": summary, "files": reports })
        );
    } else {
        for r in reports
            .iter()
            .filter(|r| matches!(r.verdict, policy::Verdict::Block | policy::Verdict::Review))
        {
            let tag = if r.verdict == policy::Verdict::Block {
                "BLOCK "
            } else {
                "REVIEW"
            };
            println!("{tag} {}: {}", r.path, r.reason);
            for f in &r.findings {
                println!("         {} at {}:{}", f.kind, f.line, f.column);
            }
            if r.more > 0 {
                println!("         and {} more", r.more);
            }
        }
        println!(
            "{} files: {} public, {} private, {} not stored; {} need review, {} blocked",
            summary.files,
            summary.public,
            summary.private,
            summary.never,
            summary.review,
            summary.blocked
        );
    }
    if let Some(out) = html {
        let title = root
            .canonicalize()
            .ok()
            .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
            .unwrap_or_else(|| "this repository".into());
        std::fs::write(out, report::render(&title, &reports, &summary))?;
        if !json {
            println!("report written to {}", out.display());
        }
    }
    let failed = summary.blocked > 0 || (strict && summary.review > 0);
    Ok(if failed {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    })
}
