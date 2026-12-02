//! `sc`: command-line interface. Human-readable output by default, `--json`
//! for agents. Exit codes: 0 ok, 1 check failed, 2 usage or setup error.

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
}

#[derive(Subcommand)]
enum Cmd {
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
    /// Create an empty vault in SC_VAULT_DIR.
    Init,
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

fn main() -> ExitCode {
    let cli = Cli::parse();
    let r = match cli.cmd {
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
    let dir = config::path_var(config::VAULT_DIR)?;
    let key = config::load_key(&config::path_var(config::VAULT_KEY_FILE)?)?;
    Ok(if create {
        vault::Vault::init(&dir, &key)?
    } else {
        vault::Vault::open(&dir, &key)?
    })
}

fn vault_cmd(cmd: VaultCmd) -> Res {
    match cmd {
        VaultCmd::Init => {
            open_vault(true)?;
            println!("vault created");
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
            match out {
                Some(p) => {
                    // Decrypt into memory first so a failure never leaves a partial file.
                    let mut buf = Vec::new();
                    v.get(&name, &mut buf)?;
                    write_private_file(&p, &buf)?;
                }
                None => {
                    let mut buf = Vec::new();
                    v.get(&name, &mut buf)?;
                    io::stdout().lock().write_all(&buf)?;
                }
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
