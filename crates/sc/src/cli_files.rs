//! `sc files`: a project's files for an editor (docs/environment.md): the
//! desktop app's, or one that reaches this computer over SSH.

use clap::Subcommand;
use sc::access::clean_line;
use sc::files;
use sc::repo::Repo;
use serde_json::json;
use std::io::Read;
use std::process::ExitCode;

type Res<T = ExitCode> = Result<T, Box<dyn std::error::Error>>;

#[derive(Subcommand)]
pub enum FilesCmd {
    /// Files here, without build output.
    List {
        /// Only those whose path holds this, in any case.
        #[arg(default_value = "")]
        with: String,
        #[arg(long, default_value_t = 20_000)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// A text file, or some of its lines.
    Read {
        path: String,
        /// The first line, counted from 1.
        #[arg(long, default_value_t = 1)]
        from: usize,
        #[arg(long, default_value_t = usize::MAX)]
        lines: usize,
        #[arg(long)]
        json: bool,
    },
    /// Write a text file from standard input.
    Write {
        path: String,
        /// The hash it had when it was read (`new`: there was none). If it
        /// was changed since, nothing is written.
        #[arg(long)]
        seen: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Delete a file.
    Delete {
        path: String,
        #[arg(long)]
        json: bool,
    },
    /// Lines that match a pattern (a regular expression).
    Search {
        what: String,
        /// Look for the text itself, not a pattern.
        #[arg(long)]
        exact: bool,
        #[arg(long)]
        any_case: bool,
        /// Only in files whose path holds this.
        #[arg(long, default_value = "")]
        with: String,
        #[arg(long, default_value_t = 200)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
}

pub fn files_cmd(cmd: FilesCmd) -> Res {
    let repo = Repo::discover(&std::env::current_dir()?)?;
    let root = repo.root();
    match cmd {
        FilesCmd::List { with, limit, json } => {
            let (v, more) = files::list(root, &with, limit)?;
            if json {
                println!("{}", json!({ "files": v, "more": more }));
                return Ok(ExitCode::SUCCESS);
            }
            for i in &v {
                println!("{}", clean_line(&i.path));
            }
            if more {
                println!("and more (--limit)");
            }
        }
        FilesCmd::Read {
            path,
            from,
            lines,
            json,
        } => {
            let t = files::read(root, &path, from, lines)?;
            if json {
                println!("{}", serde_json::to_string(&t)?);
            } else {
                print!("{}", t.text);
            }
        }
        FilesCmd::Write { path, seen, json } => {
            let mut text = String::new();
            std::io::stdin()
                .take(files::TEXT_MAX + 1)
                .read_to_string(&mut text)
                .map_err(|e| format!("what came in is not text: {e}"))?;
            let t = files::write(root, &path, &text, seen.as_deref())?;
            if json {
                println!("{}", serde_json::to_string(&t)?);
            } else {
                println!("wrote {} ({} lines)", clean_line(&t.path), t.lines);
            }
        }
        FilesCmd::Delete { path, json } => {
            files::delete(root, &path)?;
            if json {
                println!("{}", json!({ "deleted": path }));
            } else {
                println!("deleted {}", clean_line(&path));
            }
        }
        FilesCmd::Search {
            what,
            exact,
            any_case,
            with,
            limit,
            json,
        } => {
            let (v, more) = files::search(root, &what, exact, any_case, &with, limit)?;
            if json {
                println!("{}", json!({ "hits": v, "more": more }));
                return Ok(ExitCode::SUCCESS);
            }
            for h in &v {
                println!(
                    "{}:{}: {}",
                    clean_line(&h.path),
                    h.line,
                    clean_line(&h.text)
                );
            }
            if more {
                println!("and more (--limit)");
            }
            if v.is_empty() {
                return Ok(ExitCode::from(1));
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}
