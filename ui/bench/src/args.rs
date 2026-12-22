//! Command line: the same flags, defaults and `--app` format as the Python
//! `measure.py` it replaced, so old commands and results still apply.

use std::collections::BTreeMap;

pub const USAGE: &str = "\
Measures UI apps that follow the listbench protocol. Linux only.

usage: measure --app NAME=PATH[:ENV=v,...] [--app ...] [--trials N]
               [--modes idle,anim,select] [--idle-secs S] [--settle-secs S]
               [--busy-secs S] [--timeout S] [--out FILE]

options:
  --app NAME=PATH[:ENV=v,...]  an app to measure; repeat for more (required)
  --trials N                   runs per app and mode (default 3)
  --modes LIST                 comma-separated modes (default idle,anim,select)
  --idle-secs S                idle sampling window (default 10)
  --settle-secs S              wait after the first frame before idle sampling (default 2)
  --busy-secs S                BENCH_SECS for anim and select (default 5)
  --timeout S                  give up waiting for a first frame after S (default 60)
  --out FILE                   also write the results here as JSON
  -h, --help                   show this help";

/// One app to measure: a name for the results, the binary and extra
/// environment variables.
#[derive(Debug, Clone, PartialEq)]
pub struct App {
    pub name: String,
    pub path: String,
    pub env: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Args {
    pub apps: Vec<App>,
    pub trials: usize,
    pub modes: Vec<String>,
    pub idle_secs: f64,
    pub settle_secs: f64,
    pub busy_secs: f64,
    pub timeout: f64,
    pub out: Option<String>,
}

/// What the command line asked for.
#[derive(Debug, PartialEq)]
pub enum Parsed {
    Run(Args),
    Help,
}

/// `name=path` or `name=path:ENV=value,ENV=value`. Like the Python version,
/// the path ends at the first `:`.
pub fn parse_app(spec: &str) -> Result<App, String> {
    let (name, rest) = spec.split_once('=').unwrap_or((spec, ""));
    let (path, envs) = rest.split_once(':').unwrap_or((rest, ""));
    if name.is_empty() || path.is_empty() {
        return Err(format!("--app {spec:?}: expected NAME=PATH[:ENV=v,...]"));
    }
    let mut env = BTreeMap::new();
    for e in envs.split(',').filter(|e| !e.is_empty()) {
        let (k, v) = e
            .split_once('=')
            .ok_or_else(|| format!("--app {spec:?}: {e:?} is not ENV=value"))?;
        env.insert(k.to_string(), v.to_string());
    }
    Ok(App {
        name: name.to_string(),
        path: path.to_string(),
        env,
    })
}

fn number<T: std::str::FromStr>(flag: &str, v: &str) -> Result<T, String> {
    v.parse()
        .map_err(|_| format!("{flag}: invalid value {v:?}"))
}

fn seconds(flag: &str, v: &str) -> Result<f64, String> {
    let s: f64 = number(flag, v)?;
    if s.is_finite() && s >= 0.0 {
        Ok(s)
    } else {
        Err(format!("{flag}: must be a number of seconds, not {v:?}"))
    }
}

/// Parses the arguments after the program name. Flags take their value as
/// the next argument or after `=` (`--trials 5`, `--trials=5`).
pub fn parse<I, S>(argv: I) -> Result<Parsed, String>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let mut a = Args {
        apps: Vec::new(),
        trials: 3,
        modes: vec!["idle".into(), "anim".into(), "select".into()],
        idle_secs: 10.0,
        settle_secs: 2.0,
        busy_secs: 5.0,
        timeout: 60.0,
        out: None,
    };
    let mut it = argv.into_iter().map(Into::into);
    while let Some(arg) = it.next() {
        if arg == "-h" || arg == "--help" {
            return Ok(Parsed::Help);
        }
        let (flag, inline) = match arg.split_once('=') {
            Some((f, v)) if f.starts_with("--") => (f.to_string(), Some(v.to_string())),
            _ => (arg.clone(), None),
        };
        let known = [
            "--app",
            "--trials",
            "--modes",
            "--idle-secs",
            "--settle-secs",
            "--busy-secs",
            "--timeout",
            "--out",
        ];
        if !known.contains(&flag.as_str()) {
            return Err(format!("unrecognized argument: {arg}"));
        }
        let v = match inline {
            Some(v) => v,
            None => it
                .next()
                .ok_or_else(|| format!("{flag}: expected one argument"))?,
        };
        match flag.as_str() {
            "--app" => a.apps.push(parse_app(&v)?),
            "--trials" => {
                a.trials = number(&flag, &v)?;
                if a.trials == 0 {
                    return Err("--trials: must be at least 1".into());
                }
            }
            "--modes" => a.modes = v.split(',').map(String::from).collect(),
            "--idle-secs" => a.idle_secs = seconds(&flag, &v)?,
            "--settle-secs" => a.settle_secs = seconds(&flag, &v)?,
            "--busy-secs" => {
                a.busy_secs = seconds(&flag, &v)?;
                if a.busy_secs == 0.0 {
                    return Err("--busy-secs: must be more than 0".into());
                }
            }
            "--timeout" => a.timeout = seconds(&flag, &v)?,
            "--out" => a.out = Some(v),
            _ => unreachable!("flag checked against the known list"),
        }
    }
    if a.apps.is_empty() {
        return Err("the following arguments are required: --app".into());
    }
    Ok(Parsed::Run(a))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(args: &[&str]) -> Args {
        match parse(args.iter().copied()).unwrap() {
            Parsed::Run(a) => a,
            Parsed::Help => panic!("help"),
        }
    }

    #[test]
    fn defaults_match_the_python_version() {
        let a = run(&["--app", "scui=ui/target/release/listbench"]);
        assert_eq!(a.trials, 3);
        assert_eq!(a.modes, ["idle", "anim", "select"]);
        assert_eq!(
            (a.idle_secs, a.settle_secs, a.busy_secs, a.timeout),
            (10.0, 2.0, 5.0, 60.0)
        );
        assert_eq!(a.out, None);
        assert_eq!(a.apps[0].name, "scui");
        assert_eq!(a.apps[0].path, "ui/target/release/listbench");
        assert!(a.apps[0].env.is_empty());
    }

    #[test]
    fn every_flag_in_both_forms() {
        let a = run(&[
            "--app=a=/bin/a",
            "--app",
            "b=/bin/b:SCUI_BACKEND=gpu,X=1=2",
            "--trials",
            "5",
            "--modes=idle,select",
            "--idle-secs",
            "1.5",
            "--settle-secs=0",
            "--busy-secs",
            "2",
            "--timeout",
            "9",
            "--out",
            "r.json",
        ]);
        assert_eq!(a.apps.len(), 2);
        assert_eq!(a.apps[0].path, "/bin/a");
        assert_eq!(a.apps[1].env["SCUI_BACKEND"], "gpu");
        assert_eq!(a.apps[1].env["X"], "1=2");
        assert_eq!(a.trials, 5);
        assert_eq!(a.modes, ["idle", "select"]);
        assert_eq!(
            (a.idle_secs, a.settle_secs, a.busy_secs, a.timeout),
            (1.5, 0.0, 2.0, 9.0)
        );
        assert_eq!(a.out.as_deref(), Some("r.json"));
    }

    #[test]
    fn app_spec_like_python_partition() {
        let app = parse_app("gpui=/p/gpui-list").unwrap();
        assert_eq!(
            (app.name.as_str(), app.path.as_str()),
            ("gpui", "/p/gpui-list")
        );
        // Empty entries are skipped, as `envs.split(",") if e` did.
        let app = parse_app("s=/p:A=1,,B=").unwrap();
        assert_eq!(app.env.len(), 2);
        assert_eq!(app.env["B"], "");
        assert!(parse_app("s=/p:NOEQUALS").is_err());
        assert!(parse_app("justaname").is_err());
        assert!(parse_app("=/p").is_err());
    }

    #[test]
    fn rejects_bad_input() {
        let err = |args: &[&str]| parse(args.iter().copied()).unwrap_err();
        assert!(err(&[]).contains("--app"));
        assert!(err(&["--app", "a=/a", "--trials", "x"]).contains("--trials"));
        assert!(err(&["--app", "a=/a", "--trials", "0"]).contains("--trials"));
        assert!(err(&["--app", "a=/a", "--idle-secs", "-1"]).contains("--idle-secs"));
        assert!(err(&["--app", "a=/a", "--busy-secs", "0"]).contains("--busy-secs"));
        assert!(err(&["--app", "a=/a", "--idle-secs", "nan"]).contains("--idle-secs"));
        assert!(err(&["--app", "a=/a", "--bogus"]).contains("--bogus"));
        assert!(err(&["--app"]).contains("expected one argument"));
    }

    #[test]
    fn help() {
        assert_eq!(parse(["--help"]).unwrap(), Parsed::Help);
        assert_eq!(parse(["--app", "a=/a", "-h"]).unwrap(), Parsed::Help);
    }
}
