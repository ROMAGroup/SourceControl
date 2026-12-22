//! Numbers, medians and the JSON report. The JSON is written the way
//! Python's `json.dump(report, f, indent=1)` wrote it, so results from
//! before the port and after it compare line by line.

/// A measured value. Counts stay integers, as Python kept them.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Num {
    Int(i64),
    Float(f64),
}

impl Num {
    pub fn as_f64(self) -> f64 {
        match self {
            Num::Int(i) => i as f64,
            Num::Float(f) => f,
        }
    }

    /// Rounded to two places for the per-trial line (`round(v, 2)`);
    /// integers stay as they are.
    pub fn round2(self) -> Num {
        match self {
            Num::Int(_) => self,
            Num::Float(f) => Num::Float((f * 100.0).round() / 100.0),
        }
    }
}

/// One trial: named values in the order they were measured.
pub type Trial = Vec<(&'static str, Num)>;

/// Median, min and max of one value over the trials.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Summary {
    pub median: Num,
    pub min: Num,
    pub max: Num,
}

/// `statistics.median`: the middle value, or the mean of the two middle
/// values (always a float) when the count is even.
pub fn median(vals: &[Num]) -> Num {
    assert!(!vals.is_empty(), "median of no values");
    let mut v = vals.to_vec();
    v.sort_by(|a, b| a.as_f64().total_cmp(&b.as_f64()));
    let n = v.len();
    if n % 2 == 1 {
        v[n / 2]
    } else {
        Num::Float((v[n / 2 - 1].as_f64() + v[n / 2].as_f64()) / 2.0)
    }
}

fn pick(vals: &[Num], better: fn(f64, f64) -> bool) -> Num {
    let mut best = vals[0];
    for &v in &vals[1..] {
        if better(v.as_f64(), best.as_f64()) {
            best = v;
        }
    }
    best
}

/// Per value, in the first trial's order: median, min and max over trials.
pub fn summarize(trials: &[Trial]) -> Vec<(&'static str, Summary)> {
    let Some(first) = trials.first() else {
        return Vec::new();
    };
    first
        .iter()
        .map(|&(key, _)| {
            let vals: Vec<Num> = trials
                .iter()
                .filter_map(|t| t.iter().find(|(k, _)| *k == key).map(|&(_, v)| v))
                .collect();
            let s = Summary {
                median: median(&vals),
                min: pick(&vals, |a, b| a < b),
                max: pick(&vals, |a, b| a > b),
            };
            (key, s)
        })
        .collect()
}

/// A JSON value with keys kept in insertion order.
#[derive(Debug, Clone, PartialEq)]
pub enum Json {
    Num(Num),
    Obj(Vec<(String, Json)>),
}

impl Json {
    pub fn obj() -> Json {
        Json::Obj(Vec::new())
    }

    /// Sets `key`, replacing an existing one in place (like a Python dict).
    pub fn set(&mut self, key: &str, value: Json) {
        if let Json::Obj(items) = self {
            match items.iter_mut().find(|(k, _)| k == key) {
                Some(slot) => slot.1 = value,
                None => items.push((key.to_string(), value)),
            }
        }
    }

    /// The object under `key`, created empty when missing
    /// (`setdefault(key, {})`).
    pub fn entry(&mut self, key: &str) -> &mut Json {
        let Json::Obj(items) = self else {
            panic!("entry on a non-object");
        };
        let i = match items.iter().position(|(k, _)| k == key) {
            Some(i) => i,
            None => {
                items.push((key.to_string(), Json::obj()));
                items.len() - 1
            }
        };
        &mut items[i].1
    }
}

impl From<Summary> for Json {
    fn from(s: Summary) -> Json {
        Json::Obj(vec![
            ("median".into(), Json::Num(s.median)),
            ("min".into(), Json::Num(s.min)),
            ("max".into(), Json::Num(s.max)),
        ])
    }
}

/// A float as Python's `repr` writes it in JSON: always with a point or an
/// exponent, `NaN` and `Infinity` as Python writes them.
pub fn float(f: f64) -> String {
    if f.is_nan() {
        "NaN".into()
    } else if f.is_infinite() {
        if f > 0.0 { "Infinity" } else { "-Infinity" }.into()
    } else {
        format!("{f:?}")
    }
}

fn num(n: Num) -> String {
    match n {
        Num::Int(i) => i.to_string(),
        Num::Float(f) => float(f),
    }
}

/// A string as `json.dumps` writes it (`ensure_ascii`).
pub fn string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            ' '..='~' => out.push(c),
            _ => {
                let mut buf = [0u16; 2];
                for unit in c.encode_utf16(&mut buf) {
                    out.push_str(&format!("\\u{unit:04x}"));
                }
            }
        }
    }
    out.push('"');
    out
}

/// `json.dumps(value, indent=1)`.
pub fn pretty(v: &Json) -> String {
    let mut out = String::new();
    write_pretty(v, 0, &mut out);
    out
}

fn write_pretty(v: &Json, depth: usize, out: &mut String) {
    match v {
        Json::Num(n) => out.push_str(&num(*n)),
        Json::Obj(items) if items.is_empty() => out.push_str("{}"),
        Json::Obj(items) => {
            out.push_str("{\n");
            for (i, (k, v)) in items.iter().enumerate() {
                out.push_str(&" ".repeat(depth + 1));
                out.push_str(&string(k));
                out.push_str(": ");
                write_pretty(v, depth + 1, out);
                out.push_str(if i + 1 < items.len() { ",\n" } else { "\n" });
            }
            out.push_str(&" ".repeat(depth));
            out.push('}');
        }
    }
}

/// One trial on one line, values rounded to two places:
/// `json.dumps({k: round(v, 2) ...})`.
pub fn trial_line(t: &Trial) -> String {
    let parts: Vec<String> = t
        .iter()
        .map(|(k, v)| format!("{}: {}", string(k), num(v.round2())))
        .collect();
    format!("{{{}}}", parts.join(", "))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn median_like_python_statistics() {
        let f = Num::Float;
        assert_eq!(median(&[f(3.0), f(1.0), f(2.0)]), f(2.0));
        assert_eq!(median(&[f(4.0), f(1.0), f(2.0), f(3.0)]), f(2.5));
        // Odd count of integers: the integer itself.
        assert_eq!(
            median(&[Num::Int(32), Num::Int(30), Num::Int(31)]),
            Num::Int(31)
        );
        // Even count of integers: a float, even when whole.
        assert_eq!(median(&[Num::Int(1), Num::Int(3)]), f(2.0));
        assert_eq!(median(&[f(7.5)]), f(7.5));
    }

    #[test]
    fn summary_keeps_order_and_ranges() {
        let trials: Vec<Trial> = vec![
            vec![("startup_ms", Num::Float(60.0)), ("threads", Num::Int(1))],
            vec![("startup_ms", Num::Float(55.0)), ("threads", Num::Int(1))],
            vec![("startup_ms", Num::Float(70.0)), ("threads", Num::Int(2))],
        ];
        let s = summarize(&trials);
        assert_eq!(s[0].0, "startup_ms");
        assert_eq!(
            s[0].1,
            Summary {
                median: Num::Float(60.0),
                min: Num::Float(55.0),
                max: Num::Float(70.0)
            }
        );
        assert_eq!(s[1].0, "threads");
        assert_eq!(s[1].1.median, Num::Int(1));
        assert_eq!(s[1].1.max, Num::Int(2));
        assert!(summarize(&[]).is_empty());
    }

    #[test]
    fn floats_and_strings_as_python_writes_them() {
        assert_eq!(float(57.0), "57.0");
        assert_eq!(float(13.340631205673757), "13.340631205673757");
        assert_eq!(float(0.1 + 0.2), "0.30000000000000004");
        assert_eq!(float(f64::NAN), "NaN");
        assert_eq!(float(f64::NEG_INFINITY), "-Infinity");
        assert_eq!(string("scui-gpu"), "\"scui-gpu\"");
        assert_eq!(string("a\"b\\c\n"), "\"a\\\"b\\\\c\\n\"");
        assert_eq!(string("é😀"), "\"\\u00e9\\ud83d\\ude00\"");
    }

    #[test]
    fn report_shape_matches_the_old_results() {
        // The same layout as ui/bench/results/2026-12-17-cloud-lavapipe.json.
        let mut report = Json::obj();
        report.set("trials", Json::Num(Num::Int(3)));
        report.set("cpus", Json::Num(Num::Int(4)));
        let results = report.entry("results");
        let s = Summary {
            median: Num::Float(57.0),
            min: Num::Float(56.4),
            max: Num::Float(57.2),
        };
        let mut fps = Json::obj();
        fps.set("fps", s.into());
        results.entry("gpui").set("anim", fps);
        results.entry("gpui").set("idle", Json::obj());
        let want = "{\n \"trials\": 3,\n \"cpus\": 4,\n \"results\": {\n  \"gpui\": {\n   \
                    \"anim\": {\n    \"fps\": {\n     \"median\": 57.0,\n     \"min\": 56.4,\n     \
                    \"max\": 57.2\n    }\n   },\n   \"idle\": {}\n  }\n }\n}";
        assert_eq!(pretty(&report), want);
    }

    #[test]
    fn old_results_file_keeps_its_layout() {
        // Every summary in the committed results has median, min and max, in
        // that order: the shape this tool writes.
        let text = include_str!("../results/2026-12-17-cloud-lavapipe.json");
        assert!(text.starts_with("{\n \"trials\": 3,\n \"cpus\": 4,\n \"results\": {\n"));
        let medians = text.matches("\"median\": ").count();
        assert!(medians > 0);
        assert_eq!(text.matches("\"min\": ").count(), medians);
        assert_eq!(text.matches("\"max\": ").count(), medians);
    }

    #[test]
    fn trial_line_rounds_floats_only() {
        let t: Trial = vec![
            ("startup_ms", Num::Float(58.123456)),
            ("threads", Num::Int(1)),
            ("cpu_pct", Num::Float(0.0)),
        ];
        assert_eq!(
            trial_line(&t),
            "{\"startup_ms\": 58.12, \"threads\": 1, \"cpu_pct\": 0.0}"
        );
    }
}
