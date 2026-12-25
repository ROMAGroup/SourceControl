//! How fast the host's database is. `cargo run --release -p sc-host --example
//! bench [directory]`; the directory decides which disk is measured.

use sc_host::DbError;
use sc_host::db::{Db, Settings};
use sc_host::dir::{DataDir, Use};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::time::{Duration, Instant};

const LONG: Duration = Duration::from_secs(60);

/// Per second, half of them, and all but one in a hundred, in ms.
fn sum_up(mut took: Vec<Duration>, all: Duration) -> String {
    took.sort();
    let at = |p: usize| took[(took.len() * p / 100).min(took.len() - 1)].as_secs_f64() * 1e3;
    format!(
        "{:>7.0} a second, p50 {:.2} ms, p99 {:.2} ms",
        took.len() as f64 / all.as_secs_f64(),
        at(50),
        at(99)
    )
}

fn clients(n: usize, each: usize, f: impl Fn(usize) + Sync) -> String {
    let t0 = Instant::now();
    let took = std::thread::scope(|s| {
        let ts: Vec<_> = (0..n)
            .map(|c| {
                let f = &f;
                s.spawn(move || {
                    (0..each)
                        .map(|i| {
                            let t = Instant::now();
                            f(c * each + i);
                            t.elapsed()
                        })
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        ts.into_iter().flat_map(|t| t.join().unwrap()).collect()
    });
    sum_up(took, t0.elapsed())
}

fn main() {
    let at = std::env::args()
        .nth(1)
        .map_or_else(std::env::temp_dir, PathBuf::from);
    let root = at.join(format!("sc-host-bench-{}", std::process::id()));
    let d = DataDir::open(&root, Use::Host).unwrap();
    let db = Db::open(&d, Settings::default()).unwrap();
    db.write("table", LONG, |tx| {
        tx.run(
            "CREATE TABLE b (x INTEGER PRIMARY KEY, y TEXT NOT NULL) STRICT",
            [],
        )
    })
    .unwrap();
    let write = |i: usize| {
        db.write("add", LONG, move |tx| {
            tx.run(
                "INSERT INTO b (y) VALUES (?1)",
                [format!(
                    "line {i} of about sixty bytes, like a record of the host"
                )],
            )
        })
        .unwrap();
    };
    let read = |i: usize| {
        db.read("get", |v| {
            v.one("SELECT y FROM b WHERE x = ?1", [i % 1000 + 1], |r| {
                r.get::<_, String>(0)
            })
        })
        .unwrap();
    };
    println!("1 client writes     {}", clients(1, 1000, write));
    let before = db.status();
    println!("100 clients write   {}", clients(100, 200, write));
    let after = db.status();
    println!(
        "                    {:.1} writes to a flush",
        (after.writes - before.writes) as f64 / (after.saves - before.saves) as f64
    );
    println!("4 clients read      {}", clients(4, 20_000, read));
    let stop = AtomicBool::new(false);
    std::thread::scope(|s| {
        for _ in 0..20 {
            s.spawn(|| {
                while !stop.load(Relaxed) {
                    write(0);
                }
            });
        }
        println!("  beside 20 writers {}", clients(4, 20_000, read));
        stop.store(true, Relaxed);
    });
    let t = Instant::now();
    let b = sc_host::backup::backup(&d, Default::default()).unwrap();
    let mb = std::fs::metadata(b).unwrap().len() as f64 / 1e6;
    println!(
        "backup of {mb:.1} MB, checked: {:.0} ms",
        t.elapsed().as_secs_f64() * 1e3
    );
    let _: Result<(), DbError> = db.close();
    drop((db, d));
    std::fs::remove_dir_all(root).unwrap();
}
