//! What many connections cost: `cargo run --release -p sc-host --example
//! crowd <host's process id> <port> <ca.pem> <token> <connections>`, against a
//! host started by hand (its limits must allow that many for one address and person).

use sc::host::{Address, Client};
use sc::sync::{Ask, Repositories};
use std::time::Instant;

fn memory_mb(pid: &str) -> f64 {
    let s = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
    s.lines()
        .find_map(|l| l.strip_prefix("VmRSS:"))
        .and_then(|l| l.split_whitespace().next()?.parse::<f64>().ok())
        .unwrap_or(0.0)
        / 1024.0
}

#[tokio::main]
async fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let [pid, port, ca, token, n] = a.as_slice() else {
        eprintln!("give: process id, port, CA, token, connections");
        std::process::exit(2);
    };
    let at = Address {
        name: "localhost".into(),
        port: port.parse().unwrap(),
        ca: ca.into(),
    };
    println!("empty: {:.1} MB", memory_mb(pid));
    let t = Instant::now();
    let mut all = Vec::new();
    for _ in 0..n.parse::<usize>().unwrap() {
        match Client::connect(&at, Some(token.clone())).await {
            Ok(c) => all.push(c),
            Err(e) => {
                println!("no more after {}: {e}", all.len());
                break;
            }
        }
    }
    let each = t.elapsed().as_secs_f64() * 1e3 / all.len().max(1) as f64;
    println!(
        "{} connections, {each:.2} ms each: {:.1} MB",
        all.len(),
        memory_mb(pid)
    );
    let t = Instant::now();
    let tasks: Vec<_> = all
        .into_iter()
        .map(|mut c| {
            tokio::spawn(async move {
                let mut done = 0;
                for _ in 0..20 {
                    done += usize::from(c.ask::<Repositories>(&Ask::Repositories {}).await.is_ok());
                }
                (done, c)
            })
        })
        .collect();
    let mut done = 0;
    let mut open = Vec::new();
    for t in tasks {
        let (d, c) = t.await.unwrap();
        done += d;
        open.push(c);
    }
    let rate = done as f64 / t.elapsed().as_secs_f64();
    println!(
        "{done} requests at once from all: {rate:.0} a second, {:.1} MB",
        memory_mb(pid)
    );
}
