//! Tiny load generator used for the numbers in the README.
//!
//! cargo run --release --example loadgen -- <url> [concurrency] [seconds] [bearer-token]
//!
//! Sends GET requests as fast as it can from `concurrency` tasks and prints
//! throughput and latency percentiles.

use std::{
    collections::BTreeMap,
    env,
    sync::Arc,
    time::{Duration, Instant},
};

#[tokio::main]
async fn main() {
    let mut args = env::args().skip(1);
    let url = args.next().unwrap_or_else(|| {
        eprintln!("usage: loadgen <url> [concurrency] [seconds] [bearer-token]");
        std::process::exit(2);
    });
    let concurrency: usize = args.next().and_then(|v| v.parse().ok()).unwrap_or(32);
    let seconds: u64 = args.next().and_then(|v| v.parse().ok()).unwrap_or(10);
    let token = args.next();

    let client = reqwest::Client::builder()
        .pool_max_idle_per_host(concurrency)
        .build()
        .expect("client");
    let url = Arc::new(url);
    let token = Arc::new(token);

    // Short warm up so connections exist before measuring.
    for _ in 0..200 {
        let mut request = client.get(url.as_str());
        if let Some(token) = token.as_ref() {
            request = request.bearer_auth(token);
        }
        let _ = request.send().await;
    }

    let deadline = Instant::now() + Duration::from_secs(seconds);
    let started = Instant::now();
    let mut tasks = Vec::new();

    for _ in 0..concurrency {
        let client = client.clone();
        let url = url.clone();
        let token = token.clone();
        tasks.push(tokio::spawn(async move {
            let mut latencies: Vec<u32> = Vec::new();
            let mut statuses: BTreeMap<u16, u64> = BTreeMap::new();
            while Instant::now() < deadline {
                let mut request = client.get(url.as_str());
                if let Some(token) = token.as_ref() {
                    request = request.bearer_auth(token);
                }
                let begin = Instant::now();
                let status = match request.send().await {
                    Ok(response) => {
                        let status = response.status().as_u16();
                        let _ = response.bytes().await;
                        status
                    }
                    Err(_) => 0,
                };
                latencies.push(begin.elapsed().as_micros().min(u32::MAX as u128) as u32);
                *statuses.entry(status).or_insert(0) += 1;
            }
            (latencies, statuses)
        }));
    }

    let mut all: Vec<u32> = Vec::new();
    let mut statuses: BTreeMap<u16, u64> = BTreeMap::new();
    for task in tasks {
        let (latencies, counts) = task.await.expect("worker");
        all.extend(latencies);
        for (status, count) in counts {
            *statuses.entry(status).or_insert(0) += count;
        }
    }

    let elapsed = started.elapsed().as_secs_f64();
    all.sort_unstable();
    let percentile = |p: f64| -> f64 {
        if all.is_empty() {
            return 0.0;
        }
        let index = ((all.len() as f64 - 1.0) * p).round() as usize;
        all[index] as f64 / 1000.0
    };

    println!("url:          {url}");
    println!("concurrency:  {concurrency}");
    println!("requests:     {}", all.len());
    println!("throughput:   {:.0} req/s", all.len() as f64 / elapsed);
    println!(
        "latency ms:   p50 {:.2}   p90 {:.2}   p99 {:.2}   max {:.2}",
        percentile(0.50),
        percentile(0.90),
        percentile(0.99),
        percentile(1.0)
    );
    println!("status codes: {statuses:?}");
}
