use std::time::Duration;

use anyhow::Result;

use crate::Args;
use crate::stats::{PERCENTILES, Stats, latency_summary};

/// Format a percentile label like oha: "50" / "99.9" / "99.99"
fn percentile_label(p: f64) -> String {
    let s = format!("{p:.2}");
    let s = s.trim_end_matches('0').trim_end_matches('.');
    s.to_string()
}

fn protocol_name(args: &Args) -> &'static str {
    if args.http3 {
        "HTTP/3"
    } else if args.http2 {
        "HTTP/2"
    } else {
        "HTTP/1.1"
    }
}

pub fn print_report(args: &Args, threads: usize, stats: &mut Stats, elapsed: Duration) {
    let secs = elapsed.as_secs_f64();
    let total = stats.completed + stats.errors;
    if let Some(rate) = &stats.rate {
        println!("Target rate:  {} requests/sec", rate.target);
        println!("Latency from: {}", rate.latency_from);
        println!(
            "Scheduled:    {} ({} issued, {} queued at exit, {} issued late)",
            rate.scheduled,
            rate.issued,
            rate.scheduled - rate.issued,
            rate.late
        );
        println!(
            "Queue delay:  mean {:.3} ms, max {:.3} ms",
            rate.queue_delay_ns as f64 / rate.issued.max(1) as f64 / 1e6,
            rate.max_queue_delay_ns as f64 / 1e6
        );
    }
    println!("URL:          {}", args.url);
    println!("Protocol:     {}", protocol_name(args));
    println!("Threads:      {threads}");
    println!("Connections:  {}", args.connections);
    println!(
        "Requests:     {} ({} ok, {} errors, of which {} connect) in {:.3}s",
        total, stats.completed, stats.errors, stats.connect_errors, secs
    );
    println!("Requests/sec: {:.1}", stats.completed as f64 / secs);
    println!(
        "Budget used:  {} ({} unresolved at exit)",
        stats.budget_used, stats.unresolved
    );
    println!(
        "Transfer:     recv {:.2} MB/s ({} bytes), sent {:.2} MB/s ({} bytes)",
        stats.bytes_received as f64 / secs / (1024.0 * 1024.0),
        stats.bytes_received,
        stats.bytes_sent as f64 / secs / (1024.0 * 1024.0),
        stats.bytes_sent
    );

    let lines: Vec<String> = stats
        .status_counts
        .iter()
        .enumerate()
        .filter(|&(_, &n)| n > 0)
        .map(|(code, &n)| format!("  [{code}] {n}"))
        .collect();
    if !lines.is_empty() {
        println!("Status codes:");
        for line in lines {
            println!("{line}");
        }
    }

    if let Some(l) = latency_summary(stats.latencies_ns.make_contiguous()) {
        println!("Latency (ms):");
        println!(
            "  min {:.3}  mean {:.3}  max {:.3}",
            l.min * 1e3,
            l.mean * 1e3,
            l.max * 1e3,
        );
        println!("Latency distribution:");
        for (p, v) in PERCENTILES.iter().zip(l.percentiles.iter()) {
            println!("  {}% in {:.3} ms", percentile_label(*p), v * 1e3);
        }
    }
}

pub fn print_json_report(
    args: &Args,
    threads: usize,
    stats: &mut Stats,
    elapsed: Duration,
) -> Result<()> {
    let secs = elapsed.as_secs_f64();
    let status_codes: serde_json::Map<String, serde_json::Value> = stats
        .status_counts
        .iter()
        .enumerate()
        .filter(|&(_, &n)| n > 0)
        .map(|(code, &n)| (code.to_string(), n.into()))
        .collect();
    let latency = latency_summary(stats.latencies_ns.make_contiguous()).map(|l| {
        let mut obj = serde_json::Map::new();
        obj.insert("min".to_string(), l.min.into());
        obj.insert("mean".to_string(), l.mean.into());
        obj.insert("max".to_string(), l.max.into());
        let percentiles: serde_json::Map<String, serde_json::Value> = PERCENTILES
            .iter()
            .zip(l.percentiles.iter())
            .map(|(p, v)| (format!("p{}", percentile_label(*p)), (*v).into()))
            .collect();
        obj.insert(
            "percentiles".to_string(),
            serde_json::Value::Object(percentiles),
        );
        serde_json::Value::Object(obj)
    });
    let mut report = serde_json::json!({
        "version": env!("CARGO_PKG_VERSION"),
        "url": args.url,
        "protocol": protocol_name(args),
        "threads": threads,
        "connections": args.connections,
        "durationSeconds": secs,
        "requests": {
            "total": stats.completed + stats.errors,
            "ok": stats.completed,
            "errors": stats.errors,
            "connectErrors": stats.connect_errors,
        },
        "requestBudget": {
            "used": stats.budget_used,
            "unresolved": stats.unresolved,
        },
        "requestsPerSec": stats.completed as f64 / secs,
        "bytesReceived": stats.bytes_received,
        "bytesReceivedPerSec": stats.bytes_received as f64 / secs,
        "bytesSent": stats.bytes_sent,
        "bytesSentPerSec": stats.bytes_sent as f64 / secs,
        "statusCodes": status_codes,
        "latencySamples": stats.latencies_ns.len(),
        "latencySeconds": latency,
    });
    if let Some(rate) = &stats.rate {
        report["rate"] = serde_json::json!({
            "requestsPerSec": rate.target,
            "latencyFrom": rate.latency_from,
            "scheduled": rate.scheduled,
            "issued": rate.issued,
            "queuedAtExit": rate.scheduled - rate.issued,
            "late": rate.late,
            "queueDelaySeconds": {
                "mean": rate.queue_delay_ns as f64 / rate.issued.max(1) as f64 / 1e9,
                "max": rate.max_queue_delay_ns as f64 / 1e9,
            },
        });
    }
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}
