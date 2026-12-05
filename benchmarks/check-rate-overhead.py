#!/usr/bin/env python3
"""Compare unrestricted shb builds against one pinned nginx, retaining every report.

Requires nginx with HTTP/2 and HTTP/3, taskset, and a test certificate/key.
Does not pass --rate: this guards the existing fast paths.
"""
import argparse
import hashlib
import platform
import json
import pathlib
import resource
import socket
import statistics
import subprocess
import tempfile
import time


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ["baseline", "candidate", "nginx", "cert", "key", "output"]:
        parser.add_argument("--" + arg, type=pathlib.Path, required=True)
    parser.add_argument("--client-cpu", default="2")
    parser.add_argument("--server-cpu", default="0")
    parser.add_argument("--repeats", type=int, default=6)
    parser.add_argument("--requests", type=int, default=200000)
    parser.add_argument("--reverse-order", action="store_true")
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    binaries = {name: str(getattr(args, name).resolve()) for name in ["baseline", "candidate"]}
    manifest = {
        "binaries": {name: {"path": path, "sha256": hashlib.sha256(pathlib.Path(path).read_bytes()).hexdigest()} for name, path in binaries.items()},
        "platform": platform.platform(),
        "clientCpu": args.client_cpu, "serverCpu": args.server_cpu,
        "requests": args.requests, "repeats": args.repeats, "reverseOrder": args.reverse_order,
    }
    (args.output / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    # Reserve separate TCP ports during configuration; the UDP listener shares TLS's port.
    with socket.socket() as tcp, socket.socket() as tls:
        tcp.bind(("127.0.0.1", 0))
        tls.bind(("127.0.0.1", 0))
        plain_port, tls_port = tcp.getsockname()[1], tls.getsockname()[1]
    with tempfile.TemporaryDirectory(prefix="shb-rate-overhead-") as tmp:
        root = pathlib.Path(tmp)
        (root / "logs").mkdir()
        config = root / "nginx.conf"
        config.write_text(f'''
worker_processes 1;
error_log {root}/error.log warn;
pid {root}/nginx.pid;
events {{ worker_connections 8192; }}
http {{
    access_log off;
    keepalive_requests 100000000;
    keepalive_timeout 300s;
    server {{
        listen 127.0.0.1:{plain_port};
        http2 on;
        location / {{ return 200 "ok\\n"; }}
    }}
    server {{
        listen 127.0.0.1:{tls_port} ssl;
        listen 127.0.0.1:{tls_port} quic reuseport;
        http2 on;
        http3 on;
        ssl_certificate {args.cert.resolve()};
        ssl_certificate_key {args.key.resolve()};
        ssl_protocols TLSv1.3;
        location / {{ return 200 "ok\\n"; }}
    }}
}}
''')
        with (args.output / "server.log").open("w") as log:
            server = subprocess.Popen(["taskset", "-c", args.server_cpu, str(args.nginx.resolve()),
                                       "-p", str(root), "-c", str(config), "-g", "daemon off; master_process off;"],
                                      stdout=log, stderr=log)
            try:
                for _ in range(200):
                    if server.poll() is not None:
                        raise RuntimeError("nginx failed: " + (args.output / "server.log").read_text())
                    try:
                        with socket.create_connection(("127.0.0.1", plain_port), timeout=0.1):
                            break
                    except OSError:
                        time.sleep(0.02)
                else:
                    raise RuntimeError("nginx startup timeout")
                workloads = [
                    ("h1", [], f"http://127.0.0.1:{plain_port}/"),
                    ("h1-tls", [], f"https://127.0.0.1:{tls_port}/"),
                    ("h2", ["--http2", "-p", "16"], f"http://127.0.0.1:{plain_port}/"),
                    ("h2-tls", ["--http2", "-p", "16"], f"https://127.0.0.1:{tls_port}/"),
                    ("h3", ["--http3", "-p", "16"], f"https://127.0.0.1:{tls_port}/"),
                ]
                records = []
                for workload, flags, url in workloads:
                    for trial in range(-1, args.repeats):
                        order = ["baseline", "candidate"] if trial % 2 == 0 else ["candidate", "baseline"]
                        if args.reverse_order:
                            order.reverse()
                        for version in order:
                            count = 10000 if trial < 0 else args.requests
                            cmd = ["taskset", "-c", args.client_cpu, binaries[version], "-j", "-c", "32", "-t", "1", "-n", str(count), *flags, url]
                            before = resource.getrusage(resource.RUSAGE_CHILDREN)
                            result = subprocess.run(cmd, capture_output=True, text=True, timeout=120, check=True)
                            after = resource.getrusage(resource.RUSAGE_CHILDREN)
                            report = json.loads(result.stdout)
                            assert report["requests"]["ok"] == count and report["requests"]["errors"] == 0, report
                            assert report["latencySamples"] == count and report["requestBudget"]["unresolved"] == 0, report
                            assert "rate" not in report, report
                            record = {"workload": workload, "trial": trial, "version": version, "command": cmd,
                                      "cpuSeconds": after.ru_utime + after.ru_stime - before.ru_utime - before.ru_stime,
                                      "report": report}
                            records.append(record)
                            (args.output / f"{workload}-{trial}-{version}.json").write_text(json.dumps(record, indent=2) + "\n")
                    print(workload + " complete", flush=True)
                summary = {}
                for workload, _, _ in workloads:
                    versions = {}
                    for version in binaries:
                        rows = [r for r in records if r["workload"] == workload and r["version"] == version and r["trial"] >= 0]
                        versions[version] = {
                            "medianRps": statistics.median(r["report"]["requestsPerSec"] for r in rows),
                            "medianCpuNsPerRequest": statistics.median(r["cpuSeconds"] * 1e9 / args.requests for r in rows),
                            "rps": [r["report"]["requestsPerSec"] for r in rows],
                        }
                    versions["rpsChangePercent"] = (versions["candidate"]["medianRps"] / versions["baseline"]["medianRps"] - 1) * 100
                    versions["cpuChangePercent"] = (versions["candidate"]["medianCpuNsPerRequest"] / versions["baseline"]["medianCpuNsPerRequest"] - 1) * 100
                    summary[workload] = versions
                (args.output / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
                print(json.dumps(summary, indent=2))
            finally:
                server.terminate()
                server.wait(timeout=10)
                error_log = root / "error.log"
                if error_log.exists():
                    (args.output / "nginx-error.log").write_text(error_log.read_text())


if __name__ == "__main__":
    main()
