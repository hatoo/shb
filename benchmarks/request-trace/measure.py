#!/usr/bin/env python3
"""Usage: measure.py BASELINE CANDIDATE NGINX_ROOT NEW_OUTPUT_DIRECTORY.
Requires CPUs 0/2 and free ports 3013/3456. Trace files remain in the output.
"""
import hashlib
import itertools
import json
from pathlib import Path
import subprocess
import sys

baseline, candidate, nginx = (Path(p).resolve() for p in sys.argv[1:4])
root = Path(sys.argv[4]).resolve()
root.mkdir(parents=True, exist_ok=False)
server = root / "server"
(server / "logs").mkdir(parents=True)
config = (Path(__file__).resolve().parents[1] / "nginx.conf").read_text()
config = config.replace("3010", "3013").replace("3453", "3456")
config = config.replace("worker_processes auto;", "worker_processes 1;\nworker_cpu_affinity 00000000000100;")
(server / "nginx.conf").write_text(config)
for name in ["cert.pem", "key.pem"]:
    (server / name).write_bytes((nginx / name).read_bytes())
server_cmd = [str(nginx / "sbin/nginx"), "-p", str(server) + "/", "-c", "nginx.conf"]
subprocess.run(server_cmd + ["-t"], check=True)
subprocess.run(server_cmd, check=True)
rows = []
(root / "binaries.json").write_text(json.dumps({str(p): hashlib.sha256(p.read_bytes()).hexdigest() for p in [baseline, candidate]}, indent=2))

def measure(proto, mode, variant, trial, seconds):
    label = f"{proto}-{mode}-{variant}-{trial}"
    flags = [] if proto == "h1" else ["--http2" if proto == "h2" else "--http3", "-p", "32"]
    if mode == "paced":
        flags += ["--rate", "10000", "--latency-from", "scheduled"]
    trace = root / (label + ".parquet")
    if variant == "on":
        flags += ["--request-trace", str(trace)]
    url = "https://127.0.0.1:3456/" if proto == "h3" else "http://127.0.0.1:3013/"
    binary = baseline if variant == "baseline" else candidate
    cmd = ["taskset", "-c", "0", str(binary), "-j", "-t", "1", "-c", "4", "-z", f"{seconds}s", *flags, url]
    timed = ["/usr/bin/time", "-f", "%e %U %S %M", "-o", str(root / (label + ".time")), *cmd]
    p = subprocess.run(timed, capture_output=True, text=True, timeout=seconds + 30)
    (root / (label + ".stdout")).write_text(p.stdout)
    (root / (label + ".stderr")).write_text(p.stderr)
    assert p.returncode == 0, (label, p.stderr)
    result = json.loads(p.stdout)
    assert result["requests"]["errors"] == 0, (label, result)
    assert result["requests"]["ok"] == result["latencySamples"], (label, result)
    if mode == "paced":
        assert result["requests"]["ok"] == seconds * 10000, (label, result)
    wall, user, system, rss = map(float, (root / (label + ".time")).read_text().split())
    if trial:
        rows.append(dict(protocol=proto, mode=mode, variant=variant, trial=trial, command=cmd, result=result,
                         process_wall_seconds=wall, process_user_seconds=user, process_system_seconds=system,
                         peak_rss_kib=int(rss), trace_bytes=trace.stat().st_size if trace.exists() else 0))
        (root / "results.json").write_text(json.dumps(rows, indent=2) + "\n")
    print(label, round(result["requestsPerSec"]), "req/s", int(rss), "KiB peak RSS", flush=True)

try:
    for proto in ["h1", "h2", "h3"]:
        for variant in ["baseline", "off", "on"]:
            measure(proto, "unlimited", variant, 0, 1)
        for mode, trials in [("unlimited", 3), ("paced", 1)]:
            for trial in range(1, trials + 1):
                for variant in list(itertools.permutations(["baseline", "off", "on"]))[(trial - 1) % 6]:
                    measure(proto, mode, variant, trial, 3)
finally:
    subprocess.run(server_cmd + ["-s", "quit"], check=True)
    (server / "key.pem").unlink(missing_ok=True)
