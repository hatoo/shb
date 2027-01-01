"""Compare native request-path machine code with link addresses normalized."""
import hashlib
import re
import subprocess
import sys

paths = sys.argv[1:3]
RX = re.compile(r"^([0-9a-f]+) ([0-9a-f]+) \w (.*)$")
prefixes = (
    "shb::http1::run_worker_with_budget",
    "shb::http2::run_worker_with_budget",
    "shb::http3::run_worker_with_budget",
    "shb::http3::drive_paced",
    "<shb::http1::parse::Parser>",
    "<shb::http2::conn::Connection",
    "<shb::quic::conn::Connection>",
    "<shb::stats::Stats>::record_success",
    "<shb::stats::latencies::LatencySamples>::next_chunk",
    "<shb::readiness::Polling as shb::backend::Io>::wait",
)

def symbols(path):
    result = {}
    for line in subprocess.check_output(["nm", "-CS", path], text=True).splitlines():
        m = RX.match(line)
        if m and m[3].startswith(prefixes):
            if "Timed" in m[3] or "FixedRate" in m[3] or "::transport::Tls" in m[3]:
                continue
            result[m[3]] = (int(m[1], 16), int(m[2], 16))
    return result

def normalized(path, addr, size):
    asm = subprocess.check_output(
        ["objdump", "-dC", "--no-show-raw-insn",
         f"--start-address={addr}", f"--stop-address={addr+size}", path], text=True
    )
    out = []
    for line in asm.splitlines():
        m = re.match(r"^\s*[0-9a-f]+:\s+(.*)$", line)
        if not m:
            continue
        line = m[1].strip()
        direct = re.match(r"^(call\w*|j\w+)\s+([0-9a-f]+)\s+<(.*)>$", line)
        if direct:
            dest = int(direct[2], 16)
            line = direct[1] + " " + (
                "local+" + hex(dest-addr) if addr <= dest < addr+size else direct[3]
            )
        else:
            line = line.split(" # ")[0].strip()
            line = re.sub(r"-?0x[0-9a-f]+\(%rip\)", "RIP(%rip)", line)
        out.append(line)
    return hashlib.sha256("\n".join(out).encode()).hexdigest()

a, b = map(symbols, paths)
for name, (addr, size) in a.items():
    if name not in b:
        print("MISSING", name)
        continue
    a2, s2 = b[name]
    h1 = normalized(paths[0], addr, size)
    h2 = normalized(paths[1], a2, s2)
    print("same" if h1 == h2 else "DIFF", size, s2, h1, h2, name)
