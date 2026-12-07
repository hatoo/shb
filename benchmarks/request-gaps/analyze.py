#!/usr/bin/env python3
import bisect, json, sys
from pathlib import Path
import duckdb
con = duckdb.connect()
con.execute('SET threads=2')
rows = []
for filename in sys.argv[1:]:
    path = Path(filename)
    con.execute('CREATE OR REPLACE TABLE t AS SELECT *, file_row_number AS rownum FROM read_parquet(?, file_row_number=true)', [str(path)])
    meta = {k.decode(): v.decode() for k, v in con.execute('SELECT key,value FROM parquet_kv_metadata(?)', [str(path)]).fetchall()}
    rate = int(meta.get('shb.rate') or 0)
    workers = int(meta['shb.workers'])
    nominal = workers * 1000000000.0 / rate if rate else 0
    threshold = max(1000000, nominal * 2)
    con.execute('CREATE OR REPLACE TABLE g AS SELECT *, start_ns-prev_start AS gap_ns FROM (\n SELECT worker_id, request_id, scheduled_ns, admitted_ns, start_ns, queue_ns,\n lag(start_ns) OVER(PARTITION BY worker_id ORDER BY start_ns,request_id) AS prev_start\n FROM t WHERE start_ns IS NOT NULL) WHERE prev_start >= 500000000')
    stats = con.execute('SELECT count(*), max(gap_ns), quantile_cont(gap_ns,[.5,.99,.999]),\n count(*) FILTER(WHERE gap_ns>1000000), count(*) FILTER(WHERE gap_ns>10000000),\n count(*) FILTER(WHERE gap_ns>50000000), max(queue_ns), max(start_ns-admitted_ns) FROM g').fetchone()
    q = con.execute('SELECT max(queue_ns),quantile_cont(queue_ns,[.99,.999]) FROM t WHERE start_ns>=500000000').fetchone()
    gaps = con.execute('SELECT worker_id,request_id,prev_start,start_ns,gap_ns,scheduled_ns FROM g WHERE gap_ns > ? ORDER BY gap_ns DESC', [threshold]).fetchall()
    workers_data = {}
    for w in range(workers):
        admits = [r[0] for r in con.execute('SELECT admitted_ns FROM t WHERE worker_id=? AND admitted_ns IS NOT NULL ORDER BY admitted_ns', [w]).fetchall()]
        ends = [r[0] for r in con.execute('SELECT coalesce(end_ns,observed_ns) FROM t WHERE worker_id=? AND admitted_ns IS NOT NULL ORDER BY 1', [w]).fetchall()]
        completions = [r[0] for r in con.execute('SELECT end_ns FROM t WHERE worker_id=? AND end_ns IS NOT NULL ORDER BY 1', [w]).fetchall()]
        boundaries = [r[0] for r in con.execute('SELECT end_ns FROM (SELECT *, row_number() OVER(ORDER BY rownum)-1 AS ordinal FROM t WHERE worker_id=?)\n      WHERE ordinal>0 AND ordinal%8192=0 AND end_ns IS NOT NULL ORDER BY end_ns', [w]).fetchall()]
        workers_data[w] = (admits, ends, completions, boundaries)
    details = []
    for w, rid, a, b, g, sched in gaps:
        admits, ends, completions, boundaries = workers_data[w]
        ai = bisect.bisect_right(admits, a)
        ei = bisect.bisect_right(ends, a)
        ci = bisect.bisect_right(completions, a)
        cj = bisect.bisect_left(completions, b)
        bi = bisect.bisect_left(boundaries, a)
        bj = bisect.bisect_left(boundaries, b)
        details.append(dict(worker=w, request_id=rid, from_ns=a, to_ns=b, gap_ns=g, scheduled_ns=sched, active_at_previous_start=ai - ei, completed_during_gap=cj - ci, first_completion_ns=completions[ci] if ci < cj else None, last_completion_ns=completions[cj - 1] if ci < cj else None, chunk_boundaries_during_gap=bj - bi, after_last_completion_ns=b - completions[cj - 1] if ci < cj else None))
    row = dict(file=str(path), metadata=meta, steady_after_ns=500000000, nominal_worker_interval_ns=nominal, gaps_count=stats[0], max_gap_ns=stats[1], gap_quantiles_ns=stats[2], over_1ms=stats[3], over_10ms=stats[4], over_50ms=stats[5], max_queue_ns=q[0], queue_quantiles_ns=q[1], max_admit_to_start_ns=stats[7], detail_threshold_ns=threshold, long_gap_count=len(details), long_gaps_at_chunk_boundary=sum((d['chunk_boundaries_during_gap'] > 0 for d in details)), long_gaps=details[:100])
    rows.append(row)
    print(path.name, 'max gap ms', round((stats[1] or 0) / 1000000.0, 3), 'over 1/10/50ms', stats[3:6], 'max queue ms', round((q[0] or 0) / 1000000.0, 3), 'boundary', row['long_gaps_at_chunk_boundary'], '/', len(details), file=sys.stderr)
print(json.dumps(rows, indent=2))
