#!/usr/bin/env python3
"""Extract exact production Record fields from a one-worker native request trace."""
import argparse
import hashlib
import json
from pathlib import Path
import numpy as np
import pyarrow as pa
import pyarrow.compute as pc
import pyarrow.parquet as pq

FIELDS=["request_id","connection_slot","stream_id","connection_generation",
        "scheduled_ns","admitted_ns","start_ns","end_ns","observed_ns"]
OUTCOMES=["success","error","timeout","connect_error","reset","rejected",
          "unresolved","cancelled","aborted","queued"]
MISSING=(1<<64)-1
DTYPE=np.dtype([(x,"<u8") for x in FIELDS]+[("status","<u2"),("outcome","u1")])
assert DTYPE.itemsize==75

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("input",type=Path)
    p.add_argument("output",type=Path)
    a=p.parse_args()
    t=pq.read_table(a.input)
    n=t.num_rows
    assert n and pc.all(pc.equal(t["worker_id"],0)).as_py()
    assert pc.count_distinct(t["request_id"]).as_py()==n
    assert pc.all(pc.equal(t["outcome"],"success")).as_py()
    for dst,lhs,rhs in [("latency_ns","end_ns","start_ns"),("scheduled_latency_ns","end_ns","scheduled_ns"),("queue_ns","start_ns","scheduled_ns")]:
        assert pc.subtract(t[lhs],t[rhs]).combine_chunks().equals(t[dst].combine_chunks())
    data=np.empty(n,dtype=DTYPE)
    for field in FIELDS:
        col=t[field].combine_chunks()
        assert pa.types.is_uint64(col.type)
        data[field]=pc.fill_null(col,pa.scalar(MISSING,type=pa.uint64())).to_numpy()
    status=pc.fill_null(t["status"],0).combine_chunks().to_numpy()
    assert np.all(status<=999)
    data["status"]=status
    outcomes=pc.index_in(t["outcome"],value_set=pa.array(OUTCOMES)).combine_chunks()
    assert outcomes.null_count==0
    data["outcome"]=outcomes.to_numpy()
    with a.output.open("xb") as f:data.tofile(f)
    print(json.dumps(dict(path=a.output.name,rows=n,sha256=hashlib.sha256(a.output.read_bytes()).hexdigest(),
                          source_sha256=hashlib.sha256(a.input.read_bytes()).hexdigest(),
                          protocol=t.schema.metadata.get(b"shb.protocol").decode())))

if __name__=="__main__":main()
