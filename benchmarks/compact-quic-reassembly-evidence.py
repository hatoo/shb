"""Keep all individual observations, with compact exact validation evidence."""
import hashlib,json,statistics
from pathlib import Path

def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()
def compact_series(name):
    p=Path(name+'.jsonl')
    out=[]
    for line in p.open():
        r=json.loads(line)
        if 'results' not in r:
            out.append(r)
            continue
        d={}
        for v,x in r['results'].items():
            report=x['report']
            row={k:x[k] for k in ('rps','cpu','wall') if k in x}
            row.update(requests=report['requests'],budget=report['requestBudget'],
                       status=report['statusCodes'],samples=report['latencySamples'],
                       bytes_received=report['bytesReceived'],latency=report['latencySeconds'])
            ledger=x['ledger']
            if 'schedule' in x:
                s=x['schedule']
                row.update(ledger=ledger,armed=len(s['armed']),fences=len(s['fences']),
                           suffix_ack_bytes=sum(f['suffix_bytes_acked'] for f in s['fences']),
                           distinct_chunks=sum(f['distinct_chunks'] for f in s['fences']),
                           transport=s['transport'],udp=x['udp'])
            elif isinstance(ledger,list):
                sessions=[l for l in ledger if l['event']=='connection']
                row.update(peer_requests=sum(s['requests'] for s in sessions),
                           peer_finished=sum(s['finished'] for s in sessions),
                           peer_response_bytes=sum(s['response_bytes'] for s in sessions),
                           normal_close=all(s['normal_close'] for s in sessions))
            else:
                row['ledger']=ledger
            d[v]=row
        r['results']=d
        out.append(r)
    return dict(series=name, raw_sha256=sha(p), observations=out)

# Individual measured pairs and retained ledgers. Write each series separately
# so repository review need not load all cases and raw schedule rows at once.
dest=Path('compact');dest.mkdir(exist_ok=True)
for name in ('h3-primary','h3-confirm','h3-aa','h3-long',
             'native-primary','native-confirm','native-aa','native-long',
             'h12-primary','h12-confirm','h12-aa','h12-long'):
    if not Path(name+'.jsonl').exists():continue
    r=compact_series(name)
    with (dest/('quic-reassembly-'+name+'.jsonl')).open('w') as f:
        f.write(json.dumps(dict(series=r['series'],raw_sha256=r['raw_sha256']),separators=(',',':'))+'\n')
        for obs in r['observations']:
            f.write(json.dumps(obs,separators=(',',':'))+'\n')
