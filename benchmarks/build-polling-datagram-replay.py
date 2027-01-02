#!/usr/bin/env python3
"""Extract the actual production recvmmsg preparation/receive routine.

Build both variants against the same libc rlib and Rust toolchain. The native
replay uses real UDP sockets; the stub replay measures descriptor preparation
and completion bookkeeping only, not syscalls or network throughput.
"""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

p=argparse.ArgumentParser(description=__doc__)
p.add_argument('baseline',type=Path)
p.add_argument('candidate',type=Path)
p.add_argument('libc',type=Path,help='release libc rlib from the matching build')
p.add_argument('out',type=Path)
a=p.parse_args()
out=a.out.resolve();out.mkdir(parents=True,exist_ok=False)
libc=a.libc.resolve()
template=Path(__file__).with_name('polling-datagram-replay.rs').read_text()
stub=out/'stub.c'
stub.write_text(
    '#define _GNU_SOURCE\n#include <sys/socket.h>\n#include <time.h>\n'
    'int shb_stub_recvmmsg(int fd,struct mmsghdr *msgs,unsigned int count,int flags,struct timespec *to) {\n'
    ' __asm__ volatile("" : : "r"(fd), "r"(msgs), "r"(count), "r"(flags), "r"(to) : "memory");\n'
    ' return 0;\n}\n'
)
subprocess.run(['cc','-c','-O2',str(stub),'-o',str(out/'stub.o')],check=True)
manifest={'rustc':subprocess.check_output(['rustc','-Vv'],text=True),'libc_sha256':hashlib.sha256(libc.read_bytes()).hexdigest(),'binaries':{}}
for v,tree in [('base',a.baseline.resolve()),('cand',a.candidate.resolve())]:
    source=(tree/'src/readiness.rs').read_text()
    start=source.index('#[cfg(target_os = "linux")]\nconst MAX_DATAGRAMS')
    end=source.index('#[cfg(all(test, unix))]',start)
    recv=source[start:end]
    reusable='batch: &mut DatagramBatch' in recv
    manifest[v+'_source_sha256']=hashlib.sha256(recv.encode()).hexdigest()
    for mode in ('native','stub'):
        d=out/(v+'-'+mode);d.mkdir()
        snippet=recv if mode=='native' else recv.replace('libc::recvmmsg(', 'shb_stub_recvmmsg(')
        (d/'recv.rs').write_text(snippet)
        main=template.replace('BUF_RING_PATH',json.dumps(str(tree/'src/buf_ring.rs')))
        main=main.replace('INIT_BATCH','let mut batch:Option<Box<DatagramBatch>>=None;' if reusable else '')
        main=main.replace(' BATCH_ARG',', batch:&mut Option<Box<DatagramBatch>>' if reusable else '')
        main=main.replace(' CALL_BATCH',', batch.get_or_insert_with(||Box::new(DatagramBatch::new()))' if reusable else '')
        main=main.replace(' PASS_BATCH',', &mut batch' if reusable else '')
        main=main.replace('STUB_DECL',
            'unsafe extern "C" { fn shb_stub_recvmmsg(fd:libc::c_int,msgs:*mut libc::mmsghdr,count:libc::c_uint,flags:libc::c_int,timeout:*mut libc::timespec)->libc::c_int; }'
            if mode=='stub' else '')
        (d/'main.rs').write_text(main)
        binary=out/(mode+'-'+v)
        cmd=['rustc','--edition=2024','-O','-Clto=fat','-Ccodegen-units=1','--extern','libc='+str(libc),'-Ldependency='+str(libc.parent)]
        if mode=='stub':cmd+=['-Clink-arg='+str(out/'stub.o')]
        cmd += [str(d/'main.rs'),'-o',str(binary)]
        subprocess.run(cmd,check=True)
        manifest['binaries'][mode+'-'+v]={'command':cmd,'sha256':hashlib.sha256(binary.read_bytes()).hexdigest()}
(out/'build.json').write_text(json.dumps(manifest,indent=2)+'\n')
