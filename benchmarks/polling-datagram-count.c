#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <inttypes.h>
#include <stdatomic.h>
#include <stdio.h>
#include <sys/socket.h>
#include <time.h>

static int (*real_recv)(int,struct mmsghdr*,unsigned int,int,struct timespec*);
static _Atomic uint64_t calls, requested, returned, empty, errors, sizes[9], results[9];
__attribute__((constructor)) static void init(void) {
    real_recv=dlsym(RTLD_NEXT,"recvmmsg");
}
int recvmmsg(int fd,struct mmsghdr *messages,unsigned int count,int flags,struct timespec *timeout) {
    int n=real_recv(fd,messages,count,flags,timeout);
    int e=errno;
    atomic_fetch_add(&calls,1);
    atomic_fetch_add(&requested,count);
    if(count<=8) atomic_fetch_add(&sizes[count],1);
    if(n>=0) {
        atomic_fetch_add(&returned,(uint64_t)n);
        if(n<=8) atomic_fetch_add(&results[n],1);
    } else if(e==EAGAIN || e==EINTR) {
        atomic_fetch_add(&empty,1);
    } else {
        atomic_fetch_add(&errors,1);
    }
    errno=e;
    return n;
}
__attribute__((destructor)) static void finish(void) {
    fprintf(stderr,"SHB_RECV_PROBE {\"calls\":%"PRIu64",\"requested\":%"PRIu64",\"returned\":%"PRIu64",\"empty\":%"PRIu64",\"errors\":%"PRIu64",\"sizes\":[",atomic_load(&calls),atomic_load(&requested),atomic_load(&returned),atomic_load(&empty),atomic_load(&errors));
    for(int i=0;i<=8;i++)fprintf(stderr,"%s%"PRIu64,i?",":"",atomic_load(&sizes[i]));
    fprintf(stderr,"],\"results\":[");
    for(int i=0;i<=8;i++)fprintf(stderr,"%s%"PRIu64,i?",":"",atomic_load(&results[i]));
    fputs("]}\n",stderr);
}
