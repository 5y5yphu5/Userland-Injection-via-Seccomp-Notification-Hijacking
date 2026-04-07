/* include/seccomp_filter.h */

#ifndef INJECTION_SECCOMP_FILTER_H
#define INJECTION_SECCOMP_FILTER_H

#include <linux/seccomp.h>
#include <linux/filter.h>
#include <linux/audit.h>
#include <stddef.h>
#include <sys/syscall.h>
#include <sys/ioctl.h>

/*
 * Legacy Header Compatibility
 * Defines structures and macros for SECCOMP_IOC_NOTIF_ADDFD (introduced in Linux 5.9)
 * and SECCOMP_ADDFD_FLAG_SEND (introduced in 5.14) to ensure successful compilation
 * on build systems with outdated glibc/kernel headers. Migrated from the main injector
 * source to maintain strict Pitchfork separation of concerns.
 */
#ifndef SECCOMP_IOCTL_NOTIF_ADDFD
#define SECCOMP_IOCTL_NOTIF_ADDFD SECCOMP_IOW(3, struct seccomp_notif_addfd)

struct seccomp_notif_addfd {
    __u64 id;
    __u32 flags;
    __u32 srcfd;
    __u32 newfd;
    __u32 newfd_flags;
};
#endif

#ifndef SECCOMP_ADDFD_FLAG_SEND
#define SECCOMP_ADDFD_FLAG_SEND (1UL << 1)
#endif

/*
 * BPF Instruction Macros
 */
#define BPF_STMT_LOAD_SYSCALL \
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr))

#define BPF_JUMP_EQ(val, jt, jf) \
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (val), (jt), (jf))

#define BPF_STMT_RET_USER_NOTIF \
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF)

#define BPF_STMT_RET_ALLOW \
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)

/*
 * Seccomp-BPF Program Definition
 * Intercepts `openat` and `openat2` system calls utilized during the dynamic linking phase.
 * Instructs the kernel to halt execution of the child thread and emit a notification event
 * to the supervisor holding the listener file descriptor. All other system calls execute natively.
 */
static struct sock_filter seccomp_bpf_filter[] = {
    BPF_STMT_LOAD_SYSCALL,
    BPF_JUMP_EQ(__NR_openat, 1, 0),
    BPF_JUMP_EQ(__NR_openat2, 0, 1),
    BPF_STMT_RET_USER_NOTIF,
    BPF_STMT_RET_ALLOW
};

static struct sock_fprog seccomp_bpf_prog = {
    .len = (unsigned short)(sizeof(seccomp_bpf_filter) / sizeof(seccomp_bpf_filter[0])),
    .filter = seccomp_bpf_filter
};

#endif /* INJECTION_SECCOMP_FILTER_H */