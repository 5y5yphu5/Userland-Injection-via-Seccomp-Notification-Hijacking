#pragma once

#include <linux/seccomp.h>
#include <linux/filter.h>
#include <linux/audit.h>
#include <stddef.h>
#include <sys/syscall.h>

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

#define BPF_STMT_LOAD_SYSCALL \
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr))

#define BPF_JUMP_EQ(val, jt, jf) \
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (val), (jt), (jf))

#define BPF_STMT_RET_USER_NOTIF \
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF)

#define BPF_STMT_RET_ALLOW \
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)

static struct sock_filter filter[] = {
    BPF_STMT_LOAD_SYSCALL,
    BPF_JUMP_EQ(__NR_openat, 1, 0),
    BPF_JUMP_EQ(__NR_openat2, 0, 1),
    BPF_STMT_RET_USER_NOTIF,
    BPF_STMT_RET_ALLOW
};

static struct sock_fprog prog = {
    .len = (unsigned short)(sizeof(filter) / sizeof(filter[0])),
    .filter = filter
};