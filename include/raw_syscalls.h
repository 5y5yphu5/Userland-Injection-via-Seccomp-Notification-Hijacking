/* include/raw_syscalls.h */

#ifndef INJECTION_RAW_SYSCALLS_H
#define INJECTION_RAW_SYSCALLS_H

#include <sys/syscall.h>

/*
 * System call wrappers implemented via raw inline assembly.
 * Required to ensure the injected shared object remains independent of libc,
 * preventing deadlock or segmentation faults during the dynamic linking phase.
 */

static inline long sys_mmap(void *addr, unsigned long length, int prot, int flags, int fd, unsigned long offset) {
    long ret;
    register long r10 __asm__("r10") = flags;
    register long r8  __asm__("r8")  = fd;
    register long r9  __asm__("r9")  = offset;
    __asm__ volatile (
        "syscall"
        : "=a" (ret)
        : "a" (__NR_mmap), "D" (addr), "S" (length), "d" (prot), "r" (r10), "r" (r8), "r" (r9)
        : "rcx", "r11", "memory"
    );
    return ret;
}

static inline long sys_mprotect(void *addr, unsigned long len, int prot) {
    long ret;
    __asm__ volatile (
        "syscall"
        : "=a" (ret)
        : "a" (__NR_mprotect), "D" (addr), "S" (len), "d" (prot)
        : "rcx", "r11", "memory"
    );
    return ret;
}

static inline long sys_clone(unsigned long flags, void *child_stack) {
    long ret;
    __asm__ volatile (
        "syscall"
        : "=a" (ret)
        : "a" (__NR_clone), "D" (flags), "S" (child_stack), "d" (0), "r" (0), "r" (0)
        : "rcx", "r11", "memory"
    );
    return ret;
}

static inline void sys_exit(int status) {
    __asm__ volatile (
        "syscall"
        :
        : "a" (__NR_exit), "D" (status)
        : "rcx", "r11", "memory"
    );
}

#endif /* INJECTION_RAW_SYSCALLS_H */