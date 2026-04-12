#pragma once

#include <sys/syscall.h>

static inline long sys_write(int fd, const void *buf, unsigned long count) {
    long ret;
    __asm__ volatile (
        "syscall"
        : "=a" (ret)
        : "a" (__NR_write), "D" (fd), "S" (buf), "d" (count)
        : "rcx", "r11", "memory"
    );
    return ret;
}

static inline void *sys_mmap(void *addr, unsigned long length, int prot, int flags, int fd, unsigned long offset) {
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
    if (ret < 0) return (void *)-1;
    return (void *)ret;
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

static inline void sys_exit(int status) {
    __asm__ volatile ("syscall" : : "a" (__NR_exit), "D" (status) : "rcx", "r11", "memory");
}