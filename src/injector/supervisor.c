/* src/injector/supervisor.c */

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
#include <errno.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <sys/uio.h>
#include <fcntl.h>

#include "../../include/seccomp_filter.h"
#include "../../include/config.h"

/*
 * Deterministic Target Acquisition
 * Extracts the target file path from the child process memory to verify if it
 * matches the library targeted for interception during dynamic linking.
 */
static bool should_hijack_open(struct seccomp_notif *req) {
    int flags = (int)req->data.args[2];

    /* Enforce strict matching: Target must be opening the library for reading.
       Ignores write/create operations to prevent intercepting log files or standard output. */
    if ((flags & O_ACCMODE) != O_RDONLY) return false;
    if (flags & (O_CREAT | O_TRUNC | O_APPEND)) return false;

    char remote_path[256] = {0};
    struct iovec local_iov = { .iov_base = remote_path, .iov_len = sizeof(remote_path) - 1 };
    
    /* req->data.args[1] holds the pointer to the filename string in the child's address space during openat() */
    struct iovec remote_iov = { .iov_base = (void *)req->data.args[1], .iov_len = sizeof(remote_path) - 1 };

    ssize_t nread = process_vm_readv(req->pid, &local_iov, 1, &remote_iov, 1, 0);
    if (nread > 0) {
        if (strstr(remote_path, TARGET_LIBRARY_NAME) != NULL) {
            return true;
        }
    }
    return false;
}

/*
 * Supervisor Event Loop
 * Monitors the Seccomp listener file descriptor, processes syscall notifications,
 * injects the payload file descriptor upon target match, and emulates the return value.
 */
void supervisor_loop(int notify_fd, int payload_fd) {
    struct seccomp_notif *req;
    struct seccomp_notif_resp *resp;
    bool already_injected = false;

    req = malloc(sizeof(*req));
    resp = malloc(sizeof(*resp));

    if (!req || !resp) {
        perror("[-] malloc failed");
        exit(EXIT_FAILURE);
    }

    struct pollfd pfd = {
        .fd = notify_fd,
        .events = POLLIN,
    };

    while (1) {
        memset(req, 0, sizeof(*req));
        memset(resp, 0, sizeof(*resp));

        int rc = poll(&pfd, 1, -1);
        if (rc < 0) {
            if (errno == EINTR) continue;
            perror("[-] poll failed");
            break;
        }

        if (ioctl(notify_fd, SECCOMP_IOCTL_NOTIF_RECV, req) < 0) {
            if (errno == EINTR) continue;
            perror("[-] ioctl(SECCOMP_IOCTL_NOTIF_RECV) failed");
            break;
        }

        /* Check TOCTOU (Time-of-Check to Time-of-Use) state. 
           Ensures the target thread has not been killed or interrupted before processing. */
        if (ioctl(notify_fd, SECCOMP_IOCTL_NOTIF_ID_VALID, &req->id) < 0) {
            continue; 
        }

        bool hijack = should_hijack_open(req);
        
        resp->id = req->id;
        resp->flags = 0;
        resp->error = 0;
        resp->val = 0;

        if (hijack && !already_injected) {
            struct seccomp_notif_addfd addfd = {
                .id = req->id,
                .flags = SECCOMP_ADDFD_FLAG_SEND,
                .srcfd = payload_fd,
                .newfd = 0,
                .newfd_flags = O_CLOEXEC,
            };
            
            /* Instruct the kernel to install payload_fd into the child's file descriptor table. */
            int remote_fd = ioctl(notify_fd, SECCOMP_IOCTL_NOTIF_ADDFD, &addfd);
            if (remote_fd >= 0) {
                resp->val = remote_fd; /* Set the emulated return value of openat() to the new FD */
                already_injected = true;
            } else {
                resp->flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
            }
        }
        else {
            /* Permit the syscall to execute natively in the kernel. */
            resp->flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
        }

        if (ioctl(notify_fd, SECCOMP_IOCTL_NOTIF_SEND, resp) < 0) {
            if (errno != ENOENT) {
                perror("[-] ioctl(SECCOMP_IOCTL_NOTIF_SEND) failed");
            }
        }
    }

    free(req);
    free(resp);
}