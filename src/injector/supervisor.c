#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/ioctl.h>
#include <poll.h>
#include <sys/uio.h>
#include "supervisor.h"
#include "seccomp_filter.h"
#include "config.h"

/*static bool should_hijack_open(struct seccomp_notif *req) {
    int flags = (int)req->data.args[2];

    if ((flags & O_ACCMODE) != O_RDONLY) return false;
    if (flags & (O_CREAT | O_TRUNC | O_APPEND)) return false;

    static int open_count = 0;
    open_count++;

    if (open_count <= 1) {
        return false;
    }

    return true;
}*/

// more robust implementation(i hope)

static bool should_hijack_open(struct seccomp_notif *req) {
    int flags = (int)req->data.args[2];

    if ((flags & O_ACCMODE) != O_RDONLY) return false;
    if (flags & (O_CREAT | O_TRUNC | O_APPEND)) return false;

    char remote_path[256] = {0};
    struct iovec local_iov = { .iov_base = remote_path, .iov_len = sizeof(remote_path) - 1 };
    
    struct iovec remote_iov = { .iov_base = (void *)req->data.args[1], .iov_len = sizeof(remote_path) - 1 };

    ssize_t nread = process_vm_readv(req->pid, &local_iov, 1, &remote_iov, 1, 0);
    //printf("lib path %s \n", remote_path);
    if (nread > 0) {
        if (strstr(remote_path, TARGET_LIBRARY_NAME) != NULL) {
            return true;
        }
    }
    return false;
}

void supervisor_loop(int notify_fd, int loader_so_fd) {
    struct seccomp_notif *req = malloc(sizeof(*req));
    struct seccomp_notif_resp *resp = malloc(sizeof(*resp));
    bool already_injected = false;

    if (!req || !resp) {
        perror("malloc");
        exit(1);
    }

    struct pollfd pfd = {
        .fd = notify_fd,
        .events = POLLIN,
    };

    while (1) {
        int rc = poll(&pfd, 1, 100);
        if (rc < 0) {
            if (errno == EINTR) continue;
            perror("poll");
            break;
        }
        if (rc == 0) {
            break;
        }

        memset(req, 0, sizeof(*req));
        if (ioctl(notify_fd, SECCOMP_IOCTL_NOTIF_RECV, req) < 0) {
            if (errno == EINTR) continue;
            perror("ioctl NOTIF_RECV");
            break;
        }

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
                .srcfd = loader_so_fd,
                .newfd = 0,
                .newfd_flags = 0,
            };
            
            int ret = ioctl(notify_fd, SECCOMP_IOCTL_NOTIF_ADDFD, &addfd);
            if (ret >= 0) {
                resp->val = ret;
                resp->error = 0;
                resp->flags = 0;
                already_injected = true;
            }
        }
        else {
            resp->flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
        }

        if (ioctl(notify_fd, SECCOMP_IOCTL_NOTIF_SEND, resp) < 0) {
            if (errno != ENOENT) perror("ioctl NOTIF_SEND");
        }
    }
    
    free(req);
    free(resp);
}