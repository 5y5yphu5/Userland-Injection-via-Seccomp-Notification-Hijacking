#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
//#include <fcntl.h>

#include "seccomp_filter.h"
#include "../../build/loader.h"
#include "memfd_utils.h"
#include "supervisor.h"

static int send_fd(int sock, int fd) {
    struct msghdr msg = {0};
    struct cmsghdr *cmsg;
    char buf[CMSG_SPACE(sizeof(int))];
    char dummy = '*';
    struct iovec io = { .iov_base = &dummy, .iov_len = 1 };

    msg.msg_iov = &io;
    msg.msg_iovlen = 1;
    msg.msg_control = buf;
    msg.msg_controllen = sizeof(buf);

    cmsg = CMSG_FIRSTHDR(&msg);
    cmsg->cmsg_level = SOL_SOCKET;
    cmsg->cmsg_type = SCM_RIGHTS;
    cmsg->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(cmsg), &fd, sizeof(int));

    if (sendmsg(sock, &msg, 0) < 0) {
        perror("sendmsg");
        return -1;
    }
    return 0;
}

static int recv_fd(int sock) {
    struct msghdr msg = {0};
    struct cmsghdr *cmsg;
    char buf[CMSG_SPACE(sizeof(int))];
    char dummy;
    struct iovec io = { .iov_base = &dummy, .iov_len = 1 };
    int fd;

    msg.msg_iov = &io;
    msg.msg_iovlen = 1;
    msg.msg_control = buf;
    msg.msg_controllen = sizeof(buf);

    if (recvmsg(sock, &msg, 0) < 0) {
        perror("recvmsg");
        return -1;
    }

    cmsg = CMSG_FIRSTHDR(&msg);
    if (cmsg == NULL || cmsg->cmsg_type != SCM_RIGHTS) {
        return -1;
    }

    memcpy(&fd, CMSG_DATA(cmsg), sizeof(int));
    return fd;
}

typedef struct {
    int parent;
    int child;
} fd_pair_t;

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <target> [args...]\n", argv[0]);
        return 1;
    }

    int sockets[2] = { -1, -1 };
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) < 0) {
        perror("socketpair");
        return 1;
    }

    fd_pair_t sv = { 
        .parent = sockets[0],
        .child = sockets[1],
    };

    int so_fd = create_loader_memfd(loader_so, loader_so_len);
    if (so_fd < 0) {
        return 1;
    }

    pid_t pid = fork();
    if (pid < 0) {
        perror("fork");
        return 1;
    }

    if (pid == 0) {
        close(sv.parent);

        /*int null_fd = open("/dev/null", O_WRONLY);
        if (null_fd >= 0) {
            dup2(null_fd, STDERR_FILENO);
            close(null_fd);
        }*/

        if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0) {
            perror("prctl(NO_NEW_PRIVS)");
            exit(1);
        }

        int notify_fd = syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_NEW_LISTENER, &prog);
        if (notify_fd < 0) {
            perror("seccomp");
            exit(1);
        }

        if (send_fd(sv.child, notify_fd) < 0) {
            fprintf(stderr, "Failed to send notify_fd\n");
            exit(1);
        }
        
        close(notify_fd);
        close(sv.child);

        execv(argv[1], &argv[1]);
        perror("execv");
        exit(1);
    }

    close(sv.child);

    int notify_fd = recv_fd(sv.parent);
    if (notify_fd < 0) {
        fprintf(stderr, "Failed to receive notify_fd\n");
        return 1;
    }
    close(sv.parent);

    supervisor_loop(notify_fd, so_fd);

    return 0;
}