/* src/injector/main.c */

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <errno.h>

#include "../../include/seccomp_filter.h"

/* External declarations linking the isolated Pitchfork modules */
extern int create_masqueraded_payload_fd(void);
extern void supervisor_loop(int notify_fd, int payload_fd);

/*
 * IPC Utility: Transmits a file descriptor over a UNIX domain socket.
 * Facilitates the transfer of the Seccomp listener FD from the restricted
 * child process to the privileged supervisor parent.
 */
static int send_fd(int sock, int fd) {
    struct msghdr msg = {0};
    char buf[CMSG_SPACE(sizeof(int))];
    char dummy = '*';
    struct iovec io = { .iov_base = &dummy, .iov_len = 1 };

    msg.msg_iov = &io;
    msg.msg_iovlen = 1;
    msg.msg_control = buf;
    msg.msg_controllen = sizeof(buf);

    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    cmsg->cmsg_level = SOL_SOCKET;
    cmsg->cmsg_type = SCM_RIGHTS;
    cmsg->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(cmsg), &fd, sizeof(int));

    if (sendmsg(sock, &msg, 0) < 0) {
        perror("[-] sendmsg failed");
        return -1;
    }
    return 0;
}

/*
 * IPC Utility: Receives a file descriptor from a UNIX domain socket.
 */
static int recv_fd(int sock) {
    struct msghdr msg = {0};
    char buf[CMSG_SPACE(sizeof(int))];
    char dummy;
    struct iovec io = { .iov_base = &dummy, .iov_len = 1 };
    int fd;

    msg.msg_iov = &io;
    msg.msg_iovlen = 1;
    msg.msg_control = buf;
    msg.msg_controllen = sizeof(buf);

    if (recvmsg(sock, &msg, 0) < 0) {
        perror("[-] recvmsg failed");
        return -1;
    }

    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    if (cmsg == NULL || cmsg->cmsg_type != SCM_RIGHTS) {
        return -1;
    }

    memcpy(&fd, CMSG_DATA(cmsg), sizeof(int));
    return fd;
}

typedef struct {
    int parent;
    int child;
} ipc_channel_t;

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <target_executable> [args...]\n", argv[0]);
        exit(EXIT_FAILURE);
    }

    /* 1. Pre-Execution Payload Provisioning 
       Delegated to memfd_utils.c to maintain modularity. */
    int payload_fd = create_masqueraded_payload_fd();
    if (payload_fd < 0) {
        fprintf(stderr, "[-] Failed to provision isolated payload memory.\n");
        exit(EXIT_FAILURE);
    }

    /* 2. IPC Channel Establishment */
    int sockets[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) < 0) {
        perror("[-] socketpair failed");
        exit(EXIT_FAILURE);
    }
    ipc_channel_t channel = { .parent = sockets[0], .child = sockets[1] };

    /* 3. Execution Divergence */
    pid_t pid = fork();
    if (pid < 0) {
        perror("[-] fork failed");
        exit(EXIT_FAILURE);
    }

    if (pid == 0) {
        /* ----- TARGET ENVIRONMENT (Child) ----- */
        close(channel.parent);

        /* Enforce unprivileged Seccomp-BPF attachment constraints */
        if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0) {
            perror("[-] prctl(NO_NEW_PRIVS) failed");
            exit(EXIT_FAILURE);
        }

        /* * Apply the Seccomp filter utilizing SECCOMP_FILTER_FLAG_NEW_LISTENER.
         * The seccomp_bpf_prog definition is imported from include/seccomp_filter.h.
         */
        int notify_fd = syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_NEW_LISTENER, &seccomp_bpf_prog);
        if (notify_fd < 0) {
            perror("[-] seccomp(NEW_LISTENER) failed");
            exit(EXIT_FAILURE);
        }

        /* Export the listener descriptor to the supervisor */
        if (send_fd(channel.child, notify_fd) < 0) {
            fprintf(stderr, "[-] Failed to transmit Seccomp notification FD.\n");
            exit(EXIT_FAILURE);
        }
        
        close(notify_fd);
        close(channel.child);

        /* * Trigger dynamic linking via execvp. 
         * Control transitions entirely to the loader logic intercepted by the supervisor. 
         */
        execvp(argv[1], &argv[1]);
        perror("[-] execvp failed");
        exit(EXIT_FAILURE);
    }

    /* ----- SUPERVISOR ENVIRONMENT (Parent) ----- */
    close(channel.child);

    /* Ingest the listener descriptor */
    int notify_fd = recv_fd(channel.parent);
    if (notify_fd < 0) {
        fprintf(stderr, "[-] Failed to receive Seccomp notification FD.\n");
        exit(EXIT_FAILURE);
    }
    close(channel.parent);

    /* 4. Transition to Event Monitoring
       Delegated to supervisor.c for syscall validation and emulation. */
    supervisor_loop(notify_fd, payload_fd);

    return 0;
}