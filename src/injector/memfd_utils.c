#define _GNU_SOURCE
#include "memfd_utils.h"
#include <sys/mman.h>
#include <unistd.h>
#include <stdio.h>

#include "../../include/config.h"

int create_loader_memfd(const unsigned char *loader_so, size_t loader_so_len) {
    int so_fd = memfd_create(MASQUERADE_FD_NAME, MFD_CLOEXEC);
    if (so_fd < 0) {
        perror("memfd_create");
        return -1;
    }

    if (write(so_fd, loader_so, loader_so_len) != (ssize_t)loader_so_len) {
        perror("write so");
        close(so_fd);
        return -1;
    }
    
    lseek(so_fd, 0, SEEK_SET);
    return so_fd;
}