#pragma once
#include <stddef.h>

int create_loader_memfd(const unsigned char *loader_so, size_t loader_so_len);