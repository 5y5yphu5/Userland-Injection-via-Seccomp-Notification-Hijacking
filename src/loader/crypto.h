#pragma once

__attribute__((visibility("hidden"))) void rc4_decrypt(unsigned char *data, unsigned long len, const unsigned char *key, unsigned long keylen);