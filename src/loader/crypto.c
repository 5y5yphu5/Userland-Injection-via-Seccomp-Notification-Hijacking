#include "crypto.h"

__attribute__((visibility("hidden"))) void rc4_decrypt(unsigned char *data, unsigned long len, const unsigned char *key, unsigned long keylen) {
    unsigned char S[256];
    unsigned char temp;
    unsigned long i, j = 0, k = 0;

    for (i = 0; i < 256; i++) {
        S[i] = (unsigned char)i;
    }

    for (i = 0; i < 256; i++) {
        j = (j + S[i] + key[i % keylen]) % 256;
        
        temp = S[i];
        S[i] = S[j];
        S[j] = temp;
    }

    i = j = 0;
    for (k = 0; k < len; k++) {
        i = (i + 1) % 256;
        j = (j + S[i]) % 256;
        
        temp = S[i];
        S[i] = S[j];
        S[j] = temp;
        
        data[k] ^= S[(S[i] + S[j]) % 256];
    }
}