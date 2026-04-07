/* src/loader/crypto.c */

/*
 * JIT Decryption Implementation (RC4)
 * * Freestanding Implementation Constraint: 
 * This module is restricted from utilizing any standard C library functions 
 * (e.g., memset, memcpy) to guarantee execution safety. Relying on libc 
 * before the dynamic linker has fully resolved dependencies results in 
 * segmentation faults during the micro-staging phase.
 */

void rc4_decrypt(unsigned char *data, unsigned long len, const unsigned char *key, unsigned long keylen) {
    unsigned char S[256];
    unsigned char temp;
    unsigned long i, j = 0, k = 0;

    /* Key-Scheduling Algorithm (KSA) 
     * Initializes the permutation in the array "S" based on the static key.
     */
    for (i = 0; i < 256; i++) {
        S[i] = (unsigned char)i;
    }

    for (i = 0; i < 256; i++) {
        j = (j + S[i] + key[i % keylen]) % 256;
        
        /* Inline swap to avoid external function calls */
        temp = S[i];
        S[i] = S[j];
        S[j] = temp;
    }

    /* Pseudo-Random Generation Algorithm (PRGA) 
     * Modifies the payload buffer in-place by XORing it with the generated keystream.
     */
    i = j = 0;
    for (k = 0; k < len; k++) {
        i = (i + 1) % 256;
        j = (j + S[i]) % 256;
        
        /* Inline swap */
        temp = S[i];
        S[i] = S[j];
        S[j] = temp;
        
        data[k] ^= S[(S[i] + S[j]) % 256];
    }
}