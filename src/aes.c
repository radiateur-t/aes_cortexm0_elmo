#include "aes.h"

// S-Box dans aes_tables.S
extern const uint8_t aes_sbox[256];
extern const uint8_t aes_rcon[10];

static inline uint32_t sub_word(uint32_t w) {
    return ((uint32_t)aes_sbox[(w >> 24) & 0xFF] << 24) |
           ((uint32_t)aes_sbox[(w >> 16) & 0xFF] << 16) |
           ((uint32_t)aes_sbox[(w >>  8) & 0xFF] <<  8) |
           ((uint32_t)aes_sbox[(w      ) & 0xFF]);
}

static inline uint32_t rot_word(uint32_t w) {
    return (w << 8) | (w >> 24);
}

void aes128_cbc_encrypt(uint8_t *out, const uint8_t *in, size_t length, 
                        const uint32_t rk[AES128_RK_SIZE], uint8_t iv[16]) {
    
    uint8_t block[16];

    for (size_t offset = 0; offset < length; offset += 16) {
        
        for (int i = 0; i < 16; i++) {
            block[i] = in[offset + i] ^ iv[i];
        }

        aes128_encrypt(out + offset, block, rk);

        for (int i = 0; i < 16; i++) {
            iv[i] = out[offset + i];
        }
    }
}

void aes128_key_expansion(const uint8_t key[16], uint32_t rk[AES128_RK_SIZE]) {

    for (int i = 0; i < 4; i++) {
        rk[i] = ((uint32_t)key[4*i    ] << 24) |
                ((uint32_t)key[4*i + 1] << 16) |
                ((uint32_t)key[4*i + 2] <<  8) |
                ((uint32_t)key[4*i + 3]);
    }

    for (int i = 4; i < AES128_RK_SIZE; i++) {
        uint32_t tmp = rk[i - 1];
        if (i % 4 == 0)
            tmp = sub_word(rot_word(tmp)) ^ ((uint32_t)aes_rcon[i/4 - 1] << 24);
        rk[i] = rk[i - 4] ^ tmp;
    }
}