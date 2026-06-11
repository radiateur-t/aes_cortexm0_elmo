

#include <stdint.h>
#include "aes.h"
#include "elmoasmfunctionsdef.h"

#define NOTRACES 2

int main(void) {
    uint8_t key[16] = {0x2b,0x7e,0x15,0x16, 0x28,0xae,0xd2,0xa6,
                       0xab,0xf7,0x15,0x88, 0x09,0xcf,0x4f,0x3c};
    uint8_t plain[16];
    uint8_t out[16];
    uint8_t iv[16] = {0};
    uint32_t rk[44];
    int i, j;

    aes128_key_expansion(key, rk);

    for (i = 0; i < NOTRACES; i++) {
        for (j = 0; j < 16; j++)
            randbyte(&plain[j]);

        starttrigger();
        aes128_cbc_encrypt(out, plain, 16, rk, iv);
        endtrigger();

        for (j = 0; j < 16; j++)
            printbyte(&out[j]);
    }

    endprogram();
    return 0;
}
