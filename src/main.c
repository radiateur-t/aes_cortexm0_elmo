

#include <stdint.h>
#include <string.h>
#include "aes.h"
#include "elmoasmfunctionsdef.h"

#define NOTRACES 1500

int main(void) {
    uint8_t key[16] = {0x2b,0x7e,0x15,0x16, 0x28,0xae,0xd2,0xa6,
                       0xab,0xf7,0x15,0x88, 0x09,0xcf,0x4f,0x3c};
    uint8_t plain[16];
    uint8_t out[16];
    uint8_t iv[16] = {0};
    uint32_t rk[44];
    uint8_t fixed_plaintext[16] ={0x11,0x22,0x33,0x44, 0x55,0x66,0x77,0x88,
                                 0x99,0xAA,0xBB,0xCC, 0xDD,0xEE,0xFF,0x00};
    int i, j;

    aes128_key_expansion(key, rk);

    for (i = 0; i < NOTRACES; i++) {
        for (j = 0; j < 16; j++)
            randbyte(&plain[j]);
        memset(iv, 0, 16); // On peut se poser la question de l'intérêt d'avoir implémenter du cbc 
        starttrigger();
        aes128_cbc_encrypt(out, plain, 16, rk, iv);
        //aes128_cbc_encrypt(out, fixed_plaintext, 16, rk, iv); // TVLA only
        endtrigger();

        for (j = 0; j < 16; j++)
            printbyte(&out[j]);
    }

    endprogram();
    return 0;
}
