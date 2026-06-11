#ifndef AES128_H
#define AES128_H
 
#include <stdint.h>
#include <stddef.h>
 
#define AES128_RK_SIZE  44
 

void aes128_key_expansion(const uint8_t key[16], uint32_t rk[AES128_RK_SIZE]);
 
void aes128_encrypt(uint8_t out[16], const uint8_t in[16],
                    const uint32_t rk[AES128_RK_SIZE]);


//Attention pas de fonction de padding implémentée si le message n'est pas un multiple de 16 bytes
void aes128_cbc_encrypt(uint8_t *out, const uint8_t *in, size_t length, 
                        const uint32_t rk[AES128_RK_SIZE], uint8_t iv[16]);
 
#endif