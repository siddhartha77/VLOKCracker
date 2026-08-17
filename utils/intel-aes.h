#include <stdint.h>
#include <wmmintrin.h>

void AES_256_Key_Expansion(const uint8_t *userkey, uint8_t *key);
void AES_256_InvKey_Expansion(const uint8_t *key);
void AES_ECB_encrypt(const uint8_t *restrict in,
                     uint8_t *restrict out,
                     unsigned long length,
                     const uint8_t *restrict key,
                     int number_of_rounds);
void AES_ECB_decrypt(const uint8_t *restrict in,
                     uint8_t *restrict out,
                     unsigned long length,
                     const uint8_t *restrict key,
                     int number_of_rounds);