#include "intel-aes.h"

static __m128i ks_dec[15];

static inline void KEY_256_ASSIST_1(__m128i *temp1, __m128i *temp2) {
    __m128i temp4;

    *temp2 = _mm_shuffle_epi32(*temp2, 0xFF);
    temp4 = _mm_slli_si128(*temp1, 0x4);
    *temp1 = _mm_xor_si128(*temp1, temp4);
    temp4 = _mm_slli_si128(temp4, 0x4);
    *temp1 = _mm_xor_si128(*temp1, temp4);
    temp4 = _mm_slli_si128(temp4, 0x4);
    *temp1 = _mm_xor_si128(*temp1, temp4);
    *temp1 = _mm_xor_si128(*temp1, *temp2);
}

static inline void KEY_256_ASSIST_2(__m128i *temp1, __m128i *temp3) {
    __m128i temp2, temp4;

    temp4 = _mm_aeskeygenassist_si128(*temp1, 0x00);
    temp2 = _mm_shuffle_epi32(temp4, 0xAA);
    temp4 = _mm_slli_si128(*temp3, 0x4);
    *temp3 = _mm_xor_si128(*temp3, temp4);
    temp4 = _mm_slli_si128(temp4, 0x4);
    *temp3 = _mm_xor_si128(*temp3, temp4);
    temp4 = _mm_slli_si128(temp4, 0x4);
    *temp3 = _mm_xor_si128(*temp3, temp4);
    *temp3 = _mm_xor_si128(*temp3, temp2);
}

void AES_256_Key_Expansion(const uint8_t *userkey, uint8_t *key) {
    __m128i temp1, temp2, temp3;
    __m128i *ks = (__m128i *)key;

    temp1 = _mm_loadu_si128((const __m128i *)userkey);
    temp3 = _mm_loadu_si128((const __m128i *)(userkey + 16));

    ks[0] = temp1;
    ks[1] = temp3;

    temp2 = _mm_aeskeygenassist_si128(temp3, 0x01);
    KEY_256_ASSIST_1(&temp1, &temp2);
    ks[2] = temp1;

    KEY_256_ASSIST_2(&temp1, &temp3);
    ks[3] = temp3;

    temp2 = _mm_aeskeygenassist_si128(temp3, 0x02);
    KEY_256_ASSIST_1(&temp1, &temp2);
    ks[4] = temp1;

    KEY_256_ASSIST_2(&temp1, &temp3);
    ks[5] = temp3;

    temp2 = _mm_aeskeygenassist_si128(temp3, 0x04);
    KEY_256_ASSIST_1(&temp1, &temp2);
    ks[6] = temp1;

    KEY_256_ASSIST_2(&temp1, &temp3);
    ks[7] = temp3;

    temp2 = _mm_aeskeygenassist_si128(temp3, 0x08);
    KEY_256_ASSIST_1(&temp1, &temp2);
    ks[8] = temp1;

    KEY_256_ASSIST_2(&temp1, &temp3);
    ks[9] = temp3;

    temp2 = _mm_aeskeygenassist_si128(temp3, 0x10);
    KEY_256_ASSIST_1(&temp1, &temp2);
    ks[10] = temp1;

    KEY_256_ASSIST_2(&temp1, &temp3);
    ks[11] = temp3;

    temp2 = _mm_aeskeygenassist_si128(temp3, 0x20);
    KEY_256_ASSIST_1(&temp1, &temp2);
    ks[12] = temp1;

    KEY_256_ASSIST_2(&temp1, &temp3);
    ks[13] = temp3;

    temp2 = _mm_aeskeygenassist_si128(temp3, 0x40);
    KEY_256_ASSIST_1(&temp1, &temp2);
    ks[14] = temp1;
}

void AES_256_InvKey_Expansion(const uint8_t *key) {
    const __m128i *ks_enc = (const __m128i*)key;

    ks_dec[0] = ks_enc[14];

    for (int i = 1; i < 14; i++) {
        ks_dec[i] = _mm_aesimc_si128(ks_enc[14 - i]);
    }

    ks_dec[14] = ks_enc[0];
}

void AES_ECB_encrypt(const uint8_t *restrict in,
                     uint8_t *restrict out,
                     unsigned long length,
                     const uint8_t *restrict key,
                     int number_of_rounds)
{
    const __m128i *k = (const __m128i *)key;
    const __m128i *ip = (const __m128i *)in;
    __m128i *op = (__m128i *)out;

    unsigned long blocks = (length + 15) >> 4;

    for (unsigned long i = 0; i < blocks; i++) {
        __m128i tmp = _mm_loadu_si128(&ip[i]);

        tmp = _mm_xor_si128(tmp, k[0]);

        for (int j = 1; j < number_of_rounds; j++) {
            tmp = _mm_aesenc_si128(tmp, k[j]);
        }

        tmp = _mm_aesenclast_si128(tmp, k[number_of_rounds]);
        op[i] = tmp;
    }
}

void AES_ECB_decrypt(const uint8_t *restrict in,
                     uint8_t *restrict out,
                     unsigned long length,
                     const uint8_t *restrict key,
                     int number_of_rounds)
{
    const __m128i *k = ks_dec;
    const __m128i *ip = (const __m128i *)in;
    __m128i *op = (__m128i *)out;

    unsigned long blocks = (length + 15) >> 4;

    for (unsigned long i = 0; i < blocks; i++) {
        __m128i tmp = _mm_loadu_si128(&ip[i]);

        tmp = _mm_xor_si128(tmp, k[0]);

        for (int j = 1; j < number_of_rounds; j++) {
            tmp = _mm_aesdec_si128(tmp, k[j]);
        }

        tmp = _mm_aesdeclast_si128(tmp, k[number_of_rounds]);
        op[i] = tmp;
    }
}