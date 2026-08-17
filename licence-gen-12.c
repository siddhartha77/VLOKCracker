/*
    Generate a licence file based on a decryption platform serial number and the target platform serial number.

    Usage: licence-gen-12 DecryptSN TargetSN
*/

#include <stdio.h>
#include <stdint.h>

#include "utils/intel-aes.h"
#include "utils/murmur.h"
#include "utils/sha256.h"

#define SN_DECRYPT_LEN      12
#define SN_ENCRYPT_LEN		11
#define GAMEID_LEN	        16
#define PKEY_LEN	        48
#define AES_ROUNDS	        14
#define PKEY_HASH	        0x5B925F19
#define MURMUR_KEY	        0xfeeff00f

static inline uint32_t swap32(uint32_t x)
{
    return ((x & 0x000000FF) << 24) |
           ((x & 0x0000FF00) <<  8) |
           ((x & 0x00FF0000) >>  8) |
           ((x & 0xFF000000) >> 24);
};

static inline int decrypt(unsigned char *snAndGameID, uint8_t *plaintext) {
    __attribute__((aligned(16))) uint8_t key[240];

    /* Update this encrypted private key based on the licence file */
    __attribute__((aligned(16))) uint8_t cipher[PKEY_LEN] = {
        0x81,0xB4,0x0D,0xF7,0xA1,0xE9,0x15,0x45,0x15,0xEB,0xE5,0x4C,
        0xED,0x86,0x9F,0x4F,0xAF,0x37,0x77,0x10,0xF7,0xAA,0x69,0xD7,
        0x91,0xF1,0x21,0x92,0xDD,0xD8,0xA4,0x62,0x48,0x20,0x67,0xD8,
        0xFE,0xFE,0xF0,0x1C,0x2B,0x68,0x69,0x29,0x03,0xEA,0xD6,0xCD,
    };

    SHA256_CTX  ctx;
    unsigned char sha256Hash[SHA256_BLOCK_SIZE];
    unsigned int murmurHash;
	
    sha256_init(&ctx);

    sha256_update(&ctx, snAndGameID, GAMEID_LEN + SN_DECRYPT_LEN);
    sha256_final(&ctx, sha256Hash);
    AES_256_Key_Expansion(sha256Hash, key);
    AES_256_InvKey_Expansion(key);
    AES_ECB_decrypt(cipher,plaintext,PKEY_LEN,key,AES_ROUNDS);
    murmurHash = murmurHash2WithKey(plaintext, PKEY_LEN, MURMUR_KEY);

    if (murmurHash != PKEY_HASH) {
		printf("ERROR: Hash mismatch.\n");
		return 0;
	}
}

static inline int encrypt(unsigned char *snAndGameID, uint8_t *plaintext, unsigned char *filename) {
    __attribute__((aligned(16))) uint8_t key[240];
    __attribute__((aligned(16))) uint8_t cipher[PKEY_LEN];

    SHA256_CTX  ctx;
    unsigned char sha256Hash[SHA256_BLOCK_SIZE];
    unsigned int murmurHash;
    unsigned int pkey_hash = PKEY_HASH;
    FILE 		*f;
    unsigned char sn[SN_ENCRYPT_LEN + 1];
    const unsigned char *signature = "VLI\x01";

    sha256_init(&ctx);
    sha256_update(&ctx, snAndGameID, GAMEID_LEN + SN_ENCRYPT_LEN);
    sha256_final(&ctx, sha256Hash);
    AES_256_Key_Expansion(sha256Hash, key);
    AES_ECB_encrypt(plaintext,cipher,48,key,14);
    murmurHash = murmurHash2WithKey(cipher, 48, MURMUR_KEY);

    f = fopen(filename, "wb");	
    fwrite(signature, sizeof(signature[0]), 4, f);
    fwrite(&murmurHash, sizeof(murmurHash), 1, f);	
    fwrite(&pkey_hash, sizeof(pkey_hash), 1, f);
    fwrite(cipher, sizeof(cipher[0]), PKEY_LEN, f);
    fclose(f);
	
    return 1;

}

int main(int argc, char **argv) {

    /* Update the last 16 bytes depending on the game ID */
    unsigned char snAndGameID[SN_DECRYPT_LEN+GAMEID_LEN] = {
		0,0,0,0,0,0,0,0,0,0,0,0,

        0xF7,0x10,0x68,0x4E,0x64,0x43,0xEC,0x4B,
        0xE0,0x26,0x13,0xFE,0x03,0xD0,0x21,0x06,
    };

    __attribute__((aligned(16))) uint8_t plaintext[PKEY_LEN];

    if (argc < 2) {
        printf("ERROR: Enter the platform serial number as an argument.\n");
        return 1;
    }

    if (argv[1][SN_DECRYPT_LEN-1] == 0 || argv[1][SN_DECRYPT_LEN] != 0) {
        printf("ERROR: The decrypt serial number must be %d characters.\n", SN_DECRYPT_LEN);
        return 1;
    }
    
    if (argv[2][SN_ENCRYPT_LEN-1] == 0 || argv[2][SN_ENCRYPT_LEN] != 0) {
        printf("ERROR: The encrypt serial number must be %d characters.\n", SN_ENCRYPT_LEN);
        return 1;
    }

	/* Decrypt SN */
    for (int i = 0 ; i < SN_DECRYPT_LEN ; ++i) {
        snAndGameID[i] = argv[1][i];
    }
	
    decrypt(snAndGameID, plaintext);

    /* Encrypt SN */
     for (int i = 0 ; i < SN_ENCRYPT_LEN ; ++i) {
        snAndGameID[i] = argv[2][i];
    }
	
    encrypt(snAndGameID, plaintext, argv[1]);

    return 0;
}