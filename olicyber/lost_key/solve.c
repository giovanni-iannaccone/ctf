#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#include <openssl/evp.h>

#define BLOCK_SIZE 16

static inline
void read_ciphertext(
    const char *path,
    unsigned char out[])
{
    FILE *f = fopen(path, "r");

    for (int i = 0; i < BLOCK_SIZE; ++i)
        fscanf(f, "%hhu", &out[i]);

    fclose(f);
}

static inline
void generate_key(unsigned char key[])
{
    srand(0);
    
    for (int i = 0; i < 4; i++) {
        uint32_t r = rand();
        for (int j = 0; j < 4; j++)
            key[4 * i + j] = r >> (8 * j);
    }
}

static inline
void aes128_ecb_decrypt(
    const unsigned char key[],
    const unsigned char in[],
    unsigned char out[])
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();

    int n = 0;
    EVP_DecryptInit_ex(ctx, EVP_aes_128_ecb(), NULL, key, NULL);
    EVP_CIPHER_CTX_set_padding(ctx, 0);
    EVP_DecryptUpdate(ctx, out, &n, in, BLOCK_SIZE);
    
    EVP_DecryptFinal_ex(ctx, &out[n], &n);
    EVP_CIPHER_CTX_free(ctx);
}

int main()
{
    unsigned char key[BLOCK_SIZE], ciphertext[BLOCK_SIZE], plaintext[BLOCK_SIZE];

    read_ciphertext("ciphertext.txt", ciphertext);

    generate_key(key);
    aes128_ecb_decrypt(key, ciphertext, plaintext);

    for (int i = 0; i < 16; i++)
        putchar(plaintext[i]);

    return 0;
}
