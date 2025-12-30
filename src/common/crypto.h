#ifndef CRYPTO_H
#define CRYPTO_H

#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/pem.h>
#include <openssl/err.h>
#include <openssl/rand.h>
#include <openssl/aes.h> // Include AES header
#include <stdio.h>
#include <string.h>

#define AES_KEY_SIZE 32 // 256 bits
#define AES_IV_SIZE 16  // 128 bits
// AES_BLOCK_SIZE is defined in openssl/aes.h as 16
#ifndef AES_BLOCK_SIZE
#define AES_BLOCK_SIZE 16
#endif

#define MAGIC_HEADER "RSAAES"

typedef struct {
    unsigned char key[AES_KEY_SIZE];
    unsigned char iv[AES_IV_SIZE];
} AesKey;

// Initialize OpenSSL
void init_openssl();
void cleanup_openssl();

// RSA Key Loading
EVP_PKEY* load_public_key(const char* filepath);
EVP_PKEY* load_private_key(const char* filepath);

// AES Key Generation
int generate_aes_key(AesKey* out_key);

// UTF-8 safe fopen on Windows
FILE* fopen_utf8(const char* path, const char* mode);

// High-level File Operations
// Encrypts source_file to dest_file using hybrid encryption
int encrypt_file(const char* source_file, const char* dest_file, EVP_PKEY* pub_key);

// Decrypts source_file to dest_file using hybrid encryption
int decrypt_file(const char* source_file, const char* dest_file, EVP_PKEY* priv_key);

void print_openssl_errors();

#endif
