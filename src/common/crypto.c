#include "crypto.h"
#include <stdlib.h>
#include <windows.h>
#include <wchar.h>

FILE* fopen_utf8(const char* path, const char* mode) {
    wchar_t wpath[MAX_PATH];
    wchar_t wmode[8];
    MultiByteToWideChar(CP_UTF8, 0, path, -1, wpath, MAX_PATH);
    MultiByteToWideChar(CP_UTF8, 0, mode, -1, wmode, 8);
    return _wfopen(wpath, wmode);
}

void init_openssl() {
    // OpenSSL 1.1+ initializes automatically, but keeping this for structure
    OpenSSL_add_all_algorithms();
    ERR_load_crypto_strings();
}

void cleanup_openssl() {
    EVP_cleanup();
    ERR_free_strings();
}

void print_openssl_errors() {
    ERR_print_errors_fp(stderr);
}

EVP_PKEY* load_public_key(const char* filepath) {
    FILE* fp = fopen_utf8(filepath, "rb");
    if (!fp) {
        perror("Unable to open public key file");
        return NULL;
    }
    EVP_PKEY* key = PEM_read_PUBKEY(fp, NULL, NULL, NULL);
    fclose(fp);
    if (!key) print_openssl_errors();
    return key;
}

EVP_PKEY* load_private_key(const char* filepath) {
    FILE* fp = fopen_utf8(filepath, "rb");
    if (!fp) {
        perror("Unable to open private key file");
        return NULL;
    }
    EVP_PKEY* key = PEM_read_PrivateKey(fp, NULL, NULL, NULL);
    fclose(fp);
    if (!key) print_openssl_errors();
    return key;
}

int generate_aes_key(AesKey* out_key) {
    if (RAND_bytes(out_key->key, AES_KEY_SIZE) != 1) return 0;
    if (RAND_bytes(out_key->iv, AES_IV_SIZE) != 1) return 0;
    return 1;
}

int encrypt_file(const char* source_file, const char* dest_file, EVP_PKEY* pub_key) {
    FILE *in = fopen_utf8(source_file, "rb");
    FILE *out = fopen_utf8(dest_file, "wb");
    if (!in || !out) {
        if (in) fclose(in);
        if (out) fclose(out);
        return 0;
    }

    // 1. Generate AES Key
    AesKey session_key;
    if (!generate_aes_key(&session_key)) {
        fclose(in); fclose(out);
        return 0;
    }

    // 2. Encrypt AES Key with RSA
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(pub_key, NULL);
    if (!ctx || EVP_PKEY_encrypt_init(ctx) <= 0) {
        print_openssl_errors();
        fclose(in); fclose(out);
        return 0;
    }
    
    // Set RSA padding if needed (OAEP is recommended)
    if (EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_OAEP_PADDING) <= 0) {
        print_openssl_errors();
        fclose(in); fclose(out);
        return 0;
    }

    size_t outlen;
    if (EVP_PKEY_encrypt(ctx, NULL, &outlen, session_key.key, AES_KEY_SIZE) <= 0) {
        print_openssl_errors();
        fclose(in); fclose(out);
        return 0;
    }

    unsigned char *encrypted_key = malloc(outlen);
    if (EVP_PKEY_encrypt(ctx, encrypted_key, &outlen, session_key.key, AES_KEY_SIZE) <= 0) {
        print_openssl_errors();
        free(encrypted_key);
        fclose(in); fclose(out);
        return 0;
    }

    // 3. Write Header
    // Magic
    fwrite(MAGIC_HEADER, 1, 6, out);
    // Encrypted Key Length (int)
    int enc_key_len_int = (int)outlen;
    fwrite(&enc_key_len_int, sizeof(int), 1, out);
    // Encrypted Key
    fwrite(encrypted_key, 1, outlen, out);
    // IV
    fwrite(session_key.iv, 1, AES_IV_SIZE, out);

    free(encrypted_key);
    EVP_PKEY_CTX_free(ctx);

    // 4. Encrypt Content with AES
    EVP_CIPHER_CTX *aes_ctx = EVP_CIPHER_CTX_new();
    EVP_EncryptInit_ex(aes_ctx, EVP_aes_256_cbc(), NULL, session_key.key, session_key.iv);

    unsigned char inbuf[4096];
    unsigned char outbuf[4096 + AES_BLOCK_SIZE];
    int inlen, out_len;

    while ((inlen = fread(inbuf, 1, sizeof(inbuf), in)) > 0) {
        if (!EVP_EncryptUpdate(aes_ctx, outbuf, &out_len, inbuf, inlen)) {
            print_openssl_errors();
            EVP_CIPHER_CTX_free(aes_ctx);
            fclose(in); fclose(out);
            return 0;
        }
        fwrite(outbuf, 1, out_len, out);
    }

    if (!EVP_EncryptFinal_ex(aes_ctx, outbuf, &out_len)) {
        print_openssl_errors();
        EVP_CIPHER_CTX_free(aes_ctx);
        fclose(in); fclose(out);
        return 0;
    }
    fwrite(outbuf, 1, out_len, out);

    EVP_CIPHER_CTX_free(aes_ctx);
    fclose(in);
    fclose(out);
    return 1;
}

int decrypt_file(const char* source_file, const char* dest_file, EVP_PKEY* priv_key) {
    FILE *in = fopen_utf8(source_file, "rb");
    // Write to a temporary file first to avoid producing corrupted outputs on failure
    char tmp_path[1024];
    snprintf(tmp_path, sizeof(tmp_path), "%s.tmp", dest_file);
    FILE *out = fopen_utf8(tmp_path, "wb");
    if (!in || !out) {
        if (in) fclose(in);
        if (out) fclose(out);
        return 0;
    }

    // 1. Read Header
    char magic[7] = {0};
    if (fread(magic, 1, 6, in) != 6) { fclose(in); fclose(out); return 0; }
    if (strcmp(magic, MAGIC_HEADER) != 0) {
        fprintf(stderr, "Invalid file format\n");
        fclose(in); fclose(out);
        return 0;
    }

    int enc_key_len;
    if (fread(&enc_key_len, sizeof(int), 1, in) != 1) { fclose(in); fclose(out); return 0; }
    
    unsigned char *encrypted_key = malloc(enc_key_len);
    if (fread(encrypted_key, 1, enc_key_len, in) != enc_key_len) {
        free(encrypted_key); fclose(in); fclose(out); return 0;
    }

    unsigned char iv[AES_IV_SIZE];
    if (fread(iv, 1, AES_IV_SIZE, in) != AES_IV_SIZE) {
        free(encrypted_key); fclose(in); fclose(out); return 0;
    }

    // 2. Decrypt AES Key
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(priv_key, NULL);
    if (!ctx || EVP_PKEY_decrypt_init(ctx) <= 0) {
        free(encrypted_key); fclose(in); fclose(out); return 0;
    }
    if (EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_OAEP_PADDING) <= 0) {
        free(encrypted_key); fclose(in); fclose(out); return 0;
    }

    size_t outlen;
    unsigned char aes_key[AES_KEY_SIZE];
    outlen = AES_KEY_SIZE;
    
    if (EVP_PKEY_decrypt(ctx, aes_key, &outlen, encrypted_key, enc_key_len) <= 0) {
        print_openssl_errors();
        free(encrypted_key); EVP_PKEY_CTX_free(ctx); fclose(in); fclose(out); return 0;
    }
    
    free(encrypted_key);
    EVP_PKEY_CTX_free(ctx);

    // 3. Decrypt Content
    EVP_CIPHER_CTX *aes_ctx = EVP_CIPHER_CTX_new();
    EVP_DecryptInit_ex(aes_ctx, EVP_aes_256_cbc(), NULL, aes_key, iv);

    unsigned char inbuf[4096 + AES_BLOCK_SIZE];
    unsigned char outbuf[4096 + AES_BLOCK_SIZE];
    int inlen, out_len;

    while ((inlen = fread(inbuf, 1, sizeof(inbuf), in)) > 0) {
        if (!EVP_DecryptUpdate(aes_ctx, outbuf, &out_len, inbuf, inlen)) {
            print_openssl_errors();
            EVP_CIPHER_CTX_free(aes_ctx); fclose(in); fclose(out);
            DeleteFileA(tmp_path);
            return 0;
        }
        fwrite(outbuf, 1, out_len, out);
    }

    if (!EVP_DecryptFinal_ex(aes_ctx, outbuf, &out_len)) {
        print_openssl_errors();
        EVP_CIPHER_CTX_free(aes_ctx); fclose(in); fclose(out);
        DeleteFileA(tmp_path);
        return 0;
    }
    fwrite(outbuf, 1, out_len, out);

    EVP_CIPHER_CTX_free(aes_ctx);
    fclose(in);
    fclose(out);
    if (!MoveFileExA(tmp_path, dest_file, MOVEFILE_REPLACE_EXISTING)) {
        remove(dest_file);
        if (rename(tmp_path, dest_file) != 0) {
            FILE* tin = fopen(tmp_path, "rb");
            FILE* tout = fopen(dest_file, "wb");
            if (!tin || !tout) {
                if (tin) fclose(tin);
                if (tout) fclose(tout);
                DeleteFileA(tmp_path);
                return 0;
            }
            unsigned char buf[8192];
            size_t r;
            while ((r = fread(buf, 1, sizeof(buf), tin)) > 0) {
                fwrite(buf, 1, r, tout);
            }
            fclose(tin);
            fclose(tout);
            DeleteFileA(tmp_path);
        }
    }
    return 1;
}
