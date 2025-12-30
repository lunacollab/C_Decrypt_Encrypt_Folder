#include "archive.h"
#include "crypto.h"
#include "file_utils.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include <openssl/err.h>

#define MAGIC_ARCHIVE "RSAAESF" // Folder archive

typedef struct {
    unsigned char* stash;
    size_t stash_len;
} DecryptState;

static int append_stash(DecryptState* s, const unsigned char* p, size_t l) {
    unsigned char* n = (unsigned char*)malloc(s->stash_len + l);
    if (!n) return 0;
    if (s->stash_len) memcpy(n, s->stash, s->stash_len);
    memcpy(n + s->stash_len, p, l);
    free(s->stash);
    s->stash = n;
    s->stash_len += l;
    return 1;
}

static int need_bytes(DecryptState* s, size_t need) {
    return s->stash_len >= need;
}

static void consume(DecryptState* s, size_t l) {
    if (l == 0) return;
    if (l >= s->stash_len) { free(s->stash); s->stash = NULL; s->stash_len = 0; return; }
    unsigned char* n = (unsigned char*)malloc(s->stash_len - l);
    memcpy(n, s->stash + l, s->stash_len - l);
    free(s->stash);
    s->stash = n;
    s->stash_len -= l;
}

static uint32_t read_u32(DecryptState* s) {
    uint32_t v;
    memcpy(&v, s->stash, sizeof(uint32_t));
    return v;
}

static uint64_t read_u64(DecryptState* s) {
    uint64_t v;
    memcpy(&v, s->stash, sizeof(uint64_t));
    return v;
}

typedef struct {
    EVP_CIPHER_CTX* aes;
    FILE* out;
} ArchiveWriter;

static int write_enc(ArchiveWriter* w, const void* data, size_t len) {
    unsigned char outbuf[4096 + AES_BLOCK_SIZE];
    int outlen;
    const unsigned char* in = (const unsigned char*)data;
    size_t offs = 0;
    while (offs < len) {
        size_t chunk = (len - offs) > 4096 ? 4096 : (len - offs);
        if (!EVP_EncryptUpdate(w->aes, outbuf, &outlen, in + offs, (int)chunk)) return 0;
        fwrite(outbuf, 1, outlen, w->out);
        offs += chunk;
    }
    return 1;
}

typedef struct {
    ArchiveWriter writer;
    AesKey session;
    EVP_PKEY* pub;
    const char* root;
} PackCtx;

static void pack_cb(const char* path, void* udata) {
    PackCtx* pc = (PackCtx*)udata;
    // Skip already encrypted files
    size_t len = strlen(path);
    if (len > 4 && strcmp(path + len - 4, ".enc") == 0) return;

    // Compute relative path
    char rel_out[MAX_PATH];
    get_relative_output_path(path, pc->root, "", rel_out, MAX_PATH);
    // rel_out currently is full path with root removed prefix. We need only relative: remove leading '\\'
    char* rel = rel_out;
    if (rel[0] == '\\') rel++;

    // Write entry header: path_len(uint32), path(utf8 bytes), content_len(uint64)
    uint32_t plen = (uint32_t)strlen(rel);
    FILE* f = fopen_utf8(path, "rb");
    if (!f) return; // silently skip if cannot open

    fseek(f, 0, SEEK_END);
    uint64_t clen = (uint64_t)ftell(f);
    fseek(f, 0, SEEK_SET);

    write_enc(&pc->writer, &plen, sizeof(uint32_t));
    write_enc(&pc->writer, rel, plen);
    write_enc(&pc->writer, &clen, sizeof(uint64_t));

    // Stream file content through AES
    unsigned char buf[4096];
    size_t r;
    while ((r = fread(buf, 1, sizeof(buf), f)) > 0) {
        write_enc(&pc->writer, buf, r);
    }
    fclose(f);
}

int archive_encrypt_folder(const char* root_folder_utf8, const char* out_file_utf8, EVP_PKEY* pub_key) {
    FILE* out = fopen_utf8(out_file_utf8, "wb");
    if (!out) return 0;

    // Generate AES session
    AesKey s;
    if (!generate_aes_key(&s)) { fclose(out); return 0; }

    // Encrypt AES key by RSA
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new(pub_key, NULL);
    if (!ctx || EVP_PKEY_encrypt_init(ctx) <= 0) { fclose(out); return 0; }
    if (EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_OAEP_PADDING) <= 0) { fclose(out); EVP_PKEY_CTX_free(ctx); return 0; }
    size_t ek_len;
    if (EVP_PKEY_encrypt(ctx, NULL, &ek_len, s.key, AES_KEY_SIZE) <= 0) { fclose(out); EVP_PKEY_CTX_free(ctx); return 0; }
    unsigned char* enc_key = (unsigned char*)malloc(ek_len);
    if (EVP_PKEY_encrypt(ctx, enc_key, &ek_len, s.key, AES_KEY_SIZE) <= 0) { free(enc_key); fclose(out); EVP_PKEY_CTX_free(ctx); return 0; }

    // Header: MAGIC, enc_key_len(int), enc_key, iv
    fwrite(MAGIC_ARCHIVE, 1, 7, out);
    int ek_len_i = (int)ek_len;
    fwrite(&ek_len_i, sizeof(int), 1, out);
    fwrite(enc_key, 1, ek_len, out);
    fwrite(s.iv, 1, AES_IV_SIZE, out);
    printf("Archived: key_len=%d\n", ek_len_i);
    free(enc_key);
    EVP_PKEY_CTX_free(ctx);

    // Init AES writer
    EVP_CIPHER_CTX* aes = EVP_CIPHER_CTX_new();
    EVP_EncryptInit_ex(aes, EVP_aes_256_cbc(), NULL, s.key, s.iv);

    PackCtx pc;
    pc.writer.aes = aes;
    pc.writer.out = out;
    pc.session = s;
    pc.pub = pub_key;
    pc.root = root_folder_utf8;

    traverse_directory(root_folder_utf8, pack_cb, &pc);

    // Finalize
    unsigned char outbuf[4096 + AES_BLOCK_SIZE];
    int outlen;
    if (!EVP_EncryptFinal_ex(aes, outbuf, &outlen)) {
        EVP_CIPHER_CTX_free(aes);
        fclose(out);
        return 0;
    }
    fwrite(outbuf, 1, outlen, out);
    EVP_CIPHER_CTX_free(aes);
    fclose(out);
    return 1;
}

int archive_decrypt_to_folder(const char* container_file_utf8, const char* restore_root_utf8, EVP_PKEY* priv_key) {
    FILE* in = fopen_utf8(container_file_utf8, "rb");
    if (!in) return 0;

    char magic[8] = {0};
    if (fread(magic, 1, 7, in) != 7 || strcmp(magic, MAGIC_ARCHIVE) != 0) { fclose(in); return 0; }
    int enc_key_len;
    if (fread(&enc_key_len, sizeof(int), 1, in) != 1) { fclose(in); return 0; }
    unsigned char* enc_key = (unsigned char*)malloc(enc_key_len);
    if (fread(enc_key, 1, enc_key_len, in) != enc_key_len) { free(enc_key); fclose(in); return 0; }
    unsigned char iv[AES_IV_SIZE];
    if (fread(iv, 1, AES_IV_SIZE, in) != AES_IV_SIZE) { free(enc_key); fclose(in); return 0; }

    // Decrypt AES key
    unsigned char aes_key[AES_KEY_SIZE];
    size_t outlen;
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new(priv_key, NULL);
    if (!ctx || EVP_PKEY_decrypt_init(ctx) <= 0) { free(enc_key); fclose(in); return 0; }
    if (EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_OAEP_PADDING) <= 0) { free(enc_key); EVP_PKEY_CTX_free(ctx); fclose(in); return 0; }
    
    // Buffer must be large enough for RSA block (e.g. 256 bytes for RSA-2048)
    size_t max_out = EVP_PKEY_get_size(priv_key);
    if (max_out < AES_KEY_SIZE) max_out = 4096; 
    unsigned char* tmp_out = (unsigned char*)malloc(max_out);
    outlen = max_out;
    
    if (EVP_PKEY_decrypt(ctx, tmp_out, &outlen, enc_key, enc_key_len) <= 0) { 
        free(tmp_out); free(enc_key); EVP_PKEY_CTX_free(ctx); fclose(in); return 0; 
    }
    
    if (outlen != AES_KEY_SIZE) {
        // Decrypted key size mismatch
        free(tmp_out); free(enc_key); EVP_PKEY_CTX_free(ctx); fclose(in); return 0;
    }
    memcpy(aes_key, tmp_out, AES_KEY_SIZE);
    free(tmp_out);
    free(enc_key);
    EVP_PKEY_CTX_free(ctx);

    // AES decrypt stream
    EVP_CIPHER_CTX* aes = EVP_CIPHER_CTX_new();
    EVP_DecryptInit_ex(aes, EVP_aes_256_cbc(), NULL, aes_key, iv);

    // State machine buffer
    unsigned char encbuf[4096];
    unsigned char plainbuf[4096 + AES_BLOCK_SIZE];
    int plainlen;
    DecryptState ds;
    ds.stash = NULL;
    ds.stash_len = 0;

    // Process stream
    // State machine: 0 = read path_len (4 bytes), 1 = read path + content_len (path_len + 8 bytes), 2 = read content
    int state = 0;
    uint32_t path_len = 0;
    char rel_path[MAX_PATH];
    uint64_t content_left = 0;
    FILE* cur_out = NULL;

    // Ensure restore root exists
    create_directory_recursive_dec(restore_root_utf8);

    while (1) {
        size_t r = fread(encbuf, 1, sizeof(encbuf), in);
        int outl = 0;
        if (r > 0) {
            if (!EVP_DecryptUpdate(aes, plainbuf, &outl, encbuf, (int)r)) { if (cur_out) fclose(cur_out); fclose(in); EVP_CIPHER_CTX_free(aes); if (ds.stash) free(ds.stash); return 0; }
            append_stash(&ds, plainbuf, outl);
        } else {
            if (!EVP_DecryptFinal_ex(aes, plainbuf, &outl)) { if (cur_out) fclose(cur_out); fclose(in); EVP_CIPHER_CTX_free(aes); if (ds.stash) free(ds.stash); return 0; }
            append_stash(&ds, plainbuf, outl);
        }

        // Parse available bytes
        while (1) {
            if (state == 0) {
                // Wait for path_len (4 bytes)
                if (!need_bytes(&ds, sizeof(uint32_t))) break;
                path_len = read_u32(&ds);
                consume(&ds, sizeof(uint32_t));
                state = 1;
            }
            if (state == 1) {
                // Wait for path + content_len (8 bytes)
                // We need both to safely proceed.
                if (!need_bytes(&ds, path_len + sizeof(uint64_t))) break;
                
                // Read path
                if (path_len < MAX_PATH) {
                    memcpy(rel_path, ds.stash, path_len);
                    rel_path[path_len] = 0;
                } else {
                    // Path too long, should fail or skip
                    rel_path[0] = 0; 
                }

                // Read content_len (at offset path_len)
                // Manually read because read_u64 reads from stash[0]
                memcpy(&content_left, ds.stash + path_len, sizeof(uint64_t));
                
                consume(&ds, path_len + sizeof(uint64_t));
                
                // Open file
                if (path_len > 0 && path_len < MAX_PATH) {
                    char out_full[MAX_PATH];
                    snprintf(out_full, MAX_PATH, "%s\\%s", restore_root_utf8, rel_path);
                    // Ensure directory exists
                    char dir_path[MAX_PATH];
                    strcpy(dir_path, out_full);
                    char* last = strrchr(dir_path, '\\');
                    if (last) { *last = 0; create_directory_recursive_dec(dir_path); }
                    cur_out = fopen_utf8(out_full, "wb");
                } else {
                    cur_out = NULL;
                }
                
                state = 2;
                // If content length is 0, we are done with this file immediately
                if (content_left == 0) {
                    if (cur_out) fclose(cur_out);
                    cur_out = NULL;
                    state = 0;
                }
            }
            if (state == 2) {
                if (ds.stash_len > 0) {
                    size_t chunk = (ds.stash_len > content_left) ? (size_t)content_left : ds.stash_len;
                    if (cur_out) fwrite(ds.stash, 1, chunk, cur_out);
                    consume(&ds, chunk);
                    content_left -= chunk;
                    if (content_left == 0) {
                        if (cur_out) fclose(cur_out);
                        cur_out = NULL;
                        state = 0;
                    }
                } else {
                    break;
                }
            }
        }

        if (r == 0) break;
    }

    if (ds.stash) free(ds.stash);
    EVP_CIPHER_CTX_free(aes);
    fclose(in);
    return 1;
}
